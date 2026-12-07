"""Hardened zero-content offline wake pings via ntfy (Path 2A, pure Python stdlib).

Security & privacy invariants (4-0 Panel Consensus):
- Strictly zero-content enum-only payloads: never sends prompts, replies, paths,
  repo names, commands, session IDs, Click URLs, or action buttons.
- HTTPS-only server URLs (`urlsplit`, no userinfo/query/fragment), custom opener
  that refuses ALL HTTP 3xx redirects, and `add_unredirected_header` for optional
  Bearer tokens so credentials can never leak across redirects.
- Config file (`~/.claude-watch/notify.json`) opened with `O_NOFOLLOW` + `fstat`
  verifying regular file, current EUID ownership, and strict `0600` permissions.
- Runs on a dedicated single daemon thread with a bounded `queue.Queue(maxsize=4)`
  so DNS/proxy stalls never block the asyncio loop or starve Whisper STT.
- Audit records never include `str(exc)`, URLs, topics, or tokens — only event
  kind, exception class name, HTTP status code, and duration in milliseconds.
"""
from __future__ import annotations

import base64
import datetime
import json
import os
import queue
import re
import secrets
import ssl
import stat
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

TOPIC_RE = re.compile(r"^[A-Za-z0-9_-]{24,64}$")
DEFAULT_NTFY_SERVER = "https://ntfy.sh"
MAX_CONFIG_BYTES = 16_384

# Strictly enum-only zero-content payloads (zero formatted variables!)
NOTIFY_PAYLOADS: dict[str, tuple[str, str]] = {
    "done": ("Task complete — check Watch", "3"),
    "approval": ("Approval needed — check Watch", "4"),
    "attention": ("Needs your attention — check Watch", "4"),
}


class RedirectBlockedError(Exception):
    """Raised when an ntfy endpoint attempts any HTTP 3xx redirect."""

    def __init__(self, status: int) -> None:
        super().__init__(f"redirect_{status}")
        self.status = status


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:  # type: ignore[override]
        raise RedirectBlockedError(int(code))


@dataclass(frozen=True)
class NotifyConfig:
    enabled: bool
    server: str
    topic: str
    token: str = ""


@dataclass(frozen=True)
class SendResult:
    ok: bool
    http_status: int = 0
    err: str = ""
    ms: int = 0
    retry_after_s: float = 0.0


def generate_topic() -> str:
    """Generate a 128-bit CSPRNG topic encoded as 26 lowercase base32 characters."""
    return base64.b32encode(secrets.token_bytes(16)).decode("ascii").rstrip("=").lower()


def mask_topic(topic: str) -> str:
    """Mask a secret topic for safe terminal display."""
    if len(topic) <= 8:
        return "*" * len(topic)
    return f"{topic[:4]}...{topic[-4:]}"


def validate_topic(raw: Any) -> str | None:
    if not isinstance(raw, str):
        return None
    if not TOPIC_RE.match(raw):
        return None
    return raw


def validate_server_url(raw: Any) -> str | None:
    if not isinstance(raw, str):
        return None
    s = raw.strip()
    if not s or any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in s):
        return None
    try:
        parts = urllib.parse.urlsplit(s)
    except ValueError:
        return None
    if parts.scheme.lower() != "https":
        return None
    if not parts.hostname:
        return None
    if parts.username is not None or parts.password is not None:
        return None
    if parts.query or parts.fragment:
        return None
    try:
        _ = parts.port
    except ValueError:
        return None
    clean_path = parts.path.rstrip("/")
    netloc = parts.netloc
    return f"https://{netloc}{clean_path}"


def validate_token(raw: Any) -> str | None:
    if raw is None or raw == "":
        return ""
    if not isinstance(raw, str):
        return None
    # Reject any CR, LF, NUL, or ASCII control chars so http.client can never raise with token echo!
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        return None
    stripped = raw.strip()
    if len(stripped) > 512:
        return None
    return stripped


def load_notify_config(path: Path) -> tuple[NotifyConfig | None, str]:
    """Load and strictly validate ~/.claude-watch/notify.json using O_NOFOLLOW + fstat."""
    try:
        lst = os.lstat(path)
    except FileNotFoundError:
        return None, "missing"
    except OSError:
        return None, "stat_error"

    if stat.S_ISLNK(lst.st_mode):
        return None, "symlink_rejected"
    if not stat.S_ISREG(lst.st_mode):
        return None, "not_regular_file"

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError:
        return None, "open_error"

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, "not_regular_file"
        if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
            return None, "wrong_owner"
        if stat.S_IMODE(st.st_mode) & 0o077:
            return None, "insecure_permissions"
        if st.st_size > MAX_CONFIG_BYTES:
            return None, "oversized_config"
        raw_bytes = os.read(fd, MAX_CONFIG_BYTES + 1)
    except OSError:
        return None, "read_error"
    finally:
        try:
            os.close(fd)
        except OSError:
            pass

    if len(raw_bytes) > MAX_CONFIG_BYTES:
        return None, "oversized_config"

    try:
        data = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None, "invalid_json"

    if not isinstance(data, dict):
        return None, "invalid_json"

    enabled_raw = data.get("enabled", True)
    if not isinstance(enabled_raw, bool):
        return None, "invalid_enabled"
    if not enabled_raw:
        server = validate_server_url(data.get("server", DEFAULT_NTFY_SERVER)) or DEFAULT_NTFY_SERVER
        topic = validate_topic(data.get("topic", "")) or ""
        token = validate_token(data.get("token", ""))
        if token is None:
            return None, "invalid_token"
        return NotifyConfig(enabled=False, server=server, topic=topic, token=token), "disabled"

    server = validate_server_url(data.get("server", DEFAULT_NTFY_SERVER))
    if server is None:
        return None, "invalid_server"
    topic = validate_topic(data.get("topic"))
    if topic is None:
        return None, "invalid_topic"
    token = validate_token(data.get("token", ""))
    if token is None:
        return None, "invalid_token"

    return NotifyConfig(enabled=True, server=server, topic=topic, token=token), "ok"


def save_notify_config(path: Path, cfg: NotifyConfig) -> None:
    """Atomically write notify.json with 0600 permissions via mkstemp + os.replace."""
    parent = path.parent
    if os.path.islink(parent):
        raise PermissionError(f"Refusing symlink directory: {parent}")
    old_umask = os.umask(0o077)
    try:
        parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(parent, 0o700)
        fd, tmp_name = tempfile.mkstemp(prefix=".notify-", suffix=".tmp", dir=str(parent))
    finally:
        os.umask(old_umask)

    payload = json.dumps(
        {
            "enabled": bool(cfg.enabled),
            "server": cfg.server,
            "topic": cfg.topic,
            "token": cfg.token,
        },
        indent=2,
    ) + "\n"
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_name, str(path))
        os.chmod(path, 0o600)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def build_ntfy_request(cfg: NotifyConfig, kind: str) -> urllib.request.Request:
    """Construct the exact zero-content HTTPS POST request for a given NotifyKind."""
    if kind not in NOTIFY_PAYLOADS:
        raise ValueError(f"Unknown notify kind: {kind}")
    server = validate_server_url(cfg.server)
    topic = validate_topic(cfg.topic)
    token = validate_token(cfg.token)
    if server is None or topic is None or token is None:
        raise ValueError("Invalid notify configuration")

    body_text, priority = NOTIFY_PAYLOADS[kind]
    url = f"{server}/{topic}"
    req = urllib.request.Request(
        url=url,
        data=body_text.encode("utf-8"),
        method="POST",
        headers={
            "Title": "Claude Watch",
            "Priority": priority,
            "Content-Type": "text/plain; charset=utf-8",
            "User-Agent": "claude-watch/1.1",
        },
    )
    if token:
        req.add_unredirected_header("Authorization", f"Bearer {token}")
    return req


def _parse_retry_after(headers: Any) -> float:
    if headers is None:
        return 0.0
    raw = headers.get("Retry-After")
    if not raw:
        return 0.0
    try:
        val = float(str(raw).strip())
        return max(0.0, min(val, 86_400.0))
    except ValueError:
        return 0.0


def http_send_ntfy(cfg: NotifyConfig, kind: str, *, timeout_s: float = 5.0) -> SendResult:
    """Synchronously POST a zero-content ping over HTTPS with zero redirect following."""
    t0 = time.monotonic()
    try:
        req = build_ntfy_request(cfg, kind)
        ctx = ssl.create_default_context()
        opener = urllib.request.build_opener(
            _NoRedirectHandler(),
            urllib.request.HTTPSHandler(context=ctx),
        )
        with opener.open(req, timeout=timeout_s) as resp:
            status = int(getattr(resp, "status", 200) or 200)
            resp.read(256)
        ms = int((time.monotonic() - t0) * 1000)
        return SendResult(ok=(200 <= status < 300), http_status=status, ms=ms)
    except RedirectBlockedError as exc:
        ms = int((time.monotonic() - t0) * 1000)
        return SendResult(ok=False, http_status=exc.status, err="RedirectBlockedError", ms=ms)
    except urllib.error.HTTPError as exc:
        ms = int((time.monotonic() - t0) * 1000)
        code = int(getattr(exc, "code", 0) or 0)
        retry_after = _parse_retry_after(getattr(exc, "headers", None)) if code == 429 else 0.0
        return SendResult(ok=False, http_status=code, err="HTTPError", ms=ms, retry_after_s=retry_after)
    except Exception as exc:
        ms = int((time.monotonic() - t0) * 1000)
        # Never expose str(exc) — it may echo URL paths (topic) or header values (token)!
        return SendResult(ok=False, http_status=0, err=type(exc).__name__, ms=ms)


class NtfyNotifier:
    """Non-blocking, fail-open ntfy dispatcher running on a dedicated daemon thread."""

    def __init__(
        self,
        config_path: Path,
        *,
        audit_fn: Callable[[str, dict[str, Any]], None] | None = None,
        cooldown_seconds: float = 60.0,
        daily_cap: int = 50,
        timeout_seconds: float = 5.0,
        min_429_backoff_seconds: float = 300.0,
        sender: Callable[[NotifyConfig, str], SendResult] | None = None,
    ) -> None:
        self.config_path = config_path
        self._audit_fn = audit_fn
        self._cooldown_s = float(cooldown_seconds)
        self._daily_cap = int(daily_cap)
        self._timeout_s = float(timeout_seconds)
        self._min_429_backoff_s = float(min_429_backoff_seconds)
        self._sender = sender

        self._lock = threading.Lock()
        self._queue: queue.Queue[str | None] = queue.Queue(maxsize=4)
        self._thread: threading.Thread | None = None
        self._stopped = False

        self._last_sent_by_kind: dict[str, float] = {}
        self._backoff_until_mono: float = 0.0
        self._daily_date: str = ""
        self._daily_count: int = 0

        # Lightweight stat cache for is_enabled_cached()
        self._cache_key: tuple[int, int, int] | None = None
        self._cache_enabled: bool = False
        self._last_invalid_reason: str = ""

    def _audit(self, event: str, data: dict[str, Any]) -> None:
        if self._audit_fn is None:
            return
        try:
            self._audit_fn(event, data)
        except Exception:
            pass

    def start(self) -> None:
        with self._lock:
            self._stopped = False
            if self._thread is None or not self._thread.is_alive():
                self._thread = threading.Thread(target=self._worker_loop, name="cw-ntfy", daemon=True)
                self._thread.start()

    def stop(self, timeout_s: float = 1.0) -> None:
        with self._lock:
            self._stopped = True
            t = self._thread
        if t is not None and t.is_alive():
            try:
                self._queue.put_nowait(None)
            except queue.Full:
                try:
                    self._queue.get_nowait()
                except queue.Empty:
                    pass
                try:
                    self._queue.put_nowait(None)
                except queue.Full:
                    pass
            t.join(timeout=timeout_s)

    def is_enabled_cached(self) -> bool:
        """Fast stat-cached check of whether notify.json exists, is valid, and enabled."""
        try:
            st = os.lstat(self.config_path)
            key = (int(st.st_mtime_ns), int(st.st_size), int(st.st_mode))
        except FileNotFoundError:
            with self._lock:
                self._cache_key = None
                self._cache_enabled = False
                self._last_invalid_reason = ""
            return False
        except OSError:
            return False

        with self._lock:
            if self._cache_key == key:
                return self._cache_enabled

        cfg, reason = load_notify_config(self.config_path)
        enabled = bool(cfg is not None and cfg.enabled)
        log_invalid = False
        with self._lock:
            self._cache_key = key
            self._cache_enabled = enabled
            if reason not in ("ok", "missing", "disabled") and reason != self._last_invalid_reason:
                self._last_invalid_reason = reason
                log_invalid = True
            elif reason in ("ok", "missing", "disabled"):
                self._last_invalid_reason = ""
        if log_invalid:
            self._audit("notify_config_invalid", {"reason": reason})
        return enabled

    def submit(self, kind: str) -> bool:
        """Non-blocking, never-raising enqueue for a zero-content ntfy ping."""
        try:
            if kind not in NOTIFY_PAYLOADS:
                return False
            if not self.is_enabled_cached():
                return False

            now_mono = time.monotonic()
            today = datetime.date.today().isoformat()
            with self._lock:
                if self._stopped:
                    return False
                if now_mono < self._backoff_until_mono:
                    self._audit("notify_suppressed", {"kind": kind, "reason": "rate_limit_backoff"})
                    return False
                if self._daily_date != today:
                    self._daily_date = today
                    self._daily_count = 0
                if self._daily_count >= self._daily_cap:
                    self._audit("notify_suppressed", {"kind": kind, "reason": "daily_cap"})
                    return False
                # Coalesce 'approval' and 'attention' under one 'urgent' bucket so PreToolUse + permission_prompt
                # never fire two ntfy pings back-to-back, while urgent pings still bypass 'done' cooldown.
                cooldown_bucket = "done" if kind == "done" else "urgent"
                last_kind = self._last_sent_by_kind.get(cooldown_bucket, 0.0)
                if last_kind > 0.0 and (now_mono - last_kind) < self._cooldown_s:
                    self._audit("notify_suppressed", {"kind": kind, "reason": "cooldown"})
                    return False
                # Ensure worker thread is running
                if self._thread is None or not self._thread.is_alive():
                    self._thread = threading.Thread(target=self._worker_loop, name="cw-ntfy", daemon=True)
                    self._thread.start()
                try:
                    self._queue.put_nowait(kind)
                except queue.Full:
                    self._audit("notify_suppressed", {"kind": kind, "reason": "queue_full"})
                    return False
                self._last_sent_by_kind[cooldown_bucket] = now_mono
                self._daily_count += 1
                return True
        except Exception as exc:
            self._audit("notify_failed", {"kind": kind, "err": type(exc).__name__, "http_status": 0})
            return False

    def _do_send(self, cfg: NotifyConfig, kind: str) -> SendResult:
        if self._sender is not None:
            t0 = time.monotonic()
            try:
                res = self._sender(cfg, kind)
                if isinstance(res, SendResult):
                    return res
                return SendResult(ok=bool(res), http_status=200 if res else 0, ms=int((time.monotonic() - t0) * 1000))
            except Exception as exc:
                return SendResult(ok=False, http_status=0, err=type(exc).__name__, ms=int((time.monotonic() - t0) * 1000))
        return http_send_ntfy(cfg, kind, timeout_s=self._timeout_s)

    def send_sync(self, kind: str = "done") -> tuple[SendResult, str]:
        """Load config and send synchronously (used by setup_notify.py --test)."""
        if kind not in NOTIFY_PAYLOADS:
            return SendResult(ok=False, err="InvalidKind"), "invalid_kind"
        cfg, reason = load_notify_config(self.config_path)
        if cfg is None or not cfg.enabled:
            return SendResult(ok=False, err="ConfigUnavailable"), reason
        return self._do_send(cfg, kind), "ok"

    def _worker_loop(self) -> None:
        while True:
            try:
                item = self._queue.get()
            except Exception:
                return
            try:
                if item is None:
                    return
                cfg, reason = load_notify_config(self.config_path)
                if cfg is None or not cfg.enabled:
                    if reason not in ("missing", "disabled"):
                        self._audit("notify_config_invalid", {"reason": reason})
                    continue
                res = self._do_send(cfg, item)
                if res.http_status == 429:
                    backoff = max(self._min_429_backoff_s, res.retry_after_s)
                    with self._lock:
                        self._backoff_until_mono = max(self._backoff_until_mono, time.monotonic() + backoff)
                if res.ok:
                    self._audit("notify_sent", {"kind": item, "http_status": res.http_status, "ms": res.ms})
                else:
                    self._audit(
                        "notify_failed",
                        {"kind": item, "err": res.err or "SendFailed", "http_status": res.http_status, "ms": res.ms},
                    )
            except Exception as exc:
                self._audit("notify_failed", {"kind": str(item or "unknown"), "err": type(exc).__name__, "http_status": 0})
            finally:
                try:
                    self._queue.task_done()
                except Exception:
                    pass
