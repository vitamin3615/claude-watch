"""Local Claude Code conversation discovery and supervised interactive PTY lifecycle manager.

v0.3.3 design (10-agent audited + Full PC Inheritance with Watch Tier 1/2 Guardrails):
- Discovers real recent local conversations from `~/.claude/projects/*/*.jsonl`, reading ONLY
  trusted directories (`~/.claude.json` `hasTrustDialogAccepted == true`, `.git`-bounded, respecting
  explicit `false` and never treating `$HOME` as a wildcard) plus the Watch Chat dir.
- Emits ONLY truncated, secret-redacted `customTitle`/`aiTitle` labels (or `<project> · <age>`) —
  NEVER raw `lastPrompt` over the wire to the Watch.
- Spawns/resumes pure interactive `claude` subscription sessions inside daemon-owned PTYs
  (`ManagedPtySession`) using `select.poll()`, incremental UTF-8, full ECMA-48 ANSI stripping,
  async-signal-safe `start_new_session=True`, and race-free idempotent `stop()`.
- In Code mode, omits `--strict-mcp-config` while passing only `watch-channel` in `--mcp-config`,
  so Claude natively inherits user/project/plugin MCPs with ZERO secret copying onto disk.
- Automatically adds `--fork-session` if the target conversation is already open in another PC
  terminal (or fail-safe if `claude agents --json` cannot be queried).
"""
from __future__ import annotations

import codecs
import datetime
import errno
import fcntl
import json
import os
import pty
import re
import select
import shlex
import shutil
import signal
import stat
import struct
import subprocess
import sys
import termios
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from claude_watch.text_pipeline import redact_secrets_for_speaker

UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
# Comprehensive ECMA-48 ANSI stripping: CSI, OSC, DCS/SOS/PM/APC, and 2-byte ESC sequences
ANSI_RE = re.compile(
    r"\x1b\[[0-9;?]*[ -/]*[@-~]"
    r"|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"
    r"|\x1b[PX^_][^\x1b]*\x1b\\"
    r"|\x1b[@-Z\\-_]"
)
BG_NAME_PREFIX = "cw-watch-"
MAX_BG_WATCH_SESSIONS = 2

_AGENTS_CACHE_LOCK = threading.Lock()
_AGENTS_CACHE_TS = 0.0
_AGENTS_CACHE_DATA: list[dict[str, Any]] = []
_AGENTS_CACHE_OK = False


@dataclass
class ManagedPtySession:
    """Daemon-owned interactive `claude` PTY subprocess (100% supervised, race-free SIGTERM cleanup)."""

    watch_session_id: str
    mode: str
    title: str
    cwd: str
    proc: subprocess.Popen[bytes]
    master_fd: int
    cfg_dir: Path
    claude_session_id: str = ""
    forked_from: str = ""
    started_at: float = field(default_factory=time.monotonic)
    last_output: str = ""
    dev_confirmed: bool = False
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)
    _stopped: bool = field(default=False, repr=False)
    _fd_closed: bool = field(default=False, repr=False)
    _stop_ev: threading.Event = field(default_factory=threading.Event, repr=False)
    _reader_thread: threading.Thread | None = field(default=None, repr=False)

    def start_drain_thread(self) -> None:
        """Drain PTY continuously via poll() so Claude TUI never blocks; confirm ONLY startup dev-channel dialog once."""
        def _drain() -> None:
            decoder = codecs.getincrementaldecoder("utf-8")("replace")
            buf = ""
            startup_deadline = time.monotonic() + 25.0
            poller = select.poll()
            try:
                poller.register(self.master_fd, select.POLLIN | select.POLLHUP | select.POLLERR)
            except (OSError, ValueError):
                return
            while not self._stop_ev.is_set():
                if self.proc.poll() is not None:
                    break
                try:
                    events = poller.poll(250)
                except (OSError, ValueError):
                    break
                if not events:
                    continue
                fd_events = events[0][1]
                if fd_events & select.POLLIN:
                    try:
                        chunk = os.read(self.master_fd, 65536)
                    except OSError:
                        break
                    if not chunk:
                        break
                    decoded = decoder.decode(chunk)
                    cleaned = ANSI_RE.sub("", decoded)
                    if cleaned:
                        self.last_output = (self.last_output + cleaned)[-1200:]
                        if not self.dev_confirmed and time.monotonic() < startup_deadline:
                            buf = (buf + cleaned)[-4000:]
                            compact = re.sub(r"\s+", "", buf.lower())
                            # Strictly accept ONLY the development-channel confirmation dialog on startup
                            if (
                                ("developmentchannel" in compact or "iamusingthisforlocaldevelopment" in compact)
                                and "entertoconfirm" in compact
                            ):
                                time.sleep(0.35)
                                if self._stop_ev.is_set():
                                    break
                                try:
                                    os.write(self.master_fd, b"\r")
                                    self.dev_confirmed = True
                                except OSError:
                                    break
                elif fd_events & (select.POLLHUP | select.POLLERR | select.POLLNVAL):
                    break

        t = threading.Thread(target=_drain, name=f"cw-pty-{self.watch_session_id}", daemon=True)
        self._reader_thread = t
        t.start()

    def is_alive(self) -> bool:
        return self.proc.poll() is None

    def stop(self) -> None:
        with self._lock:
            if self._stopped:
                return
            self._stopped = True
            self._stop_ev.set()
            reader_t = self._reader_thread

        try:
            if self.proc.poll() is None:
                try:
                    os.killpg(os.getpgid(self.proc.pid), signal.SIGTERM)
                except OSError:
                    self.proc.terminate()
                try:
                    self.proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(os.getpgid(self.proc.pid), signal.SIGKILL)
                    except OSError:
                        self.proc.kill()
                    try:
                        self.proc.wait(timeout=2.0)
                    except subprocess.TimeoutExpired:
                        pass
        except Exception:
            pass

        if reader_t is not None and reader_t.is_alive() and reader_t is not threading.current_thread():
            reader_t.join(timeout=2.0)

        with self._lock:
            if not self._fd_closed:
                self._fd_closed = True
                try:
                    os.close(self.master_fd)
                except OSError:
                    pass

        if self.cfg_dir.exists():
            shutil.rmtree(self.cfg_dir, ignore_errors=True)


@dataclass
class HistoryEntry:
    claude_session_id: str
    mode: str  # "chat" | "code"
    title: str
    project: str
    cwd: str
    mtime: float
    age_label: str
    is_open_elsewhere: bool = False
    path: Path | None = None

    def to_wire_dict(self) -> dict[str, Any]:
        return {
            "claude_session_id": self.claude_session_id,
            "mode": self.mode,
            "title": self.title,
            "project": self.project,
            "age_label": self.age_label,
            "is_open_elsewhere": self.is_open_elsewhere,
        }


def format_age_label(mtime: float, now: float | None = None) -> str:
    delta = max(0, int((now if now is not None else time.time()) - mtime))
    if delta < 60:
        return "now"
    if delta < 3600:
        return f"{delta // 60}m"
    if delta < 86400:
        return f"{delta // 3600}h"
    return f"{delta // 86400}d"


def default_chat_dir() -> Path:
    return Path(os.environ.get("CLAUDE_WATCH_CHAT_DIR") or str(Path.home() / "claude-watch-chat-empty"))


def load_trust_state() -> tuple[set[str], set[str]]:
    """Return (trusted_paths, explicitly_untrusted_paths) from `~/.claude.json`."""
    claude_json = Path.home() / ".claude.json"
    trusted: set[str] = set()
    untrusted: set[str] = set()
    if not claude_json.exists():
        return trusted, untrusted
    try:
        data = json.loads(claude_json.read_text(encoding="utf-8", errors="ignore"))
        projs = data.get("projects", {})
        if isinstance(projs, dict):
            for raw_path, cfg in projs.items():
                if not isinstance(cfg, dict) or "hasTrustDialogAccepted" not in cfg:
                    continue
                val = cfg.get("hasTrustDialogAccepted")
                try:
                    rp = os.path.realpath(raw_path)
                except OSError:
                    continue
                if val is True:
                    trusted.add(rp)
                elif val is False:
                    untrusted.add(rp)
    except Exception:
        pass
    return trusted, untrusted


def load_trusted_project_paths() -> set[str]:
    """Return resolved absolute paths whose trust dialog was already accepted in `~/.claude.json`."""
    return load_trust_state()[0]


def _find_git_root(path: Path) -> Path | None:
    cur = path
    home_real = Path(os.path.realpath(Path.home()))
    for candidate in (cur, *cur.parents):
        if candidate == Path("/") or candidate == home_real:
            break
        if (candidate / ".git").exists():
            return candidate
    return None


def is_path_trusted(
    cwd_path: str,
    trusted_paths: set[str],
    chat_dir: Path,
    untrusted_paths: set[str] | None = None,
) -> bool:
    if not cwd_path or not os.path.isabs(cwd_path):
        return False
    try:
        real = Path(os.path.realpath(cwd_path))
        chat_real = Path(os.path.realpath(chat_dir))
        home_real = Path(os.path.realpath(Path.home()))
    except OSError:
        return False
    if not real.is_dir():
        return False
    if real == chat_real:
        return True
    if real == Path("/") or real == home_real:
        return False

    untrusted = untrusted_paths or set()
    git_root = _find_git_root(real)

    # Walk upward from `real`: explicit False blocks immediately; never inherit from `$HOME` or `/`;
    # if inside a git repo, bound inheritance at that git repo root.
    for candidate in (real, *real.parents):
        if candidate == Path("/") or candidate == home_real:
            break
        c_str = str(candidate)
        if c_str in untrusted:
            return False
        if c_str in trusted_paths:
            return True
        if git_root is not None and candidate == git_root:
            break
    return False


def _safe_subprocess_cwd() -> str:
    """Return a guaranteed-existing directory so subprocesses never fail if the daemon's cwd was deleted."""
    try:
        home = Path.home()
        if home.is_dir():
            return str(home)
    except OSError:
        pass
    return "/"


def _python_can_import_watch_shim(python_bin: str) -> bool:
    if not python_bin or not os.path.isfile(python_bin) or not os.access(python_bin, os.X_OK):
        return False
    try:
        res = subprocess.run(
            [python_bin, "-I", "-c", "import claude_watch.mcp_shim"],
            cwd=_safe_subprocess_cwd(),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=3.0,
        )
        return res.returncode == 0
    except Exception:
        return False


def _resolve_watch_python_bin(host_dir: Path) -> str:
    """Resolve a Python interpreter on disk that can run `python3 -I -m claude_watch.mcp_shim`."""
    env_py = (os.environ.get("CLAUDE_WATCH_PYTHON") or "").strip()
    shim_file = host_dir / "claude_watch" / "mcp_shim.py"
    # Fast path (zero subprocess overhead): active interpreter and package files are intact on disk
    if (
        not env_py
        and sys.executable
        and os.path.isfile(sys.executable)
        and os.access(sys.executable, os.X_OK)
        and Path(__file__).is_file()
        and shim_file.is_file()
    ):
        return sys.executable

    candidates: list[str] = []
    if env_py:
        candidates.append(env_py)
    if sys.executable:
        candidates.append(sys.executable)
    candidates.append(str(host_dir.parent / ".venv" / "bin" / "python3"))
    which_py = shutil.which("python3")
    if which_py:
        candidates.append(which_py)

    seen: set[str] = set()
    for cand in candidates:
        if not cand or cand in seen:
            continue
        seen.add(cand)
        if _python_can_import_watch_shim(cand):
            return cand

    raise RuntimeError("claude-watch venv missing — restore repo & restart daemon")


def _resolve_md_helper(host_dir: Path, python_bin: str) -> str:
    """Locate the compiled `cw_md_hook` helper across both wheel (.venv/bin) and repo checkouts."""
    candidates: list[str] = []
    env_md = (os.environ.get("CLAUDE_WATCH_MD_HELPER") or "").strip()
    if env_md:
        candidates.append(env_md)
    if python_bin:
        candidates.append(str(Path(python_bin).parent / "cw_md_hook"))
    candidates.append(str(host_dir / "scripts" / "cw_md_hook"))
    which_md = shutil.which("cw_md_hook")
    if which_md:
        candidates.append(which_md)
    for cand in candidates:
        if cand and os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return ""


def query_claude_agents_checked(max_age_s: float = 5.0) -> tuple[list[dict[str, Any]], bool]:
    """Query `claude agents --json` with short TTL cache; returns (agents, ok)."""
    global _AGENTS_CACHE_TS, _AGENTS_CACHE_DATA, _AGENTS_CACHE_OK
    now = time.monotonic()
    with _AGENTS_CACHE_LOCK:
        if max_age_s > 0 and (now - _AGENTS_CACHE_TS) < max_age_s:
            return list(_AGENTS_CACHE_DATA), _AGENTS_CACHE_OK
    try:
        out = subprocess.check_output(
            ["claude", "agents", "--json"],
            cwd=_safe_subprocess_cwd(),
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=3.0,
        )
        parsed = json.loads(out)
        if isinstance(parsed, list):
            with _AGENTS_CACHE_LOCK:
                _AGENTS_CACHE_TS = time.monotonic()
                _AGENTS_CACHE_DATA = parsed
                _AGENTS_CACHE_OK = True
            return list(parsed), True
    except Exception:
        pass
    with _AGENTS_CACHE_LOCK:
        _AGENTS_CACHE_TS = time.monotonic()
        _AGENTS_CACHE_DATA = []
        _AGENTS_CACHE_OK = False
    return [], False


def query_claude_agents() -> list[dict[str, Any]]:
    """Query `claude agents --json` safely; returns empty list on failure."""
    return query_claude_agents_checked()[0]


def invalidate_agents_cache() -> None:
    """Clear the short-lived `claude agents --json` cache after spawning or deleting sessions."""
    global _AGENTS_CACHE_TS, _AGENTS_CACHE_DATA, _AGENTS_CACHE_OK
    with _AGENTS_CACHE_LOCK:
        _AGENTS_CACHE_TS = 0.0
        _AGENTS_CACHE_DATA = []
        _AGENTS_CACHE_OK = False


def is_canonical_uuid(raw: str) -> bool:
    """Require strict lowercase canonical RFC 4122 UUID (rejects uppercase/path-traversal tricks)."""
    if not isinstance(raw, str) or not UUID_RE.match(raw) or raw != raw.lower():
        return False
    try:
        return str(uuid.UUID(raw)) == raw
    except ValueError:
        return False


def is_uuid_in_other_proc_cmdline(claude_sid: str, *, exclude_pids: set[int] | None = None) -> bool:
    """Best-effort fail-closed check: return True if another live local process references `claude_sid`."""
    if not is_canonical_uuid(claude_sid):
        return False
    skip = {os.getpid()}
    if exclude_pids:
        skip.update(exclude_pids)
    needle = claude_sid.encode("ascii")
    proc_root = Path("/proc")
    if not proc_root.is_dir():
        return False
    try:
        entries = list(proc_root.iterdir())
    except OSError:
        return False
    for entry in entries:
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        if pid in skip:
            continue
        try:
            data = (entry / "cmdline").read_bytes()
        except OSError:
            continue
        if needle in data:
            return True
    return False


_TRASH_SLOT_RE = re.compile(r"^\d{8}T\d{6}Z_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?:_\d+)?$")


def _dir_size_bytes(path: Path) -> int:
    total = 0
    for root, dirs, files in os.walk(path, followlinks=False):
        for fn in files:
            fp = os.path.join(root, fn)
            try:
                st = os.lstat(fp)
                if not stat.S_ISLNK(st.st_mode):
                    total += st.st_size
            except OSError:
                pass
    return total


def prune_trash_dir(
    trash_root: Path,
    *,
    max_age_days: int = 30,
    max_bytes: int = 512 * 1024 * 1024,
) -> int:
    """Safely prune expired or over-cap trash slots (strictly matches slot regex; never follows symlinks)."""
    try:
        lst = os.lstat(trash_root)
    except OSError:
        return 0
    if stat.S_ISLNK(lst.st_mode) or not stat.S_ISDIR(lst.st_mode):
        return 0

    now = time.time()
    cutoff = now - max(1, int(max_age_days)) * 86_400.0
    removed = 0
    remaining: list[tuple[float, int, Path]] = []

    try:
        children = list(trash_root.iterdir())
    except OSError:
        return 0

    for child in children:
        if not _TRASH_SLOT_RE.match(child.name):
            continue
        try:
            cst = os.lstat(child)
        except OSError:
            continue
        if stat.S_ISLNK(cst.st_mode) or not stat.S_ISDIR(cst.st_mode):
            continue
        if cst.st_mtime < cutoff:
            try:
                shutil.rmtree(child)
                removed += 1
            except OSError:
                pass
            continue
        remaining.append((cst.st_mtime, _dir_size_bytes(child), child))

    total_bytes = sum(sz for _, sz, _ in remaining)
    if total_bytes > max_bytes:
        remaining.sort(key=lambda item: item[0])  # oldest first
        for _mtime, sz, child in remaining:
            if total_bytes <= max_bytes:
                break
            try:
                shutil.rmtree(child)
                total_bytes -= sz
                removed += 1
            except OSError:
                pass
    return removed


def _move_file_dirfd_or_exdev(src_fd: int, dst_fd: int, name: str, src_path: Path, dst_path: Path) -> None:
    """Rename a regular file using dir_fds (TOCTOU-safe), falling back safely on cross-device EXDEV."""
    try:
        os.rename(name, name, src_dir_fd=src_fd, dst_dir_fd=dst_fd)
        return
    except OSError as exc:
        if exc.errno != errno.EXDEV:
            raise
    # Cross-filesystem fallback: open src via src_fd with O_NOFOLLOW, copy to dst_fd O_EXCL, fsync, verify size, unlink
    in_fd = os.open(name, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0), dir_fd=src_fd)
    try:
        st_in = os.fstat(in_fd)
        if not stat.S_ISREG(st_in.st_mode):
            raise ValueError("Source is not a regular file")
        out_fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=dst_fd)
        try:
            written = 0
            while True:
                chunk = os.read(in_fd, 256 * 1024)
                if not chunk:
                    break
                view = memoryview(chunk)
                while view:
                    n = os.write(out_fd, view)
                    view = view[n:]
                written += len(chunk)
            os.fsync(out_fd)
            if written != st_in.st_size:
                raise OSError("Short copy during EXDEV trash move")
        except Exception:
            try:
                os.unlink(name, dir_fd=dst_fd)
            except OSError:
                pass
            raise
        finally:
            os.close(out_fd)
    finally:
        os.close(in_fd)
    os.unlink(name, dir_fd=src_fd)


def _move_dir_dirfd_or_exdev(src_fd: int, dst_fd: int, name: str, src_path: Path, dst_path: Path) -> None:
    """Rename a companion directory using dir_fds, falling back safely on EXDEV without following symlinks."""
    try:
        os.rename(name, name, src_dir_fd=src_fd, dst_dir_fd=dst_fd)
        return
    except OSError as exc:
        if exc.errno != errno.EXDEV:
            raise
    shutil.copytree(src_path, dst_path, symlinks=True)
    shutil.rmtree(src_path)


def trash_claude_session(
    *,
    claude_session_id: str,
    trash_root: Path,
    projects_root: Path | None = None,
    entry_path: Path | None = None,
    cwd: str = "",
    title: str = "",
    forked_from: str = "",
    watch_id: str = "",
    allow_missing: bool = False,
    max_age_days: int = 30,
    max_bytes: int = 512 * 1024 * 1024,
) -> tuple[bool, str, Path | None]:
    """TOCTOU-safe soft-delete moving `<uuid>.jsonl` (+ companion `<uuid>/`) into `~/.claude-watch/trash/`.

    Returns `(ok, status_code, slot_dir)`:
      - `(True, "trashed", slot_dir)` when moved cleanly
      - `(True, "trashed_recreated", slot_dir)` if moved but file reappeared immediately
      - `(True, "no_file", None)` when `allow_missing=True` and no `.jsonl` exists yet
      - `(False, "<error_code>", None)` on safety/permission/IO refusal
    """
    sid = (claude_session_id or "").strip()
    if not is_canonical_uuid(sid):
        return False, "session_protected", None
    if forked_from and sid == forked_from.strip():
        return False, "session_protected", None

    proot_raw = projects_root or (Path.home() / ".claude" / "projects")
    if not proot_raw.exists():
        return (True, "no_file", None) if allow_missing else (False, "session_not_found", None)
    proot = Path(os.path.realpath(proot_raw))
    if not proot.is_dir():
        return False, "session_not_found", None

    # Resolve target project directory name without following symlinks inside proot
    proj_dirname = ""
    if entry_path is not None:
        if entry_path.name != f"{sid}.jsonl":
            return False, "session_protected", None
        try:
            pst = os.lstat(entry_path.parent)
            if stat.S_ISLNK(pst.st_mode) or not stat.S_ISDIR(pst.st_mode):
                return False, "session_protected", None
            parent_real = Path(os.path.realpath(entry_path.parent))
            if parent_real.parent != proot:
                return False, "session_protected", None
        except OSError:
            return False, "session_protected", None
        proj_dirname = entry_path.parent.name
    else:
        found_dirs: list[str] = []
        try:
            for pchild in proot.iterdir():
                try:
                    pst = os.lstat(pchild)
                except OSError:
                    continue
                if stat.S_ISLNK(pst.st_mode) or not stat.S_ISDIR(pst.st_mode):
                    continue
                cand = pchild / f"{sid}.jsonl"
                if os.path.lexists(cand):
                    found_dirs.append(pchild.name)
        except OSError:
            return False, "trash_failed", None
        if not found_dirs:
            return (True, "no_file", None) if allow_missing else (False, "session_not_found", None)
        if len(found_dirs) > 1:
            return False, "session_protected", None
        proj_dirname = found_dirs[0]

    if not proj_dirname or "/" in proj_dirname or proj_dirname in (".", ".."):
        return False, "session_protected", None

    # Ensure ~/.claude-watch/trash exists with 0o700 and is NOT a symlink
    if os.path.islink(trash_root):
        return False, "trash_failed", None
    old_umask = os.umask(0o077)
    try:
        trash_root.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(trash_root, 0o700)
    except OSError:
        return False, "trash_failed", None
    finally:
        os.umask(old_umask)
    try:
        tst = os.lstat(trash_root)
        if stat.S_ISLNK(tst.st_mode) or not stat.S_ISDIR(tst.st_mode):
            return False, "trash_failed", None
    except OSError:
        return False, "trash_failed", None

    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    proot_fd: int | None = None
    proj_fd: int | None = None
    dst_fd: int | None = None
    slot_dir: Path | None = None
    companion_moved = False
    jsonl_name = f"{sid}.jsonl"

    try:
        proot_fd = os.open(str(proot), dir_flags)
        proj_fd = os.open(proj_dirname, dir_flags, dir_fd=proot_fd)

        # Verify target .jsonl via proj_fd (strictly regular file, owned by EUID, nlink == 1, non-symlink)
        try:
            jst = os.stat(jsonl_name, dir_fd=proj_fd, follow_symlinks=False)
        except FileNotFoundError:
            return (True, "no_file", None) if allow_missing else (False, "session_not_found", None)
        if not stat.S_ISREG(jst.st_mode) or jst.st_nlink != 1:
            return False, "session_protected", None
        if hasattr(os, "geteuid") and jst.st_uid != os.geteuid():
            return False, "session_protected", None

        # Check optional companion `<uuid>/` directory via proj_fd
        has_companion = False
        try:
            cst = os.stat(sid, dir_fd=proj_fd, follow_symlinks=False)
            if not stat.S_ISDIR(cst.st_mode):
                return False, "session_protected", None
            if hasattr(os, "geteuid") and cst.st_uid != os.geteuid():
                return False, "session_protected", None
            has_companion = True
        except FileNotFoundError:
            has_companion = False

        # Allocate unique 0o700 slot directory inside trash_root
        stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        for attempt in range(10):
            slot_name = f"{stamp}_{sid}" if attempt == 0 else f"{stamp}_{sid}_{attempt}"
            cand_slot = trash_root / slot_name
            try:
                os.mkdir(cand_slot, 0o700)
                slot_dir = cand_slot
                break
            except FileExistsError:
                continue
        if slot_dir is None:
            return False, "trash_failed", None

        dst_proj_dir = slot_dir / proj_dirname
        os.mkdir(dst_proj_dir, 0o700)
        dst_fd = os.open(str(dst_proj_dir), dir_flags)

        # Commit-order move: companion dir first, .jsonl second (rollback companion if .jsonl fails!)
        if has_companion:
            _move_dir_dirfd_or_exdev(proj_fd, dst_fd, sid, proot / proj_dirname / sid, dst_proj_dir / sid)
            companion_moved = True
        try:
            _move_file_dirfd_or_exdev(proj_fd, dst_fd, jsonl_name, proot / proj_dirname / jsonl_name, dst_proj_dir / jsonl_name)
        except Exception:
            if companion_moved:
                try:
                    _move_dir_dirfd_or_exdev(dst_fd, proj_fd, sid, dst_proj_dir / sid, proot / proj_dirname / sid)
                except Exception:
                    pass
            try:
                shutil.rmtree(slot_dir, ignore_errors=True)
            except Exception:
                pass
            return False, "trash_failed", None

        # Write recoverable meta.json with O_EXCL + 0o600
        orig_jsonl = str(proot / proj_dirname / jsonl_name)
        orig_dir = str(proot / proj_dirname / sid) if has_companion else ""
        restore_parts = [f"mv {shlex.quote(str(dst_proj_dir / jsonl_name))} {shlex.quote(orig_jsonl)}"]
        if has_companion:
            restore_parts.append(f"mv {shlex.quote(str(dst_proj_dir / sid))} {shlex.quote(orig_dir)}")
        meta = {
            "claude_session_id": sid,
            "project_dir": proj_dirname,
            "original_jsonl": orig_jsonl,
            "original_companion_dir": orig_dir,
            "cwd": cwd,
            "title": title,
            "deleted_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "forked_from": forked_from,
            "watch_id": watch_id,
            "restore_cmd": " && ".join(restore_parts),
        }
        meta_fd = os.open(str(slot_dir / "meta.json"), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(meta_fd, "w", encoding="utf-8") as mf:
                json.dump(meta, mf, indent=2)
                mf.write("\n")
                mf.flush()
                os.fsync(mf.fileno())
        except Exception:
            pass

        # Detect if another process recreated the file at the original path right after rename
        recreated = False
        try:
            os.stat(jsonl_name, dir_fd=proj_fd, follow_symlinks=False)
            recreated = True
        except FileNotFoundError:
            recreated = False

        prune_trash_dir(trash_root, max_age_days=max_age_days, max_bytes=max_bytes)
        return True, ("trashed_recreated" if recreated else "trashed"), slot_dir
    except OSError as exc:
        if slot_dir is not None and not companion_moved:
            shutil.rmtree(slot_dir, ignore_errors=True)
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            return False, "session_protected", None
        if exc.errno == errno.ENOENT:
            return (True, "no_file", None) if allow_missing else (False, "session_not_found", None)
        return False, "trash_failed", None
    finally:
        for fd in (dst_fd, proj_fd, proot_fd):
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass


def _sanitize_title(raw: str, fallback: str) -> str:
    cleaned = redact_secrets_for_speaker(raw or "")
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    cleaned = "".join(ch for ch in cleaned if ord(ch) >= 0x20 and ch != "|")
    if not cleaned or cleaned.lower() in ("(untitled)", "untitled"):
        return fallback[:38]
    return cleaned[:38]


def _consume_jsonl_lines(
    lines: list[str],
    state: dict[str, Any],
) -> None:
    for line in lines:
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except Exception:
            continue
        if not isinstance(obj, dict):
            continue
        if not state["cwd"] and isinstance(obj.get("cwd"), str) and obj["cwd"]:
            state["cwd"] = obj["cwd"]
        typ = obj.get("type")
        if typ == "ai-title" and isinstance(obj.get("aiTitle"), str) and obj["aiTitle"].strip():
            state["ai_title"] = obj["aiTitle"].strip()
        elif typ == "custom-title" and isinstance(obj.get("customTitle"), str):
            ct = obj["customTitle"].strip()
            if ct and not ct.startswith(BG_NAME_PREFIX):
                state["custom_title"] = ct
        elif typ == "user":
            state["has_user"] = True
        elif typ == "assistant":
            state["has_assistant"] = True


def _parse_session_jsonl(path: Path) -> tuple[str, str, bool]:
    """Fast head+tail extractor for (cwd, display_title, is_real_conversation)."""
    state: dict[str, Any] = {
        "cwd": "",
        "ai_title": "",
        "custom_title": "",
        "has_user": False,
        "has_assistant": False,
    }
    try:
        with path.open("rb") as f:
            st_size = os.fstat(f.fileno()).st_size
            if st_size <= 256 * 1024:
                raw_lines = f.read().decode("utf-8", errors="ignore").splitlines()
                _consume_jsonl_lines(raw_lines, state)
            else:
                # Read head (128 KiB) for cwd + early user/assistant messages, then tail (128 KiB) for latest titles
                head_text = f.read(128 * 1024).decode("utf-8", errors="ignore")
                head_lines = head_text.splitlines()
                if head_lines and not head_text.endswith("\n"):
                    head_lines = head_lines[:-1]
                _consume_jsonl_lines(head_lines, state)

                f.seek(max(0, st_size - 128 * 1024))
                tail_text = f.read().decode("utf-8", errors="ignore")
                tail_lines = tail_text.splitlines()
                if len(tail_lines) > 1:
                    tail_lines = tail_lines[1:]  # Drop partial first line after seek
                _consume_jsonl_lines(tail_lines, state)
    except OSError:
        return "", "", False

    best_title = state["custom_title"] or state["ai_title"]
    is_real = bool(state["cwd"] and state["has_user"] and state["has_assistant"] and (best_title or st_size >= 16_000))
    return state["cwd"], best_title, is_real


_CHANNEL_TAG_RE = re.compile(r"<channel\b[^>]*>(.*?)</channel>", re.DOTALL | re.IGNORECASE)
_META_TAG_RE = re.compile(r"<(?:system-reminder|local-command-[a-z-]+|command-name|command-message|command-args)\b[^>]*>.*?</(?:system-reminder|local-command-[a-z-]+|command-name|command-message|command-args)>", re.DOTALL | re.IGNORECASE)
_SPOKEN_PREFIX_RE = re.compile(r"(?m)^>>\s+")


def _clean_exchange_text(raw: str, *, max_len: int, strip_spoken_prefix: bool = False) -> str:
    text = raw or ""
    if strip_spoken_prefix:
        text = _SPOKEN_PREFIX_RE.sub("", text)
    text = _META_TAG_RE.sub(" ", text)
    text = redact_secrets_for_speaker(text)
    text = re.sub(r"\s+", " ", text).strip()
    text = "".join(ch for ch in text if ord(ch) >= 0x20)
    if len(text) > max_len:
        text = text[: max_len - 1].rstrip() + "…"
    return text


def _extract_user_message_text(content: Any) -> str:
    raw = ""
    if isinstance(content, str):
        raw = content
    elif isinstance(content, list):
        parts: list[str] = []
        for blk in content:
            if isinstance(blk, dict) and blk.get("type") == "text" and isinstance(blk.get("text"), str):
                parts.append(blk["text"])
        raw = "\n".join(parts)
    if not raw.strip():
        return ""
    m = _CHANNEL_TAG_RE.search(raw)
    if m:
        raw = m.group(1)
    return _clean_exchange_text(raw, max_len=240)


def _extract_assistant_message_text(content: Any) -> str:
    raw = ""
    if isinstance(content, str):
        raw = content
    elif isinstance(content, list):
        parts: list[str] = []
        for blk in content:
            if isinstance(blk, dict) and blk.get("type") == "text" and isinstance(blk.get("text"), str):
                parts.append(blk["text"])
        raw = "\n".join(parts)
    if not raw.strip():
        return ""
    return _clean_exchange_text(raw, max_len=800, strip_spoken_prefix=True)


def extract_last_exchange(
    claude_session_id: str,
    *,
    projects_root: Path | None = None,
) -> tuple[str, str]:
    """Extract the redacted last (user_transcript, assistant_reply) from a specific session JSONL tail."""
    sid = (claude_session_id or "").strip()
    if not UUID_RE.match(sid):
        return "", ""
    proot = projects_root or (Path.home() / ".claude" / "projects")
    if not proot.is_dir():
        return "", ""
    matches = list(proot.glob(f"*/{sid}.jsonl"))
    if not matches:
        return "", ""
    path = max(matches, key=lambda p: p.stat().st_mtime if p.exists() else 0.0)
    try:
        with path.open("rb") as f:
            st_size = os.fstat(f.fileno()).st_size
            if st_size <= 256 * 1024:
                lines = f.read().decode("utf-8", errors="ignore").splitlines()
            else:
                f.seek(max(0, st_size - 256 * 1024))
                tail = f.read().decode("utf-8", errors="ignore").splitlines()
                lines = tail[1:] if len(tail) > 1 else tail
    except OSError:
        return "", ""

    last_user = ""
    last_assistant = ""
    for line in lines:
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except Exception:
            continue
        if not isinstance(obj, dict) or obj.get("isMeta"):
            continue
        typ = obj.get("type")
        msg = obj.get("message")
        if not isinstance(msg, dict):
            continue
        if typ == "user":
            txt = _extract_user_message_text(msg.get("content"))
            if txt:
                last_user = txt
                last_assistant = ""
        elif typ == "assistant":
            txt = _extract_assistant_message_text(msg.get("content"))
            if txt:
                last_assistant = txt
    return last_user, last_assistant


def list_recent_conversations(
    *,
    limit: int = 8,
    chat_dir: Path | None = None,
    projects_root: Path | None = None,
    trusted_paths: set[str] | None = None,
    untrusted_paths: set[str] | None = None,
    agents: list[dict[str, Any]] | None = None,
    exclude_claude_sids: set[str] | None = None,
    dedupe: bool = True,
) -> list[HistoryEntry]:
    """List recent trusted local Claude Code & Watch Chat conversations (RAM-only, redacted titles)."""
    cdir = chat_dir or default_chat_dir()
    proot = projects_root or (Path.home() / ".claude" / "projects")
    if not proot.is_dir():
        return []
    if trusted_paths is None:
        trusted, untrusted = load_trust_state()
    else:
        trusted = trusted_paths
        untrusted = untrusted_paths or set()

    if agents is None:
        agent_list, agents_ok = query_claude_agents_checked()
    else:
        agent_list, agents_ok = agents, True

    excluded = exclude_claude_sids or set()
    open_sids = {
        str(a.get("sessionId", ""))
        for a in agent_list
        if a.get("sessionId") and a.get("status") != "stopped"
    }
    chat_real = os.path.realpath(cdir) if cdir.exists() else str(cdir)

    candidates: list[tuple[float, Path]] = []
    for f in proot.glob("*/*.jsonl"):
        pname = f.parent.name
        if pname.startswith("-tmp-") or "scratch" in pname or "pytest" in pname:
            continue
        if not UUID_RE.match(f.stem):
            continue
        if f.stem in excluded:
            continue
        try:
            st = f.stat()
        except OSError:
            continue
        if st.st_size < 1024:
            continue
        candidates.append((st.st_mtime, f))

    candidates.sort(key=lambda pair: pair[0], reverse=True)
    now = time.time()
    out: list[HistoryEntry] = []
    seen_index: dict[tuple[str, str], int] = {}
    for mtime, path in candidates[:80]:
        cwd, raw_title, is_real = _parse_session_jsonl(path)
        if not is_real:
            continue
        if not is_path_trusted(cwd, trusted, cdir, untrusted_paths=untrusted):
            continue
        real_cwd = os.path.realpath(cwd)
        mode = "chat" if real_cwd == chat_real else "code"
        project = "Chat" if mode == "chat" else (Path(real_cwd).name or "Code")
        age = format_age_label(mtime, now)
        fallback = f"{project} · {age}"
        title = _sanitize_title(raw_title, fallback)
        # Fail-safe to is_open_elsewhere=True if claude agents check failed!
        is_open = (path.stem in open_sids) if agents_ok else True

        entry = HistoryEntry(
            claude_session_id=path.stem,
            mode=mode,
            title=title,
            project=project,
            cwd=real_cwd,
            mtime=mtime,
            age_label=age,
            is_open_elsewhere=is_open,
            path=path,
        )
        if dedupe:
            tkey = (real_cwd, title.casefold())
            prev_idx = seen_index.get(tkey)
            if prev_idx is not None:
                prev = out[prev_idx]
                # Propagate open_elsewhere across forks sharing the same title and prefer open parent if equal
                if is_open and not prev.is_open_elsewhere:
                    out[prev_idx] = HistoryEntry(
                        claude_session_id=entry.claude_session_id,
                        mode=prev.mode,
                        title=prev.title,
                        project=prev.project,
                        cwd=prev.cwd,
                        mtime=max(prev.mtime, entry.mtime),
                        age_label=prev.age_label,
                        is_open_elsewhere=True,
                        path=entry.path,
                    )
                elif is_open:
                    prev.is_open_elsewhere = True
                continue
            seen_index[tkey] = len(out)
        out.append(entry)
        if len(out) >= limit:
            break
    return out


def _ensure_chat_dir_claude_md(chat_dir: Path) -> None:
    chat_dir.mkdir(parents=True, exist_ok=True)
    md = chat_dir / "CLAUDE.md"
    if not md.exists():
        md.write_text(
            "# Watch Speaker Voice Chat Mode\n"
            "- You are answering conversational questions spoken by the user on their Samsung Galaxy Watch.\n"
            "- Use WebSearch whenever the user asks about live info (weather, news, current facts).\n"
            "- Reply concisely in 1 to 2 short plain spoken sentences, each on its own line starting with `>> `.\n"
            "- Do not output markdown, bullet lists, URLs, or code fences unless explicitly asked.\n",
            encoding="utf-8",
        )


def build_watch_code_permissions(
    cw_home: Path,
    cw_run: Path,
    *,
    include_ask: bool = True,
) -> dict[str, Any]:
    """Canonical Watch Code permission rules (keeps policy.py & Claude CLI settings in strict parity).

    Managed PTYs pass `include_ask=False` so the fail-closed `PreToolUse` hook is the sole
    authoritative gatekeeper (avoiding native `ask` overriding `PreToolUse` `allow` while keeping
    the hard native `deny` floor for secrets and execution vectors). Interactive PC terminals
    (`cw` / `launch_code.sh`) keep `include_ask=True` because `at_desk` bypasses `PreToolUse`.
    """
    # Claude Code permission syntax requires `//` prefix for absolute filesystem paths (and `//**/` for out-of-cwd globs)!
    cw_home_str = f"/{cw_home}" if str(cw_home).startswith("/") else str(cw_home)
    cw_run_str = f"/{cw_run}" if str(cw_run).startswith("/") else str(cw_run)

    def _with_abs_twins(globs: list[str]) -> list[str]:
        out: list[str] = []
        seen: set[str] = set()
        for g in globs:
            for item in ((g, f"//{g}") if g.startswith("**/") else (g,)):
                if item not in seen:
                    seen.add(item)
                    out.append(item)
        return out

    deny_read_globs = _with_abs_twins([
        "**/.env", "**/.env.*", "**/*.pem", "**/*.key", "**/*.p12", "**/*.pfx", "**/*.jks", "**/*.keystore",
        "**/*id_rsa*", "**/*id_ed25519*", "**/*id_ecdsa*",
        "**/.netrc", "**/.git-credentials", "**/.npmrc", "**/.pypirc",
        "~/.ssh/**", "~/.aws/**", "~/.gnupg/**", "~/.azure/**", "~/.kube/**",
        "~/.netrc", "~/.git-credentials", "~/.npmrc", "~/.pypirc",
        "~/.claude/.credentials.json", "~/.claude.json",
        "~/.config/gh/**", "~/.config/gcloud/**", "~/.docker/config.json",
        "//mnt/*/Users/*/AppData/**",
        "~/.claude-watch/**", "~/.claude-watch-run/**",
        f"{cw_home_str}/**", f"{cw_run_str}/**",
    ])
    deny_write_globs = _with_abs_twins([
        "**/.env", "**/.env.*", "**/.mcp.json", "**/.git/**",
        "**/.husky/**", "**/.github/workflows/**",
        "**/.claude/settings*.json", "**/.claude/hooks/**", "**/.claude/commands/**",
        "**/.claude/agents/**", "**/.claude/skills/**", "**/.claude/plugins/**",
        "**/.claude/.credentials.json",
        "~/.claude/settings*.json", "~/.claude/hooks/**", "~/.claude/commands/**",
        "~/.claude/agents/**", "~/.claude/skills/**", "~/.claude/plugins/**",
        "~/.claude/.credentials.json", "~/.claude.json",
        "~/.ssh/**", "~/.aws/**", "~/.gnupg/**", "~/.azure/**", "~/.kube/**",
        "~/.config/gh/**", "~/.config/gcloud/**", "~/.docker/**",
        "//mnt/*/Users/*/AppData/**",
        "~/.claude-watch/**", "~/.claude-watch-run/**",
        f"{cw_home_str}/**", f"{cw_run_str}/**",
    ])
    deny_rules: list[str] = []
    for tool in ("Read", "Grep", "Glob"):
        for g in deny_read_globs:
            deny_rules.append(f"{tool}({g})")
    for tool in ("Edit", "MultiEdit", "Write"):
        for g in deny_write_globs:
            deny_rules.append(f"{tool}({g})")
    deny_rules.extend(["Bash(git push --force*)", "Bash(git push -f*)"])

    perms: dict[str, Any] = {
        "allow": [
            "mcp__watch-channel__reply",
            "WebSearch",
            "ToolSearch",
            "TaskList",
            "TaskGet",
            "TodoRead",
            "TodoWrite",
            "TaskCreate",
            "TaskUpdate",
            "ListMcpResourcesTool",
            "ListMcpResources",
            "CronList",
        ],
        "deny": deny_rules,
    }
    if include_ask:
        ask_files = [
            "**/package.json", "**/pyproject.toml", "**/Makefile", "**/Cargo.toml",
            "**/build.rs", "**/conftest.py", "**/.github/**",
        ]
        ask_rules: list[str] = ["Bash(*)"]
        for tool in ("Edit", "MultiEdit", "Write"):
            for g in ask_files:
                ask_rules.append(f"{tool}({g})")
        perms["ask"] = ask_rules
    return perms


def _write_bg_configs(
    *,
    cfg_dir: Path,
    mode: str,
    target_cwd: str,
    cw_home: Path,
    cw_run: Path,
    python_bin: str,
    md_helper: str,
    watch_session_id: str,
    display_title: str,
    claude_session_id: str,
) -> tuple[Path, Path]:
    cfg_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(cfg_dir, 0o700)
    mcp_path = cfg_dir / "mcp.json"
    settings_path = cfg_dir / "settings.json"

    # Write ONLY watch-channel into mcp.json (zero ~/.claude.json secret copying!).
    # Code mode omits --strict-mcp-config so Claude natively merges user/project/plugin MCPs.
    mcp_cfg = {
        "mcpServers": {
            "watch-channel": {
                "command": python_bin,
                "args": ["-I", "-m", "claude_watch.mcp_shim"],
                "env": {
                    "CLAUDE_WATCH_HOME": str(cw_home),
                    "CLAUDE_WATCH_RUN_DIR": str(cw_run),
                    "CLAUDE_WATCH_MODE": mode,
                    "CLAUDE_WATCH_WORKTREE": target_cwd,
                    "CLAUDE_WATCH_SESSION_ID": watch_session_id,
                    "CLAUDE_WATCH_SESSION_TITLE": display_title,
                    "CLAUDE_WATCH_CLAUDE_SESSION_ID": claude_session_id,
                },
            }
        }
    }
    mcp_path.write_text(json.dumps(mcp_cfg, indent=2), encoding="utf-8")
    os.chmod(mcp_path, 0o600)

    def hook_cmd(sub: str, extra_env: str = "") -> str:
        env_part = f"CLAUDE_WATCH_RUN_DIR={shlex.quote(str(cw_run))} CLAUDE_WATCH_HOME={shlex.quote(str(cw_home))}"
        if extra_env:
            env_part = f"{env_part} {extra_env}"
        return f"cd / && {env_part} {shlex.quote(python_bin)} -I -m claude_watch.hooks {sub}"

    md_cmd = (
        f"cd / && CLAUDE_WATCH_RUN_DIR={shlex.quote(str(cw_run))} {shlex.quote(md_helper)}"
        if (md_helper and os.path.isfile(md_helper) and os.access(md_helper, os.X_OK))
        else hook_cmd("message_display")
    )

    if mode == "chat":
        settings_cfg: dict[str, Any] = {
            "permissions": {
                "allow": ["mcp__watch-channel__reply", "WebSearch", "ToolSearch"],
            },
            "hooks": {
                "MessageDisplay": [{"hooks": [{"type": "command", "command": md_cmd, "timeout": 2}]}],
                "Stop": [{"matcher": "*", "hooks": [{"type": "command", "command": hook_cmd("stop"), "timeout": 2}]}],
            },
        }
    else:
        # Full PC Inheritance + Watch Guard: merges with ~/.claude/settings.json, plugins, MCPs,
        # and project permissions while keeping fail-closed PreToolUse as sole gatekeeper!
        pre_cmd = (
            f"{hook_cmd('pre_tool_use', 'CLAUDE_WATCH_PRETOOL_LONGPOLL=1 CLAUDE_WATCH_MANAGED_PTY=1')} "
            "|| { echo 'Claude Watch PreToolUse failed; blocked.' >&2; exit 2; }"
        )
        settings_cfg = {
            "remoteControlAtStartup": True,
            "permissions": build_watch_code_permissions(cw_home, cw_run, include_ask=False),
            "hooks": {
                "PreToolUse": [
                    {
                        "matcher": "*",
                        "hooks": [
                            {
                                "type": "command",
                                "command": pre_cmd,
                                "timeout": 560,
                            }
                        ],
                    }
                ],
                "PermissionRequest": [
                    {
                        "matcher": "*",
                        "hooks": [
                            {
                                "type": "command",
                                "command": hook_cmd("permission_request", "CLAUDE_WATCH_MANAGED_PTY=1"),
                                "timeout": 2,
                            }
                        ],
                    }
                ],
                "MessageDisplay": [{"hooks": [{"type": "command", "command": md_cmd, "timeout": 2}]}],
                "UserPromptSubmit": [{"hooks": [{"type": "command", "command": hook_cmd("user_prompt_submit"), "timeout": 2}]}],
                "PostToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": hook_cmd("post_tool_use"), "timeout": 2}]}],
                "Stop": [{"matcher": "*", "hooks": [{"type": "command", "command": hook_cmd("stop"), "timeout": 2}]}],
                "Notification": [{"matcher": "*", "hooks": [{"type": "command", "command": hook_cmd("notification"), "timeout": 2}]}],
            },
        }
    settings_path.write_text(json.dumps(settings_cfg, indent=2), encoding="utf-8")
    os.chmod(settings_path, 0o600)
    return mcp_path, settings_path


def cleanup_stale_bg_configs(cw_run: Path, active_watch_sids: set[str] | None = None) -> int:
    """Remove orphaned `bg_cfg/*` directories left behind by crashed/previous daemon runs."""
    bg_root = cw_run / "bg_cfg"
    if not bg_root.is_dir():
        return 0
    keep = active_watch_sids or set()
    removed = 0
    for child in list(bg_root.iterdir()):
        if child.name in keep:
            continue
        if child.is_dir() and not child.is_symlink():
            shutil.rmtree(child, ignore_errors=True)
            removed += 1
    return removed


def spawn_managed_watch_session(
    *,
    mode: str,
    target_cwd: str,
    cw_home: Path,
    cw_run: Path,
    resume_claude_sid: str = "",
    fork_session: bool = False,
    display_title: str = "",
    watch_session_id: str = "",
) -> ManagedPtySession:
    """Spawn a Watch-connected pure interactive `claude` session inside a daemon-supervised PTY."""
    if mode not in ("chat", "code"):
        raise ValueError(f"Invalid mode: {mode}")
    chat_dir = default_chat_dir()
    if mode == "chat":
        _ensure_chat_dir_claude_md(chat_dir)
        real_cwd = str(os.path.realpath(chat_dir))
    else:
        trusted, untrusted = load_trust_state()
        if not is_path_trusted(target_cwd, trusted, chat_dir, untrusted_paths=untrusted):
            raise PermissionError("Target project directory is not trusted in ~/.claude.json")
        real_cwd = str(os.path.realpath(target_cwd))

    if resume_claude_sid and not UUID_RE.match(resume_claude_sid):
        raise ValueError("Invalid claude session UUID")

    host_dir = Path(__file__).resolve().parents[1]
    python_bin = _resolve_watch_python_bin(host_dir)
    md_helper = _resolve_md_helper(host_dir, python_bin)

    short_tag = uuid.uuid4().hex[:8]
    watch_session_id = watch_session_id or f"cw-{short_tag}"
    safe_proj = re.sub(r"[^A-Za-z0-9_-]", "", Path(real_cwd).name)[:14] or mode
    sess_name = f"{BG_NAME_PREFIX}{mode}-{safe_proj}-{short_tag[:4]}"
    cfg_dir = cw_run / "bg_cfg" / watch_session_id
    title = display_title or ("New Chat" if mode == "chat" else Path(real_cwd).name)

    # For new or forked sessions, pre-allocate a deterministic Claude UUID so history exclusion is exact!
    effective_claude_sid = resume_claude_sid if (resume_claude_sid and not fork_session) else str(uuid.uuid4())

    mcp_path, settings_path = _write_bg_configs(
        cfg_dir=cfg_dir,
        mode=mode,
        target_cwd=real_cwd,
        cw_home=cw_home,
        cw_run=cw_run,
        python_bin=python_bin,
        md_helper=md_helper,
        watch_session_id=watch_session_id,
        display_title=title,
        claude_session_id=effective_claude_sid,
    )

    cmd = ["claude"]
    # Omit --name on in-place --resume so we don't overwrite the user's conversation title!
    if not resume_claude_sid or fork_session:
        cmd.extend(["--name", sess_name])

    if mode == "chat":
        cmd.extend([
            "--model", os.environ.get("CLAUDE_WATCH_CHAT_MODEL") or "haiku",
            "--effort", os.environ.get("CLAUDE_WATCH_CHAT_EFFORT") or "low",
            "--restricted",
            "--tools", "WebSearch",
            "--permission-mode", "default",
            "--strict-mcp-config",
        ])
    else:
        cmd.extend([
            "--permission-mode", "default",
            "--remote-control", sess_name,
        ])
    cmd.extend([
        "--settings", str(settings_path),
        "--mcp-config", str(mcp_path),
        "--dangerously-load-development-channels", "server:watch-channel",
    ])
    if resume_claude_sid:
        cmd.extend(["--resume", resume_claude_sid])
        if fork_session:
            cmd.extend(["--fork-session", "--session-id", effective_claude_sid])
    else:
        cmd.extend(["--session-id", effective_claude_sid])

    # Strip daemon relay/notify secrets and nested-Claude env markers from child process environment
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith("CLAUDE_WATCH_RELAY_")
        and not k.startswith("CLAUDE_WATCH_NTFY_")
        and k != "CLAUDECODE"
        and not k.startswith("CLAUDECODE_")
        and k != "CLAUDE_CODE_ENTRYPOINT"
    }
    env["TERM"] = "xterm-256color"
    env["DISABLE_AUTOUPDATER"] = "1"
    env["MCP_PROTOCOL_NEGOTIATION"] = "legacy"

    master_fd, slave_fd = pty.openpty()
    try:
        fcntl.ioctl(slave_fd, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 120, 0, 0))
        proc = subprocess.Popen(
            cmd,
            cwd=real_cwd,
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            env=env,
            start_new_session=True,
        )
    except Exception:
        os.close(master_fd)
        os.close(slave_fd)
        shutil.rmtree(cfg_dir, ignore_errors=True)
        raise
    os.close(slave_fd)

    managed = ManagedPtySession(
        watch_session_id=watch_session_id,
        mode=mode,
        title=title,
        cwd=real_cwd,
        proc=proc,
        master_fd=master_fd,
        cfg_dir=cfg_dir,
        claude_session_id=effective_claude_sid,
        forked_from=(resume_claude_sid if fork_session else ""),
    )
    managed.start_drain_thread()
    return managed
