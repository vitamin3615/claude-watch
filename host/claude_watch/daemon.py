"""Hardened Out-of-Sandbox Claude Watch Bridge Daemon.

Patches all Critical/High/Medium host findings from the 3-model audit:
- SO_PEERCRED UID + /proc/<pid>/stat parent-PID ancestry binding (eliminates wildcard "*" hook poisoning & shim hijack).
- Mandatory ECDSA P-256 WebSocket challenge-response auth within 5s (no unauthenticated ws_clients eavesdropping).
- Concurrent bounded broadcast_to_watch with 2s timeout + slow-client eviction.
- Persisted host_seq + host_boot_id on exact canonicalized Host-signed envelopes (anti-replay + zero JCS drift).
- Per-session asyncio.Lock + PostToolUse slot clearing + card_cancel (fixes slot-swap & stale lock-out).
- Server-side watch_tap_guard_ms (1500ms) enforcement + raw_path/hook_cwd/hardlink TOCTOU verification.
- Direct Watch-only 6-digit Pair Code + SAS pairing handshake (verifies Watch sig BEFORE consuming nonce).
- Unix socket limit=1MiB, exclusive fcntl.flock on daemon.pid, SIGTERM clean shutdown, background TTS queue,
  tracked background tasks, and monotonic _idle_watchdog.
"""
from __future__ import annotations

import asyncio
import base64
import collections
import fcntl
import json
import os
import re
import signal
import socket
import ssl
import struct
import subprocess
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import websockets
from websockets.asyncio.client import connect as ws_connect
from websockets.asyncio.server import ServerConnection

from claude_watch.config import HostConfig
from claude_watch.crypto import (
    EcdsaKeyPair,
    build_decision_signing_bytes,
    build_pairing_ack_bytes,
    build_ptt_signing_bytes,
    build_session_action_signing_bytes,
    build_text_turn_signing_bytes,
    build_ws_auth_signing_bytes,
    compute_sas_code,
    encode_host_signed_envelope,
    ensure_self_signed_tls_cert,
    generate_nonce_b64,
    load_public_key_spki_b64,
    sanitize_display_text,
    sha256_hex,
    verify_ecdsa_p256_b64,
)
from claude_watch.e2ee import (
    E2eeError,
    E2eeSession,
    EphemeralX25519,
    build_e2ee_ws_auth_signing_bytes,
    build_relay_subprotocol,
    detect_primary_lan_ip,
)
from claude_watch.notify import NtfyNotifier
from claude_watch.policy import (
    LocalPolicyOverrides,
    PolicyDecision,
    Tier,
    evaluate_tool_call,
    load_local_policy_overrides,
    match_local_auto_allow,
    verify_toctou_invariant,
)
from claude_watch.sessions import (
    MAX_BG_WATCH_SESSIONS,
    UUID_RE,
    ManagedPtySession,
    cleanup_stale_bg_configs,
    extract_last_exchange,
    invalidate_agents_cache,
    is_canonical_uuid,
    is_uuid_in_other_proc_cmdline,
    list_recent_conversations,
    query_claude_agents_checked,
    spawn_managed_watch_session,
    trash_claude_session,
)
from claude_watch.speech import MockSpeechEngine, SpeechEngine
from claude_watch.store import AuditLogger, StateStore
from claude_watch.text_pipeline import (
    MessageDisplayTracker,
    extract_first_sentences,
    redact_secrets_for_speaker,
    split_bilingual_tts_chunks,
)

SO_PEERCRED_STRUCT = struct.Struct("iII")  # pid_t, uid_t, gid_t (Linux)


def _get_peer_cred(writer: asyncio.StreamWriter) -> tuple[int, int] | None:
    sock = writer.get_extra_info("socket")
    if sock is None:
        return None
    try:
        raw = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, SO_PEERCRED_STRUCT.size)
        pid, uid, _gid = SO_PEERCRED_STRUCT.unpack(raw)
        return pid, uid
    except OSError:
        return None


def _proc_parent_and_comm(pid: int) -> tuple[int, str] | None:
    try:
        stat_text = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace")
        rparen = stat_text.rfind(")")
        lparen = stat_text.find("(")
        if lparen == -1 or rparen == -1:
            return None
        comm = stat_text[lparen + 1 : rparen]
        rest = stat_text[rparen + 2 :].split()
        ppid = int(rest[1])
        return ppid, comm
    except (OSError, ValueError, IndexError):
        return None


def _proc_cmdline_argv0(pid: int) -> str:
    try:
        raw = Path(f"/proc/{pid}/cmdline").read_bytes()
        if not raw:
            return ""
        first = raw.split(b"\x00", 1)[0]
        return os.path.basename(first.decode("utf-8", errors="replace"))
    except OSError:
        return ""


def _proc_exe_basename(pid: int) -> str:
    try:
        return os.path.basename(os.path.realpath(f"/proc/{pid}/exe"))
    except OSError:
        return ""


def _proc_cwd(pid: int) -> Path | None:
    try:
        return Path(os.path.realpath(f"/proc/{pid}/cwd"))
    except OSError:
        return None


def _is_pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    stat_path = Path(f"/proc/{pid}/stat")
    try:
        txt = stat_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    rparen = txt.rfind(")")
    if rparen == -1:
        return False
    rest = txt[rparen + 2 :].split()
    if not rest:
        return False
    return rest[0] != "Z"


def _wait_for_pid_gone(pid: int, timeout_s: float = 3.0) -> bool:
    """Wait for an already-detached child PID to exit (sending SIGTERM once if still running)."""
    if not _is_pid_alive(pid):
        return True
    try:
        os.kill(pid, signal.SIGTERM)
    except OSError:
        pass
    deadline = time.monotonic() + max(0.1, timeout_s)
    while time.monotonic() < deadline:
        if not _is_pid_alive(pid):
            return True
        time.sleep(0.05)
    return not _is_pid_alive(pid)


def _find_claude_ancestor_pid(pid: int, max_depth: int = 12) -> int | None:
    """Walk /proc/<pid>/stat ppid chain starting at PARENT (never peer itself) to find owning `claude` CLI."""
    peer_info = _proc_parent_and_comm(pid)
    if peer_info is None:
        return None
    cur = peer_info[0]
    visited: set[int] = {pid}
    for _ in range(max_depth):
        if cur <= 1 or cur in visited:
            return None
        visited.add(cur)
        info = _proc_parent_and_comm(cur)
        if info is None:
            return None
        ppid, comm = info
        argv0 = _proc_cmdline_argv0(cur)
        exe_base = _proc_exe_basename(cur)
        if (
            argv0 == "claude"
            or argv0.startswith("claude ")
            or comm in ("claude", "claude.exe")
            or exe_base in ("claude", "claude.exe")
        ):
            return cur
        cur = ppid
    return None


def _is_valid_worktree_root(wt: Path) -> bool:
    if not wt.is_absolute():
        return False
    try:
        resolved = Path(os.path.realpath(wt))
    except OSError:
        return False
    if not resolved.is_dir():
        return False
    home_real = Path(os.path.realpath(Path.home()))
    if resolved == Path("/") or resolved == home_real:
        return False
    return True


def _is_valid_remote_url(url: str) -> bool:
    if not url:
        return True
    return url.startswith("https://claude.ai/")


_BRIDGE_SID_RE = re.compile(r"^[A-Za-z0-9_-]{6,128}$")


def _read_bridge_url_from_pid(claude_pid: int | None) -> str:
    """Lazily read Claude Code's session metadata file for an active Remote Control bridgeSessionId."""
    if claude_pid is None or claude_pid <= 0:
        return ""
    meta_path = Path.home() / ".claude" / "sessions" / f"{claude_pid}.json"
    if not meta_path.is_file():
        return ""
    try:
        data = json.loads(meta_path.read_text(encoding="utf-8", errors="ignore"))
        if not isinstance(data, dict):
            return ""
        for k in ("remoteControlUrl", "sessionUrl", "remote_url"):
            u = data.get(k)
            if isinstance(u, str) and u and _is_valid_remote_url(u):
                return u
        for k in ("bridgeSessionId", "bridge_session_id", "remoteSessionId"):
            bsid = data.get(k)
            if isinstance(bsid, str) and _BRIDGE_SID_RE.match(bsid):
                return f"https://claude.ai/code/{bsid}"
    except Exception:
        pass
    return ""


@dataclass
class RegisteredSession:
    session_id: str
    mode: str  # "code" | "chat"
    worktree_root: Path
    writer: asyncio.StreamWriter
    claude_pid: int | None = None
    remote_url: str = ""
    title: str = ""
    project: str = ""
    bg_agent_id: str = ""
    bg_cfg_dir: Path | None = None
    claude_session_id: str = ""
    last_activity: float = field(default_factory=time.monotonic)
    last_transcript: str = ""
    last_reply: str = ""
    last_reply_turn_id: str = ""
    last_reply_lang: str = "en-US"
    busy_since: float = 0.0
    turn_origin: str = ""  # "watch" | "pc" | ""


@dataclass
class HookRecord:
    session_id: str
    tool_name: str
    tool_input: dict[str, Any]
    cwd: str
    claude_pid: int | None
    received_at: float


@dataclass
class PendingSlot:
    session_id: str
    request_id: str
    decision: PolicyDecision
    expires_at: int
    created_at_mono: float
    hard_expires_at: int = 0
    poll_future: asyncio.Future[dict[str, str]] | None = None
    is_long_poll: bool = False
    is_managed_pty: bool = False


@dataclass
class WatchPeer:
    ws: Any
    path_id: str  # "lan" | "relay"
    room_id: str  # "direct" | <relay_room_id>
    e2ee: E2eeSession | None = None
    pending_eph: EphemeralX25519 | None = None
    authenticated: bool = False
    caps: set[str] = field(default_factory=set)


class BridgeDaemon:
    def __init__(
        self,
        config: HostConfig,
        speech: SpeechEngine | None = None,
        notifier: NtfyNotifier | None = None,
    ) -> None:
        self.config = config
        self.config.ensure_dirs()
        self.store = StateStore(config.state_db_path)
        self.audit = AuditLogger(config.audit_log_path)
        self.host_keys = EcdsaKeyPair.load_or_create(config.host_key_path)
        # TLS cert/key setup happens AFTER acquiring exclusive PID flock in start() so duplicate launches cannot touch TLS files.
        self.tls_fingerprint = ""
        self.speech: SpeechEngine = speech if speech is not None else MockSpeechEngine()
        self.notifier: NtfyNotifier = notifier if notifier is not None else NtfyNotifier(
            config.notify_config_path,
            audit_fn=self.audit.log,
            cooldown_seconds=config.notify_cooldown_seconds,
            daily_cap=config.notify_daily_cap,
        )

        self.sessions: dict[str, RegisteredSession] = {}
        self.mode_to_session: dict[str, str] = {}
        self.session_locks: dict[str, asyncio.Lock] = {}
        self._pretool_fifo_locks: dict[str, asyncio.Lock] = {}
        self._stt_lock = asyncio.Lock()
        self._md_queue: asyncio.Queue[tuple[dict[str, Any], int | None]] = asyncio.Queue(maxsize=256)
        self._md_task: asyncio.Task[None] | None = None
        self.hook_records: collections.deque[HookRecord] = collections.deque(maxlen=256)
        self.hook_notify = asyncio.Event()
        self.pending_slots: dict[str, PendingSlot] = {}
        self.active_turn: tuple[str, str] | None = None  # (session_id, turn_id)
        self.last_watch_activity: float = time.monotonic()

        # ONLY authenticated Watch WebSockets belong to self.ws_clients!
        self.ws_clients: set[Any] = set()
        self.ws_peers: dict[Any, WatchPeer] = {}
        self._unauth_ws_count: int = 0
        self._ws_send_lock = asyncio.Lock()
        self._bg_tasks: set[asyncio.Task[Any]] = set()
        self._tts_queue: asyncio.Queue[tuple[str, str]] = asyncio.Queue(maxsize=32)
        self._tts_task: asyncio.Task[None] | None = None
        self._relay_task: asyncio.Task[None] | None = None
        self._unix_server: asyncio.AbstractServer | None = None
        self._ws_server: Any = None
        self._idle_task: asyncio.Task[None] | None = None
        self._pid_lock_fd: int | None = None
        self.md_tracker = MessageDisplayTracker()
        self._turn_epoch: int = 0
        self._tts_seq: int = 0
        self._advertised_lan_url: str = ""
        self.active_session_id: str = ""
        self._sessions_rev: int = 0
        self._expected_bg_sessions: dict[str, tuple[str, Path, str, str]] = {}
        self._expected_bg_last_exchange: dict[str, tuple[str, str]] = {}
        self._managed_ptys: dict[str, ManagedPtySession] = {}
        self._auto_spawn_lock = asyncio.Lock()
        self._deleting_ids: set[str] = set()
        self._recent_auto_allows: collections.deque[tuple[float, str, str, str]] = collections.deque(maxlen=64)
        self._cancelled_turns: collections.deque[str] = collections.deque(maxlen=32)
        self._pending_notify_acks: dict[str, tuple[frozenset[Any], asyncio.Future[bool]]] = {}
        self._policy_cache_key: tuple[int, int, int] | None = None
        self._policy_cache: LocalPolicyOverrides = LocalPolicyOverrides()
        self._policy_invalid_reason: str = ""

    def _spawn(self, coro: Any) -> asyncio.Task[Any]:
        t = asyncio.create_task(coro)
        self._bg_tasks.add(t)
        t.add_done_callback(self._bg_tasks.discard)
        return t

    def _get_session_lock(self, sid: str) -> asyncio.Lock:
        lock = self.session_locks.get(sid)
        if lock is None:
            lock = asyncio.Lock()
            self.session_locks[sid] = lock
        return lock

    def _get_pretool_fifo_lock(self, sid: str) -> asyncio.Lock:
        lock = self._pretool_fifo_locks.get(sid)
        if lock is None:
            lock = asyncio.Lock()
            self._pretool_fifo_locks[sid] = lock
        return lock

    def _resolve_remote_url(self, sess: RegisteredSession) -> str:
        if sess.remote_url and _is_valid_remote_url(sess.remote_url):
            return sess.remote_url
        discovered = _read_bridge_url_from_pid(sess.claude_pid)
        if discovered:
            sess.remote_url = discovered
            return discovered
        managed = self._managed_ptys.get(sess.session_id)
        if managed is not None and managed.last_output:
            m = re.search(r"https://claude\.ai/code/session_[A-Za-z0-9_-]{8,128}", managed.last_output)
            if m and _is_valid_remote_url(m.group(0)):
                sess.remote_url = m.group(0)
                return sess.remote_url
        return "https://claude.ai/code"

    def _has_active_remote_control(self, sess: RegisteredSession) -> bool:
        url = self._resolve_remote_url(sess)
        return "/session_" in url

    def _record_auto_allow(self, sid: str, request_id: str, tool_name: str) -> None:
        self._recent_auto_allows.append((time.monotonic(), sid, request_id, tool_name))

    def _was_recently_auto_allowed(self, sid: str, tool_use_id: str, tool_name: str, window_s: float = 10.0) -> bool:
        cutoff = time.monotonic() - window_s
        for ts, a_sid, a_tuid, a_tool in reversed(self._recent_auto_allows):
            if ts < cutoff:
                break
            if a_sid != sid:
                continue
            if tool_use_id and a_tuid == tool_use_id:
                return True
            if not tool_use_id and a_tool == tool_name:
                return True
        return False

    # --- Host-Signed Outbound Messaging (Persisted host_seq + Exact Canonical Wire Bytes) ---

    def wrap_host_signed(self, msg_type: str, payload: dict[str, Any]) -> str:
        boot_id, host_seq = self.store.next_host_seq()
        safe_payload = {}
        raw_pass_keys = (
            "opus_b64",
            "host_pub_spki_b64",
            "watch_pub_spki_b64",
            "host_eph_pub_b64",
            "canonical_args_sha256",
            "challenge_nonce_b64",
            "auth_nonce_b64",
            "tls_spki_sha256",
            "lan_tls_spki_sha256",
            "text_sha256",
        )
        for k, v in payload.items():
            if isinstance(v, str) and k not in raw_pass_keys:
                safe_payload[k] = sanitize_display_text(v, max_len=self.config.max_reply_text_chars)
            else:
                safe_payload[k] = v
        body: dict[str, Any] = {
            "type": msg_type,
            "ts": int(time.time()),
            "host_boot_id": boot_id,
            "host_seq": host_seq,
            **safe_payload,
        }
        return encode_host_signed_envelope(body, self.host_keys)

    async def _send_ws_bounded(self, ws: Any, raw: str, *, allow_plaintext_relay: bool = False) -> bool:
        peer = self.ws_peers.get(ws)
        if peer is not None and peer.path_id == "relay" and peer.e2ee is None and not allow_plaintext_relay:
            # Fail closed: NEVER transmit post-auth application payloads in plaintext over Cloudflare Relay!
            return False
        timeout_s = max(self.config.ws_send_timeout_seconds, 5.0) if (peer is not None and peer.path_id == "relay") else self.config.ws_send_timeout_seconds
        try:
            wire: str | bytes = peer.e2ee.encrypt_text(raw) if (peer is not None and peer.e2ee is not None) else raw
            await asyncio.wait_for(ws.send(wire), timeout=timeout_s)
            return True
        except Exception:
            self.ws_clients.discard(ws)
            self._wake_notify_acks_for_ws(ws)
            if peer is not None:
                peer.authenticated = False
                peer.e2ee = None
                peer.pending_eph = None
                peer.caps.clear()
            if peer is None or peer.path_id != "relay":
                self.ws_peers.pop(ws, None)
            # Abort transport immediately instead of awaiting unbounded ws.close() while holding _ws_send_lock!
            transport = getattr(ws, "transport", None)
            if transport is not None:
                try:
                    transport.abort()
                except Exception:
                    pass
            else:
                try:
                    await asyncio.wait_for(ws.close(), timeout=0.5)
                except Exception:
                    pass
            return False

    async def _send_signed(
        self,
        ws: Any,
        msg_type: str,
        payload: dict[str, Any],
        *,
        allow_plaintext_relay: bool = False,
    ) -> bool:
        """Allocate host_seq and transmit strictly in-order under _ws_send_lock (zero host_seq reordering!)."""
        async with self._ws_send_lock:
            peer = self.ws_peers.get(ws)
            if peer is not None and peer.path_id == "relay" and peer.e2ee is None and not allow_plaintext_relay:
                return False
            raw = self.wrap_host_signed(msg_type, payload)
            return await self._send_ws_bounded(ws, raw, allow_plaintext_relay=allow_plaintext_relay)

    async def broadcast_to_watch(self, msg_type: str, payload: dict[str, Any]) -> None:
        async with self._ws_send_lock:
            clients = [
                ws for ws in self.ws_clients
                if not (
                    (p := self.ws_peers.get(ws)) is not None
                    and p.path_id == "relay"
                    and p.e2ee is None
                )
            ]
            if not clients:
                return
            raw = self.wrap_host_signed(msg_type, payload)
            await asyncio.gather(*(self._send_ws_bounded(ws, raw) for ws in clients), return_exceptions=True)

    # --- Long-Running Task Busy Tracking & Zero-Content ntfy Ack-or-Fallback (v1.1.0) ---

    def _get_local_policy_overrides(self) -> LocalPolicyOverrides:
        """Stat-cached loader for optional ~/.claude-watch/policy.json (0o600, fail-closed)."""
        p = self.config.policy_config_path
        try:
            st = os.lstat(p)
            key = (int(st.st_mtime_ns), int(st.st_size), int(st.st_mode))
        except FileNotFoundError:
            self._policy_cache_key = None
            self._policy_cache = LocalPolicyOverrides()
            self._policy_invalid_reason = ""
            return self._policy_cache
        except OSError:
            return LocalPolicyOverrides()

        if self._policy_cache_key == key:
            return self._policy_cache

        overrides, reason = load_local_policy_overrides(p)
        self._policy_cache_key = key
        self._policy_cache = overrides
        if reason not in ("ok", "missing") and reason != self._policy_invalid_reason:
            self._policy_invalid_reason = reason
            self.audit.log("local_policy_invalid", {"reason": reason})
        elif reason in ("ok", "missing"):
            self._policy_invalid_reason = ""
        return overrides

    def _is_at_desk_for_notifications(self) -> bool:
        """Check at_desk with 12h mtime TTL strictly for notification suppression (approval bypass unchanged)."""
        p = self.config.desk_presence_path
        try:
            st = os.stat(p)
        except OSError:
            return False
        age_s = time.time() - st.st_mtime
        return age_s <= float(self.config.desk_presence_ttl_seconds)

    def _is_session_busy(self, sess: RegisteredSession | None, now_mono: float) -> bool:
        return bool(
            sess is not None
            and sess.busy_since > 0.0
            and (now_mono - sess.busy_since) < float(self.config.active_turn_max_seconds)
        )

    def _mark_pc_turn_busy_if_idle(self, sess: RegisteredSession, now_mono: float) -> None:
        """Write-once busy_since stamp for PC turns (never refreshed so repeated hooks cannot extend the 2h cap)."""
        if sess.busy_since == 0.0:
            sess.busy_since = now_mono
            sess.turn_origin = "pc"

    def _connected_authenticated_clients(self) -> list[Any]:
        return [
            ws
            for ws in self.ws_clients
            if not (
                (p := self.ws_peers.get(ws)) is not None
                and p.path_id == "relay"
                and p.e2ee is None
            )
        ]

    def _wake_notify_acks_for_ws(self, ws: Any) -> None:
        """Resolve any pending notify_ack futures whose only remaining peer just disconnected."""
        for nid, (targets, fut) in list(self._pending_notify_acks.items()):
            if ws not in targets or fut.done():
                continue
            still_alive = any(c in self.ws_clients and c is not ws for c in targets)
            if not still_alive:
                fut.set_result(False)

    def _prepare_notify_delivery(
        self,
        *,
        kind: str,
        at_desk: bool,
        approval_key: tuple[str, str] | None = None,
    ) -> tuple[str, bool, list[Any], bool, asyncio.Future[bool] | None]:
        """Register notify_ack future strictly BEFORE broadcast so fast LAN acks can never race."""
        notify_id = f"ev-{generate_nonce_b64(16)}"
        push_fallback = (not at_desk) and self.notifier.is_enabled_cached()
        clients = self._connected_authenticated_clients()
        any_ack_cap = any("notify_ack" in self.ws_peers[c].caps for c in clients if c in self.ws_peers)
        fut: asyncio.Future[bool] | None = None
        if clients and (not at_desk) and (approval_key is not None or any_ack_cap):
            fut = asyncio.get_running_loop().create_future()
            self._pending_notify_acks[notify_id] = (frozenset(clients), fut)
        return notify_id, push_fallback, clients, any_ack_cap, fut

    def _finalize_notify_delivery(
        self,
        *,
        notify_id: str,
        kind: str,
        at_desk: bool,
        clients: list[Any],
        any_ack_cap: bool,
        fut: asyncio.Future[bool] | None,
        approval_key: tuple[str, str] | None = None,
    ) -> None:
        """Schedule ack wait or fire immediate 0ms ntfy fallback; never raises."""
        if at_desk:
            return
        if not clients or (approval_key is None and not any_ack_cap):
            self.notifier.submit(kind)
            return
        if fut is not None:
            self._spawn(self._wait_ack_or_ntfy(notify_id, kind, fut, approval_key=approval_key))

    async def _wait_ack_or_ntfy(
        self,
        notify_id: str,
        kind: str,
        fut: asyncio.Future[bool],
        *,
        approval_key: tuple[str, str] | None = None,
    ) -> None:
        try:
            delivered = False
            try:
                delivered = await asyncio.wait_for(fut, timeout=float(self.config.notify_ack_timeout_seconds))
            except asyncio.TimeoutError:
                delivered = False
            if delivered:
                return
            if approval_key is not None:
                sid, req_id = approval_key
                slot = self.pending_slots.get(sid)
                if slot is None or slot.request_id != req_id:
                    return
            self.notifier.submit(kind)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self.audit.log("notify_failed", {"kind": kind, "err": type(exc).__name__, "http_status": 0})
        finally:
            self._pending_notify_acks.pop(notify_id, None)

    async def _emit_spoken_text(
        self,
        sid: str,
        mode: str,
        text: str,
        *,
        final: bool = False,
        is_whisper: bool = False,
        turn_id: str = "",
    ) -> None:
        """Emit spoken output: Watch-native bilingual TTS chunks (zero PC TTS!) or local Opus fallback."""
        sess = self.sessions.get(sid)
        if sess is not None:
            sess.last_activity = time.monotonic()
        active_tid = turn_id or (self.active_turn[1] if (self.active_turn and self.active_turn[0] == sid) else "")
        if active_tid and active_tid in self._cancelled_turns:
            return
        if self.config.tts_mode == "watch":
            chunks = split_bilingual_tts_chunks(text)
            if not chunks:
                return
            if sess is not None and not is_whisper:
                self._record_session_reply(sess, active_tid, chunks)
            epoch = self._turn_epoch
            for idx, seg in enumerate(chunks):
                self._tts_seq += 1
                is_last = final and (idx == len(chunks) - 1)
                await self.broadcast_to_watch(
                    "tts_chunk",
                    {
                        "session_id": sid,
                        "mode": mode,
                        "turn_id": active_tid,
                        "turn_epoch": epoch,
                        "seq": self._tts_seq,
                        "lang": seg["lang"],
                        "text": seg["text"],
                        "final": is_last,
                        "is_whisper": is_whisper,
                    },
                )
            self.audit.log(
                "watch_tts_chunks_sent",
                {"session_id": sid, "mode": mode, "turn_id": active_tid, "turn_epoch": epoch, "chunks": len(chunks), "is_whisper": is_whisper},
            )
            return
        # Local TTS mode (Piper / MockSpeechEngine — used for unit tests or optional LAN HD mode)
        if not is_whisper:
            if sess is not None:
                clean_reply = sanitize_display_text(redact_secrets_for_speaker(text), max_len=800).strip()
                if clean_reply:
                    self._record_session_reply(sess, active_tid, [{"lang": "en-US", "text": clean_reply}])
            try:
                self._tts_queue.put_nowait((sid, text))
            except asyncio.QueueFull:
                self.audit.log("tts_queue_full", {"session_id": sid})

    @staticmethod
    def _record_session_reply(sess: RegisteredSession, turn_id: str, chunks: list[dict[str, str]]) -> None:
        parts = [str(seg.get("text", "")).strip() for seg in chunks if str(seg.get("text", "")).strip()]
        if not parts:
            return
        joined = " ".join(parts)
        lang = str(chunks[0].get("lang") or "en-US")
        if turn_id and turn_id == sess.last_reply_turn_id and sess.last_reply:
            if not sess.last_reply.endswith(joined):
                combined = f"{sess.last_reply} {joined}"
            else:
                combined = sess.last_reply
        else:
            combined = joined
            sess.last_reply_lang = lang
        sess.last_reply = sanitize_display_text(combined, max_len=800)
        sess.last_reply_turn_id = turn_id

    @staticmethod
    def _build_stt_context_prompt(worktree_root: Path) -> str:
        """Build a short Git repo/branch/recent-files vocabulary hint for Whisper `initial_prompt`."""
        parts: list[str] = [worktree_root.name]
        try:
            branch = subprocess.check_output(
                ["git", "-C", str(worktree_root), "rev-parse", "--abbrev-ref", "HEAD"],
                stderr=subprocess.DEVNULL,
                timeout=0.4,
            ).decode("utf-8", errors="ignore").strip()
            if branch and branch != "HEAD":
                parts.append(branch)
            status = subprocess.check_output(
                ["git", "-C", str(worktree_root), "status", "--porcelain"],
                stderr=subprocess.DEVNULL,
                timeout=0.4,
            ).decode("utf-8", errors="ignore")
            files = []
            for ln in status.splitlines()[:6]:
                name = ln[3:].strip().split(" -> ")[-1]
                if name:
                    files.append(os.path.basename(name))
            if files:
                parts.extend(files)
        except Exception:
            pass
        return sanitize_display_text("Code repo terms: " + ", ".join(parts), max_len=200)

    # --- Background TTS Worker (Never Blocks Unix Reader!) ---

    async def _tts_worker(self) -> None:
        while True:
            sid, text = await self._tts_queue.get()
            try:
                opus_b64 = ""
                try:
                    opus_bytes = await asyncio.to_thread(self.speech.synthesize_to_framed_opus, text)
                    opus_b64 = base64.b64encode(opus_bytes).decode("ascii")
                except Exception as exc:
                    self.audit.log("tts_error", {"session_id": sid, "error": str(exc)})
                sess = self.sessions.get(sid)
                mode = sess.mode if sess is not None else "code"
                self.audit.log("claude_reply_sent", {"session_id": sid, "mode": mode, "chars": len(text), "has_audio": bool(opus_b64)})
                await self.broadcast_to_watch(
                    "reply_audio",
                    {"session_id": sid, "mode": mode, "text": text, "opus_b64": opus_b64},
                )
                # In Chat mode (zero tools), a reply completes the turn; in Code mode, Stop hook completes it
                if sess is not None and sess.mode == "chat" and self.active_turn and self.active_turn[0] == sid:
                    self.store.finish_turn(self.active_turn[1])
                    self.active_turn = None
            except Exception as exc:
                self.audit.log("tts_worker_error", {"error": str(exc)})
            finally:
                self._tts_queue.task_done()

    async def _md_worker(self) -> None:
        while True:
            msg, peer_claude_pid = await self._md_queue.get()
            try:
                await self._handle_hook_message_display(msg, peer_claude_pid)
            except Exception as exc:
                self.audit.log("md_worker_error", {"error": str(exc)})
            finally:
                self._md_queue.task_done()

    async def _replay_pending_slots_to_ws(self, ws: Any) -> None:
        """Re-send any live unexpired approval cards when a Watch reconnects."""
        now = int(time.time())
        for sid, slot in list(self.pending_slots.items()):
            if now > slot.expires_at:
                continue
            sess = self.sessions.get(sid)
            if sess is None:
                continue
            await self._send_signed(
                ws,
                "approval_card",
                {
                    "session_id": sid,
                    "mode": sess.mode,
                    "request_id": slot.request_id,
                    "expires_at": slot.expires_at,
                    "tap_guard_ms": self.config.watch_tap_guard_ms,
                    "allow_permitted": (slot.decision.tier == Tier.TIER_1),
                    "supports_desk_escape": not slot.is_managed_pty,
                    "remote_url": self._resolve_remote_url(sess),
                    **slot.decision.to_watch_card_fields(),
                },
            )

    # --- Unix Socket Handler (SO_PEERCRED Authenticated Thin Shim + Non-Blocking Hooks) ---

    async def _send_to_shim(self, session: RegisteredSession, msg: dict[str, Any]) -> None:
        line = (json.dumps(msg, ensure_ascii=False) + "\n").encode("utf-8")
        session.writer.write(line)
        await asyncio.wait_for(session.writer.drain(), timeout=2.0)

    def _match_session_for_hook(self, hook_pid_claude: int | None, hook_sid: str, hook_cwd: str) -> RegisteredSession | None:
        # 1. Fail-closed SO_PEERCRED Claude ancestor PID match when require_claude_parent=True
        if self.config.require_claude_parent:
            if hook_pid_claude is None:
                return None
            for sess in self.sessions.values():
                if sess.claude_pid == hook_pid_claude:
                    return sess
            return None
        # 2. Optional ancestor PID match (when available in tests)
        if hook_pid_claude is not None:
            for sess in self.sessions.values():
                if sess.claude_pid == hook_pid_claude:
                    return sess
        # 3. Exact session_id match (unit tests with require_claude_parent=False)
        if hook_sid and hook_sid in self.sessions:
            return self.sessions[hook_sid]
        # 4. Fallback (ONLY when require_claude_parent=False in tests): unique worktree_root match
        if hook_cwd:
            try:
                cwd_real = Path(os.path.realpath(hook_cwd))
            except OSError:
                return None
            matches = []
            for sess in self.sessions.values():
                try:
                    cwd_real.relative_to(sess.worktree_root)
                    matches.append(sess)
                except ValueError:
                    pass
            if len(matches) == 1:
                return matches[0]
        return None

    def _drop_session_state(
        self,
        sid: str,
        *,
        expected_sess: RegisteredSession | None = None,
        reason: str = "session_disconnected",
        broadcast_update: bool = True,
    ) -> RegisteredSession | None:
        """Idempotently evict a live session, cancel any pending approval/turn, and re-point active_session_id."""
        cur = self.sessions.get(sid)
        if expected_sess is not None and cur is not expected_sess:
            return None
        if cur is None:
            return None
        self.sessions.pop(sid, None)
        stale_slot = self.pending_slots.pop(sid, None)
        if stale_slot is not None:
            if stale_slot.poll_future is not None and not stale_slot.poll_future.done():
                fallback_dec = "deny" if (stale_slot.is_managed_pty or reason == "session_deleted") else "ask"
                stale_slot.poll_future.set_result({"decision": fallback_dec, "reason": reason})
            self._spawn(self.broadcast_to_watch("card_cancel", {"session_id": sid, "request_id": stale_slot.request_id}))
        self.store.finish_session_turns(sid)
        if self.active_turn and self.active_turn[0] == sid:
            self.active_turn = None
        if self.mode_to_session.get(cur.mode) == sid:
            fallback = next((s.session_id for s in self.sessions.values() if s.mode == cur.mode), None)
            if fallback:
                self.mode_to_session[cur.mode] = fallback
            else:
                self.mode_to_session.pop(cur.mode, None)
        if self.active_session_id == sid:
            self.active_session_id = self._resolve_active_session_id()
        self.audit.log("shim_disconnected", {"session_id": sid, "reason": reason})
        if broadcast_update:
            self._spawn(self._broadcast_sessions_update(include_history=True))
        return cur

    async def _handle_unix_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = _get_peer_cred(writer)
        if peer is None or peer[1] != os.getuid():
            writer.close()
            return
        peer_pid, _peer_uid = peer
        peer_claude_pid = _find_claude_ancestor_pid(peer_pid)

        registered_sess: RegisteredSession | None = None
        try:
            while True:
                try:
                    raw = await reader.readline()
                except (ValueError, asyncio.LimitOverrunError):
                    self.audit.log("unix_line_too_large", {"peer_pid": peer_pid})
                    break
                if not raw:
                    break
                try:
                    msg = json.loads(raw.decode("utf-8"))
                except Exception:
                    continue
                if not isinstance(msg, dict):
                    continue

                kind = msg.get("kind")
                if kind == "register_shim":
                    want_ack = bool(msg.get("want_ack"))

                    async def _reject_shim(reason: str, extra: dict[str, Any] | None = None) -> None:
                        self.audit.log("shim_rejected", {"reason": reason, **(extra or {})})
                        if want_ack:
                            try:
                                writer.write((json.dumps({"kind": "register_ack", "ok": False, "reason": reason}) + "\n").encode("utf-8"))
                                await writer.drain()
                            except OSError:
                                pass

                    if registered_sess is not None:
                        await _reject_shim("already_registered_on_socket", {"peer_pid": peer_pid})
                        break
                    if self.config.require_claude_parent and peer_claude_pid is None:
                        await _reject_shim("non_claude_parent", {"peer_pid": peer_pid})
                        break
                    sid = sanitize_display_text(str(msg.get("session_id", "")), max_len=64)
                    if not sid or "|" in sid:
                        await _reject_shim("invalid_session_id")
                        break
                    if sid in self._deleting_ids:
                        await _reject_shim("session_deleting", {"session_id": sid})
                        break
                    # Allow clean reconnect ONLY when the exact same Claude ancestor PID re-registers the same sid!
                    existing_sid_sess = self.sessions.get(sid)
                    replacing_same_proc = False
                    if existing_sid_sess is not None:
                        if peer_claude_pid is not None and existing_sid_sess.claude_pid == peer_claude_pid:
                            replacing_same_proc = True
                        else:
                            await _reject_shim("duplicate_live_sid", {"session_id": sid})
                            break
                    mode = str(msg.get("mode", "code"))
                    if mode not in ("code", "chat"):
                        mode = "code"
                    wt_raw = str(msg.get("worktree_root", ""))
                    wt = Path(wt_raw)
                    if not _is_valid_worktree_root(wt):
                        await _reject_shim("invalid_worktree_root", {"worktree": wt_raw})
                        break
                    wt_real = Path(os.path.realpath(wt))
                    is_expected_bg = sid in self._expected_bg_sessions
                    managed_pty = self._managed_ptys.get(sid)
                    # Only enforce single (mode, worktree) in legacy non-SO_PEERCRED unit tests;
                    # real Claude sessions are strictly isolated by SO_PEERCRED ancestor PID!
                    if (
                        not self.config.require_claude_parent
                        and not is_expected_bg
                        and not replacing_same_proc
                        and any(s.mode == mode and s.worktree_root == wt_real for s in self.sessions.values())
                    ):
                        await _reject_shim("mode_already_active", {"mode": mode, "worktree": str(wt_real)})
                        break
                    # Allow at most one shim per live claude ancestor PID (excluding clean same-sid replacement)
                    if self.config.require_claude_parent and peer_claude_pid is not None:
                        if any(
                            s.claude_pid == peer_claude_pid and s is not existing_sid_sess
                            for s in self.sessions.values()
                        ):
                            await _reject_shim("duplicate_claude_pid", {"claude_pid": peer_claude_pid})
                            break
                    if self.config.require_claude_parent and peer_claude_pid is not None:
                        claude_cwd = _proc_cwd(peer_claude_pid)
                        if claude_cwd is None or wt_real != claude_cwd:
                            await _reject_shim(
                                "worktree_cwd_mismatch",
                                {"worktree": str(wt_real), "claude_cwd": str(claude_cwd)},
                            )
                            break
                    remote_url = str(msg.get("remote_url", ""))
                    if not _is_valid_remote_url(remote_url):
                        await _reject_shim("invalid_remote_url", {"url": remote_url})
                        break

                    if replacing_same_proc and existing_sid_sess is not None:
                        try:
                            existing_sid_sess.writer.close()
                        except Exception:
                            pass

                    bg_agent_id = ""
                    bg_cfg_dir: Path | None = None
                    bg_title = ""
                    bg_claude_sid = ""
                    if is_expected_bg:
                        bg_agent_id, bg_cfg_dir, bg_title, bg_claude_sid = self._expected_bg_sessions.pop(sid)
                    elif managed_pty is not None:
                        bg_agent_id = managed_pty.watch_session_id
                        bg_cfg_dir = managed_pty.cfg_dir
                        bg_title = managed_pty.title
                        bg_claude_sid = managed_pty.claude_session_id
                    elif existing_sid_sess is not None:
                        bg_agent_id = existing_sid_sess.bg_agent_id
                        bg_cfg_dir = existing_sid_sess.bg_cfg_dir
                        bg_title = existing_sid_sess.title
                        bg_claude_sid = existing_sid_sess.claude_session_id

                    project = "Chat" if mode == "chat" else (wt_real.name or "Code")
                    raw_title = sanitize_display_text(str(msg.get("title", "")), max_len=40).strip()
                    title = raw_title or bg_title or ("Chat" if mode == "chat" else project)
                    claude_sid = sanitize_display_text(str(msg.get("claude_session_id", "")), max_len=64).strip() or bg_claude_sid

                    init_transcript = ""
                    init_reply = ""
                    init_reply_tid = ""
                    init_reply_lang = "en-US"
                    expected_exchange = self._expected_bg_last_exchange.pop(sid, None)
                    if existing_sid_sess is not None and (existing_sid_sess.last_transcript or existing_sid_sess.last_reply):
                        init_transcript = existing_sid_sess.last_transcript
                        init_reply = existing_sid_sess.last_reply
                        init_reply_tid = existing_sid_sess.last_reply_turn_id
                        init_reply_lang = existing_sid_sess.last_reply_lang
                    elif expected_exchange is not None:
                        init_transcript, init_reply = expected_exchange
                    elif claude_sid and not is_expected_bg:
                        init_transcript, init_reply = await asyncio.to_thread(extract_last_exchange, claude_sid)
                    if init_reply and init_reply_lang == "en-US":
                        c_segs = split_bilingual_tts_chunks(init_reply)
                        if c_segs:
                            init_reply_lang = str(c_segs[0].get("lang") or "en-US")

                    if sid in self._deleting_ids or (claude_sid and claude_sid in self._deleting_ids):
                        await _reject_shim("session_deleting", {"session_id": sid, "claude_session_id": claude_sid})
                        break

                    sess = RegisteredSession(
                        session_id=sid,
                        mode=mode,
                        worktree_root=wt_real,
                        writer=writer,
                        claude_pid=peer_claude_pid,
                        remote_url=remote_url,
                        title=title,
                        project=project,
                        bg_agent_id=bg_agent_id,
                        bg_cfg_dir=bg_cfg_dir,
                        claude_session_id=claude_sid,
                        last_transcript=init_transcript,
                        last_reply=init_reply,
                        last_reply_turn_id=init_reply_tid,
                        last_reply_lang=init_reply_lang,
                    )
                    self.sessions[sid] = sess
                    self.mode_to_session[mode] = sid
                    if is_expected_bg or managed_pty is not None or not self.active_session_id or self.active_session_id not in self.sessions:
                        self.active_session_id = sid
                    registered_sess = sess
                    if want_ack:
                        writer.write((json.dumps({"kind": "register_ack", "ok": True, "session_id": sid}) + "\n").encode("utf-8"))
                        await writer.drain()
                    self.audit.log(
                        "shim_registered",
                        {
                            "session_id": sid,
                            "mode": mode,
                            "title": title,
                            "project": project,
                            "worktree": str(sess.worktree_root),
                            "claude_pid": peer_claude_pid,
                            "bg_agent_id": bg_agent_id,
                            "replaced": replacing_same_proc,
                        },
                    )
                    self._spawn(
                        self.broadcast_to_watch(
                            "session_status",
                            {"session_id": sid, "mode": mode, "state": "idle", "remote_url": self._resolve_remote_url(sess)},
                        )
                    )
                    self._spawn(self._broadcast_sessions_update(include_history=True))

                elif kind == "hook_permission_request":
                    self._record_hook_permission(msg, peer_claude_pid)
                    # Send 1-byte ack so hooks.py keeps /proc/<pid> alive until SO_PEERCRED inspection finishes!
                    writer.write(b"1")
                    await writer.drain()
                    break

                elif kind == "hook_post_tool_use":
                    writer.write(b"1")
                    await writer.drain()
                    await self._handle_hook_post_tool_use(msg, peer_claude_pid)
                    break

                elif kind == "hook_stop":
                    writer.write(b"1")
                    await writer.drain()
                    await self._handle_hook_stop(msg, peer_claude_pid)
                    break

                elif kind == "hook_message_display":
                    # Immediately ack the <50ms C hook BEFORE any WS I/O, then drain strictly FIFO!
                    writer.write(b"1")
                    await writer.drain()
                    try:
                        self._md_queue.put_nowait((msg, peer_claude_pid))
                    except asyncio.QueueFull:
                        self.audit.log("md_queue_full", {"peer_pid": peer_pid})
                    break

                elif kind == "hook_pre_tool_poll":
                    verdict = await self._handle_hook_pre_tool_poll(msg, peer_claude_pid, reader)
                    try:
                        writer.write((json.dumps(verdict, ensure_ascii=False) + "\n").encode("utf-8"))
                        await writer.drain()
                    except OSError:
                        pass
                    break

                elif kind == "hook_notification":
                    writer.write(b"1")
                    await writer.drain()
                    await self._handle_hook_notification(msg, peer_claude_pid)
                    break

                elif kind == "hook_user_prompt_submit":
                    writer.write(b"1")
                    await writer.drain()
                    self._handle_hook_user_prompt_submit(msg, peer_claude_pid)
                    break

                elif kind == "channel_permission_request" and registered_sess is not None:
                    self._spawn(self._process_channel_permission_request(registered_sess, msg))

                elif kind == "channel_reply" and registered_sess is not None:
                    text = sanitize_display_text(str(msg.get("text", "")), max_len=self.config.max_reply_text_chars).strip()
                    if text:
                        active_tid = self.active_turn[1] if (self.active_turn and self.active_turn[0] == registered_sess.session_id) else ""
                        if active_tid and self.md_tracker.is_duplicate_text(active_tid, text):
                            # Already streamed substantially identical spoken lines via MessageDisplay; skip duplicate TTS!
                            pass
                        else:
                            if active_tid:
                                self.md_tracker.mark_turn_spoken(active_tid, text=text, via_reply=True)
                            self._spawn(
                                self._emit_spoken_text(
                                    registered_sess.session_id,
                                    registered_sess.mode,
                                    text,
                                    final=True,
                                    turn_id=active_tid,
                                )
                            )
                            if self.config.tts_mode == "watch" and registered_sess.mode == "chat" and active_tid:
                                self.store.finish_turn(active_tid)
                                self.active_turn = None
        except Exception as exc:
            self.audit.log("unix_handler_error", {"error": str(exc)})
        finally:
            if registered_sess is not None:
                self._drop_session_state(
                    registered_sess.session_id,
                    expected_sess=registered_sess,
                    reason="session_disconnected",
                    broadcast_update=True,
                )
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    def _purge_old_hooks(self, now: float) -> None:
        cutoff = now - 10.0
        while self.hook_records and self.hook_records[0].received_at < cutoff:
            self.hook_records.popleft()

    def _record_hook_permission(self, msg: dict[str, Any], peer_claude_pid: int | None) -> None:
        if self.config.require_claude_parent and peer_claude_pid is None:
            return
        tool_name = str(msg.get("tool_name", ""))
        tool_input = msg.get("tool_input")
        if not tool_name or not isinstance(tool_input, dict):
            return
        now = time.time()
        self._purge_old_hooks(now)
        self.hook_records.append(
            HookRecord(
                session_id=str(msg.get("session_id", "")),
                tool_name=tool_name,
                tool_input=tool_input,
                cwd=str(msg.get("cwd", "")),
                claude_pid=peer_claude_pid,
                received_at=now,
            )
        )
        self.hook_notify.set()

        # Observe-only tripwire: detect any unexpected native prompt after an auto-allow and alert Watch/ntfy
        # when a managed PTY waits on a native Remote Control prompt (prevents silent 48-minute stalls!).
        sess = self._match_session_for_hook(
            peer_claude_pid,
            str(msg.get("session_id", "")),
            str(msg.get("cwd", "")),
        )
        if sess is None:
            return
        tuid = sanitize_display_text(str(msg.get("tool_use_id", "")), max_len=64).strip()
        is_managed_pty = bool(msg.get("is_managed_pty")) or (sess.session_id in self._managed_ptys)
        at_desk = self._is_at_desk_for_notifications()
        if self._was_recently_auto_allowed(sess.session_id, tuid, tool_name):
            self.audit.log(
                "native_prompt_after_allow",
                {
                    "session_id": sess.session_id,
                    "tool_use_id": tuid,
                    "tool_name": sanitize_display_text(tool_name, max_len=64),
                    "managed_pty": is_managed_pty,
                },
            )
            if self.ws_clients:
                self._spawn(
                    self.broadcast_to_watch(
                        "session_status",
                        {
                            "session_id": sess.session_id,
                            "mode": sess.mode,
                            "state": "notification",
                            "summary": f"{sanitize_display_text(tool_name, max_len=32)} waiting on Phone",
                        },
                    )
                )
            elif not at_desk:
                self.notifier.submit("approval")
        elif is_managed_pty and sess.session_id not in self.pending_slots:
            self.audit.log(
                "native_prompt_waiting_remote",
                {
                    "session_id": sess.session_id,
                    "tool_use_id": tuid,
                    "tool_name": sanitize_display_text(tool_name, max_len=64),
                },
            )
            if not self.ws_clients and not at_desk:
                self.notifier.submit("approval")

    def _pop_matching_hooks(
        self,
        sess: RegisteredSession,
        tool_name: str,
        t_channel: float,
        input_preview: str,
    ) -> tuple[HookRecord | None, str]:
        now = time.time()
        self._purge_old_hooks(now)
        min_ts = t_channel - 0.5
        candidates: list[HookRecord] = []
        for rec in list(self.hook_records):
            if rec.tool_name != tool_name or rec.received_at < min_ts:
                continue
            # Strict session/process binding (ZERO global "*" wildcard!)
            if sess.claude_pid is not None:
                if rec.claude_pid != sess.claude_pid:
                    continue
            else:
                if rec.session_id != sess.session_id:
                    # Only allow cwd match when require_claude_parent=False (tests)
                    if self.config.require_claude_parent:
                        continue
            # Require hook.cwd strictly inside sess.worktree_root
            if rec.cwd:
                try:
                    cwd_real = Path(os.path.realpath(rec.cwd))
                    cwd_real.relative_to(sess.worktree_root)
                except (ValueError, OSError):
                    continue
            # Cross-verify file_path against channel input_preview when both present
            if input_preview and isinstance(rec.tool_input.get("file_path"), str):
                fp = rec.tool_input["file_path"]
                base = os.path.basename(fp)
                if fp not in input_preview and base not in input_preview:
                    continue
            candidates.append(rec)

        if len(candidates) == 1:
            chosen = candidates[0]
            try:
                self.hook_records.remove(chosen)
            except ValueError:
                pass
            return chosen, "matched"
        if len(candidates) > 1:
            for c in candidates:
                try:
                    self.hook_records.remove(c)
                except ValueError:
                    pass
            return None, "ambiguous_parallel_tool_calls"
        return None, "missing_hook_record"

    async def _await_correlated_hook(
        self,
        sess: RegisteredSession,
        tool_name: str,
        t_channel: float,
        input_preview: str,
    ) -> tuple[HookRecord | None, str]:
        deadline = time.monotonic() + (self.config.hook_correlation_window_ms / 1000.0)
        while True:
            rec, status = self._pop_matching_hooks(sess, tool_name, t_channel, input_preview)
            if rec is not None or status == "ambiguous_parallel_tool_calls":
                return rec, status
            rem = deadline - time.monotonic()
            if rem <= 0:
                return None, "missing_hook_record"
            self.hook_notify.clear()
            try:
                await asyncio.wait_for(self.hook_notify.wait(), timeout=min(rem, 0.15))
            except asyncio.TimeoutError:
                pass

    async def _process_channel_permission_request(self, sess: RegisteredSession, msg: dict[str, Any]) -> None:
        sid = sess.session_id
        request_id = sanitize_display_text(str(msg.get("request_id", "")), max_len=32)
        tool_name = sanitize_display_text(str(msg.get("tool_name", "")), max_len=64)
        input_preview = str(msg.get("input_preview", ""))
        if not request_id or not tool_name:
            return

        t_channel = time.time()
        hook_rec, corr_status = await self._await_correlated_hook(sess, tool_name, t_channel, input_preview)

        # Acquire per-session lock AFTER awaiting hook so concurrent checks cannot race on pending_slots!
        async with self._get_session_lock(sid):
            now = int(time.time())
            existing = self.pending_slots.get(sid)
            if existing is not None and now > existing.expires_at:
                self.pending_slots.pop(sid, None)
                existing = None

            if hook_rec is None:
                decision = PolicyDecision(
                    tier=Tier.TIER_2,
                    tool_name=tool_name,
                    reason=f"hook_correlation_failed:{corr_status}",
                    canonical_args_sha256="0" * 64,
                )
            else:
                decision = evaluate_tool_call(
                    tool_name=tool_name,
                    tool_input=hook_rec.tool_input,
                    worktree_root=sess.worktree_root,
                    hook_cwd=Path(hook_rec.cwd) if hook_rec.cwd else None,
                    max_input_bytes=self.config.max_tool_input_bytes,
                    max_relpath_chars=self.config.max_watch_relpath_chars,
                )

            # Auto-allow internal watch reply tool BEFORE active-slot checks so replies never deadlock!
            if decision.tier == Tier.TIER_0 and tool_name == "mcp__watch-channel__reply":
                await self._send_to_shim(sess, {"kind": "permission_verdict", "request_id": request_id, "behavior": "allow"})
                return

            if existing is not None:
                if existing.decision.tier == Tier.TIER_2:
                    # Stale Tier 2 notice (may have been denied on terminal/phone without PostToolUse): replace cleanly!
                    self.pending_slots.pop(sid, None)
                    await self.broadcast_to_watch("card_cancel", {"session_id": sid, "request_id": existing.request_id})
                else:
                    # Never overwrite an active Tier 1 slot! Inform Watch without dropping silently.
                    self.audit.log(
                        "permission_secondary_slot_blocked",
                        {"session_id": sid, "request_id": request_id, "tool_name": tool_name, "active_request": existing.request_id},
                    )
                    await self.broadcast_to_watch(
                        "session_status",
                        {
                            "session_id": sid,
                            "mode": sess.mode,
                            "state": "notification",
                            "summary": f"Secondary {tool_name} prompt — review on Phone",
                        },
                    )
                    return

            self.audit.log(
                "permission_classified",
                {
                    "session_id": sid,
                    "request_id": request_id,
                    "tool_name": tool_name,
                    "tier": decision.tier.value,
                    "reason": decision.reason,
                    "canonical_args_sha256": decision.canonical_args_sha256,
                    "relative_path": decision.relative_path,
                },
            )

            # Never drop an active Claude permission prompt silently!
            # Any unexpected Tier 0 Read prompt escalates to Tier 2 card.
            if decision.tier == Tier.TIER_0:
                decision = PolicyDecision(
                    tier=Tier.TIER_2,
                    tool_name=tool_name,
                    reason="unexpected_read_prompt_review_on_phone",
                    canonical_args_sha256=decision.canonical_args_sha256,
                    relative_path=decision.relative_path,
                )

            expires_at = int(time.time()) + self.config.approval_ttl_seconds
            self.pending_slots[sid] = PendingSlot(
                session_id=sid,
                request_id=request_id,
                decision=decision,
                expires_at=expires_at,
                created_at_mono=time.monotonic(),
            )
            await self.broadcast_to_watch(
                "approval_card",
                {
                    "session_id": sid,
                    "mode": sess.mode,
                    "request_id": request_id,
                    "expires_at": expires_at,
                    "tap_guard_ms": self.config.watch_tap_guard_ms,
                    "allow_permitted": (decision.tier == Tier.TIER_1),
                    "remote_url": sess.remote_url or "https://claude.ai/code",
                    **decision.to_watch_card_fields(),
                },
            )

    async def _handle_hook_post_tool_use(self, msg: dict[str, Any], peer_claude_pid: int | None) -> None:
        sess = self._match_session_for_hook(peer_claude_pid, str(msg.get("session_id", "")), str(msg.get("cwd", "")))
        if sess is None:
            return
        self._mark_pc_turn_busy_if_idle(sess, time.monotonic())
        sid = sess.session_id
        hook_tool = str(msg.get("tool_name", ""))
        hook_fp = str(msg.get("file_path", ""))
        hook_tuid = str(msg.get("tool_use_id", "")).strip()
        cancelled_req_id: str | None = None
        async with self._get_session_lock(sid):
            slot = self.pending_slots.get(sid)
            if slot is not None and hook_tool and slot.decision.tool_name == hook_tool:
                # If both tool_use_id values exist on long-poll slots, require exact match!
                if hook_tuid and slot.is_long_poll and slot.request_id != hook_tuid:
                    return
                # When both file paths are available, confirm target file matches so parallel tools never cancel wrong card
                fp_ok = True
                if hook_fp and slot.decision.target_realpath:
                    try:
                        hook_cwd = str(msg.get("cwd", ""))
                        cand = Path(hook_fp) if os.path.isabs(hook_fp) else (Path(hook_cwd) / hook_fp if hook_cwd else sess.worktree_root / hook_fp)
                        fp_ok = os.path.realpath(cand) == slot.decision.target_realpath
                    except OSError:
                        fp_ok = os.path.basename(hook_fp) == os.path.basename(slot.decision.target_realpath)
                if fp_ok:
                    self.pending_slots.pop(sid, None)
                    cancelled_req_id = slot.request_id
        if cancelled_req_id is not None:
            await self.broadcast_to_watch("card_cancel", {"session_id": sid, "request_id": cancelled_req_id})

    async def _handle_hook_message_display(self, msg: dict[str, Any], peer_claude_pid: int | None) -> None:
        raw_pl = msg.get("raw")
        if not isinstance(raw_pl, dict):
            return
        sess = self._match_session_for_hook(
            peer_claude_pid,
            str(raw_pl.get("session_id", "")),
            str(raw_pl.get("cwd", "")),
        )
        if sess is None:
            return
        self._mark_pc_turn_busy_if_idle(sess, time.monotonic())
        # Strictly speak ONLY turns originated by the paired Galaxy Watch (never desk-typed chatter!)
        if self.active_turn is None or self.active_turn[0] != sess.session_id:
            return
        turn_key = self.active_turn[1]
        if self.md_tracker.has_reply_spoken(turn_key):
            return
        delta = str(raw_pl.get("delta", ""))
        if not delta and not raw_pl.get("final"):
            return
        sentences = self.md_tracker.feed_delta(
            turn_key=turn_key,
            message_id=str(raw_pl.get("message_id", "")),
            delta=delta,
            final=bool(raw_pl.get("final", False)),
            speak_unprefixed_in_chat=(sess.mode == "chat"),
        )
        if sentences:
            combined = " ".join(s.strip() for s in sentences if s.strip())
            if combined:
                await self._emit_spoken_text(
                    sess.session_id,
                    sess.mode,
                    combined,
                    final=bool(raw_pl.get("final", False)),
                    turn_id=turn_key,
                )

    async def _handle_hook_pre_tool_poll(
        self,
        msg: dict[str, Any],
        peer_claude_pid: int | None,
        reader: asyncio.StreamReader | None = None,
    ) -> dict[str, str]:
        """Converged v2 PreToolUse long-poll (exact tool_use_id + full untruncated tool_input).

        Never declares `claude/channel/permission`; structurally enforces positive Tier 1 allowlist +
        hardware TEE signature, FIFO slot serialization, EOF cleanup, desk presence passthrough
        for terminal sessions, and fail-closed deny for hidden managed PTYs.
        """
        msg_managed_flag = bool(msg.get("is_managed_pty"))
        sess = self._match_session_for_hook(
            peer_claude_pid,
            str(msg.get("session_id", "")),
            str(msg.get("cwd", "")),
        )
        is_managed_pty = (sess is not None and sess.session_id in self._managed_ptys) or msg_managed_flag

        # Desk presence bypass applies ONLY to real terminal sessions (never hidden managed PTYs)
        if not is_managed_pty and self.config.desk_presence_path.exists():
            return {"decision": "passthrough", "reason": "user_at_desk"}

        if sess is None:
            return {"decision": "deny" if is_managed_pty else "passthrough", "reason": "unmatched_session"}
        self._mark_pc_turn_busy_if_idle(sess, time.monotonic())

        # Opportunistically capture Remote Control bridge session ID from hook env if available
        bridge_sid = sanitize_display_text(str(msg.get("bridge_session_id", "")), max_len=128).strip()
        if bridge_sid and _BRIDGE_SID_RE.match(bridge_sid) and not sess.remote_url:
            sess.remote_url = f"https://claude.ai/code/{bridge_sid}"

        tool_name = sanitize_display_text(str(msg.get("tool_name", "")), max_len=64)
        tool_input = msg.get("tool_input")
        if not tool_name or not isinstance(tool_input, dict):
            return {"decision": "deny" if is_managed_pty else "passthrough", "reason": "invalid_tool_input"}

        raw_tuid = sanitize_display_text(str(msg.get("tool_use_id", "")), max_len=64).strip()
        request_id = raw_tuid if (raw_tuid and "|" not in raw_tuid) else f"tu-{generate_nonce_b64(6)}"
        cwd_str = str(msg.get("cwd", ""))

        decision = evaluate_tool_call(
            tool_name=tool_name,
            tool_input=tool_input,
            worktree_root=sess.worktree_root,
            hook_cwd=Path(cwd_str) if cwd_str else None,
            max_input_bytes=self.config.max_tool_input_bytes,
            max_relpath_chars=self.config.max_watch_relpath_chars,
        )

        # Tier 0 (safe in-worktree & Claude runtime Read/Glob/Grep/LS, WebSearch, ToolSearch, internal reply):
        # return explicit "allow" so out-of-cwd runtime reads (~/.claude/skills/**, memory) never trigger native prompts!
        if decision.tier == Tier.TIER_0:
            if self.config.tts_mode == "watch" and self.ws_clients and tool_name in ("Read", "Grep", "Glob"):
                whisper = f"Reading {os.path.basename(decision.relative_path or 'files')}." if tool_name == "Read" else "Searching code."
                self._spawn(self._emit_spoken_text(sess.session_id, sess.mode, whisper, is_whisper=True))
            self._record_auto_allow(sess.session_id, request_id, tool_name)
            return {"decision": "allow", "reason": decision.reason}

        # Optional local ~/.claude-watch/policy.json safe auto-allow (trusted MCP tools + scoped .md/.txt notes)
        overrides = self._get_local_policy_overrides()
        if not overrides.is_empty():
            auto_ok, auto_reason, auto_rel = match_local_auto_allow(
                overrides=overrides,
                tool_name=tool_name,
                tool_input=tool_input,
                worktree_root=sess.worktree_root,
                hook_cwd=Path(cwd_str) if cwd_str else None,
                max_input_bytes=self.config.max_tool_input_bytes,
            )
            if auto_ok:
                self.audit.log(
                    "local_policy_auto_allowed",
                    {
                        "session_id": sess.session_id,
                        "request_id": request_id,
                        "tool_name": tool_name,
                        "reason": auto_reason,
                        "relative_path": auto_rel,
                        "managed_pty": is_managed_pty,
                    },
                )
                self._record_auto_allow(sess.session_id, request_id, tool_name)
                return {"decision": "allow", "reason": f"Auto-allowed by local policy ({auto_reason})"}

        # If no Watch is connected right now:
        # - Terminal sessions pass straight through to the user's terminal / Remote Control.
        # - Hidden managed PTYs wait briefly (8s) for Watch reconnect; if Remote Control is active for Tier 2,
        #   escalate via "ask" + ntfy wake ping instead of killing the turn, else fail CLOSED ("deny").
        if not self.ws_clients:
            if not is_managed_pty:
                return {"decision": "passthrough", "reason": "watch_offline"}
            wait_end = time.monotonic() + 8.0
            while not self.ws_clients and time.monotonic() < wait_end:
                await asyncio.sleep(0.25)
            if not self.ws_clients:
                if decision.tier == Tier.TIER_2 and self._has_active_remote_control(sess):
                    self.audit.log(
                        "pretool_offline_escalated_remote_control",
                        {"session_id": sess.session_id, "request_id": request_id, "tool_name": tool_name},
                    )
                    if not self._is_at_desk_for_notifications():
                        self.notifier.submit("approval")
                    return {"decision": "ask", "reason": "watch_offline_remote_control"}
                return {"decision": "deny", "reason": "watch_offline_managed_pty"}

        sid = sess.session_id
        loop = asyncio.get_running_loop()

        # Serialize parallel PreToolUse hooks for the same session FIFO so the second call waits cleanly instead of wedging!
        async with self._get_pretool_fifo_lock(sid):
            fut: asyncio.Future[dict[str, str]] = loop.create_future()
            async with self._get_session_lock(sid):
                now = int(time.time())
                existing = self.pending_slots.get(sid)
                if existing is not None and now > existing.expires_at:
                    self.pending_slots.pop(sid, None)
                    if existing.poll_future is not None and not existing.poll_future.done():
                        existing.poll_future.set_result({"decision": "deny" if existing.is_managed_pty else "ask", "reason": "expired"})
                    await self.broadcast_to_watch("card_cancel", {"session_id": sid, "request_id": existing.request_id})
                    existing = None

                if existing is not None:
                    return {"decision": "deny" if is_managed_pty else "ask", "reason": "another_slot_active"}

                ttl = self.config.approval_ttl_seconds if decision.tier == Tier.TIER_1 else min(
                    self.config.pretool_hold_timeout_seconds, max(self.config.approval_ttl_seconds, 120)
                )
                expires_at = now + ttl
                hard_expires_at = now + self.config.pretool_hold_timeout_seconds
                slot = PendingSlot(
                    session_id=sid,
                    request_id=request_id,
                    decision=decision,
                    expires_at=expires_at,
                    hard_expires_at=hard_expires_at,
                    created_at_mono=time.monotonic(),
                    poll_future=fut,
                    is_long_poll=True,
                    is_managed_pty=is_managed_pty,
                )
                self.pending_slots[sid] = slot

            self.audit.log(
                "pretool_poll_classified",
                {
                    "session_id": sid,
                    "request_id": request_id,
                    "tool_name": tool_name,
                    "tier": decision.tier.value,
                    "reason": decision.reason,
                    "relative_path": decision.relative_path,
                    "managed_pty": is_managed_pty,
                },
            )

            # Spoken wrist cue so user hears why Claude paused without staring at the screen
            if self.config.tts_mode == "watch":
                cue = (
                    f"Approval needed: {tool_name} {os.path.basename(decision.relative_path or 'file')}."
                    if decision.tier == Tier.TIER_1
                    else f"{tool_name} requires phone approval."
                )
                self._spawn(self._emit_spoken_text(sid, sess.mode, cue, is_whisper=True))

            remote_url = self._resolve_remote_url(sess)
            at_desk = self._is_at_desk_for_notifications()
            notify_id, push_fallback, ack_clients, any_ack_cap, ack_fut = self._prepare_notify_delivery(
                kind="approval",
                at_desk=at_desk,
                approval_key=(sid, request_id),
            )
            await self.broadcast_to_watch(
                "approval_card",
                {
                    "session_id": sid,
                    "mode": sess.mode,
                    "request_id": request_id,
                    "expires_at": expires_at,
                    "tap_guard_ms": self.config.watch_tap_guard_ms,
                    "allow_permitted": (decision.tier == Tier.TIER_1),
                    "supports_desk_escape": not is_managed_pty,
                    "remote_url": remote_url,
                    "notify_id": notify_id,
                    "push_fallback": push_fallback,
                    **decision.to_watch_card_fields(),
                },
            )
            self._finalize_notify_delivery(
                notify_id=notify_id,
                kind="approval",
                at_desk=at_desk,
                clients=ack_clients,
                any_ack_cap=any_ack_cap,
                fut=ack_fut,
                approval_key=(sid, request_id),
            )

            # Watch for hook EOF (if Claude cancels the tool call mid-wait) alongside Watch verdict!
            eof_task: asyncio.Task[bytes] | None = None
            if reader is not None:
                eof_task = asyncio.create_task(reader.read(1))

            hard_deadline = time.monotonic() + float(self.config.pretool_hold_timeout_seconds)
            try:
                while not fut.done():
                    cur_slot = self.pending_slots.get(sid)
                    if cur_slot is None or cur_slot.request_id != request_id:
                        return {"decision": "deny" if is_managed_pty else "ask", "reason": "slot_cleared"}
                    if eof_task is not None and eof_task.done():
                        return {"decision": "deny" if is_managed_pty else "ask", "reason": "hook_eof"}
                    rem_slot = max(0.2, float(cur_slot.expires_at - int(time.time())))
                    rem_hard = hard_deadline - time.monotonic()
                    if rem_hard <= 0:
                        break
                    waiters: list[asyncio.Future[Any]] = [fut]
                    if eof_task is not None:
                        waiters.append(eof_task)
                    done, _ = await asyncio.wait(
                        waiters,
                        timeout=min(rem_slot, rem_hard, 2.0),
                        return_when=asyncio.FIRST_COMPLETED,
                    )
                    if fut in done:
                        return fut.result()
                    if eof_task is not None and eof_task in done:
                        return {"decision": "deny" if is_managed_pty else "ask", "reason": "hook_eof"}
                    if int(time.time()) > cur_slot.expires_at:
                        break
                if fut.done():
                    return fut.result()
            finally:
                if eof_task is not None and not eof_task.done():
                    eof_task.cancel()
                    try:
                        await eof_task
                    except (asyncio.CancelledError, Exception):
                        pass
                async with self._get_session_lock(sid):
                    cur = self.pending_slots.get(sid)
                    if cur is not None and cur.request_id == request_id:
                        self.pending_slots.pop(sid, None)
                        await self.broadcast_to_watch("card_cancel", {"session_id": sid, "request_id": request_id})

            if is_managed_pty:
                return {"decision": "deny", "reason": "watch_timeout_managed_pty"}
            return {"decision": "ask", "reason": "watch_timeout_parked"}

    def _handle_hook_user_prompt_submit(self, msg: dict[str, Any], peer_claude_pid: int | None) -> None:
        sess = self._match_session_for_hook(peer_claude_pid, str(msg.get("session_id", "")), str(msg.get("cwd", "")))
        if sess is None:
            return
        now_mono = time.monotonic()
        # Ignore channel-injection echo immediately following a Watch-started turn; write-once while busy_since == 0.0
        if sess.turn_origin == "watch" and sess.busy_since > 0.0 and (now_mono - sess.busy_since) < 5.0:
            return
        self._mark_pc_turn_busy_if_idle(sess, now_mono)

    async def _handle_hook_stop(self, msg: dict[str, Any], peer_claude_pid: int | None) -> None:
        sess = self._match_session_for_hook(peer_claude_pid, str(msg.get("session_id", "")), str(msg.get("cwd", "")))
        if sess is None:
            return
        sid = sess.session_id
        now_mono = time.monotonic()
        origin = sess.turn_origin or ("watch" if (self.active_turn and self.active_turn[0] == sid) else "pc")
        dur_s = int(max(0.0, now_mono - sess.busy_since)) if sess.busy_since > 0.0 else 0
        sess.busy_since = 0.0
        sess.turn_origin = ""
        sess.last_activity = now_mono

        cancelled_req_id: str | None = None
        async with self._get_session_lock(sid):
            slot = self.pending_slots.pop(sid, None)
            if slot is not None:
                cancelled_req_id = slot.request_id
                if slot.poll_future is not None and not slot.poll_future.done():
                    slot.poll_future.set_result({"decision": "deny" if slot.is_managed_pty else "ask", "reason": "turn_stopped"})
        if cancelled_req_id is not None:
            await self.broadcast_to_watch("card_cancel", {"session_id": sid, "request_id": cancelled_req_id})

        # Drain queued MessageDisplay deltas before finalizing/clearing the turn so trailing sentences are never dropped!
        try:
            await asyncio.wait_for(self._md_queue.join(), timeout=2.0)
        except asyncio.TimeoutError:
            pass

        if self.active_turn and self.active_turn[0] == sid:
            turn_id = self.active_turn[1]
            # Deduplicated Stop fallback: speak <=2 sentences if MessageDisplay/reply emitted zero spoken lines!
            last_msg = str(msg.get("last_assistant_message", ""))
            if last_msg and not self.md_tracker.has_turn_spoken(turn_id):
                fallback_spoken = extract_first_sentences(last_msg, max_sentences=2, max_chars=300)
                if fallback_spoken:
                    self.md_tracker.mark_turn_spoken(turn_id, text=fallback_spoken)
                    await self._emit_spoken_text(sid, sess.mode, fallback_spoken, final=True, turn_id=turn_id)
            self.md_tracker.clear_turn(turn_id)
            self.store.finish_turn(turn_id)
            self.active_turn = None

        at_desk = self._is_at_desk_for_notifications()
        is_watch_origin = origin == "watch"
        should_notify = is_watch_origin or ((not at_desk) and dur_s >= float(self.config.notify_min_pc_turn_seconds))

        status_payload: dict[str, Any] = {
            "session_id": sid,
            "mode": sess.mode,
            "state": "idle",
            "summary": sanitize_display_text(str(msg.get("summary", "Turn complete")), 160),
        }
        if should_notify:
            self.last_watch_activity = time.monotonic()
            notify_id, push_fallback, ack_clients, any_ack_cap, ack_fut = self._prepare_notify_delivery(
                kind="done",
                at_desk=at_desk,
            )
            status_payload["notify"] = "done"
            status_payload["notify_id"] = notify_id
            status_payload["dur_s"] = dur_s
            status_payload["push_fallback"] = push_fallback
            await self.broadcast_to_watch("session_status", status_payload)
            self._finalize_notify_delivery(
                notify_id=notify_id,
                kind="done",
                at_desk=at_desk,
                clients=ack_clients,
                any_ack_cap=any_ack_cap,
                fut=ack_fut,
            )
        else:
            await self.broadcast_to_watch("session_status", status_payload)

    async def _handle_hook_notification(self, msg: dict[str, Any], peer_claude_pid: int | None) -> None:
        sess = self._match_session_for_hook(peer_claude_pid, str(msg.get("session_id", "")), str(msg.get("cwd", "")))
        if sess is None:
            return
        notif_type = sanitize_display_text(str(msg.get("notification_type", "")), max_len=64).strip().lower()
        summary = sanitize_display_text(str(msg.get("message", "")), 200)
        at_desk = self._is_at_desk_for_notifications()
        # Skip Claude Code's idle_prompt (~60s after Stop) and suppress duplicate attention when
        # an approval_card is already active for this session!
        has_active_approval = sess.session_id in self.pending_slots
        should_notify = (notif_type != "idle_prompt") and (not at_desk) and (not has_active_approval)
        status_payload: dict[str, Any] = {
            "session_id": sess.session_id,
            "mode": sess.mode,
            "state": "notification",
            "summary": summary,
        }
        if should_notify:
            self.last_watch_activity = time.monotonic()
            notify_id, push_fallback, ack_clients, any_ack_cap, ack_fut = self._prepare_notify_delivery(
                kind="attention",
                at_desk=at_desk,
            )
            status_payload["notify"] = "attention"
            status_payload["notify_id"] = notify_id
            status_payload["push_fallback"] = push_fallback
            await self.broadcast_to_watch("session_status", status_payload)
            self._finalize_notify_delivery(
                notify_id=notify_id,
                kind="attention",
                at_desk=at_desk,
                clients=ack_clients,
                any_ack_cap=any_ack_cap,
                fut=ack_fut,
            )
        else:
            await self.broadcast_to_watch("session_status", status_payload)

    # --- Authenticated WebSocket Handler (Direct LAN TLS 1.3 WSS + Outbound Cloudflare Relay E2EE) ---

    def _effective_channel_tls_fp(self, peer: WatchPeer) -> str:
        return "relay" if peer.path_id == "relay" else self.tls_fingerprint

    async def _send_auth_challenge(self, peer: WatchPeer, auth_nonce: str) -> bool:
        peer.pending_eph = EphemeralX25519.generate()
        payload: dict[str, Any] = {
            "auth_nonce_b64": auth_nonce,
            "host_eph_pub_b64": peer.pending_eph.public_b64(),
            "path_id": peer.path_id,
            "room_id": peer.room_id,
            "tts_mode": self.config.tts_mode,
        }
        if self._advertised_lan_url:
            payload["lan_url"] = self._advertised_lan_url
        if self.tls_fingerprint:
            payload["lan_tls_spki_sha256"] = self.tls_fingerprint
        return await self._send_signed(peer.ws, "ws_auth_challenge", payload, allow_plaintext_relay=True)

    def _resolve_active_session_id(self) -> str:
        if self.active_session_id and self.active_session_id in self.sessions:
            return self.active_session_id
        chat_sid = self.mode_to_session.get("chat", "")
        if chat_sid and chat_sid in self.sessions:
            return chat_sid
        for sid in self.sessions:
            return sid
        return ""

    async def _build_sessions_payload(self, include_history: bool = True) -> dict[str, Any]:
        # Scan history FIRST so the live snapshot + rev increment happen synchronously with zero await gap!
        history_entries = []
        if include_history:
            try:
                pre_live_claude_sids = {s.claude_session_id for s in self.sessions.values() if s.claude_session_id}
                pre_live_claude_sids.update(self._deleting_ids)
                history_entries = await asyncio.to_thread(
                    list_recent_conversations,
                    limit=8,
                    exclude_claude_sids=pre_live_claude_sids,
                )
            except Exception as exc:
                self.audit.log("history_scan_error", {"error": str(exc)})

        self._sessions_rev += 1
        rev = self._sessions_rev
        active_sid = self._resolve_active_session_id()
        self.active_session_id = active_sid
        live: list[dict[str, Any]] = []
        live_claude_sids: set[str] = set()
        for sid, s in self.sessions.items():
            if s.claude_session_id:
                live_claude_sids.add(s.claude_session_id)
            state = "approval" if sid in self.pending_slots else (
                "thinking" if (self.active_turn and self.active_turn[0] == sid) else "idle"
            )
            live.append(
                {
                    "session_id": sid,
                    "mode": s.mode,
                    "title": s.title or ("Chat" if s.mode == "chat" else s.project or s.worktree_root.name),
                    "project": s.project or ("Chat" if s.mode == "chat" else s.worktree_root.name),
                    "state": state,
                    "is_bg": bool(s.bg_agent_id),
                    "last_transcript": s.last_transcript,
                    "last_reply": s.last_reply,
                    "last_reply_lang": s.last_reply_lang,
                }
            )

        payload: dict[str, Any] = {
            "rev": rev,
            "active_session_id": active_sid,
            "live": live,
        }
        if include_history:
            excluded_after = live_claude_sids | self._deleting_ids
            payload["history"] = [
                e.to_wire_dict() for e in history_entries if e.claude_session_id not in excluded_after
            ]
        return payload

    async def _broadcast_sessions_update(self, include_history: bool = True) -> None:
        if not self.ws_clients:
            return
        payload = await self._build_sessions_payload(include_history=include_history)
        await self.broadcast_to_watch("sessions_update", payload)

    async def _send_sessions_refresh(self, ws: Any) -> None:
        payload = await self._build_sessions_payload(include_history=True)
        if ws in self.ws_clients:
            await self._send_signed(ws, "sessions_update", payload)

    async def _dispatch_authenticated_msg(self, ws: Any, msg: dict[str, Any]) -> None:
        mtype = msg.get("type")
        if mtype == "ptt_turn":
            await self._handle_ptt_turn(ws, msg)
        elif mtype == "text_turn":
            await self._handle_text_turn(ws, msg)
        elif mtype == "decision":
            await self._handle_watch_decision(ws, msg)
        elif mtype == "session_action":
            await self._handle_session_action(ws, msg)
        elif mtype == "sessions_refresh":
            self.last_watch_activity = time.monotonic()
            self._spawn(self._send_sessions_refresh(ws))
        elif mtype == "notify_ack":
            nid = str(msg.get("notify_id", "")).strip()
            delivered_raw = msg.get("delivered", True)
            delivered = bool(delivered_raw) if isinstance(delivered_raw, bool) else True
            entry = self._pending_notify_acks.get(nid)
            if entry is not None and ws in entry[0]:
                self._pending_notify_acks.pop(nid, None)
                if not entry[1].done():
                    entry[1].set_result(delivered)
                self.last_watch_activity = time.monotonic()
        elif mtype == "tts_cancel":
            tid = sanitize_display_text(str(msg.get("turn_id", "")), max_len=64).strip()
            if tid:
                self._cancelled_turns.append(tid)
                self.audit.log("tts_cancelled_by_watch", {"turn_id": tid})
        elif mtype == "tts_diag":
            self.audit.log(
                "watch_tts_diag",
                {
                    "source": sanitize_display_text(str(msg.get("source", "")), max_len=32),
                    "engine": sanitize_display_text(str(msg.get("engine", "")), max_len=64),
                    "init_status": msg.get("init_status"),
                    "error_code": msg.get("error_code"),
                    "speak_result": msg.get("speak_result"),
                    "media_vol": msg.get("media_vol"),
                    "max_vol": msg.get("max_vol"),
                    "ringer_mode": msg.get("ringer_mode"),
                    "dnd": msg.get("dnd"),
                    "outputs": sanitize_display_text(str(msg.get("outputs", "")), max_len=160),
                    "note": sanitize_display_text(str(msg.get("note", "")), max_len=160),
                },
            )
        elif mtype == "ping":
            await self._send_signed(
                ws,
                "pong",
                {
                    "sessions": list(self.mode_to_session.keys()),
                    "active_session_id": self._resolve_active_session_id(),
                    "lan_url": self._advertised_lan_url,
                    "tts_mode": self.config.tts_mode,
                },
            )
        else:
            await self._send_signed(ws, "error", {"code": "unknown_type"})

    async def _evict_managed_pty_cap(self) -> None:
        """Remove dead entries and evict oldest idle managed PTY without blocking the event loop."""
        for sid, m in list(self._managed_ptys.items()):
            if not m.is_alive():
                self._managed_ptys.pop(sid, None)
                self._expected_bg_sessions.pop(sid, None)
                self._expected_bg_last_exchange.pop(sid, None)
                await asyncio.to_thread(m.stop)
        while len(self._managed_ptys) >= MAX_BG_WATCH_SESSIONS:
            now_mono = time.monotonic()
            busy_sids = set(self.pending_slots.keys())
            if self.active_turn is not None:
                busy_sids.add(self.active_turn[0])
            for k in self._managed_ptys.keys():
                if self._is_session_busy(self.sessions.get(k), now_mono):
                    busy_sids.add(k)
            candidates = [k for k in self._managed_ptys.keys() if k not in busy_sids]
            if not candidates:
                candidates = [k for k in self._managed_ptys.keys() if k not in self.pending_slots]
            if not candidates:
                break
            oldest_sid = min(
                candidates,
                key=lambda k: self.sessions[k].last_activity if k in self.sessions else self._managed_ptys[k].started_at,
            )
            old_m = self._managed_ptys.pop(oldest_sid, None)
            self._expected_bg_sessions.pop(oldest_sid, None)
            self._expected_bg_last_exchange.pop(oldest_sid, None)
            if old_m is not None:
                await asyncio.to_thread(old_m.stop)
                self.audit.log("managed_pty_evicted", {"session_id": oldest_sid})

    async def _watch_spawned_pty_startup(self, ws: Any, pre_sid: str, managed: ManagedPtySession, action_name: str) -> None:
        """Ensure a spawned PTY either registers within 25s or is cleanly reaped with an error to Watch."""
        deadline = time.monotonic() + 25.0
        while time.monotonic() < deadline:
            if pre_sid in self.sessions:
                return
            if pre_sid in self._deleting_ids or self._managed_ptys.get(pre_sid) is not managed:
                return
            if not managed.is_alive():
                break
            await asyncio.sleep(0.25)
        if pre_sid in self.sessions:
            return
        if pre_sid in self._deleting_ids or self._managed_ptys.get(pre_sid) is not managed:
            return
        self._expected_bg_sessions.pop(pre_sid, None)
        self._expected_bg_last_exchange.pop(pre_sid, None)
        if self._managed_ptys.get(pre_sid) is managed:
            self._managed_ptys.pop(pre_sid, None)
        tail = sanitize_display_text(managed.last_output[-160:], max_len=160)
        await asyncio.to_thread(managed.stop)
        self.audit.log("bg_session_start_failed", {"action": action_name, "watch_sid": pre_sid, "tail": tail})
        if ws in self.ws_clients:
            await self._send_signed(ws, "error", {"code": "session_start_timeout"})
        await self._broadcast_sessions_update(include_history=False)

    async def _run_session_spawn_action(self, ws: Any, action: str, target_id: str) -> None:
        if action == "new_chat":
            pre_sid = f"cw-{uuid.uuid4().hex[:8]}"
            pre_cfg = self.config.runtime_dir / "bg_cfg" / pre_sid
            async with self._auto_spawn_lock:
                self._expected_bg_sessions[pre_sid] = (pre_sid, pre_cfg, "New Chat", "")
                self._expected_bg_last_exchange[pre_sid] = ("", "")
                self.store.clear_stale_in_flight()
                self.active_turn = None
                try:
                    await self._send_signed(ws, "session_starting", {"watch_session_id": pre_sid, "title": "New Chat", "mode": "chat"})
                    await self._evict_managed_pty_cap()
                    managed = await asyncio.to_thread(
                        spawn_managed_watch_session,
                        mode="chat",
                        target_cwd="",
                        cw_home=self.config.home_dir,
                        cw_run=self.config.runtime_dir,
                        display_title="New Chat",
                        watch_session_id=pre_sid,
                    )
                    self._managed_ptys[pre_sid] = managed
                    self.audit.log("bg_session_spawned", {"action": "new_chat", "pid": managed.proc.pid, "watch_sid": pre_sid})
                    self._spawn(self._watch_spawned_pty_startup(ws, pre_sid, managed, "new_chat"))
                except Exception as exc:
                    self._expected_bg_sessions.pop(pre_sid, None)
                    self._expected_bg_last_exchange.pop(pre_sid, None)
                    self.audit.log("bg_session_spawn_failed", {"action": "new_chat", "error": str(exc)})
                    await self._send_signed(ws, "error", {"code": f"spawn_failed:{str(exc)[:60]}"})
            return

        if action == "resume":
            pre_sid = f"cw-{uuid.uuid4().hex[:8]}"
            pre_cfg = self.config.runtime_dir / "bg_cfg" / pre_sid
            async with self._auto_spawn_lock:
                if target_id in self._deleting_ids:
                    if ws in self.ws_clients:
                        await self._send_signed(ws, "error", {"code": "session_protected"})
                    return
                for sid, live_s in self.sessions.items():
                    if live_s.claude_session_id == target_id:
                        self.active_session_id = sid
                        self.mode_to_session[live_s.mode] = sid
                        live_s.last_activity = time.monotonic()
                        if self.active_turn and self.active_turn[0] != sid:
                            self.store.finish_session_turns(self.active_turn[0])
                            self.active_turn = None
                        await self._broadcast_sessions_update(include_history=False)
                        return
                for b_sid, b_pty in list(self._managed_ptys.items()):
                    exp = self._expected_bg_sessions.get(b_sid)
                    if b_pty.is_alive() and (b_pty.claude_session_id == target_id or (exp is not None and exp[3] == target_id)):
                        if ws in self.ws_clients:
                            await self._send_signed(
                                ws,
                                "session_starting",
                                {"watch_session_id": b_sid, "title": b_pty.title, "mode": b_pty.mode},
                            )
                        return
                entries = await asyncio.to_thread(list_recent_conversations, limit=40, dedupe=False)
                match = next((e for e in entries if e.claude_session_id == target_id), None)
                if match is None:
                    if ws in self.ws_clients:
                        await self._send_signed(ws, "error", {"code": "history_not_found"})
                    return
                self._expected_bg_sessions[pre_sid] = (
                    pre_sid,
                    pre_cfg,
                    match.title,
                    "" if match.is_open_elsewhere else match.claude_session_id,
                )
                resumed_exchange = await asyncio.to_thread(extract_last_exchange, match.claude_session_id)
                self._expected_bg_last_exchange[pre_sid] = resumed_exchange
                self.store.clear_stale_in_flight()
                self.active_turn = None
                try:
                    if ws in self.ws_clients:
                        await self._send_signed(
                            ws,
                            "session_starting",
                            {"watch_session_id": pre_sid, "title": match.title, "mode": match.mode},
                        )
                    await self._evict_managed_pty_cap()
                    managed = await asyncio.to_thread(
                        spawn_managed_watch_session,
                        mode=match.mode,
                        target_cwd=match.cwd,
                        cw_home=self.config.home_dir,
                        cw_run=self.config.runtime_dir,
                        resume_claude_sid=match.claude_session_id,
                        fork_session=match.is_open_elsewhere,
                        display_title=match.title,
                        watch_session_id=pre_sid,
                    )
                    self._managed_ptys[pre_sid] = managed
                    self.audit.log(
                        "bg_session_spawned",
                        {
                            "action": "resume",
                            "mode": match.mode,
                            "pid": managed.proc.pid,
                            "watch_sid": pre_sid,
                            "claude_sid": match.claude_session_id,
                            "forked": match.is_open_elsewhere,
                        },
                    )
                    self._spawn(self._watch_spawned_pty_startup(ws, pre_sid, managed, "resume"))
                except Exception as exc:
                    self._expected_bg_sessions.pop(pre_sid, None)
                    self._expected_bg_last_exchange.pop(pre_sid, None)
                    self.audit.log("bg_session_spawn_failed", {"action": "resume", "error": str(exc)})
                    if ws in self.ws_clients:
                        await self._send_signed(ws, "error", {"code": f"resume_failed:{str(exc)[:60]}"})
            return

    async def _send_delete_error(self, ws: Any, code: str) -> None:
        if ws in self.ws_clients:
            await self._send_signed(ws, "error", {"code": code})

    async def _run_session_delete_action(self, ws: Any, target_id: str, watch_id: str) -> None:
        """Fail-closed Watch-initiated soft-delete (move to ~/.claude-watch/trash/) with PC-session protection."""
        async with self._auto_spawn_lock:
            if not target_id:
                await self._send_delete_error(ws, "session_not_found")
                return
            if target_id in self._deleting_ids:
                await self._send_delete_error(ws, "session_protected")
                return

            sess = self.sessions.get(target_id)
            managed = self._managed_ptys.get(target_id)
            exp = self._expected_bg_sessions.get(target_id)

            # Also check if target_id is a Claude UUID matching a live session or fork parent
            if sess is None and managed is None and exp is None:
                for m in self._managed_ptys.values():
                    if m.forked_from and m.forked_from == target_id:
                        self.audit.log("session_delete_refused", {"target_id": target_id, "reason": "fork_parent"})
                        await self._send_delete_error(ws, "session_protected")
                        return
                live_by_uuid = next((s for s in self.sessions.values() if s.claude_session_id == target_id), None)
                if live_by_uuid is not None:
                    if not live_by_uuid.bg_agent_id and live_by_uuid.session_id not in self._managed_ptys:
                        self.audit.log("session_delete_refused", {"target_id": target_id, "reason": "non_bg_live_uuid"})
                        await self._send_delete_error(ws, "session_protected")
                        return
                    sess = live_by_uuid
                    managed = self._managed_ptys.get(live_by_uuid.session_id)
                    exp = self._expected_bg_sessions.get(live_by_uuid.session_id)
                else:
                    pty_by_uuid = next((m for m in self._managed_ptys.values() if m.claude_session_id == target_id), None)
                    if pty_by_uuid is not None:
                        managed = pty_by_uuid
                        sess = self.sessions.get(pty_by_uuid.watch_session_id)
                        exp = self._expected_bg_sessions.get(pty_by_uuid.watch_session_id)

            # Path A: Live session (Watch-spawned bg PTY vs protected PC `cw` terminal)
            if sess is not None or managed is not None or exp is not None:
                live_sid = (
                    sess.session_id
                    if sess is not None
                    else (managed.watch_session_id if managed is not None else target_id)
                )
                is_watch_bg = bool(
                    (sess is not None and sess.bg_agent_id)
                    or managed is not None
                    or exp is not None
                )
                if not is_watch_bg:
                    self.audit.log("session_delete_refused", {"target_id": target_id, "session_id": live_sid, "reason": "non_bg_live_session"})
                    await self._send_delete_error(ws, "session_protected")
                    return

                claude_sid = (
                    (managed.claude_session_id if managed is not None else "")
                    or (sess.claude_session_id if sess is not None else "")
                    or (exp[3] if exp is not None else "")
                ).strip()
                forked_from = (managed.forked_from if managed is not None else "").strip()
                title = (
                    (sess.title if sess is not None else "")
                    or (managed.title if managed is not None else "")
                    or (exp[2] if exp is not None else "")
                )
                cwd = (
                    (str(sess.worktree_root) if sess is not None else "")
                    or (managed.cwd if managed is not None else "")
                )
                own_pids: set[int] = set()
                if managed is not None and getattr(managed.proc, "pid", None):
                    own_pids.add(int(managed.proc.pid))
                if sess is not None and sess.claude_pid:
                    own_pids.add(int(sess.claude_pid))

                if forked_from and claude_sid == forked_from:
                    self.audit.log("session_delete_refused", {"target_id": target_id, "session_id": live_sid, "reason": "fork_parent_mismatch"})
                    await self._send_delete_error(ws, "session_protected")
                    return

                # Fail closed BEFORE terminating a healthy live session if claude_sid is invalid or agents check fails!
                if claude_sid:
                    if not is_canonical_uuid(claude_sid):
                        self.audit.log("session_delete_refused", {"target_id": target_id, "claude_session_id": claude_sid, "reason": "non_canonical_uuid"})
                        await self._send_delete_error(ws, "session_protected")
                        return
                    if any(s.claude_session_id == claude_sid and s.session_id != live_sid for s in self.sessions.values()):
                        self.audit.log("session_delete_refused", {"target_id": target_id, "claude_session_id": claude_sid, "reason": "open_in_other_live_session"})
                        await self._send_delete_error(ws, "session_open_elsewhere")
                        return
                    pre_agents, pre_agents_ok = await asyncio.to_thread(query_claude_agents_checked, 0.0)
                    if not pre_agents_ok:
                        self.audit.log("session_delete_refused", {"target_id": target_id, "claude_session_id": claude_sid, "reason": "agents_check_failed"})
                        await self._send_delete_error(ws, "session_open_elsewhere")
                        return
                    pre_other_open = any(
                        str(a.get("sessionId", "")) == claude_sid
                        and a.get("status") != "stopped"
                        and not (isinstance(a.get("pid"), int) and a["pid"] in own_pids)
                        for a in pre_agents
                    )
                    if pre_other_open or await asyncio.to_thread(
                        is_uuid_in_other_proc_cmdline, claude_sid, exclude_pids=own_pids
                    ):
                        self.audit.log("session_delete_refused", {"target_id": target_id, "claude_session_id": claude_sid, "reason": "open_elsewhere"})
                        await self._send_delete_error(ws, "session_open_elsewhere")
                        return

                deleting_tokens = {tok for tok in (target_id, live_sid, claude_sid) if tok}
                async with self._get_session_lock(live_sid):
                    self._deleting_ids.update(deleting_tokens)
                    try:
                        managed_popped = self._managed_ptys.pop(live_sid, None)
                        managed_to_stop = managed_popped or managed
                        self._expected_bg_sessions.pop(live_sid, None)
                        self._expected_bg_last_exchange.pop(live_sid, None)

                        dropped = self._drop_session_state(live_sid, reason="session_deleted", broadcast_update=False)
                        if dropped is not None:
                            try:
                                dropped.writer.close()
                            except Exception:
                                pass

                        # Stop the managed process and verify it has ACTUALLY exited BEFORE touching disk!
                        if managed_to_stop is not None:
                            await asyncio.to_thread(managed_to_stop.stop)
                            if managed_to_stop.proc.poll() is None:
                                self.audit.log(
                                    "session_delete_failed",
                                    {
                                        "target_id": target_id,
                                        "session_id": live_sid,
                                        "reason": "session_stop_failed",
                                        "pid": getattr(managed_to_stop.proc, "pid", None),
                                    },
                                )
                                await self._send_delete_error(ws, "session_stop_failed")
                                await self._broadcast_sessions_update(include_history=True)
                                return
                        elif dropped is not None and dropped.claude_pid is not None:
                            exited = await asyncio.to_thread(_wait_for_pid_gone, dropped.claude_pid, 3.0)
                            if not exited:
                                self.audit.log(
                                    "session_delete_failed",
                                    {
                                        "target_id": target_id,
                                        "session_id": live_sid,
                                        "reason": "session_stop_failed",
                                        "pid": dropped.claude_pid,
                                    },
                                )
                                await self._send_delete_error(ws, "session_stop_failed")
                                await self._broadcast_sessions_update(include_history=True)
                                return

                        trashed = False
                        if claude_sid:
                            if not is_canonical_uuid(claude_sid):
                                self.audit.log("session_delete_refused", {"target_id": target_id, "claude_session_id": claude_sid, "reason": "non_canonical_uuid"})
                                await self._send_delete_error(ws, "session_protected")
                                await self._broadcast_sessions_update(include_history=True)
                                return
                            if any(s.claude_session_id == claude_sid for s in self.sessions.values()):
                                self.audit.log("session_delete_refused", {"target_id": target_id, "claude_session_id": claude_sid, "reason": "open_in_other_live_session"})
                                await self._send_delete_error(ws, "session_open_elsewhere")
                                await self._broadcast_sessions_update(include_history=True)
                                return
                            agents, agents_ok = await asyncio.to_thread(query_claude_agents_checked, 0.0)
                            if not agents_ok:
                                self.audit.log("session_delete_refused", {"target_id": target_id, "claude_session_id": claude_sid, "reason": "agents_check_failed"})
                                await self._send_delete_error(ws, "session_open_elsewhere")
                                await self._broadcast_sessions_update(include_history=True)
                                return
                            other_open = any(
                                str(a.get("sessionId", "")) == claude_sid
                                and a.get("status") != "stopped"
                                and not (isinstance(a.get("pid"), int) and a["pid"] in own_pids)
                                for a in agents
                            )
                            if other_open or await asyncio.to_thread(
                                is_uuid_in_other_proc_cmdline, claude_sid, exclude_pids=own_pids
                            ):
                                self.audit.log("session_delete_refused", {"target_id": target_id, "claude_session_id": claude_sid, "reason": "open_elsewhere"})
                                await self._send_delete_error(ws, "session_open_elsewhere")
                                await self._broadcast_sessions_update(include_history=True)
                                return

                            ok, status, slot_dir = await asyncio.to_thread(
                                trash_claude_session,
                                claude_session_id=claude_sid,
                                trash_root=self.config.trash_dir,
                                cwd=cwd,
                                title=title,
                                forked_from=forked_from,
                                watch_id=watch_id,
                                allow_missing=True,
                                max_age_days=self.config.trash_retention_days,
                                max_bytes=self.config.trash_max_bytes,
                            )
                            if not ok:
                                self.audit.log(
                                    "session_delete_failed",
                                    {"target_id": target_id, "session_id": live_sid, "claude_session_id": claude_sid, "reason": status},
                                )
                                await self._send_delete_error(ws, status)
                                await self._broadcast_sessions_update(include_history=True)
                                return
                            trashed = status in ("trashed", "trashed_recreated")
                            if status == "trashed_recreated":
                                self.audit.log(
                                    "session_recreated",
                                    {"target_id": target_id, "claude_session_id": claude_sid, "slot": str(slot_dir or "")},
                                )

                        invalidate_agents_cache()
                        self.audit.log(
                            "session_deleted",
                            {
                                "target_id": target_id,
                                "session_id": live_sid,
                                "claude_session_id": claude_sid,
                                "trashed": trashed,
                                "was_live": True,
                            },
                        )
                        if ws in self.ws_clients:
                            await self._send_signed(ws, "session_deleted", {"target_id": target_id, "trashed": trashed})
                        await self._broadcast_sessions_update(include_history=True)
                    finally:
                        self._deleting_ids.difference_update(deleting_tokens)
                return

            # Path B: History conversation UUID
            if is_canonical_uuid(target_id):
                self._deleting_ids.add(target_id)
                try:
                    if any(s.claude_session_id == target_id for s in self.sessions.values()):
                        self.audit.log("session_delete_refused", {"target_id": target_id, "reason": "live_session"})
                        await self._send_delete_error(ws, "session_protected")
                        return
                    if any(m.forked_from == target_id for m in self._managed_ptys.values()):
                        self.audit.log("session_delete_refused", {"target_id": target_id, "reason": "fork_parent"})
                        await self._send_delete_error(ws, "session_protected")
                        return

                    agents, agents_ok = await asyncio.to_thread(query_claude_agents_checked, 0.0)
                    if not agents_ok:
                        self.audit.log("session_delete_refused", {"target_id": target_id, "reason": "agents_check_failed"})
                        await self._send_delete_error(ws, "session_open_elsewhere")
                        return
                    open_sids = {
                        str(a.get("sessionId", ""))
                        for a in agents
                        if a.get("sessionId") and a.get("status") != "stopped"
                    }
                    if target_id in open_sids or await asyncio.to_thread(is_uuid_in_other_proc_cmdline, target_id):
                        self.audit.log("session_delete_refused", {"target_id": target_id, "reason": "open_elsewhere"})
                        await self._send_delete_error(ws, "session_open_elsewhere")
                        return

                    entries = await asyncio.to_thread(
                        list_recent_conversations,
                        limit=60,
                        dedupe=False,
                        agents=agents,
                    )
                    match = next((e for e in entries if e.claude_session_id == target_id), None)
                    if match is None:
                        self.audit.log("session_delete_refused", {"target_id": target_id, "reason": "history_not_found"})
                        await self._send_delete_error(ws, "session_not_found")
                        return
                    if match.is_open_elsewhere:
                        self.audit.log("session_delete_refused", {"target_id": target_id, "reason": "entry_open_elsewhere"})
                        await self._send_delete_error(ws, "session_open_elsewhere")
                        return

                    ok, status, slot_dir = await asyncio.to_thread(
                        trash_claude_session,
                        claude_session_id=target_id,
                        trash_root=self.config.trash_dir,
                        entry_path=match.path,
                        cwd=match.cwd,
                        title=match.title,
                        watch_id=watch_id,
                        allow_missing=False,
                        max_age_days=self.config.trash_retention_days,
                        max_bytes=self.config.trash_max_bytes,
                    )
                    if not ok:
                        self.audit.log("session_delete_failed", {"target_id": target_id, "reason": status})
                        await self._send_delete_error(ws, status)
                        return
                    if status == "trashed_recreated":
                        self.audit.log("session_recreated", {"target_id": target_id, "slot": str(slot_dir or "")})

                    invalidate_agents_cache()
                    self.audit.log(
                        "session_deleted",
                        {
                            "target_id": target_id,
                            "claude_session_id": target_id,
                            "trashed": True,
                            "was_live": False,
                            "title": match.title,
                        },
                    )
                    if ws in self.ws_clients:
                        await self._send_signed(ws, "session_deleted", {"target_id": target_id, "trashed": True})
                    await self._broadcast_sessions_update(include_history=True)
                finally:
                    self._deleting_ids.discard(target_id)
                return

            # Path C: Non-canonical UUID / traversal attempt vs unknown target
            if "/" in target_id or "\\" in target_id or ".." in target_id or UUID_RE.match(target_id):
                self.audit.log("session_delete_refused", {"target_id": target_id, "reason": "non_canonical_target"})
                await self._send_delete_error(ws, "session_protected")
                return
            await self._send_delete_error(ws, "session_not_found")

    async def _handle_session_action(self, ws: Any, msg: dict[str, Any]) -> None:
        """Hardware-signed Watch session select / resume / new_chat command (sig & seq validated inline)."""
        paired = self.store.get_paired_watch()
        if paired is None:
            await self._send_signed(ws, "error", {"code": "watch_not_paired"})
            return
        action = str(msg.get("action", "")).strip()
        target_id = sanitize_display_text(str(msg.get("target_id", "")), max_len=64).strip()
        mode = str(msg.get("mode", "")).strip()
        seq_raw = msg.get("monotonic_seq")
        ts_raw = msg.get("ts")
        sig_b64 = str(msg.get("watch_sig", ""))
        if not isinstance(seq_raw, int) or isinstance(seq_raw, bool) or not isinstance(ts_raw, int) or isinstance(ts_raw, bool):
            await self._send_signed(ws, "error", {"code": "invalid_integers"})
            return
        if abs(int(time.time()) - ts_raw) > 60:
            await self._send_signed(ws, "error", {"code": "stale_timestamp"})
            return
        try:
            signing_bytes = build_session_action_signing_bytes(
                action=action,
                target_id=target_id,
                mode=mode,
                monotonic_seq=seq_raw,
                timestamp=ts_raw,
            )
        except ValueError:
            await self._send_signed(ws, "error", {"code": "invalid_session_action"})
            return
        if not verify_ecdsa_p256_b64(paired.watch_pub_spki_b64, signing_bytes, sig_b64):
            self.audit.log("session_action_rejected", {"reason": "bad_signature", "action": action})
            await self._send_signed(ws, "error", {"code": "bad_signature"})
            return
        if not self.store.advance_monotonic_seq(seq_raw):
            self.audit.log("session_action_rejected", {"reason": "replay_seq", "seq": seq_raw})
            await self._send_signed(ws, "error", {"code": "replay_seq"})
            return

        self.last_watch_activity = time.monotonic()

        if action == "select":
            sess = self.sessions.get(target_id)
            if sess is None:
                await self._send_signed(ws, "error", {"code": "session_offline"})
                return
            self.active_session_id = target_id
            self.mode_to_session[sess.mode] = target_id
            sess.last_activity = time.monotonic()
            # Clear any stuck in-flight turn from a different session so switching never stays wedged
            if self.active_turn and self.active_turn[0] != target_id:
                self.store.finish_session_turns(self.active_turn[0])
                self.active_turn = None
            self.audit.log("session_selected", {"session_id": target_id, "mode": sess.mode, "title": sess.title})
            await self._broadcast_sessions_update(include_history=False)
            return

        if action in ("new_chat", "resume"):
            self._spawn(self._run_session_spawn_action(ws, action, target_id))
            return

        if action == "delete":
            self._spawn(self._run_session_delete_action(ws, target_id, paired.watch_id))
            return

        await self._send_signed(ws, "error", {"code": "invalid_session_action"})

    async def _decode_peer_frame(self, peer: WatchPeer, raw: Any) -> dict[str, Any] | None:
        """Decrypt binary E2EE frame (mandatory once peer.e2ee is active) or parse pre-auth JSON."""
        if peer.e2ee is not None:
            if not isinstance(raw, (bytes, bytearray)):
                raise E2eeError("Unencrypted text frame rejected on E2EE channel")
            text = peer.e2ee.decrypt_text(bytes(raw))
            msg = json.loads(text)
            return msg if isinstance(msg, dict) else None
        if not isinstance(raw, str):
            return None
        msg = json.loads(raw)
        return msg if isinstance(msg, dict) else None

    async def _handle_ws_client(self, ws: ServerConnection) -> None:
        peer = WatchPeer(ws=ws, path_id="lan", room_id="direct")
        self.ws_peers[ws] = peer
        counted_unauth = False
        auth_nonce = generate_nonce_b64(24)
        try:
            # 1. Pre-auth handshake phase (bounded concurrent pre-auth sockets, 5s timeout, 16 KiB frame cap)
            if self.config.require_ws_auth:
                if self._unauth_ws_count >= 8:
                    await ws.close(code=4008, reason="too_many_pre_auth")
                    return
                self._unauth_ws_count += 1
                counted_unauth = True

                # Do NOT leak pairing_open to unauthenticated clients!
                if not await self._send_auth_challenge(peer, auth_nonce):
                    return
                deadline = time.monotonic() + self.config.ws_auth_timeout_seconds
                while not peer.authenticated:
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        await ws.close(code=4001, reason="auth_timeout")
                        return
                    try:
                        raw = await asyncio.wait_for(ws.recv(), timeout=rem)
                    except (asyncio.TimeoutError, websockets.ConnectionClosed):
                        return
                    if not isinstance(raw, str) or len(raw.encode("utf-8")) > self.config.ws_pre_auth_max_bytes:
                        await ws.close(code=4002, reason="pre_auth_frame_invalid")
                        return
                    try:
                        msg = json.loads(raw)
                    except Exception:
                        await ws.close(code=4002, reason="invalid_json")
                        return
                    if not isinstance(msg, dict):
                        await ws.close(code=4002, reason="invalid_msg")
                        return

                    mtype = msg.get("type")
                    if mtype == "ws_auth":
                        if await self._verify_ws_auth(peer, msg, auth_nonce):
                            peer.authenticated = True
                            break
                        await ws.close(code=4003, reason="auth_failed")
                        return
                    elif mtype == "pair_init":
                        # Only extend deadline when pair_code is VALID; close socket immediately on failure!
                        if await self._handle_pair_init(peer, msg):
                            deadline = time.monotonic() + 60.0
                        else:
                            await ws.close(code=4003, reason="pair_invalid")
                            return
                    elif mtype == "pair_complete":
                        if await self._handle_pair_complete(peer, msg):
                            peer.authenticated = True
                            break
                        await ws.close(code=4003, reason="pair_failed")
                        return
                    else:
                        await ws.close(code=4003, reason="unauthenticated")
                        return
            else:
                peer.authenticated = True

            if counted_unauth:
                self._unauth_ws_count = max(0, self._unauth_ws_count - 1)
                counted_unauth = False

            # 2. Promoted to authenticated client! Evict any stale LAN Watch socket cleanly.
            for old_ws in list(self.ws_clients):
                if old_ws is ws:
                    continue
                old_peer = self.ws_peers.get(old_ws)
                if old_peer is not None and old_peer.path_id == "lan":
                    self.ws_clients.discard(old_ws)
                    try:
                        await old_ws.close(code=4004, reason="watch_replaced")
                    except Exception:
                        pass
            self.ws_clients.add(ws)
            self.last_watch_activity = time.monotonic()
            self._spawn(self._replay_pending_slots_to_ws(ws))

            async for raw in ws:
                try:
                    msg = await self._decode_peer_frame(peer, raw)
                except E2eeError as exc:
                    self.audit.log("e2ee_frame_rejected", {"path": peer.path_id, "error": str(exc)})
                    await ws.close(code=4005, reason="e2ee_error")
                    return
                except Exception:
                    await self._send_signed(ws, "error", {"code": "invalid_json"})
                    continue
                if msg is None:
                    await self._send_signed(ws, "error", {"code": "invalid_msg"})
                    continue

                try:
                    await self._dispatch_authenticated_msg(ws, msg)
                except Exception as exc:
                    self.audit.log("ws_dispatch_error", {"error": str(exc)})
                    await self._send_signed(ws, "error", {"code": "internal_error"})
        finally:
            if counted_unauth:
                self._unauth_ws_count = max(0, self._unauth_ws_count - 1)
            self.ws_clients.discard(ws)
            self._wake_notify_acks_for_ws(ws)
            self.ws_peers.pop(ws, None)

    async def _relay_client_loop(self) -> None:
        """Outbound-only persistent WSS client to the user's self-hosted Cloudflare DO Relay (Zero Tailscale!)."""
        relay_url = self.config.relay_url.strip().rstrip("/")
        gate_secret = self.config.relay_gate_secret.strip()
        if not relay_url or not gate_secret:
            return
        room_id = self.config.relay_room_id.strip()
        if not room_id:
            parsed_path = urlparse(relay_url).path.rstrip("/")
            if "/r/" in parsed_path:
                room_id = parsed_path.split("/r/", 1)[1]
        if not room_id:
            self.audit.log("relay_config_invalid", {"reason": "missing_room_id"})
            return

        backoff_s = 2.0
        while True:
            ws = None
            peer: WatchPeer | None = None
            connected_at = 0.0
            pair_task: asyncio.Task[None] | None = None
            try:
                subproto = build_relay_subprotocol(gate_secret, room_id, "host")
                async with ws_connect(
                    relay_url,
                    subprotocols=[subproto],  # type: ignore[list-item]
                    ping_interval=25.0,
                    ping_timeout=20.0,
                    max_size=4 * 1024 * 1024,
                ) as ws:
                    connected_at = time.monotonic()
                    peer = WatchPeer(ws=ws, path_id="relay", room_id=room_id)
                    self.ws_peers[ws] = peer
                    self.audit.log("relay_connected", {"room_id": room_id})
                    auth_nonce = generate_nonce_b64(24)

                    async def _run_relay_pair_complete(p: WatchPeer, m: dict[str, Any]) -> None:
                        nonlocal auth_nonce
                        if await self._handle_pair_complete(p, m):
                            # Require a fresh E2EE handshake immediately after pairing over Relay!
                            p.authenticated = False
                            p.e2ee = None
                            p.pending_eph = None
                            auth_nonce = generate_nonce_b64(24)
                            await self._send_auth_challenge(p, auth_nonce)

                    async for raw in ws:
                        # Handle relay lifecycle hints (never treated as Watch application traffic)
                        if isinstance(raw, str) and '"relay_event"' in raw:
                            try:
                                ev = json.loads(raw)
                                if isinstance(ev, dict) and "relay_event" in ev:
                                    rev = ev.get("relay_event")
                                    if rev == "peer_ready":
                                        # Reset per-connection E2EE state and issue fresh signed X25519 challenge!
                                        if pair_task is not None and not pair_task.done():
                                            pair_task.cancel()
                                        self.ws_clients.discard(ws)
                                        self._wake_notify_acks_for_ws(ws)
                                        peer.authenticated = False
                                        peer.e2ee = None
                                        peer.pending_eph = None
                                        peer.caps.clear()
                                        auth_nonce = generate_nonce_b64(24)
                                        await self._send_auth_challenge(peer, auth_nonce)
                                    elif rev == "peer_offline":
                                        if pair_task is not None and not pair_task.done():
                                            pair_task.cancel()
                                        self.ws_clients.discard(ws)
                                        self._wake_notify_acks_for_ws(ws)
                                        peer.authenticated = False
                                        peer.e2ee = None
                                        peer.pending_eph = None
                                        peer.caps.clear()
                                        auth_nonce = generate_nonce_b64(24)
                                    continue
                            except Exception:
                                pass

                        if not peer.authenticated:
                            if not isinstance(raw, str) or len(raw.encode("utf-8")) > self.config.ws_pre_auth_max_bytes:
                                continue
                            try:
                                msg = json.loads(raw)
                            except Exception:
                                continue
                            if not isinstance(msg, dict):
                                continue
                            mtype = msg.get("type")
                            if mtype == "ws_auth":
                                if await self._verify_ws_auth(peer, msg, auth_nonce):
                                    peer.authenticated = True
                                    self.ws_clients.add(ws)
                                    self.last_watch_activity = time.monotonic()
                                    self._spawn(self._replay_pending_slots_to_ws(ws))
                                else:
                                    # Reset challenge on failed auth
                                    peer.e2ee = None
                                    peer.pending_eph = None
                                    auth_nonce = generate_nonce_b64(24)
                                    await self._send_auth_challenge(peer, auth_nonce)
                            elif mtype == "pair_init":
                                await self._handle_pair_init(peer, msg)
                            elif mtype == "pair_complete":
                                if pair_task is not None and not pair_task.done():
                                    pair_task.cancel()
                                pair_task = self._spawn(_run_relay_pair_complete(peer, msg))
                            continue

                        # Authenticated E2EE Relay traffic (MANDATORY binary AES-256-GCM frames!)
                        try:
                            msg = await self._decode_peer_frame(peer, raw)
                        except E2eeError as exc:
                            self.audit.log("relay_e2ee_rejected", {"error": str(exc)})
                            self.ws_clients.discard(ws)
                            self._wake_notify_acks_for_ws(ws)
                            peer.authenticated = False
                            peer.e2ee = None
                            peer.pending_eph = None
                            peer.caps.clear()
                            auth_nonce = generate_nonce_b64(24)
                            await self._send_auth_challenge(peer, auth_nonce)
                            continue
                        except Exception:
                            continue
                        if msg is None:
                            continue
                        try:
                            await self._dispatch_authenticated_msg(ws, msg)
                        except Exception as exc:
                            self.audit.log("relay_dispatch_error", {"error": str(exc)})
                            await self._send_signed(ws, "error", {"code": "internal_error"})
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self.audit.log("relay_disconnected", {"error": str(exc), "retry_s": backoff_s})
            finally:
                if pair_task is not None and not pair_task.done():
                    pair_task.cancel()
                if ws is not None:
                    self.ws_clients.discard(ws)
                    self._wake_notify_acks_for_ws(ws)
                    self.ws_peers.pop(ws, None)
            # Only reset backoff after a healthy 30s connection (prevents tight reconnect spin loops!)
            if connected_at > 0.0 and (time.monotonic() - connected_at) >= 30.0:
                backoff_s = 2.0
            await asyncio.sleep(backoff_s)
            backoff_s = min(backoff_s * 2.0, 30.0)

    async def _verify_ws_auth(self, peer: WatchPeer, msg: dict[str, Any], expected_nonce: str) -> bool:
        ws = peer.ws
        paired = self.store.get_paired_watch()
        if paired is None:
            await self._send_signed(ws, "error", {"code": "watch_not_paired"}, allow_plaintext_relay=True)
            return False
        watch_id = str(msg.get("watch_id", ""))
        ts = msg.get("ts")
        sig_b64 = str(msg.get("watch_sig", ""))
        watch_eph_b64 = str(msg.get("watch_eph_pub_b64", "")).strip()
        if watch_id != paired.watch_id or not isinstance(ts, int) or isinstance(ts, bool):
            return False
        if abs(int(time.time()) - ts) > 60:
            return False

        # On Relay, per-connection X25519 E2EE is STRICTLY MANDATORY!
        if peer.path_id == "relay" and not watch_eph_b64:
            self.audit.log("ws_auth_rejected", {"reason": "relay_requires_e2ee", "watch_id": watch_id})
            return False

        if watch_eph_b64:
            if peer.pending_eph is None:
                return False
            try:
                payload = build_e2ee_ws_auth_signing_bytes(
                    auth_nonce_b64=expected_nonce,
                    watch_id=watch_id,
                    timestamp=ts,
                    path_id=peer.path_id,
                    room_id=peer.room_id,
                    host_eph_pub_b64=peer.pending_eph.public_b64(),
                    watch_eph_pub_b64=watch_eph_b64,
                )
            except ValueError:
                return False
            if not verify_ecdsa_p256_b64(paired.watch_pub_spki_b64, payload, sig_b64):
                self.audit.log("ws_auth_rejected", {"reason": "bad_e2ee_sig", "watch_id": sanitize_display_text(watch_id, 64)})
                return False
            try:
                peer.e2ee = E2eeSession.establish(
                    role="host",
                    my_eph=peer.pending_eph,
                    peer_eph_pub_b64=watch_eph_b64,
                    path_id=peer.path_id,
                    room_id=peer.room_id,
                    host_pub_spki_b64=self.host_keys.public_spki_b64(),
                    watch_pub_spki_b64=paired.watch_pub_spki_b64,
                )
            except E2eeError as exc:
                self.audit.log("ws_auth_rejected", {"reason": f"e2ee_establish:{exc}"})
                return False
            peer.pending_eph = None
        else:
            # Legacy v1 Direct LAN TLS auth (preserved for backwards-compatibility with v1 unit tests)
            try:
                payload = build_ws_auth_signing_bytes(auth_nonce_b64=expected_nonce, watch_id=watch_id, timestamp=ts)
            except ValueError:
                return False
            if not verify_ecdsa_p256_b64(paired.watch_pub_spki_b64, payload, sig_b64):
                self.audit.log("ws_auth_rejected", {"watch_id": sanitize_display_text(watch_id, 64)})
                return False

        raw_caps = msg.get("caps")
        if isinstance(raw_caps, list):
            peer.caps = {str(c).strip()[:32] for c in raw_caps[:16] if isinstance(c, str) and c.strip()}
        else:
            peer.caps.clear()

        self.audit.log("ws_auth_ok", {"watch_id": watch_id, "path": peer.path_id, "e2ee": peer.e2ee is not None, "caps": sorted(peer.caps)})
        sessions_snap = await self._build_sessions_payload(include_history=True)
        sent = await self._send_signed(
            ws,
            "ws_auth_ok",
            {
                "watch_id": watch_id,
                "sessions": list(self.mode_to_session.keys()),
                "active_session_id": sessions_snap["active_session_id"],
                "live": sessions_snap["live"],
                "history": sessions_snap.get("history", []),
                "rev": sessions_snap["rev"],
                "lan_url": self._advertised_lan_url,
                "lan_tls_spki_sha256": self.tls_fingerprint,
                "tts_mode": self.config.tts_mode,
                "e2ee_active": peer.e2ee is not None,
            },
        )
        return sent

    async def _handle_pair_init(self, peer: WatchPeer, msg: dict[str, Any]) -> bool:
        ws = peer.ws
        pair_code = str(msg.get("pair_code", "")).strip()
        watch_id = sanitize_display_text(str(msg.get("watch_id", "")), max_len=64).strip()
        watch_pub = str(msg.get("watch_pub_spki_b64", "")).strip()
        now = int(time.time())

        if not watch_id or "|" in watch_id or not watch_pub:
            await self._send_signed(ws, "error", {"code": "missing_watch_identity"}, allow_plaintext_relay=True)
            return False
        try:
            load_public_key_spki_b64(watch_pub)
        except Exception:
            await self._send_signed(ws, "error", {"code": "invalid_watch_pub"}, allow_plaintext_relay=True)
            return False

        ch, status = self.store.lookup_or_burn_pairing_code(pair_code, now, max_failures=3)
        if ch is None:
            if status == "burned":
                self.audit.log("pair_challenge_burned", {"reason": "max_failed_pair_code_attempts"})
                await self._send_signed(ws, "error", {"code": "pair_code_burned"}, allow_plaintext_relay=True)
            else:
                await self._send_signed(ws, "error", {"code": "invalid_pair_code"}, allow_plaintext_relay=True)
            return False

        host_pub = self.host_keys.public_spki_b64()
        channel_tls = self._effective_channel_tls_fp(peer)
        sas = compute_sas_code(ch.nonce_b64, host_pub, watch_pub, channel_tls)
        if not self.store.record_pending_pair_candidate(ch.nonce_b64, watch_id, watch_pub, sas, now):
            await self._send_signed(ws, "error", {"code": "pair_challenge_claimed"}, allow_plaintext_relay=True)
            return False

        self.audit.log("pair_init_accepted", {"watch_id": watch_id, "sas": sas, "path": peer.path_id, "require_host_confirm": ch.require_host_confirm})
        return await self._send_signed(
            ws,
            "pair_challenge",
            {
                "challenge_nonce_b64": ch.nonce_b64,
                "host_pub_spki_b64": host_pub,
                "tls_spki_sha256": channel_tls,
                "lan_tls_spki_sha256": self.tls_fingerprint,
                "lan_url": self._advertised_lan_url,
                "sas": sas,
                "expires_at": ch.expires_at,
                "require_host_confirm": ch.require_host_confirm,
            },
            allow_plaintext_relay=True,
        )

    async def _handle_pair_complete(self, peer: WatchPeer, msg: dict[str, Any]) -> bool:
        ws = peer.ws
        nonce_b64 = str(msg.get("challenge_nonce_b64", ""))
        watch_id = sanitize_display_text(str(msg.get("watch_id", "")), max_len=64)
        watch_pub = str(msg.get("watch_pub_spki_b64", ""))
        sig_b64 = str(msg.get("watch_sig", ""))
        now = int(time.time())

        ch = self.store.get_pairing_challenge(nonce_b64, now)
        if ch is None:
            self.audit.log("pair_rejected", {"reason": "invalid_or_expired_nonce", "watch_id": watch_id})
            await self._send_signed(ws, "error", {"code": "invalid_pairing_nonce"}, allow_plaintext_relay=True)
            return False

        # If pair_init already bound a watch candidate, enforce strict match!
        if ch.pending_watch_pub and (ch.pending_watch_pub != watch_pub or ch.pending_watch_id != watch_id):
            self.audit.log("pair_rejected", {"reason": "watch_candidate_mismatch", "watch_id": watch_id})
            await self._send_signed(ws, "error", {"code": "watch_candidate_mismatch"}, allow_plaintext_relay=True)
            return False

        channel_tls = self._effective_channel_tls_fp(peer)
        # Verify channel-bound signature BEFORE consuming pairing nonce (prevents nonce burn DoS!)
        try:
            payload = build_pairing_ack_bytes(
                challenge_nonce_b64=nonce_b64,
                watch_id=watch_id,
                watch_pub_spki_b64=watch_pub,
                tls_spki_sha256=channel_tls,
            )
        except ValueError:
            await self._send_signed(ws, "error", {"code": "invalid_pair_fields"}, allow_plaintext_relay=True)
            return False

        if not verify_ecdsa_p256_b64(watch_pub, payload, sig_b64):
            self.audit.log("pair_rejected", {"reason": "bad_watch_signature", "watch_id": watch_id})
            await self._send_signed(ws, "error", {"code": "bad_signature"}, allow_plaintext_relay=True)
            return False

        # Enforce explicit Host-side SAS confirmation [y/N] when required (respect pairing TTL up to 120s)
        if ch.require_host_confirm and ch.host_approved == 0:
            await self._send_signed(ws, "pair_waiting_host", {"challenge_nonce_b64": nonce_b64}, allow_plaintext_relay=True)
            ttl_rem = max(45.0, min(120.0, float(ch.expires_at - int(time.time()))))
            wait_deadline = time.monotonic() + ttl_rem
            while time.monotonic() < wait_deadline:
                await asyncio.sleep(0.25)
                cur = self.store.get_pairing_challenge(nonce_b64, int(time.time()))
                if cur is None or cur.host_approved < 0:
                    self.audit.log("pair_rejected", {"reason": "host_denied_or_expired", "watch_id": watch_id})
                    await self._send_signed(ws, "error", {"code": "host_rejected_pairing"}, allow_plaintext_relay=True)
                    return False
                if cur.host_approved == 1:
                    ch = cur
                    break
            else:
                self.audit.log("pair_rejected", {"reason": "host_confirm_timeout", "watch_id": watch_id})
                await self._send_signed(ws, "error", {"code": "host_confirm_timeout"}, allow_plaintext_relay=True)
                return False
        elif ch.require_host_confirm and ch.host_approved != 1:
            await self._send_signed(ws, "error", {"code": "host_rejected_pairing"}, allow_plaintext_relay=True)
            return False

        now = int(time.time())
        if not self.store.consume_pairing_challenge(nonce_b64, now):
            await self._send_signed(ws, "error", {"code": "invalid_pairing_nonce"}, allow_plaintext_relay=True)
            return False

        host_pub = self.host_keys.public_spki_b64()
        sas = compute_sas_code(nonce_b64, host_pub, watch_pub, channel_tls)
        self.store.pin_watch(watch_id, watch_pub, now=now)

        # Immediately evict any previously authenticated Watch WebSockets (Opus M4 / Neon #1)!
        old_clients = [c for c in list(self.ws_clients) if c is not ws]
        for old_ws in old_clients:
            self.ws_clients.discard(old_ws)
            old_peer = self.ws_peers.get(old_ws)
            if old_peer is not None and old_peer.path_id == "relay":
                try:
                    await self._send_signed(old_ws, "error", {"code": "watch_replaced"})
                except Exception:
                    pass
                old_peer.authenticated = False
                old_peer.e2ee = None
                old_peer.pending_eph = None
            else:
                try:
                    await old_ws.close(code=4004, reason="watch_replaced")
                except Exception:
                    pass

        self.audit.log("watch_paired", {"watch_id": watch_id, "sas": sas, "path": peer.path_id, "watch_pub_sha256": sha256_hex(watch_pub.encode())})
        return await self._send_signed(
            ws,
            "pair_ok",
            {
                "watch_id": watch_id,
                "watch_pub_spki_b64": watch_pub,
                "challenge_nonce_b64": nonce_b64,
                "tls_spki_sha256": channel_tls,
                "lan_tls_spki_sha256": self.tls_fingerprint,
                "lan_url": self._advertised_lan_url,
                "host_pub_spki_b64": host_pub,
                "sas": sas,
            },
            allow_plaintext_relay=True,
        )

    async def _wait_for_booting_pty(self, ws: Any, pre_sid: str, managed: ManagedPtySession, timeout_s: float = 20.0) -> RegisteredSession | None:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            sess = self.sessions.get(pre_sid)
            if sess is not None:
                return sess
            if not managed.is_alive():
                return None
            if ws not in self.ws_clients and not self.ws_clients:
                return None
            await asyncio.sleep(0.15)
        return self.sessions.get(pre_sid)

    async def _ensure_live_session_for_turn(self, ws: Any, requested_sid: str, mode: str) -> tuple[str, RegisteredSession | None]:
        """Resolve an active live session for a turn, waiting on booting PTYs or auto-spawning Chat."""
        if requested_sid:
            direct = self.sessions.get(requested_sid)
            if direct is not None:
                return requested_sid, direct
            booting = self._managed_ptys.get(requested_sid)
            if booting is not None and booting.is_alive():
                waited = await self._wait_for_booting_pty(ws, requested_sid, booting, timeout_s=20.0)
                if waited is not None:
                    return requested_sid, waited
            # Never silently route an explicit Code session_id to a different repository's Code session!
            if mode == "code":
                return requested_sid, None

        same_mode_sid = self.mode_to_session.get(mode, "")
        if same_mode_sid and same_mode_sid in self.sessions:
            return same_mode_sid, self.sessions[same_mode_sid]
        if mode != "chat" or not self.config.require_claude_parent:
            return requested_sid, None

        async with self._auto_spawn_lock:
            existing_chat = self.mode_to_session.get("chat", "")
            if existing_chat and existing_chat in self.sessions:
                return existing_chat, self.sessions[existing_chat]
            # If a Chat managed PTY is already booting, wait for IT instead of spawning a duplicate!
            for b_sid, b_pty in list(self._managed_ptys.items()):
                if b_pty.mode == "chat" and b_pty.is_alive():
                    waited = await self._wait_for_booting_pty(ws, b_sid, b_pty, timeout_s=20.0)
                    if waited is not None:
                        return b_sid, waited

            pre_sid = f"cw-{uuid.uuid4().hex[:8]}"
            pre_cfg = self.config.runtime_dir / "bg_cfg" / pre_sid
            self._expected_bg_sessions[pre_sid] = (pre_sid, pre_cfg, "New Chat", "")
            try:
                await self._send_signed(ws, "session_starting", {"watch_session_id": pre_sid, "title": "New Chat", "mode": "chat"})
                await self._evict_managed_pty_cap()
                managed = await asyncio.to_thread(
                    spawn_managed_watch_session,
                    mode="chat",
                    target_cwd="",
                    cw_home=self.config.home_dir,
                    cw_run=self.config.runtime_dir,
                    display_title="New Chat",
                    watch_session_id=pre_sid,
                )
                self._managed_ptys[pre_sid] = managed
                self.audit.log("bg_session_spawned", {"action": "auto_chat_on_turn", "pid": managed.proc.pid, "watch_sid": pre_sid})
            except Exception as exc:
                self._expected_bg_sessions.pop(pre_sid, None)
                self.audit.log("bg_session_spawn_failed", {"action": "auto_chat_on_turn", "error": str(exc)})
                return requested_sid, None

            waited = await self._wait_for_booting_pty(ws, pre_sid, managed, timeout_s=20.0)
            if waited is not None:
                return pre_sid, waited
            # Clean up failed/timed-out auto-spawn PTY cleanly!
            self._expected_bg_sessions.pop(pre_sid, None)
            if self._managed_ptys.get(pre_sid) is managed:
                self._managed_ptys.pop(pre_sid, None)
            await asyncio.to_thread(managed.stop)
            self.audit.log("bg_session_start_failed", {"action": "auto_chat_on_turn", "watch_sid": pre_sid})
            return pre_sid, None

    async def _send_turn_reply(self, ws: Any, msg_type: str, payload: dict[str, Any]) -> None:
        if ws in self.ws_clients:
            await self._send_signed(ws, msg_type, payload)
        else:
            await self.broadcast_to_watch(msg_type, payload)

    async def _execute_ptt_turn(
        self,
        ws: Any,
        *,
        watch_id: str,
        mode: str,
        turn_id: str,
        signed_sid: str,
        sid: str,
        monotonic_seq: int,
        opus_bytes: bytes,
        opus_hash: str,
    ) -> None:
        sid, sess = await self._ensure_live_session_for_turn(ws, sid, mode)
        if sess is None:
            self.audit.log("turn_session_offline", {"kind": "ptt", "requested_sid": signed_sid, "mode": mode, "live_count": len(self.sessions)})
            await self._send_turn_reply(ws, "error", {"code": "session_offline", "mode": mode})
            return
        # Never route Chat speech into a Code session (or vice versa — Opus M1!)
        if sess.mode != mode:
            self.audit.log("ptt_rejected", {"reason": "session_mode_mismatch", "requested_mode": mode, "session_mode": sess.mode, "session_id": sid})
            await self._send_turn_reply(ws, "error", {"code": "session_mode_mismatch", "mode": mode})
            return

        ok, reason = self.store.try_start_turn(
            turn_id=turn_id,
            session_id=sid,
            mode=mode,
            now=time.time(),
            max_in_flight=self.config.max_in_flight,
            cooldown_s=self.config.inter_turn_cooldown_seconds,
            max_10m=self.config.max_turns_per_10_min,
            max_1h=self.config.max_turns_per_hour,
            stale_expiry_s=self.config.stale_turn_expiry_seconds,
            protected_session_ids=set(self.pending_slots.keys()),
        )
        if not ok:
            self.audit.log("ptt_rate_limited", {"reason": reason, "turn_id": turn_id})
            await self._send_turn_reply(ws, "error", {"code": reason})
            return

        sess.last_activity = time.monotonic()
        self.last_watch_activity = time.monotonic()

        # Dynamic Git repo/branch/filename vocabulary prompt for local Whisper accuracy (off event loop!)
        stt_prompt = (
            await asyncio.to_thread(self._build_stt_context_prompt, sess.worktree_root)
            if mode == "code"
            else ""
        )
        try:
            async with self._stt_lock:
                transcript = await asyncio.to_thread(self.speech.transcribe_framed_opus, opus_bytes, stt_prompt)
        except Exception as exc:
            # Abort local turn so failed local STT never burns ToS rate limits!
            self.store.abort_turn(turn_id)
            self.audit.log("stt_error", {"turn_id": turn_id, "error": str(exc)})
            await self._send_turn_reply(ws, "error", {"code": "stt_failed"})
            return

        transcript = sanitize_display_text(transcript, max_len=1000).strip()
        if not transcript:
            self.store.abort_turn(turn_id)
            await self._send_turn_reply(ws, "error", {"code": "empty_transcript"})
            return

        # Re-check turn is still in-flight (not superseded by new_chat/resume during STT) & session alive!
        if not self.store.is_turn_in_flight(turn_id):
            self.store.abort_turn(turn_id)
            return
        live_sess = self.sessions.get(sid)
        if live_sess is None or live_sess.mode != mode:
            self.store.abort_turn(turn_id)
            await self._send_turn_reply(ws, "error", {"code": "session_offline", "mode": mode})
            return

        self.active_turn = (sid, turn_id)
        live_sess.busy_since = time.monotonic()
        live_sess.turn_origin = "watch"
        self._turn_epoch += 1
        turn_epoch = self._turn_epoch
        try:
            await self._send_to_shim(
                live_sess,
                {
                    "kind": "inject_channel",
                    "content": transcript,
                    "meta": {"sender": watch_id, "mode": mode, "turn_id": turn_id},
                },
            )
        except Exception as exc:
            self.store.abort_turn(turn_id)
            if self.active_turn == (sid, turn_id):
                self.active_turn = None
            live_sess.busy_since = 0.0
            live_sess.turn_origin = ""
            self.audit.log("shim_write_failed", {"session_id": sid, "error": str(exc)})
            await self._send_turn_reply(ws, "error", {"code": "shim_disconnected"})
            return

        sess.last_transcript = sanitize_display_text(redact_secrets_for_speaker(transcript), max_len=240)
        self.audit.log(
            "ptt_accepted",
            {"session_id": sid, "mode": mode, "turn_id": turn_id, "seq": monotonic_seq, "opus_sha256": opus_hash[:16]},
        )
        await self._send_turn_reply(
            ws,
            "turn_ack",
            {"session_id": sid, "mode": mode, "turn_id": turn_id, "turn_epoch": turn_epoch, "transcript": transcript, "state": "thinking"},
        )

    async def _handle_ptt_turn(self, ws: ServerConnection, msg: dict[str, Any]) -> None:
        paired = self.store.get_paired_watch()
        if paired is None:
            await self._send_signed(ws, "error", {"code": "watch_not_paired"})
            return

        mode = str(msg.get("mode", "code"))
        turn_id = sanitize_display_text(str(msg.get("turn_id", "")), max_len=64)
        signed_sid = sanitize_display_text(str(msg.get("session_id", "")), max_len=64)
        sid = signed_sid or self.mode_to_session.get(mode, "")
        seq_raw = msg.get("monotonic_seq")
        ts_raw = msg.get("ts")
        if not isinstance(seq_raw, int) or isinstance(seq_raw, bool) or not isinstance(ts_raw, int) or isinstance(ts_raw, bool):
            await self._send_signed(ws, "error", {"code": "invalid_integers"})
            return
        monotonic_seq = seq_raw
        ts = ts_raw
        sig_b64 = str(msg.get("watch_sig", ""))
        opus_b64 = str(msg.get("opus_b64", ""))

        try:
            opus_bytes = base64.b64decode(opus_b64, validate=True)
        except Exception:
            await self._send_signed(ws, "error", {"code": "invalid_opus_b64"})
            return
        if len(opus_bytes) > self.config.max_opus_audio_bytes:
            await self._send_signed(ws, "error", {"code": "audio_too_large"})
            return

        opus_hash = sha256_hex(opus_bytes)
        if abs(int(time.time()) - ts) > 60:
            await self._send_signed(ws, "error", {"code": "stale_timestamp"})
            return

        try:
            signing_bytes = build_ptt_signing_bytes(
                session_id=signed_sid,
                turn_id=turn_id,
                monotonic_seq=monotonic_seq,
                mode=mode,
                opus_audio_sha256=opus_hash,
                timestamp=ts,
            )
        except ValueError:
            await self._send_signed(ws, "error", {"code": "invalid_ptt_fields"})
            return

        if not verify_ecdsa_p256_b64(paired.watch_pub_spki_b64, signing_bytes, sig_b64):
            self.audit.log("ptt_rejected", {"reason": "bad_signature", "turn_id": turn_id})
            await self._send_signed(ws, "error", {"code": "bad_signature"})
            return

        if not self.store.advance_monotonic_seq(monotonic_seq):
            self.audit.log("ptt_rejected", {"reason": "replay_seq", "seq": monotonic_seq})
            await self._send_signed(ws, "error", {"code": "replay_seq"})
            return

        # Sig & monotonic_seq validated strictly in-order; offload auto-spawn & Whisper STT so WS loop never blocks!
        self._spawn(
            self._execute_ptt_turn(
                ws,
                watch_id=paired.watch_id,
                mode=mode,
                turn_id=turn_id,
                signed_sid=signed_sid,
                sid=sid,
                monotonic_seq=monotonic_seq,
                opus_bytes=opus_bytes,
                opus_hash=opus_hash,
            )
        )

    async def _execute_text_turn(
        self,
        ws: Any,
        *,
        watch_id: str,
        mode: str,
        turn_id: str,
        signed_sid: str,
        sid: str,
        monotonic_seq: int,
        text: str,
    ) -> None:
        sid, sess = await self._ensure_live_session_for_turn(ws, sid, mode)
        if sess is None:
            self.audit.log("turn_session_offline", {"kind": "text", "requested_sid": signed_sid, "mode": mode, "live_count": len(self.sessions)})
            await self._send_turn_reply(ws, "error", {"code": "session_offline", "mode": mode})
            return
        if sess.mode != mode:
            await self._send_turn_reply(ws, "error", {"code": "session_mode_mismatch", "mode": mode})
            return

        ok, reason = self.store.try_start_turn(
            turn_id=turn_id,
            session_id=sid,
            mode=mode,
            now=time.time(),
            max_in_flight=self.config.max_in_flight,
            cooldown_s=self.config.inter_turn_cooldown_seconds,
            max_10m=self.config.max_turns_per_10_min,
            max_1h=self.config.max_turns_per_hour,
            stale_expiry_s=self.config.stale_turn_expiry_seconds,
            protected_session_ids=set(self.pending_slots.keys()),
        )
        if not ok:
            await self._send_turn_reply(ws, "error", {"code": reason})
            return

        self.active_turn = (sid, turn_id)
        self._turn_epoch += 1
        turn_epoch = self._turn_epoch
        now_mono = time.monotonic()
        sess.busy_since = now_mono
        sess.turn_origin = "watch"
        sess.last_activity = now_mono
        self.last_watch_activity = now_mono

        try:
            await self._send_to_shim(
                sess,
                {
                    "kind": "inject_channel",
                    "content": text,
                    "meta": {"sender": watch_id, "mode": mode, "turn_id": turn_id, "input": "remote_text"},
                },
            )
        except Exception as exc:
            self.store.abort_turn(turn_id)
            if self.active_turn == (sid, turn_id):
                self.active_turn = None
            sess.busy_since = 0.0
            sess.turn_origin = ""
            self.audit.log("shim_write_failed", {"session_id": sid, "error": str(exc)})
            await self._send_turn_reply(ws, "error", {"code": "shim_disconnected"})
            return

        sess.last_transcript = sanitize_display_text(redact_secrets_for_speaker(text), max_len=240)
        self.audit.log("text_turn_accepted", {"session_id": sid, "mode": mode, "turn_id": turn_id, "seq": monotonic_seq})
        await self._send_turn_reply(
            ws,
            "turn_ack",
            {"session_id": sid, "mode": mode, "turn_id": turn_id, "turn_epoch": turn_epoch, "transcript": text, "state": "thinking"},
        )

    async def _handle_text_turn(self, ws: Any, msg: dict[str, Any]) -> None:
        """Opt-in RemoteInput / zero-PC-model text turn (strictly TEE hardware-signed!)."""
        paired = self.store.get_paired_watch()
        if paired is None:
            await self._send_signed(ws, "error", {"code": "watch_not_paired"})
            return

        mode = str(msg.get("mode", "code"))
        turn_id = sanitize_display_text(str(msg.get("turn_id", "")), max_len=64)
        signed_sid = sanitize_display_text(str(msg.get("session_id", "")), max_len=64)
        sid = signed_sid or self.mode_to_session.get(mode, "")
        seq_raw = msg.get("monotonic_seq")
        ts_raw = msg.get("ts")
        if not isinstance(seq_raw, int) or isinstance(seq_raw, bool) or not isinstance(ts_raw, int) or isinstance(ts_raw, bool):
            await self._send_signed(ws, "error", {"code": "invalid_integers"})
            return
        monotonic_seq = seq_raw
        ts = ts_raw
        sig_b64 = str(msg.get("watch_sig", ""))
        raw_text = str(msg.get("text", ""))
        text = sanitize_display_text(raw_text, max_len=1000).strip()
        if not text:
            await self._send_signed(ws, "error", {"code": "empty_transcript"})
            return
        if abs(int(time.time()) - ts) > 60:
            await self._send_signed(ws, "error", {"code": "stale_timestamp"})
            return

        text_sha = sha256_hex(raw_text.encode("utf-8"))
        try:
            signing_bytes = build_text_turn_signing_bytes(
                session_id=signed_sid,
                turn_id=turn_id,
                monotonic_seq=monotonic_seq,
                mode=mode,
                text_sha256=text_sha,
                timestamp=ts,
            )
        except ValueError:
            await self._send_signed(ws, "error", {"code": "invalid_text_fields"})
            return

        if not verify_ecdsa_p256_b64(paired.watch_pub_spki_b64, signing_bytes, sig_b64):
            self.audit.log("text_turn_rejected", {"reason": "bad_signature", "turn_id": turn_id})
            await self._send_signed(ws, "error", {"code": "bad_signature"})
            return

        if not self.store.advance_monotonic_seq(monotonic_seq):
            await self._send_signed(ws, "error", {"code": "replay_seq"})
            return

        self._spawn(
            self._execute_text_turn(
                ws,
                watch_id=paired.watch_id,
                mode=mode,
                turn_id=turn_id,
                signed_sid=signed_sid,
                sid=sid,
                monotonic_seq=monotonic_seq,
                text=text,
            )
        )

    async def _handle_watch_decision(self, ws: Any, msg: dict[str, Any]) -> None:
        paired = self.store.get_paired_watch()
        if paired is None:
            await self._send_signed(ws, "error", {"code": "watch_not_paired"})
            return

        sid = sanitize_display_text(str(msg.get("session_id", "")), max_len=64)
        request_id = sanitize_display_text(str(msg.get("request_id", "")), max_len=64)
        seq_raw = msg.get("monotonic_seq")
        if not isinstance(seq_raw, int) or isinstance(seq_raw, bool):
            await self._send_signed(ws, "error", {"code": "invalid_seq"})
            return
        monotonic_seq = seq_raw
        decision_str = str(msg.get("decision", ""))
        decision_reason = sanitize_display_text(str(msg.get("reason", "")), max_len=320).strip()
        sig_b64 = str(msg.get("watch_sig", ""))

        async with self._get_session_lock(sid):
            slot = self.pending_slots.get(sid)
            if slot is None or slot.request_id != request_id:
                self.audit.log("decision_rejected", {"reason": "no_matching_slot", "session_id": sid, "request_id": request_id})
                await self._send_signed(ws, "error", {"code": "no_matching_slot"})
                return

            now = int(time.time())
            if now > slot.expires_at:
                self.pending_slots.pop(sid, None)
                if slot.poll_future is not None and not slot.poll_future.done():
                    slot.poll_future.set_result({"decision": "deny" if slot.is_managed_pty else "ask", "reason": "approval_expired"})
                await self.broadcast_to_watch("card_cancel", {"session_id": sid, "request_id": request_id})
                self.audit.log("decision_rejected", {"reason": "expired", "request_id": request_id})
                await self._send_signed(ws, "error", {"code": "approval_expired"})
                return

            # Hard security invariant: Tier 2 can NEVER be allowed from the watch!
            if slot.decision.tier != Tier.TIER_1 and decision_str == "allow":
                self.audit.log("decision_rejected", {"reason": "tier2_allow_forbidden", "request_id": request_id})
                await self._send_signed(ws, "error", {"code": "tier2_allow_forbidden"})
                return

            # Hidden managed PTY has no terminal desk; only confirmed Phone handoff may send "ask"!
            if decision_str == "ask" and slot.is_managed_pty and decision_reason != "opened_on_phone":
                self.audit.log("decision_rejected", {"reason": "desk_escape_unavailable", "request_id": request_id})
                await self._send_signed(ws, "error", {"code": "desk_escape_unavailable"})
                return

            # Server-side enforcement of 1.5s anti-slot-swap tap guard!
            elapsed_ms = (time.monotonic() - slot.created_at_mono) * 1000.0
            if decision_str == "allow" and elapsed_ms < self.config.watch_tap_guard_ms:
                self.audit.log("decision_rejected", {"reason": "tap_guard_too_fast", "elapsed_ms": int(elapsed_ms)})
                await self._send_signed(ws, "error", {"code": "tap_guard_active"})
                return

            try:
                signing_bytes = build_decision_signing_bytes(
                    session_id=sid,
                    request_id=request_id,
                    monotonic_seq=monotonic_seq,
                    tool_name=slot.decision.tool_name,
                    canonical_args_hash=slot.decision.canonical_args_sha256,
                    expires_at=slot.expires_at,
                    decision=decision_str,
                )
            except ValueError:
                await self._send_signed(ws, "error", {"code": "invalid_decision"})
                return

            if not verify_ecdsa_p256_b64(paired.watch_pub_spki_b64, signing_bytes, sig_b64):
                self.audit.log("decision_rejected", {"reason": "bad_signature", "request_id": request_id})
                await self._send_signed(ws, "error", {"code": "bad_signature"})
                return

            # Tier 2 Hold (phone left at desk): strictly Tier 2 only, capped at hard_expires_at!
            if decision_str == "hold":
                if slot.decision.tier != Tier.TIER_2:
                    await self._send_signed(ws, "error", {"code": "tier1_hold_forbidden"})
                    return
                if not self.store.advance_monotonic_seq(monotonic_seq):
                    await self._send_signed(ws, "error", {"code": "replay_detected"})
                    return
                hard_cap = slot.hard_expires_at or (int(time.time()) + self.config.pretool_hold_timeout_seconds)
                slot.expires_at = min(hard_cap, max(slot.expires_at, int(time.time()) + 300))
                self.last_watch_activity = time.monotonic()
                await self._send_signed(
                    ws,
                    "decision_ack",
                    {"session_id": sid, "request_id": request_id, "decision": "hold", "expires_at": slot.expires_at},
                )
                return

            sess = self.sessions.get(sid)
            if sess is None:
                await self._send_signed(ws, "error", {"code": "session_offline"})
                return

            # Re-verify TOCTOU raw_path/hook_cwd/symlink/hardlink/inode right before allowing!
            if decision_str == "allow" and not verify_toctou_invariant(slot.decision, sess.worktree_root):
                self.pending_slots.pop(sid, None)
                if slot.poll_future is not None and not slot.poll_future.done():
                    slot.poll_future.set_result({"decision": "deny", "reason": "toctou_failed"})
                await self.broadcast_to_watch("card_cancel", {"session_id": sid, "request_id": request_id})
                self.audit.log("decision_rejected", {"reason": "toctou_invariant_failed", "request_id": request_id})
                await self._send_signed(ws, "error", {"code": "toctou_failed"})
                return

            if not self.store.consume_request_and_seq(
                session_id=sid,
                request_id=request_id,
                monotonic_seq=monotonic_seq,
                decision=decision_str,
                now=now,
            ):
                self.audit.log("decision_rejected", {"reason": "replay_or_seq", "request_id": request_id})
                await self._send_signed(ws, "error", {"code": "replay_detected"})
                return

            self.pending_slots.pop(sid, None)
            self.last_watch_activity = time.monotonic()

        self.audit.log(
            "decision_applied",
            {
                "session_id": sid,
                "request_id": request_id,
                "tool_name": slot.decision.tool_name,
                "tier": slot.decision.tier.value,
                "decision": decision_str,
                "seq": monotonic_seq,
            },
        )
        if slot.is_long_poll and slot.poll_future is not None:
            if not slot.poll_future.done():
                verdict_reason = decision_reason or (
                    "Approved on paired Galaxy Watch (TEE signed)"
                    if decision_str == "allow"
                    else ("Handed off to desk/phone" if decision_str == "ask" else "Denied from Galaxy Watch")
                )
                slot.poll_future.set_result({"decision": decision_str, "reason": verdict_reason})
        elif decision_str in ("allow", "deny"):
            await self._send_to_shim(
                sess,
                {"kind": "permission_verdict", "request_id": request_id, "behavior": decision_str},
            )
        await self._send_signed(
            ws,
            "decision_ack",
            {"session_id": sid, "request_id": request_id, "decision": decision_str},
        )

    # --- Lifecycle & Monotonic 15-Minute Host Idle Auto-Detach ---

    async def _idle_watchdog(self) -> None:
        while True:
            await asyncio.sleep(15)
            try:
                now_mono = time.monotonic()

                # Reap expired busy_since flags and orphaned active_turn past 2h wall cap (prevents infinite lock!)
                for sess in list(self.sessions.values()):
                    if sess.busy_since > 0.0 and not self._is_session_busy(sess, now_mono):
                        if sess.session_id not in self.pending_slots:
                            sess.busy_since = 0.0
                            sess.turn_origin = ""
                            self.audit.log("session_busy_expired", {"session_id": sess.session_id})
                if self.active_turn is not None:
                    at_sid, at_tid = self.active_turn
                    at_sess = self.sessions.get(at_sid)
                    if at_sess is None or (
                        at_sid not in self.pending_slots
                        and at_sess.busy_since == 0.0
                    ):
                        self.store.finish_session_turns(at_sid)
                        self.active_turn = None
                        self.audit.log("active_turn_orphaned", {"session_id": at_sid, "turn_id": at_tid})

                # Reap Watch-spawned managed PTY sessions idle > 15m (never reap sessions with active turn/work/approval!)
                for sid, managed in list(self._managed_ptys.items()):
                    sess = self.sessions.get(sid)
                    if (
                        sid in self.pending_slots
                        or (self.active_turn and self.active_turn[0] == sid)
                        or self._is_session_busy(sess, now_mono)
                    ):
                        continue
                    last_act = sess.last_activity if sess is not None else managed.started_at
                    if not managed.is_alive() or (now_mono - last_act) > self.config.idle_detach_seconds:
                        self.audit.log("bg_session_idle_reaped", {"session_id": sid, "pid": managed.proc.pid})
                        self._managed_ptys.pop(sid, None)
                        self._expected_bg_sessions.pop(sid, None)
                        await asyncio.to_thread(managed.stop)

                any_busy = bool(self.pending_slots) or (self.active_turn is not None) or any(
                    self._is_session_busy(s, now_mono) for s in self.sessions.values()
                )
                if self.ws_clients and (not any_busy) and (now_mono - self.last_watch_activity) > self.config.idle_detach_seconds:
                    idle_s = int(now_mono - self.last_watch_activity)
                    self.audit.log("idle_auto_detach", {"idle_seconds": idle_s})
                    await self.broadcast_to_watch("session_detached", {"reason": "idle_timeout_15m"})
                    for ws in list(self.ws_clients):
                        self.ws_clients.discard(ws)
                        self._wake_notify_acks_for_ws(ws)
                        peer = self.ws_peers.get(ws)
                        if peer is not None and peer.path_id == "relay":
                            # Keep Host's outbound Relay connection alive; Watch will close its end & re-auth on wake!
                            peer.authenticated = False
                            peer.e2ee = None
                            peer.pending_eph = None
                            peer.caps.clear()
                        else:
                            try:
                                await ws.close(code=1000, reason="idle_detach")
                            except Exception:
                                pass
                    self.last_watch_activity = time.monotonic()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self.audit.log("idle_watchdog_error", {"error": str(exc)})

    async def start(self) -> None:
        # 1. Exclusive non-blocking PID flock FIRST — before touching TLS cert/key or bridge.sock!
        self._pid_lock_fd = os.open(str(self.config.pid_file_path), os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(self._pid_lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            os.close(self._pid_lock_fd)
            self._pid_lock_fd = None
            raise RuntimeError("Another claude-watch daemon instance is already running.") from exc
        os.ftruncate(self._pid_lock_fd, 0)
        os.write(self._pid_lock_fd, f"{os.getpid()}\n".encode("ascii"))

        cleanup_stale_bg_configs(self.config.runtime_dir)
        self.store.clear_stale_in_flight()
        lan_ip = detect_primary_lan_ip()
        extra_sans = list(self.config.tls_extra_sans)
        if lan_ip and lan_ip not in extra_sans:
            extra_sans.append(lan_ip)
        if lan_ip and self.config.ws_bind_host not in ("127.0.0.1", "localhost"):
            scheme = "wss" if self.config.use_tls else "ws"
            self._advertised_lan_url = f"{scheme}://{lan_ip}:{self.config.ws_bind_port}"

        if self.config.use_tls:
            self.tls_fingerprint = ensure_self_signed_tls_cert(
                self.config.tls_cert_path,
                self.config.tls_key_path,
                self.config.ws_bind_host,
                extra_sans=tuple(extra_sans),
            )
        if self.config.preload_speech:
            await asyncio.to_thread(self.speech.preload)

        sock = self.config.unix_socket_path
        if sock.exists():
            sock.unlink()
        old_umask = os.umask(0o077)
        try:
            self._unix_server = await asyncio.start_unix_server(
                self._handle_unix_client,
                path=str(sock),
                limit=1 << 20,  # 1 MiB line limit (fixes 64 KiB readline crash on large Write!)
            )
            os.chmod(sock, 0o600)
        finally:
            os.umask(old_umask)

        ssl_ctx: ssl.SSLContext | None = None
        if self.config.use_tls:
            ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            ssl_ctx.load_cert_chain(str(self.config.tls_cert_path), str(self.config.tls_key_path))

        self._ws_server = await websockets.serve(
            self._handle_ws_client,
            self.config.ws_bind_host,
            self.config.ws_bind_port,
            ssl=ssl_ctx,
            max_size=4 * 1024 * 1024,
        )
        self._md_task = asyncio.create_task(self._md_worker())
        self._tts_task = asyncio.create_task(self._tts_worker())
        self._idle_task = asyncio.create_task(self._idle_watchdog())
        self.notifier.start()
        if self.config.relay_url and self.config.relay_gate_secret:
            self._relay_task = asyncio.create_task(self._relay_client_loop())
        self.audit.log(
            "daemon_started",
            {
                "ws_host": self.config.ws_bind_host,
                "ws_port": self.config.ws_bind_port,
                "tls": self.config.use_tls,
                "tls_sha256": self.tls_fingerprint,
                "tts_mode": self.config.tts_mode,
                "relay_enabled": bool(self.config.relay_url and self.config.relay_gate_secret),
            },
        )

    async def stop(self) -> None:
        core_tasks = [t for t in (self._md_task, self._idle_task, self._tts_task, self._relay_task, *list(self._bg_tasks)) if t is not None]
        for t in core_tasks:
            t.cancel()
        if core_tasks:
            await asyncio.gather(*core_tasks, return_exceptions=True)
        for _nid, (_targets, fut) in list(self._pending_notify_acks.items()):
            if not fut.done():
                fut.cancel()
        self._pending_notify_acks.clear()
        self.notifier.stop()
        for slot in list(self.pending_slots.values()):
            if slot.poll_future is not None and not slot.poll_future.done():
                slot.poll_future.set_result({"decision": "deny" if slot.is_managed_pty else "ask", "reason": "daemon_stopping"})
        for ws in list(set(self.ws_clients) | set(self.ws_peers.keys())):
            try:
                await ws.close()
            except Exception:
                pass
        self.ws_clients.clear()
        self.ws_peers.clear()
        for sid, managed in list(self._managed_ptys.items()):
            self._managed_ptys.pop(sid, None)
            await asyncio.to_thread(managed.stop)
        for sess in list(self.sessions.values()):
            try:
                sess.writer.close()
            except Exception:
                pass
        if self._ws_server:
            self._ws_server.close()
            try:
                await asyncio.wait_for(self._ws_server.wait_closed(), timeout=2.0)
            except asyncio.TimeoutError:
                pass
        if self._unix_server is not None:
            self._unix_server.close()
            if hasattr(self._unix_server, "abort_clients"):
                self._unix_server.abort_clients()
            try:
                await asyncio.wait_for(self._unix_server.wait_closed(), timeout=2.0)
            except asyncio.TimeoutError:
                pass
            if self.config.unix_socket_path.exists():
                try:
                    self.config.unix_socket_path.unlink()
                except OSError:
                    pass
            self._unix_server = None
        if self._pid_lock_fd is not None:
            # Unlink pid_file WHILE STILL HOLDING the exclusive flock (eliminates shutdown race!)
            if self.config.pid_file_path.exists():
                try:
                    self.config.pid_file_path.unlink()
                except OSError:
                    pass
            try:
                fcntl.flock(self._pid_lock_fd, fcntl.LOCK_UN)
                os.close(self._pid_lock_fd)
            except OSError:
                pass
            self._pid_lock_fd = None
        self.store.close()


async def run_forever() -> None:
    import argparse
    from claude_watch.speech import LocalSpeechEngine

    ap = argparse.ArgumentParser(description="Claude Watch Out-of-Sandbox Host Bridge Daemon (Converged v2)")
    ap.add_argument("--bind-host", default=os.environ.get("CLAUDE_WATCH_BIND_HOST", "0.0.0.0"))
    ap.add_argument("--port", type=int, default=int(os.environ.get("CLAUDE_WATCH_PORT", "8765")))
    ap.add_argument("--tls-san", action="append", default=[], help="Extra SAN IP/hostname (e.g. Home LAN IP)")
    ap.add_argument("--no-tls", action="store_true")
    ap.add_argument("--relay-url", default=os.environ.get("CLAUDE_WATCH_RELAY_URL", ""), help="Cloudflare DO Relay wss://.../r/<room>")
    ap.add_argument("--relay-room-id", default=os.environ.get("CLAUDE_WATCH_RELAY_ROOM", ""))
    ap.add_argument("--relay-gate-secret", default=os.environ.get("CLAUDE_WATCH_RELAY_GATE_SECRET", ""))
    ap.add_argument("--no-relay", action="store_true", help="Disable auto-loading ~/.claude-watch/relay.json")
    ap.add_argument("--tts-mode", choices=("watch", "local"), default=os.environ.get("CLAUDE_WATCH_TTS_MODE", "watch"), help="watch=Zero PC TTS (Watch native TextToSpeech); local=PC Piper Opus")
    ap.add_argument("--mock-speech", action="store_true")
    ap.add_argument("--preload-speech", action="store_true", help="Preload Faster-Whisper (and Piper if --tts-mode local) on startup")
    ap.add_argument("--whisper-model", default=os.environ.get("CLAUDE_WATCH_WHISPER_MODEL", "auto"), help="Whisper model (auto, base.en, small.en, large-v3-turbo)")
    ap.add_argument("--whisper-device", default=os.environ.get("CLAUDE_WATCH_WHISPER_DEVICE", "auto"), help="Whisper device (auto, cuda, cpu)")
    ap.add_argument("--piper-voice", default=os.environ.get("CLAUDE_WATCH_PIPER_VOICE", ""))
    args = ap.parse_args()

    # Auto-load persisted ~/.claude-watch/relay.json unless --no-relay is set
    relay_url = args.relay_url
    relay_room_id = args.relay_room_id
    relay_gate_secret = args.relay_gate_secret
    default_cfg = HostConfig()
    if not args.no_relay and (not relay_url or not relay_gate_secret) and default_cfg.relay_config_path.exists():
        try:
            rdata = json.loads(default_cfg.relay_config_path.read_text(encoding="utf-8"))
            relay_url = relay_url or str(rdata.get("relay_url", ""))
            relay_room_id = relay_room_id or str(rdata.get("room_id", ""))
            relay_gate_secret = relay_gate_secret or str(rdata.get("gate_secret", ""))
        except Exception:
            pass

    cfg = HostConfig(
        ws_bind_host=args.bind_host,
        ws_bind_port=args.port,
        tls_extra_sans=tuple(args.tls_san),
        use_tls=not args.no_tls,
        relay_url=relay_url,
        relay_room_id=relay_room_id,
        relay_gate_secret=relay_gate_secret,
        tts_mode=args.tts_mode,
        whisper_model=args.whisper_model,
        whisper_device=args.whisper_device,
        piper_voice_path=(args.piper_voice if args.tts_mode == "local" else ""),
        preload_speech=args.preload_speech and not args.mock_speech,
    )
    speech: SpeechEngine = (
        MockSpeechEngine()
        if args.mock_speech
        else LocalSpeechEngine(
            whisper_model=cfg.whisper_model,
            whisper_device=cfg.whisper_device,
            whisper_compute_type=cfg.whisper_compute_type,
            piper_voice_path=cfg.piper_voice_path,
        )
    )
    daemon = BridgeDaemon(cfg, speech=speech)
    await daemon.start()
    relay_status = f"relay={cfg.relay_url}" if (cfg.relay_url and cfg.relay_gate_secret) else "relay=disabled"
    print(
        f"[claude-watch-daemon v2] listening on {'wss' if cfg.use_tls else 'ws'}://{cfg.ws_bind_host}:{cfg.ws_bind_port} "
        f"| tts_mode={cfg.tts_mode} | {relay_status} | tls_sha256={daemon.tls_fingerprint[:16]}...",
        flush=True,
    )

    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_event.set)
        except NotImplementedError:
            pass
    try:
        await stop_event.wait()
    finally:
        await daemon.stop()


if __name__ == "__main__":
    asyncio.run(run_forever())
