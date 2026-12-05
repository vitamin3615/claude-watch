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
import signal
import socket
import ssl
import struct
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import websockets
from websockets.asyncio.server import ServerConnection

from claude_watch.config import HostConfig
from claude_watch.crypto import (
    EcdsaKeyPair,
    build_decision_signing_bytes,
    build_pairing_ack_bytes,
    build_ptt_signing_bytes,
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
from claude_watch.policy import PolicyDecision, Tier, evaluate_tool_call, verify_toctou_invariant
from claude_watch.speech import MockSpeechEngine, SpeechEngine
from claude_watch.store import AuditLogger, StateStore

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


def _proc_cwd(pid: int) -> Path | None:
    try:
        return Path(os.path.realpath(f"/proc/{pid}/cwd"))
    except OSError:
        return None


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
        if argv0 == "claude" or comm == "claude":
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


@dataclass
class RegisteredSession:
    session_id: str
    mode: str  # "code" | "chat"
    worktree_root: Path
    writer: asyncio.StreamWriter
    claude_pid: int | None = None
    remote_url: str = ""
    last_activity: float = field(default_factory=time.monotonic)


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


class BridgeDaemon:
    def __init__(
        self,
        config: HostConfig,
        speech: SpeechEngine | None = None,
    ) -> None:
        self.config = config
        self.config.ensure_dirs()
        self.store = StateStore(config.state_db_path)
        self.audit = AuditLogger(config.audit_log_path)
        self.host_keys = EcdsaKeyPair.load_or_create(config.host_key_path)
        # TLS cert/key setup happens AFTER acquiring exclusive PID flock in start() so duplicate launches cannot touch TLS files.
        self.tls_fingerprint = ""
        self.speech: SpeechEngine = speech if speech is not None else MockSpeechEngine()

        self.sessions: dict[str, RegisteredSession] = {}
        self.mode_to_session: dict[str, str] = {}
        self.session_locks: dict[str, asyncio.Lock] = {}
        self.hook_records: collections.deque[HookRecord] = collections.deque(maxlen=256)
        self.hook_notify = asyncio.Event()
        self.pending_slots: dict[str, PendingSlot] = {}
        self.active_turn: tuple[str, str] | None = None  # (session_id, turn_id)
        self.last_watch_activity: float = time.monotonic()

        # ONLY authenticated Watch WebSockets belong to self.ws_clients!
        self.ws_clients: set[ServerConnection] = set()
        self._unauth_ws_count: int = 0
        self._ws_send_lock = asyncio.Lock()
        self._bg_tasks: set[asyncio.Task[Any]] = set()
        self._tts_queue: asyncio.Queue[tuple[str, str]] = asyncio.Queue(maxsize=32)
        self._tts_task: asyncio.Task[None] | None = None
        self._unix_server: asyncio.AbstractServer | None = None
        self._ws_server: Any = None
        self._idle_task: asyncio.Task[None] | None = None
        self._pid_lock_fd: int | None = None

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

    # --- Host-Signed Outbound Messaging (Persisted host_seq + Exact Canonical Wire Bytes) ---

    def wrap_host_signed(self, msg_type: str, payload: dict[str, Any]) -> str:
        boot_id, host_seq = self.store.next_host_seq()
        safe_payload = {}
        raw_pass_keys = (
            "opus_b64",
            "host_pub_spki_b64",
            "watch_pub_spki_b64",
            "canonical_args_sha256",
            "challenge_nonce_b64",
            "auth_nonce_b64",
            "tls_spki_sha256",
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

    async def _send_ws_bounded(self, ws: ServerConnection, raw: str) -> bool:
        try:
            await asyncio.wait_for(ws.send(raw), timeout=self.config.ws_send_timeout_seconds)
            return True
        except Exception:
            self.ws_clients.discard(ws)
            try:
                await ws.close()
            except Exception:
                pass
            return False

    async def _send_signed(self, ws: ServerConnection, msg_type: str, payload: dict[str, Any]) -> bool:
        """Allocate host_seq and transmit strictly in-order under _ws_send_lock (zero host_seq reordering!)."""
        async with self._ws_send_lock:
            raw = self.wrap_host_signed(msg_type, payload)
            return await self._send_ws_bounded(ws, raw)

    async def broadcast_to_watch(self, msg_type: str, payload: dict[str, Any]) -> None:
        async with self._ws_send_lock:
            if not self.ws_clients:
                return
            raw = self.wrap_host_signed(msg_type, payload)
            clients = list(self.ws_clients)
            await asyncio.gather(*(self._send_ws_bounded(ws, raw) for ws in clients), return_exceptions=True)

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
                    if registered_sess is not None:
                        self.audit.log("shim_rejected", {"reason": "already_registered_on_socket", "peer_pid": peer_pid})
                        break
                    if self.config.require_claude_parent and peer_claude_pid is None:
                        self.audit.log("shim_rejected", {"reason": "non_claude_parent", "peer_pid": peer_pid})
                        break
                    sid = sanitize_display_text(str(msg.get("session_id", "")), max_len=64)
                    if not sid or "|" in sid:
                        break
                    # Never allow overwriting an already-live session_id!
                    if sid in self.sessions:
                        self.audit.log("shim_rejected", {"reason": "duplicate_live_sid", "session_id": sid})
                        break
                    mode = str(msg.get("mode", "code"))
                    if mode not in ("code", "chat"):
                        mode = "code"
                    # Never allow overwriting an already-live session for the same mode!
                    existing_mode_sid = self.mode_to_session.get(mode)
                    if existing_mode_sid is not None and existing_mode_sid in self.sessions:
                        self.audit.log("shim_rejected", {"reason": "mode_already_active", "mode": mode, "active_sid": existing_mode_sid})
                        break
                    # Allow at most one shim per live claude ancestor PID
                    if self.config.require_claude_parent and peer_claude_pid is not None:
                        if any(s.claude_pid == peer_claude_pid for s in self.sessions.values()):
                            self.audit.log("shim_rejected", {"reason": "duplicate_claude_pid", "claude_pid": peer_claude_pid})
                            break
                    wt_raw = str(msg.get("worktree_root", ""))
                    wt = Path(wt_raw)
                    if not _is_valid_worktree_root(wt):
                        self.audit.log("shim_rejected", {"reason": "invalid_worktree_root", "worktree": wt_raw})
                        break
                    wt_real = Path(os.path.realpath(wt))
                    if self.config.require_claude_parent and peer_claude_pid is not None:
                        claude_cwd = _proc_cwd(peer_claude_pid)
                        if claude_cwd is None or wt_real != claude_cwd:
                            self.audit.log(
                                "shim_rejected",
                                {"reason": "worktree_cwd_mismatch", "worktree": str(wt_real), "claude_cwd": str(claude_cwd)},
                            )
                            break
                    remote_url = str(msg.get("remote_url", ""))
                    if not _is_valid_remote_url(remote_url):
                        self.audit.log("shim_rejected", {"reason": "invalid_remote_url", "url": remote_url})
                        break

                    sess = RegisteredSession(
                        session_id=sid,
                        mode=mode,
                        worktree_root=wt_real,
                        writer=writer,
                        claude_pid=peer_claude_pid,
                        remote_url=remote_url,
                    )
                    self.sessions[sid] = sess
                    self.mode_to_session[mode] = sid
                    registered_sess = sess
                    self.audit.log(
                        "shim_registered",
                        {"session_id": sid, "mode": mode, "worktree": str(sess.worktree_root), "claude_pid": peer_claude_pid},
                    )
                    self._spawn(
                        self.broadcast_to_watch(
                            "session_status",
                            {"session_id": sid, "mode": mode, "state": "idle", "remote_url": sess.remote_url},
                        )
                    )

                elif kind == "hook_permission_request":
                    self._record_hook_permission(msg, peer_claude_pid)
                    # Send 1-byte ack so hooks.py keeps /proc/<pid> alive until SO_PEERCRED inspection finishes!
                    writer.write(b"1")
                    await writer.drain()
                    break

                elif kind == "hook_post_tool_use":
                    await self._handle_hook_post_tool_use(msg, peer_claude_pid)
                    writer.write(b"1")
                    await writer.drain()
                    break

                elif kind == "hook_stop":
                    await self._handle_hook_stop(msg, peer_claude_pid)
                    writer.write(b"1")
                    await writer.drain()
                    break

                elif kind == "hook_notification":
                    await self._handle_hook_notification(msg, peer_claude_pid)
                    writer.write(b"1")
                    await writer.drain()
                    break

                elif kind == "channel_permission_request" and registered_sess is not None:
                    self._spawn(self._process_channel_permission_request(registered_sess, msg))

                elif kind == "channel_reply" and registered_sess is not None:
                    text = sanitize_display_text(str(msg.get("text", "")), max_len=self.config.max_reply_text_chars).strip()
                    if text:
                        try:
                            self._tts_queue.put_nowait((registered_sess.session_id, text))
                        except asyncio.QueueFull:
                            self.audit.log("tts_queue_full", {"session_id": registered_sess.session_id})
        except Exception as exc:
            self.audit.log("unix_handler_error", {"error": str(exc)})
        finally:
            if registered_sess is not None:
                sid = registered_sess.session_id
                # Only pop if THIS exact RegisteredSession is still registered (prevents reconnect eviction race!)
                if self.sessions.get(sid) is registered_sess:
                    self.sessions.pop(sid, None)
                    self.pending_slots.pop(sid, None)
                    self.store.finish_session_turns(sid)
                    if self.active_turn and self.active_turn[0] == sid:
                        self.active_turn = None
                    # Re-point mode_to_session to any remaining live session of same mode
                    if self.mode_to_session.get(registered_sess.mode) == sid:
                        fallback = next((s.session_id for s in self.sessions.values() if s.mode == registered_sess.mode), None)
                        if fallback:
                            self.mode_to_session[registered_sess.mode] = fallback
                        else:
                            self.mode_to_session.pop(registered_sess.mode, None)
                    self.audit.log("shim_disconnected", {"session_id": sid})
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
        sid = sess.session_id
        hook_tool = str(msg.get("tool_name", ""))
        hook_fp = str(msg.get("file_path", ""))
        cancelled_req_id: str | None = None
        async with self._get_session_lock(sid):
            slot = self.pending_slots.get(sid)
            if slot is not None and hook_tool and slot.decision.tool_name == hook_tool:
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

    async def _handle_hook_stop(self, msg: dict[str, Any], peer_claude_pid: int | None) -> None:
        sess = self._match_session_for_hook(peer_claude_pid, str(msg.get("session_id", "")), str(msg.get("cwd", "")))
        if sess is None:
            return
        sid = sess.session_id
        cancelled_req_id: str | None = None
        async with self._get_session_lock(sid):
            slot = self.pending_slots.pop(sid, None)
            if slot is not None:
                cancelled_req_id = slot.request_id
        if cancelled_req_id is not None:
            await self.broadcast_to_watch("card_cancel", {"session_id": sid, "request_id": cancelled_req_id})
        if self.active_turn and self.active_turn[0] == sid:
            self.store.finish_turn(self.active_turn[1])
            self.active_turn = None
        await self.broadcast_to_watch(
            "session_status",
            {
                "session_id": sid,
                "mode": sess.mode,
                "state": "idle",
                "summary": sanitize_display_text(str(msg.get("summary", "Turn complete")), 160),
            },
        )

    async def _handle_hook_notification(self, msg: dict[str, Any], peer_claude_pid: int | None) -> None:
        sess = self._match_session_for_hook(peer_claude_pid, str(msg.get("session_id", "")), str(msg.get("cwd", "")))
        if sess is None:
            return
        await self.broadcast_to_watch(
            "session_status",
            {
                "session_id": sess.session_id,
                "mode": sess.mode,
                "state": "notification",
                "summary": sanitize_display_text(str(msg.get("message", "")), 200),
            },
        )

    # --- Authenticated WebSocket Handler (Watch-Direct TLS 1.3 WSS) ---

    async def _handle_ws_client(self, ws: ServerConnection) -> None:
        authenticated = False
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
                if not await self._send_signed(ws, "ws_auth_challenge", {"auth_nonce_b64": auth_nonce}):
                    return
                deadline = time.monotonic() + self.config.ws_auth_timeout_seconds
                while not authenticated:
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
                        if await self._verify_ws_auth(ws, msg, auth_nonce):
                            authenticated = True
                            break
                        await ws.close(code=4003, reason="auth_failed")
                        return
                    elif mtype == "pair_init":
                        # Only extend deadline when pair_code is VALID; close socket immediately on failure!
                        if await self._handle_pair_init(ws, msg):
                            deadline = time.monotonic() + 60.0
                        else:
                            await ws.close(code=4003, reason="pair_invalid")
                            return
                    elif mtype == "pair_complete":
                        if await self._handle_pair_complete(ws, msg):
                            authenticated = True
                            break
                        await ws.close(code=4003, reason="pair_failed")
                        return
                    else:
                        await ws.close(code=4003, reason="unauthenticated")
                        return
            else:
                authenticated = True

            if counted_unauth:
                self._unauth_ws_count = max(0, self._unauth_ws_count - 1)
                counted_unauth = False

            # 2. Promoted to authenticated client!
            self.ws_clients.add(ws)
            self.last_watch_activity = time.monotonic()

            async for raw in ws:
                if not isinstance(raw, str):
                    continue
                try:
                    msg = json.loads(raw)
                except Exception:
                    await self._send_signed(ws, "error", {"code": "invalid_json"})
                    continue
                if not isinstance(msg, dict):
                    await self._send_signed(ws, "error", {"code": "invalid_msg"})
                    continue

                try:
                    mtype = msg.get("type")
                    if mtype == "ptt_turn":
                        await self._handle_ptt_turn(ws, msg)
                    elif mtype == "decision":
                        await self._handle_watch_decision(ws, msg)
                    elif mtype == "ping":
                        await self._send_signed(ws, "pong", {"sessions": list(self.mode_to_session.keys())})
                    else:
                        await self._send_signed(ws, "error", {"code": "unknown_type"})
                except Exception as exc:
                    self.audit.log("ws_dispatch_error", {"error": str(exc)})
                    await self._send_signed(ws, "error", {"code": "internal_error"})
        finally:
            if counted_unauth:
                self._unauth_ws_count = max(0, self._unauth_ws_count - 1)
            self.ws_clients.discard(ws)

    async def _verify_ws_auth(self, ws: ServerConnection, msg: dict[str, Any], expected_nonce: str) -> bool:
        paired = self.store.get_paired_watch()
        if paired is None:
            await self._send_signed(ws, "error", {"code": "watch_not_paired"})
            return False
        watch_id = str(msg.get("watch_id", ""))
        ts = msg.get("ts")
        sig_b64 = str(msg.get("watch_sig", ""))
        if watch_id != paired.watch_id or not isinstance(ts, int) or isinstance(ts, bool):
            return False
        if abs(int(time.time()) - ts) > 60:
            return False
        try:
            payload = build_ws_auth_signing_bytes(auth_nonce_b64=expected_nonce, watch_id=watch_id, timestamp=ts)
        except ValueError:
            return False
        if not verify_ecdsa_p256_b64(paired.watch_pub_spki_b64, payload, sig_b64):
            self.audit.log("ws_auth_rejected", {"watch_id": sanitize_display_text(watch_id, 64)})
            return False
        self.audit.log("ws_auth_ok", {"watch_id": watch_id})
        await self._send_signed(
            ws,
            "ws_auth_ok",
            {"watch_id": watch_id, "sessions": list(self.mode_to_session.keys())},
        )
        return True

    async def _handle_pair_init(self, ws: ServerConnection, msg: dict[str, Any]) -> bool:
        pair_code = str(msg.get("pair_code", "")).strip()
        watch_id = sanitize_display_text(str(msg.get("watch_id", "")), max_len=64).strip()
        watch_pub = str(msg.get("watch_pub_spki_b64", "")).strip()
        now = int(time.time())

        if not watch_id or "|" in watch_id or not watch_pub:
            await self._send_signed(ws, "error", {"code": "missing_watch_identity"})
            return False
        try:
            load_public_key_spki_b64(watch_pub)
        except Exception:
            await self._send_signed(ws, "error", {"code": "invalid_watch_pub"})
            return False

        ch, status = self.store.lookup_or_burn_pairing_code(pair_code, now, max_failures=3)
        if ch is None:
            if status == "burned":
                self.audit.log("pair_challenge_burned", {"reason": "max_failed_pair_code_attempts"})
                await self._send_signed(ws, "error", {"code": "pair_code_burned"})
            else:
                await self._send_signed(ws, "error", {"code": "invalid_pair_code"})
            return False

        host_pub = self.host_keys.public_spki_b64()
        sas = compute_sas_code(ch.nonce_b64, host_pub, watch_pub, self.tls_fingerprint)
        if not self.store.record_pending_pair_candidate(ch.nonce_b64, watch_id, watch_pub, sas, now):
            await self._send_signed(ws, "error", {"code": "pair_challenge_claimed"})
            return False

        self.audit.log("pair_init_accepted", {"watch_id": watch_id, "sas": sas, "require_host_confirm": ch.require_host_confirm})
        return await self._send_signed(
            ws,
            "pair_challenge",
            {
                "challenge_nonce_b64": ch.nonce_b64,
                "host_pub_spki_b64": host_pub,
                "tls_spki_sha256": self.tls_fingerprint,
                "sas": sas,
                "expires_at": ch.expires_at,
                "require_host_confirm": ch.require_host_confirm,
            },
        )

    async def _handle_pair_complete(self, ws: ServerConnection, msg: dict[str, Any]) -> bool:
        nonce_b64 = str(msg.get("challenge_nonce_b64", ""))
        watch_id = sanitize_display_text(str(msg.get("watch_id", "")), max_len=64)
        watch_pub = str(msg.get("watch_pub_spki_b64", ""))
        sig_b64 = str(msg.get("watch_sig", ""))
        now = int(time.time())

        ch = self.store.get_pairing_challenge(nonce_b64, now)
        if ch is None:
            self.audit.log("pair_rejected", {"reason": "invalid_or_expired_nonce", "watch_id": watch_id})
            await self._send_signed(ws, "error", {"code": "invalid_pairing_nonce"})
            return False

        # If pair_init already bound a watch candidate, enforce strict match!
        if ch.pending_watch_pub and (ch.pending_watch_pub != watch_pub or ch.pending_watch_id != watch_id):
            self.audit.log("pair_rejected", {"reason": "watch_candidate_mismatch", "watch_id": watch_id})
            await self._send_signed(ws, "error", {"code": "watch_candidate_mismatch"})
            return False

        # Verify channel-bound signature BEFORE consuming pairing nonce (prevents nonce burn DoS!)
        try:
            payload = build_pairing_ack_bytes(
                challenge_nonce_b64=nonce_b64,
                watch_id=watch_id,
                watch_pub_spki_b64=watch_pub,
                tls_spki_sha256=self.tls_fingerprint,
            )
        except ValueError:
            await self._send_signed(ws, "error", {"code": "invalid_pair_fields"})
            return False

        if not verify_ecdsa_p256_b64(watch_pub, payload, sig_b64):
            self.audit.log("pair_rejected", {"reason": "bad_watch_signature", "watch_id": watch_id})
            await self._send_signed(ws, "error", {"code": "bad_signature"})
            return False

        # Enforce explicit Host-side SAS confirmation [y/N] when required
        if ch.require_host_confirm and ch.host_approved == 0:
            await self._send_signed(ws, "pair_waiting_host", {"challenge_nonce_b64": nonce_b64})
            wait_deadline = time.monotonic() + 45.0
            while time.monotonic() < wait_deadline:
                await asyncio.sleep(0.25)
                cur = self.store.get_pairing_challenge(nonce_b64, int(time.time()))
                if cur is None or cur.host_approved < 0:
                    self.audit.log("pair_rejected", {"reason": "host_denied_or_expired", "watch_id": watch_id})
                    await self._send_signed(ws, "error", {"code": "host_rejected_pairing"})
                    return False
                if cur.host_approved == 1:
                    ch = cur
                    break
            else:
                self.audit.log("pair_rejected", {"reason": "host_confirm_timeout", "watch_id": watch_id})
                await self._send_signed(ws, "error", {"code": "host_confirm_timeout"})
                return False
        elif ch.require_host_confirm and ch.host_approved != 1:
            await self._send_signed(ws, "error", {"code": "host_rejected_pairing"})
            return False

        now = int(time.time())
        if not self.store.consume_pairing_challenge(nonce_b64, now):
            await self._send_signed(ws, "error", {"code": "invalid_pairing_nonce"})
            return False

        host_pub = self.host_keys.public_spki_b64()
        sas = compute_sas_code(nonce_b64, host_pub, watch_pub, self.tls_fingerprint)
        self.store.pin_watch(watch_id, watch_pub, now=now)

        # Immediately evict any previously authenticated Watch WebSockets (Opus M4 / Neon #1)!
        old_clients = [c for c in list(self.ws_clients) if c is not ws]
        for old_ws in old_clients:
            self.ws_clients.discard(old_ws)
            try:
                await old_ws.close(code=4004, reason="watch_replaced")
            except Exception:
                pass

        self.audit.log("watch_paired", {"watch_id": watch_id, "sas": sas, "watch_pub_sha256": sha256_hex(watch_pub.encode())})
        return await self._send_signed(
            ws,
            "pair_ok",
            {
                "watch_id": watch_id,
                "watch_pub_spki_b64": watch_pub,
                "challenge_nonce_b64": nonce_b64,
                "tls_spki_sha256": self.tls_fingerprint,
                "host_pub_spki_b64": host_pub,
                "sas": sas,
            },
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

        sess = self.sessions.get(sid)
        if sess is None:
            await self._send_signed(ws, "error", {"code": "session_offline", "mode": mode})
            return
        # Never route Chat speech into a Code session (or vice versa — Opus M1!)
        if sess.mode != mode:
            self.audit.log("ptt_rejected", {"reason": "session_mode_mismatch", "requested_mode": mode, "session_mode": sess.mode, "session_id": sid})
            await self._send_signed(ws, "error", {"code": "session_mode_mismatch", "mode": mode})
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
        )
        if not ok:
            self.audit.log("ptt_rate_limited", {"reason": reason, "turn_id": turn_id})
            await self._send_signed(ws, "error", {"code": reason})
            return

        self.active_turn = (sid, turn_id)
        self.last_watch_activity = time.monotonic()

        try:
            transcript = await asyncio.to_thread(self.speech.transcribe_framed_opus, opus_bytes, "")
        except Exception as exc:
            # Abort local turn so failed local STT never burns ToS rate limits!
            self.store.abort_turn(turn_id)
            if self.active_turn == (sid, turn_id):
                self.active_turn = None
            self.audit.log("stt_error", {"turn_id": turn_id, "error": str(exc)})
            await self._send_signed(ws, "error", {"code": "stt_failed"})
            return

        transcript = sanitize_display_text(transcript, max_len=1000).strip()
        if not transcript:
            self.store.abort_turn(turn_id)
            if self.active_turn == (sid, turn_id):
                self.active_turn = None
            await self._send_signed(ws, "error", {"code": "empty_transcript"})
            return

        # Re-check session alive and wrap shim write so disconnect never deadlocks max_in_flight!
        live_sess = self.sessions.get(sid)
        if live_sess is None or live_sess.mode != mode:
            self.store.abort_turn(turn_id)
            if self.active_turn == (sid, turn_id):
                self.active_turn = None
            await self._send_signed(ws, "error", {"code": "session_offline", "mode": mode})
            return

        try:
            await self._send_to_shim(
                live_sess,
                {
                    "kind": "inject_channel",
                    "content": transcript,
                    "meta": {"sender": paired.watch_id, "mode": mode, "turn_id": turn_id},
                },
            )
        except Exception as exc:
            self.store.abort_turn(turn_id)
            if self.active_turn == (sid, turn_id):
                self.active_turn = None
            self.audit.log("shim_write_failed", {"session_id": sid, "error": str(exc)})
            await self._send_signed(ws, "error", {"code": "shim_disconnected"})
            return

        self.audit.log(
            "ptt_accepted",
            {"session_id": sid, "mode": mode, "turn_id": turn_id, "seq": monotonic_seq, "opus_sha256": opus_hash[:16]},
        )
        await self._send_signed(
            ws,
            "turn_ack",
            {"session_id": sid, "mode": mode, "turn_id": turn_id, "transcript": transcript, "state": "thinking"},
        )

    async def _handle_watch_decision(self, ws: ServerConnection, msg: dict[str, Any]) -> None:
        paired = self.store.get_paired_watch()
        if paired is None:
            await self._send_signed(ws, "error", {"code": "watch_not_paired"})
            return

        sid = sanitize_display_text(str(msg.get("session_id", "")), max_len=64)
        request_id = sanitize_display_text(str(msg.get("request_id", "")), max_len=32)
        seq_raw = msg.get("monotonic_seq")
        if not isinstance(seq_raw, int) or isinstance(seq_raw, bool):
            await self._send_signed(ws, "error", {"code": "invalid_seq"})
            return
        monotonic_seq = seq_raw
        decision_str = str(msg.get("decision", ""))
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
                self.audit.log("decision_rejected", {"reason": "expired", "request_id": request_id})
                await self._send_signed(ws, "error", {"code": "approval_expired"})
                return

            # Hard security invariant: Tier 2 can NEVER be allowed from the watch!
            if slot.decision.tier != Tier.TIER_1 and decision_str == "allow":
                self.audit.log("decision_rejected", {"reason": "tier2_allow_forbidden", "request_id": request_id})
                await self._send_signed(ws, "error", {"code": "tier2_allow_forbidden"})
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

            sess = self.sessions.get(sid)
            if sess is None:
                await self._send_signed(ws, "error", {"code": "session_offline"})
                return

            # Re-verify TOCTOU raw_path/hook_cwd/symlink/hardlink/inode right before allowing!
            if decision_str == "allow" and not verify_toctou_invariant(slot.decision, sess.worktree_root):
                self.pending_slots.pop(sid, None)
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
                if self.ws_clients and (time.monotonic() - self.last_watch_activity) > self.config.idle_detach_seconds:
                    idle_s = int(time.monotonic() - self.last_watch_activity)
                    self.audit.log("idle_auto_detach", {"idle_seconds": idle_s})
                    await self.broadcast_to_watch("session_detached", {"reason": "idle_timeout_15m"})
                    for ws in list(self.ws_clients):
                        try:
                            await ws.close(code=1000, reason="idle_detach")
                        except Exception:
                            pass
                    self.ws_clients.clear()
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

        self.store.clear_stale_in_flight()
        if self.config.use_tls:
            self.tls_fingerprint = ensure_self_signed_tls_cert(
                self.config.tls_cert_path,
                self.config.tls_key_path,
                self.config.ws_bind_host,
                extra_sans=self.config.tls_extra_sans,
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
        self._tts_task = asyncio.create_task(self._tts_worker())
        self._idle_task = asyncio.create_task(self._idle_watchdog())
        self.audit.log(
            "daemon_started",
            {
                "ws_host": self.config.ws_bind_host,
                "ws_port": self.config.ws_bind_port,
                "tls": self.config.use_tls,
                "tls_sha256": self.tls_fingerprint,
            },
        )

    async def stop(self) -> None:
        for t in (self._idle_task, self._tts_task, *list(self._bg_tasks)):
            if t is not None:
                t.cancel()
        if self._bg_tasks:
            await asyncio.gather(*list(self._bg_tasks), return_exceptions=True)
        for ws in list(self.ws_clients):
            try:
                await ws.close()
            except Exception:
                pass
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

    ap = argparse.ArgumentParser(description="Claude Watch Out-of-Sandbox Host Bridge Daemon")
    ap.add_argument("--bind-host", default=os.environ.get("CLAUDE_WATCH_BIND_HOST", "0.0.0.0"))
    ap.add_argument("--port", type=int, default=int(os.environ.get("CLAUDE_WATCH_PORT", "8765")))
    ap.add_argument("--tls-san", action="append", default=[], help="Extra SAN IP/hostname (e.g. Home LAN IP, Tailscale IP)")
    ap.add_argument("--no-tls", action="store_true")
    ap.add_argument("--mock-speech", action="store_true")
    ap.add_argument("--preload-speech", action="store_true", help="Preload Faster-Whisper + Piper into RAM/VRAM on startup")
    ap.add_argument("--whisper-model", default=os.environ.get("CLAUDE_WATCH_WHISPER_MODEL", "auto"), help="Whisper model (auto, base.en, small.en, large-v3-turbo)")
    ap.add_argument("--whisper-device", default=os.environ.get("CLAUDE_WATCH_WHISPER_DEVICE", "auto"), help="Whisper device (auto, cuda, cpu)")
    ap.add_argument("--piper-voice", default=os.environ.get("CLAUDE_WATCH_PIPER_VOICE", ""))
    args = ap.parse_args()

    cfg = HostConfig(
        ws_bind_host=args.bind_host,
        ws_bind_port=args.port,
        tls_extra_sans=tuple(args.tls_san),
        use_tls=not args.no_tls,
        whisper_model=args.whisper_model,
        whisper_device=args.whisper_device,
        piper_voice_path=args.piper_voice,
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
    print(
        f"[claude-watch-daemon] listening on {'wss' if cfg.use_tls else 'ws'}://{cfg.ws_bind_host}:{cfg.ws_bind_port} "
        f"(unix={cfg.unix_socket_path}, tls_sha256={daemon.tls_fingerprint[:16]}...)",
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
