"""Thin stdio MCP channel shim spawned by unmodified `claude` CLI (under `python3 -I`).

Holds ZERO secrets, ZERO SQLite state, and ZERO network sockets.
Communicates exclusively with the out-of-sandbox bridge daemon over `bridge.sock`.
Hardened: permanent 1.0s socket timeout (no cross-thread settimeout races), registration
handshake ACK with exponential backoff, clean pending-queue teardown, strict JSON null-safety,
4000-char reply limit, and realpath(getcwd()) worktree resolution.
"""
from __future__ import annotations

import collections
import json
import os
import socket
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from claude_watch.config import HostConfig

write_lock = threading.Lock()


def _opt_str(d: dict[str, Any], key: str, default: str = "") -> str:
    val = d.get(key)
    return default if val is None else str(val)


def _send_mcp(msg: dict[str, Any]) -> bool:
    line = json.dumps(msg, ensure_ascii=False)
    with write_lock:
        try:
            sys.stdout.write(line + "\n")
            sys.stdout.flush()
            return True
        except BrokenPipeError:
            return False


class DaemonBridgeClient:
    def __init__(self, sock_path: Path, session_id: str, mode: str, worktree_root: str) -> None:
        self.sock_path = sock_path
        self.session_id = session_id
        self.mode = mode
        self.worktree_root = worktree_root
        self._sock: socket.socket | None = None
        self._lock = threading.Lock()
        self._pending: collections.deque[bytes] = collections.deque(maxlen=32)
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def close(self) -> None:
        self._stop.set()
        with self._lock:
            s = self._sock
            self._sock = None
        if s is not None:
            try:
                s.close()
            except OSError:
                pass

    def _connect(self) -> tuple[socket.socket, bytes] | None:
        s: socket.socket | None = None
        try:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(2.0)
            s.connect(str(self.sock_path))
            reg = {
                "kind": "register_shim",
                "session_id": self.session_id,
                "mode": self.mode,
                "worktree_root": self.worktree_root,
                "remote_url": os.environ.get("CLAUDE_WATCH_REMOTE_URL") or "",
                "title": os.environ.get("CLAUDE_WATCH_SESSION_TITLE") or "",
                "claude_session_id": os.environ.get("CLAUDE_WATCH_CLAUDE_SESSION_ID") or "",
                "want_ack": True,
            }
            s.sendall((json.dumps(reg, ensure_ascii=False) + "\n").encode("utf-8"))
            # Wait for daemon registration ACK while preserving any coalesced trailing NDJSON bytes!
            ack_buf = b""
            deadline = time.monotonic() + 2.0
            while b"\n" not in ack_buf and len(ack_buf) < 4096:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    raise TimeoutError("register_ack timeout")
                s.settimeout(rem)
                chunk = s.recv(1024)
                if not chunk:
                    raise ConnectionResetError("daemon closed before register_ack")
                ack_buf += chunk
            if b"\n" not in ack_buf:
                raise ValueError("register_ack exceeded max line length")
            ack_raw, leftover = ack_buf.split(b"\n", 1)
            ack_line = ack_raw.decode("utf-8", errors="replace").strip()
            ack = json.loads(ack_line)
            if not isinstance(ack, dict) or ack.get("kind") != "register_ack" or not ack.get("ok"):
                s.close()
                return None
            # Permanent 1.0s socket timeout — never mutated again across threads!
            s.settimeout(1.0)
            return s, leftover
        except (OSError, ValueError, TimeoutError):
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass
            return None

    def send(self, msg: dict[str, Any], queue_on_disconnect: bool = False) -> bool:
        data = (json.dumps(msg, ensure_ascii=False) + "\n").encode("utf-8")
        with self._lock:
            if self._sock is None:
                if queue_on_disconnect:
                    self._pending.append(data)
                return False
            try:
                self._sock.sendall(data)
                return True
            except OSError:
                try:
                    self._sock.close()
                except OSError:
                    pass
                self._sock = None
                if queue_on_disconnect:
                    self._pending.append(data)
                return False

    def _loop(self) -> None:
        backoff_s = 0.5
        while not self._stop.is_set():
            conn = self._connect()
            if conn is None:
                self._stop.wait(backoff_s)
                backoff_s = min(15.0, backoff_s * 1.8)
                continue
            s, leftover = conn
            backoff_s = 0.5
            flush_ok = True
            with self._lock:
                self._sock = s
                while self._pending:
                    item = self._pending.popleft()
                    try:
                        s.sendall(item)
                    except OSError:
                        self._pending.appendleft(item)
                        self._sock = None
                        flush_ok = False
                        break
            if not flush_ok:
                try:
                    s.close()
                except OSError:
                    pass
                self._stop.wait(backoff_s)
                continue

            buf = leftover
            try:
                while not self._stop.is_set():
                    while b"\n" in buf:
                        line, buf = buf.split(b"\n", 1)
                        if not line.strip():
                            continue
                        try:
                            cmd = json.loads(line.decode("utf-8"))
                        except Exception:
                            continue
                        if isinstance(cmd, dict):
                            try:
                                self._dispatch_from_daemon(cmd)
                            except Exception:
                                pass
                    try:
                        chunk = s.recv(65536)
                    except TimeoutError:
                        continue
                    if not chunk:
                        break
                    buf += chunk
            except OSError:
                pass
            finally:
                with self._lock:
                    if self._sock is s:
                        self._sock = None
                try:
                    s.close()
                except OSError:
                    pass
                if not self._stop.is_set():
                    self._stop.wait(0.5)

    def _dispatch_from_daemon(self, cmd: dict[str, Any]) -> None:
        kind = cmd.get("kind")
        if kind == "inject_channel":
            meta = cmd.get("meta")
            _send_mcp(
                {
                    "jsonrpc": "2.0",
                    "method": "notifications/claude/channel",
                    "params": {
                        "content": _opt_str(cmd, "content"),
                        "meta": meta if isinstance(meta, dict) else {"sender": "watch"},
                    },
                }
            )
        elif kind == "permission_verdict":
            behavior = cmd.get("behavior")
            req_id = _opt_str(cmd, "request_id")
            if behavior in ("allow", "deny") and req_id:
                _send_mcp(
                    {
                        "jsonrpc": "2.0",
                        "method": "notifications/claude/channel/permission",
                        "params": {
                            "request_id": req_id,
                            "behavior": behavior,
                        },
                    }
                )


def main() -> None:
    cfg = HostConfig()
    session_id = os.environ.get("CLAUDE_WATCH_SESSION_ID") or f"cw-{uuid.uuid4().hex[:12]}"
    mode = os.environ.get("CLAUDE_WATCH_MODE") or "code"
    # Default to realpath(getcwd()) so the shim always registers the exact active worktree!
    worktree_root = os.path.realpath(os.environ.get("CLAUDE_WATCH_WORKTREE") or os.getcwd())
    client: DaemonBridgeClient | None = None

    def _ensure_client() -> DaemonBridgeClient:
        nonlocal client
        if client is None:
            client = DaemonBridgeClient(cfg.unix_socket_path, session_id, mode, worktree_root)
        return client

    try:
        for raw in sys.stdin:
            line = raw.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except Exception:
                continue
            if not isinstance(msg, dict):
                continue

            method = msg.get("method")
            req_id = msg.get("id")
            params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

            if method == "initialize":
                proto = _opt_str(params, "protocolVersion", "2025-11-25") or "2025-11-25"
                legacy_perm = os.environ.get("CLAUDE_WATCH_LEGACY_CHANNEL_PERM", "0") == "1"
                experimental_caps: dict[str, Any] = {"claude/channel": {}}
                if legacy_perm:
                    experimental_caps["claude/channel/permission"] = {}
                instructions = (
                    "Voice messages from the user's Samsung Galaxy Watch arrive in "
                    "<channel source=\"watch-channel\"> tags. For watch-originated messages, start your "
                    "response with 1-2 short plain spoken sentences each prefixed with `>> ` on its own line "
                    "(no markdown, no code blocks, no secrets) so the watch speaks your answer immediately as "
                    "it streams; put any detailed code or technical notes below those `>> ` lines. "
                    "You may also call the `reply` tool if needed."
                )
                if not _send_mcp(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "protocolVersion": proto,
                            "capabilities": {
                                "tools": {},
                                "experimental": experimental_caps,
                            },
                            "serverInfo": {"name": "watch-channel", "version": "1.0.1"},
                            "instructions": instructions,
                        },
                    }
                ):
                    break
            elif method == "notifications/initialized":
                # Register with the host daemon ONLY after Claude finishes MCP handshake & channel registration!
                _ensure_client()
            elif method == "tools/list":
                _ensure_client()
                if not _send_mcp(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "tools": [
                                {
                                    "name": "reply",
                                    "description": "Speak a concise 1-2 sentence reply back on the user's Galaxy Watch speaker.",
                                    "inputSchema": {
                                        "type": "object",
                                        "properties": {
                                            "text": {
                                                "type": "string",
                                                "description": "Concise 1-2 sentence spoken response (plain text, no code).",
                                            }
                                        },
                                        "required": ["text"],
                                    },
                                }
                            ]
                        },
                    }
                ):
                    break
            elif method == "tools/call":
                args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
                if params.get("name") == "reply":
                    text = _opt_str(args, "text").strip()[:4000]
                    if not text:
                        ok_send = _send_mcp(
                            {
                                "jsonrpc": "2.0",
                                "id": req_id,
                                "result": {
                                    "content": [{"type": "text", "text": "Reply text was empty; nothing sent."}],
                                    "isError": True,
                                },
                            }
                        )
                    else:
                        delivered = _ensure_client().send(
                            {"kind": "channel_reply", "session_id": session_id, "text": text},
                            queue_on_disconnect=True,
                        )
                        status = "Delivered to Galaxy Watch." if delivered else "Queued for Galaxy Watch (bridge reconnecting)."
                        ok_send = _send_mcp(
                            {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": status}]}}
                        )
                    if not ok_send:
                        break
                else:
                    if not _send_mcp(
                        {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": {"code": -32601, "message": f"Unknown tool: {params.get('name')}"},
                        }
                    ):
                        break
            elif method == "notifications/claude/channel/permission_request":
                _ensure_client().send(
                    {
                        "kind": "channel_permission_request",
                        "session_id": session_id,
                        "request_id": _opt_str(params, "request_id"),
                        "tool_name": _opt_str(params, "tool_name"),
                        "description": _opt_str(params, "description")[:300],
                        "input_preview": _opt_str(params, "input_preview")[:2000],
                    },
                    queue_on_disconnect=True,
                )
            elif method == "ping" and req_id is not None:
                if not _send_mcp({"jsonrpc": "2.0", "id": req_id, "result": {}}):
                    break
            elif req_id is not None:
                if not _send_mcp(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32601, "message": f"Method not found: {method}"},
                    }
                ):
                    break
    finally:
        if client is not None:
            client.close()


if __name__ == "__main__":
    main()
