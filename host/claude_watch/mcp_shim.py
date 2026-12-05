"""Thin stdio MCP channel shim spawned by unmodified `claude` CLI (under `python3 -I`).

Holds ZERO secrets, ZERO SQLite state, and ZERO network sockets.
Communicates exclusively with the out-of-sandbox bridge daemon over `bridge.sock`.
Hardened: send timeout (2s), buffered permission-request flush on connect, strict JSON null-safety,
reply truncation before socket write, and realpath(getcwd()) worktree resolution.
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


def _send_mcp(msg: dict[str, Any]) -> None:
    line = json.dumps(msg, ensure_ascii=False)
    with write_lock:
        sys.stdout.write(line + "\n")
        sys.stdout.flush()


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

    def _connect(self) -> socket.socket | None:
        try:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(2.0)
            s.connect(str(self.sock_path))
            reg = {
                "kind": "register_shim",
                "session_id": self.session_id,
                "mode": self.mode,
                "worktree_root": self.worktree_root,
                "remote_url": os.environ.get("CLAUDE_WATCH_REMOTE_URL", ""),
            }
            s.sendall((json.dumps(reg) + "\n").encode("utf-8"))
            s.settimeout(None)
            return s
        except OSError:
            return None

    def send(self, msg: dict[str, Any], queue_on_disconnect: bool = False) -> bool:
        data = (json.dumps(msg, ensure_ascii=False) + "\n").encode("utf-8")
        with self._lock:
            if self._sock is None:
                if queue_on_disconnect:
                    self._pending.append(data)
                return False
            try:
                self._sock.settimeout(2.0)
                self._sock.sendall(data)
                self._sock.settimeout(None)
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
        while not self._stop.is_set():
            s = self._connect()
            if s is None:
                time.sleep(0.5)
                continue
            with self._lock:
                self._sock = s
                while self._pending:
                    item = self._pending.popleft()
                    try:
                        s.settimeout(2.0)
                        s.sendall(item)
                        s.settimeout(None)
                    except OSError:
                        self._pending.appendleft(item)
                        break
            buf = b""
            try:
                while not self._stop.is_set():
                    chunk = s.recv(65536)
                    if not chunk:
                        break
                    buf += chunk
                    while b"\n" in buf:
                        line, buf = buf.split(b"\n", 1)
                        if not line.strip():
                            continue
                        try:
                            cmd = json.loads(line.decode("utf-8"))
                        except Exception:
                            continue
                        if isinstance(cmd, dict):
                            self._dispatch_from_daemon(cmd)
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
                time.sleep(0.5)

    def _dispatch_from_daemon(self, cmd: dict[str, Any]) -> None:
        kind = cmd.get("kind")
        if kind == "inject_channel":
            _send_mcp(
                {
                    "jsonrpc": "2.0",
                    "method": "notifications/claude/channel",
                    "params": {
                        "content": str(cmd.get("content", "")),
                        "meta": cmd.get("meta", {"sender": "watch"}),
                    },
                }
            )
        elif kind == "permission_verdict":
            behavior = cmd.get("behavior")
            if behavior in ("allow", "deny"):
                _send_mcp(
                    {
                        "jsonrpc": "2.0",
                        "method": "notifications/claude/channel/permission",
                        "params": {
                            "request_id": str(cmd["request_id"]),
                            "behavior": behavior,
                        },
                    }
                )


def main() -> None:
    cfg = HostConfig()
    session_id = os.environ.get("CLAUDE_WATCH_SESSION_ID", f"cw-{uuid.uuid4().hex[:12]}")
    mode = os.environ.get("CLAUDE_WATCH_MODE", "code")
    # Default to realpath(getcwd()) so the shim always registers the exact active worktree!
    worktree_root = os.path.realpath(os.environ.get("CLAUDE_WATCH_WORKTREE") or os.getcwd())
    client = DaemonBridgeClient(cfg.unix_socket_path, session_id, mode, worktree_root)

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
            proto = str(params.get("protocolVersion", "2025-11-25"))
            instructions = (
                "Voice messages from the user's Samsung Galaxy Watch arrive in "
                "<channel source=\"watch-channel\"> tags. Always reply concisely in 1-2 short spoken "
                "sentences (no markdown, no code blocks, no long file paths) using the `reply` tool so "
                "the watch speaker can read your answer cleanly."
            )
            _send_mcp(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": proto,
                        "capabilities": {
                            "tools": {},
                            "experimental": {
                                "claude/channel": {},
                                "claude/channel/permission": {},
                            },
                        },
                        "serverInfo": {"name": "watch-channel", "version": "0.2.0"},
                        "instructions": instructions,
                    },
                }
            )
        elif method == "tools/list":
            _send_mcp(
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
            )
        elif method == "tools/call":
            args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
            if params.get("name") == "reply":
                text = str(args.get("text", ""))[:600]
                delivered = client.send({"kind": "channel_reply", "session_id": session_id, "text": text})
                status = "Delivered to Galaxy Watch." if delivered else "Watch bridge currently offline."
                _send_mcp({"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": status}]}})
            else:
                _send_mcp(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32601, "message": f"Unknown tool: {params.get('name')}"},
                    }
                )
        elif method == "notifications/claude/channel/permission_request":
            client.send(
                {
                    "kind": "channel_permission_request",
                    "session_id": session_id,
                    "request_id": str(params.get("request_id", "")),
                    "tool_name": str(params.get("tool_name", "")),
                    "description": str(params.get("description", ""))[:300],
                    "input_preview": str(params.get("input_preview", ""))[:2000],
                },
                queue_on_disconnect=True,
            )
        elif method == "ping" and req_id is not None:
            _send_mcp({"jsonrpc": "2.0", "id": req_id, "result": {}})
        elif req_id is not None:
            _send_mcp(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32601, "message": f"Method not found: {method}"},
                }
            )


if __name__ == "__main__":
    main()
