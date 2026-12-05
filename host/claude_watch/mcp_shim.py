"""Thin stdio MCP channel shim spawned by unmodified `claude.exe` (under `python.exe -I`).

Holds ZERO secrets, ZERO SQLite state, and ZERO network sockets.
Communicates exclusively with the out-of-sandbox bridge daemon over its owner-only named pipe.
Hardened: send timeout (2s), buffered permission-request flush on connect, strict JSON null-safety,
reply truncation before pipe write, realpath(getcwd()) worktree resolution, and UTF-8 stdio on Windows.
The pipe runs on a background asyncio (IOCP) loop: overlapped I/O lets the reader wait while stdin-driven
sends proceed (synchronous pipe handles would serialize them and deadlock).
"""
from __future__ import annotations

import asyncio
import collections
import json
import os
import sys
import threading
import uuid
from pathlib import Path
from typing import Any

from claude_watch.config import HostConfig
from claude_watch.pipeclient import read_daemon_pid
from claude_watch.winsys import open_pipe_connection

write_lock = threading.Lock()


def _send_mcp(msg: dict[str, Any]) -> None:
    line = json.dumps(msg, ensure_ascii=False)
    with write_lock:
        sys.stdout.write(line + "\n")
        sys.stdout.flush()


class DaemonBridgeClient:
    """Keep one registered connection to the daemon pipe on a background event loop, reconnecting on loss."""

    def __init__(self, pipe_name: str, pid_file: Path, session_id: str, mode: str, worktree_root: str) -> None:
        self.pipe_name = pipe_name
        self.pid_file = pid_file
        self.session_id = session_id
        self.mode = mode
        self.worktree_root = worktree_root
        self._writer: asyncio.StreamWriter | None = None
        self._pending: collections.deque[bytes] = collections.deque(maxlen=32)
        self._loop = asyncio.new_event_loop()
        threading.Thread(target=self._loop.run_forever, daemon=True).start()
        asyncio.run_coroutine_threadsafe(self._run(), self._loop)

    async def _run(self) -> None:
        while True:
            daemon_pid = read_daemon_pid(self.pid_file)
            try:
                if daemon_pid is None:
                    raise FileNotFoundError(self.pid_file)
                # Refuses (PermissionError) any server that is not the daemon recorded in daemon.pid.
                reader, writer = await open_pipe_connection(self.pipe_name, daemon_pid)
            except OSError:
                await asyncio.sleep(0.5)
                continue
            reg = {
                "kind": "register_shim",
                "session_id": self.session_id,
                "mode": self.mode,
                "worktree_root": self.worktree_root,
                "remote_url": os.environ.get("CLAUDE_WATCH_REMOTE_URL", ""),
            }
            writer.write((json.dumps(reg) + "\n").encode("utf-8"))
            while self._pending:
                writer.write(self._pending.popleft())
            self._writer = writer
            try:
                while True:
                    line = await reader.readline()
                    if not line:
                        break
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
                            # A malformed daemon message must never kill the reconnect loop.
                            continue
            except (OSError, ValueError):
                pass
            finally:
                self._writer = None
                writer.close()
            await asyncio.sleep(0.5)

    async def _write(self, data: bytes, queue_on_disconnect: bool) -> bool:
        writer = self._writer
        if writer is None or writer.is_closing():
            if queue_on_disconnect:
                self._pending.append(data)
            return False
        try:
            writer.write(data)
            await asyncio.wait_for(writer.drain(), timeout=2.0)
            return True
        except (OSError, asyncio.TimeoutError):
            # Drop the wedged connection (and its buffered copy of data) so _run reconnects promptly.
            writer.transport.abort()
            if self._writer is writer:
                self._writer = None
            if queue_on_disconnect:
                self._pending.append(data)
            return False

    def send(self, msg: dict[str, Any], queue_on_disconnect: bool = False) -> bool:
        data = (json.dumps(msg, ensure_ascii=False) + "\n").encode("utf-8")
        fut = asyncio.run_coroutine_threadsafe(self._write(data, queue_on_disconnect), self._loop)
        try:
            return fut.result(timeout=3.0)
        except Exception:
            return False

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
            if behavior in ("allow", "deny") and cmd.get("request_id"):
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
    # Claude speaks UTF-8 JSON-RPC; the Windows default (ANSI code page) would garble or crash on non-ASCII text.
    sys.stdin.reconfigure(encoding="utf-8", errors="replace")
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    cfg = HostConfig()
    session_id = os.environ.get("CLAUDE_WATCH_SESSION_ID", f"cw-{uuid.uuid4().hex[:12]}")
    mode = os.environ.get("CLAUDE_WATCH_MODE", "code")
    # Default to realpath(getcwd()) so the shim always registers the exact active worktree!
    worktree_root = os.path.realpath(os.environ.get("CLAUDE_WATCH_WORKTREE") or os.getcwd())
    client = DaemonBridgeClient(cfg.bridge_pipe_name, cfg.pid_file_path, session_id, mode, worktree_root)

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
