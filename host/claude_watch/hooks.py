"""Hardened pure-stdlib non-blocking Claude Code hooks (invoked via `python3 -I -m claude_watch.hooks`).

Entrypoints:
- `permission_request`: forwards FULL raw `tool_input` to bridge.sock, waits for 1-byte ack
  (keeping /proc/<pid> alive for SO_PEERCRED ancestor verification), exits 0 with empty stdout.
- `post_tool_use`: clears resolved pending slot on daemon & sends card_cancel to Watch, exits 0.
- `stop` / `notification`: forwards bound session lifecycle events, exits 0.
- `pre_tool_use`: hardened secondary deterministic deny guard (shlex git force-push parser,
  realpath + casefolded secret dir checks including `.claude-watch`, checks `file_path`,
  `path`, `notebook_path`, `glob`, and `pattern`).
"""
from __future__ import annotations

import fnmatch
import json
import os
import re
import shlex
import socket
import sys
from pathlib import Path
from typing import Any

SENSITIVE_DIR_SEGMENTS = frozenset({".ssh", ".aws", ".gnupg", ".claude", ".claude-watch", ".claude-watch-run"})
SENSITIVE_BASH_RE = re.compile(
    r"(?:^|[/\s\"'=~:;])(?:\.ssh|\.aws|\.gnupg|\.claude(?:-watch(?:-run)?)?|\.env(?:\.[A-Za-z0-9._-]+)?|\.netrc|\.npmrc|\.pypirc)(?=/|$|\s|[\"';&|])"
    r"|(?:/etc/claude-code|id_rsa|id_ed25519)",
    re.IGNORECASE,
)
SECRET_BASENAME_GLOBS = (
    ".env", ".env.*", "*.pem", "*.key", "*.p12", "*.pfx", "*.jks", "*.keystore",
    "*id_rsa*", "*id_ed25519*", "*id_ecdsa*", "*credentials*", "*secret*",
    ".netrc", ".npmrc", ".pypirc",
)


def _socket_path() -> Path:
    run_dir = Path(os.environ.get("CLAUDE_WATCH_RUN_DIR", Path.home() / ".claude-watch-run"))
    return run_dir / "bridge.sock"


def _send_and_ack(sock_path: Path, payload: dict[str, Any], timeout_s: float = 0.8) -> None:
    if not sock_path.exists():
        return
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(timeout_s)
        s.connect(str(sock_path))
        raw = (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")
        if len(raw) > 900_000:
            # Cap oversized hook payloads cleanly so daemon escalates to Tier 2 without hitting readline limit
            payload = {**payload, "tool_input": {"_oversized": True}}
            raw = (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")
        s.sendall(raw)
        # Wait briefly for 1-byte daemon ack so /proc/<pid> exists during SO_PEERCRED inspection
        try:
            s.recv(1)
        except OSError:
            pass
        s.close()
    except OSError:
        pass


def _read_stdin_json() -> dict[str, Any]:
    raw = sys.stdin.read()
    if not raw.strip():
        return {}
    try:
        val = json.loads(raw)
        return val if isinstance(val, dict) else {}
    except Exception:
        return {}


def _is_force_push_command(cmd: str) -> bool:
    try:
        lexer = shlex.shlex(cmd, posix=True, punctuation_chars=";&|")
        lexer.whitespace_split = True
        tokens = list(lexer)
    except ValueError:
        tokens = re.split(r"(\s+|&&|\|\||[;|&])", cmd)
        tokens = [t for t in tokens if t and not t.isspace()]
    has_git = False
    after_push = False
    for tok in tokens:
        if tok in ("&&", "||", ";", "|", "&"):
            has_git = False
            after_push = False
            continue
        base = os.path.basename(tok).lower()
        if base == "git":
            has_git = True
            after_push = False
            continue
        if not has_git:
            continue
        if not after_push:
            if tok == "push":
                after_push = True
            continue
        if tok in ("--force", "--force-with-lease", "--force-if-includes"):
            return True
        if tok.startswith("--force="):
            return True
        if tok.startswith("-") and not tok.startswith("--") and "f" in tok[1:]:
            return True
        if tok.startswith("+") and len(tok) > 1:
            return True
    return False


def _path_hits_secret(raw_val: str, cwd: str = "") -> bool:
    expanded = os.path.expanduser(os.path.expandvars(raw_val)).replace("\\", "/")
    candidates = [expanded]
    try:
        if not os.path.isabs(expanded) and cwd:
            joined = os.path.join(cwd, expanded)
            candidates.append(joined.replace("\\", "/"))
            candidates.append(os.path.realpath(joined).replace("\\", "/"))
        else:
            candidates.append(os.path.realpath(expanded).replace("\\", "/"))
    except OSError:
        pass
    for p in candidates:
        low = p.casefold()
        if "/etc/claude-code" in low:
            return True
        parts = [seg.casefold() for seg in Path(p).parts]
        if any(seg in SENSITIVE_DIR_SEGMENTS for seg in parts):
            return True
        if parts:
            name = parts[-1]
            if any(fnmatch.fnmatch(name, pat.casefold()) for pat in SECRET_BASENAME_GLOBS):
                return True
    return False


def handle_permission_request(sock_path: Path, payload: dict[str, Any]) -> int:
    _send_and_ack(
        sock_path,
        {
            "kind": "hook_permission_request",
            "session_id": payload.get("session_id", ""),
            "tool_name": payload.get("tool_name", ""),
            "tool_input": payload.get("tool_input", {}),
            "cwd": payload.get("cwd", ""),
        },
    )
    return 0


def handle_post_tool_use(sock_path: Path, payload: dict[str, Any]) -> int:
    ti = payload.get("tool_input")
    fp = ""
    if isinstance(ti, dict):
        fp = str(ti.get("file_path") or ti.get("path") or "")
    _send_and_ack(
        sock_path,
        {
            "kind": "hook_post_tool_use",
            "session_id": payload.get("session_id", ""),
            "tool_name": payload.get("tool_name", ""),
            "file_path": fp,
            "cwd": payload.get("cwd", ""),
        },
    )
    return 0


def handle_pre_tool_use(payload: dict[str, Any]) -> int:
    tool_name = str(payload.get("tool_name", ""))
    tool_input = payload.get("tool_input", {})
    cwd = str(payload.get("cwd", ""))
    if not isinstance(tool_input, dict):
        return 0

    if tool_name == "Bash":
        cmd = str(tool_input.get("command", ""))
        if _is_force_push_command(cmd):
            sys.stderr.write("Blocked by Claude Watch PreToolUse policy: force git push is denied.\n")
            return 2
        if SENSITIVE_BASH_RE.search(cmd):
            sys.stderr.write("Blocked by Claude Watch PreToolUse policy: sensitive credential path referenced.\n")
            return 2
        return 0

    # Check Glob's `pattern` as a path glob, but NOT Grep's regex `pattern` (so searching code for "secret" works!)
    keys = ("file_path", "path", "notebook_path", "glob", "pattern") if tool_name == "Glob" else ("file_path", "path", "notebook_path", "glob")
    for key in keys:
        val = tool_input.get(key)
        if isinstance(val, str) and val and _path_hits_secret(val, cwd=cwd):
            sys.stderr.write(f"Blocked by Claude Watch PreToolUse policy: sensitive path/pattern ({key})\n")
            return 2
    return 0


def handle_stop(sock_path: Path, payload: dict[str, Any]) -> int:
    _send_and_ack(
        sock_path,
        {
            "kind": "hook_stop",
            "session_id": payload.get("session_id", ""),
            "cwd": payload.get("cwd", ""),
            "summary": "Turn complete.",
        },
    )
    return 0


def handle_notification(sock_path: Path, payload: dict[str, Any]) -> int:
    _send_and_ack(
        sock_path,
        {
            "kind": "hook_notification",
            "session_id": payload.get("session_id", ""),
            "cwd": payload.get("cwd", ""),
            "message": str(payload.get("message", "")),
        },
    )
    return 0


def main() -> None:
    if len(sys.argv) < 2:
        sys.exit(0)
    mode = sys.argv[1]
    sock_path = _socket_path()
    payload = _read_stdin_json()

    if mode == "permission_request":
        rc = handle_permission_request(sock_path, payload)
    elif mode == "post_tool_use":
        rc = handle_post_tool_use(sock_path, payload)
    elif mode == "pre_tool_use":
        rc = handle_pre_tool_use(payload)
    elif mode == "stop":
        rc = handle_stop(sock_path, payload)
    elif mode == "notification":
        rc = handle_notification(sock_path, payload)
    else:
        rc = 0
    sys.exit(rc)


if __name__ == "__main__":
    main()
