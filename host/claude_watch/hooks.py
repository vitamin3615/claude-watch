"""Hardened pure-stdlib non-blocking Claude Code hooks (invoked via `python.exe -I -m claude_watch.hooks`).

Entrypoints:
- `permission_request`: forwards FULL raw `tool_input` to the bridge pipe, waits for 1-byte ack
  (keeping this process alive for the daemon's client-PID ancestry verification), exits 0 with empty stdout.
- `post_tool_use`: clears resolved pending slot on daemon & sends card_cancel to Watch, exits 0.
- `stop` / `notification`: forwards bound session lifecycle events, exits 0.
- `pre_tool_use`: hardened secondary deterministic deny guard for Bash/PowerShell (shlex git force-push parser,
  realpath + casefolded secret dir checks including `.claude-watch`, checks `file_path`,
  `path`, `notebook_path`, `glob`, and `pattern`).
"""
from __future__ import annotations

import fnmatch
import json
import os
import re
import shlex
import sys
import time
from pathlib import Path
from typing import Any

from claude_watch.config import HostConfig

SHELL_TOOLS = frozenset({"Bash", "PowerShell"})
SENSITIVE_DIR_SEGMENTS = frozenset({".ssh", ".aws", ".gnupg", ".claude", ".claude-watch", ".claude-watch-run"})
# Windows commands use both "\" and "/" separators (cmd, PowerShell, Git Bash).
SENSITIVE_BASH_RE = re.compile(
    r"(?:^|[/\\\s\"'=~:;(])(?:\.ssh|\.aws|\.gnupg|\.claude(?:-watch(?:-run)?)?|\.env(?:\.[A-Za-z0-9._-]+)?|\.netrc|\.npmrc|\.pypirc)(?=[/\\]|$|\s|[\"';&|)])"
    r"|(?:program ?files[/\\]claudecode|id_rsa|id_ed25519)",
    re.IGNORECASE,
)
MANAGED_SETTINGS_DIR = "program files/claudecode"
ERROR_PIPE_BUSY = 231
SECRET_BASENAME_GLOBS = (
    ".env", ".env.*", "*.pem", "*.key", "*.p12", "*.pfx", "*.jks", "*.keystore",
    "*id_rsa*", "*id_ed25519*", "*id_ecdsa*", "*credentials*", "*secret*",
    ".netrc", ".npmrc", ".pypirc",
)


def _send_and_ack(pipe_name: str, payload: dict[str, Any], busy_wait_s: float = 0.8) -> None:
    """Write one JSON line to the bridge pipe and wait for the daemon's 1-byte ack.

    pipe_name: \\\\.\\pipe\\... name from HostConfig; a missing pipe (daemon down) is silently skipped.
    busy_wait_s: how long to retry while every pipe instance is momentarily busy.
    """
    raw = (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")
    if len(raw) > 900_000:
        # Cap oversized hook payloads cleanly so daemon escalates to Tier 2 without hitting readline limit
        payload = {**payload, "tool_input": {"_oversized": True}}
        raw = (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")
    deadline = time.monotonic() + busy_wait_s
    while True:
        try:
            with open(pipe_name, "r+b", buffering=0) as pipe:
                pipe.write(raw)
                # Wait for 1-byte daemon ack so this PID stays alive during client-PID ancestry inspection
                pipe.read(1)
            return
        except OSError as exc:
            if getattr(exc, "winerror", None) == ERROR_PIPE_BUSY and time.monotonic() < deadline:
                time.sleep(0.02)
                continue
            return


def _read_stdin_json() -> dict[str, Any]:
    # Claude sends UTF-8; never decode with the Windows ANSI code page.
    raw = sys.stdin.buffer.read().decode("utf-8", errors="replace")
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
        if MANAGED_SETTINGS_DIR in low:
            return True
        parts = [seg.casefold() for seg in Path(p).parts]
        if any(seg in SENSITIVE_DIR_SEGMENTS for seg in parts):
            return True
        if parts:
            name = parts[-1]
            if any(fnmatch.fnmatch(name, pat.casefold()) for pat in SECRET_BASENAME_GLOBS):
                return True
    return False


def handle_permission_request(pipe_name: str, payload: dict[str, Any]) -> int:
    _send_and_ack(
        pipe_name,
        {
            "kind": "hook_permission_request",
            "session_id": payload.get("session_id", ""),
            "tool_name": payload.get("tool_name", ""),
            "tool_input": payload.get("tool_input", {}),
            "cwd": payload.get("cwd", ""),
        },
    )
    return 0


def handle_post_tool_use(pipe_name: str, payload: dict[str, Any]) -> int:
    ti = payload.get("tool_input")
    fp = ""
    if isinstance(ti, dict):
        fp = str(ti.get("file_path") or ti.get("path") or "")
    _send_and_ack(
        pipe_name,
        {
            "kind": "hook_post_tool_use",
            "session_id": payload.get("session_id", ""),
            "tool_name": payload.get("tool_name", ""),
            "file_path": fp,
            "cwd": payload.get("cwd", ""),
        },
    )
    return 0


def _pre_tool_use_violation(payload: dict[str, Any]) -> str | None:
    """Return why a tool call hits the deterministic force-push/secret guard, or None when it is fine."""
    tool_name = str(payload.get("tool_name", ""))
    tool_input = payload.get("tool_input", {})
    cwd = str(payload.get("cwd", ""))
    if not isinstance(tool_input, dict):
        return None

    if tool_name in SHELL_TOOLS:
        cmd = str(tool_input.get("command", ""))
        if _is_force_push_command(cmd):
            return "force git push is denied."
        if SENSITIVE_BASH_RE.search(cmd):
            return "sensitive credential path referenced."
        return None

    # Check Glob's `pattern` as a path glob, but NOT Grep's regex `pattern` (so searching code for "secret" works!)
    keys = ("file_path", "path", "notebook_path", "glob", "pattern") if tool_name == "Glob" else ("file_path", "path", "notebook_path", "glob")
    for key in keys:
        val = tool_input.get(key)
        if isinstance(val, str) and val and _path_hits_secret(val, cwd=cwd):
            return f"sensitive path/pattern ({key})"
    return None


def handle_pre_tool_use(payload: dict[str, Any]) -> int:
    """Print Claude Code's JSON deny decision for a violating call; return 2 when denied, else 0.

    The hook process itself always exits 0: the JSON decision is honored in every hook shell, whereas
    PowerShell (Claude Code's fallback hook shell) reports a native exit code 2 as 1, which would allow the call.
    """
    reason = _pre_tool_use_violation(payload)
    if reason is None:
        return 0
    decision = {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": f"Blocked by Claude Watch PreToolUse policy: {reason}",
        }
    }
    sys.stdout.write(json.dumps(decision) + "\n")
    sys.stdout.flush()
    return 2


def handle_stop(pipe_name: str, payload: dict[str, Any]) -> int:
    _send_and_ack(
        pipe_name,
        {
            "kind": "hook_stop",
            "session_id": payload.get("session_id", ""),
            "cwd": payload.get("cwd", ""),
            "summary": "Turn complete.",
        },
    )
    return 0


def handle_notification(pipe_name: str, payload: dict[str, Any]) -> int:
    _send_and_ack(
        pipe_name,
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
    pipe_name = HostConfig().bridge_pipe_name
    payload = _read_stdin_json()

    if mode == "permission_request":
        rc = handle_permission_request(pipe_name, payload)
    elif mode == "post_tool_use":
        rc = handle_post_tool_use(pipe_name, payload)
    elif mode == "pre_tool_use":
        handle_pre_tool_use(payload)
        rc = 0
    elif mode == "stop":
        rc = handle_stop(pipe_name, payload)
    elif mode == "notification":
        rc = handle_notification(pipe_name, payload)
    else:
        rc = 0
    sys.exit(rc)


if __name__ == "__main__":
    main()
