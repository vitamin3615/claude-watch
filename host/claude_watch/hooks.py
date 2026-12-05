"""Hardened pure-stdlib non-blocking Claude Code hooks.

Invoked as `python.exe -I -m claude_watch.hooks <entrypoint> <runtime_dir>`; the runtime dir is passed
explicitly so a repository's settings `env` block cannot redirect hooks away from the live daemon.

Entrypoints:
- `permission_request`: forwards FULL raw `tool_input` to the bridge pipe, waits (bounded) for a 1-byte ack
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
import msvcrt
import os
import re
import shlex
import sys
import threading
from pathlib import Path
from typing import Any

from claude_watch.config import HostConfig
from claude_watch.pipeclient import open_bridge_pipe, read_daemon_pid

SHELL_TOOLS = frozenset({"Bash", "PowerShell"})
GIT_EXE_NAMES = frozenset({"git", "git.exe", "git.cmd", "git.bat"})
SENSITIVE_DIR_SEGMENTS = frozenset({".ssh", ".aws", ".gnupg", ".claude", ".claude-watch", ".claude-watch-run"})
# Windows commands use "\" and "/" separators (cmd, PowerShell, Git Bash); NTFS also accepts trailing dots,
# ":stream" suffixes and 8.3 short names (".claude-watch" -> "CLAUDE~1", ".env" -> "ENV~1") for the same file.
SENSITIVE_BASH_RE = re.compile(
    r"(?:^|[/\\\s\"'=~:;(<>,{}])(?:\.ssh|\.aws|\.gnupg|\.claude(?:-watch(?:-run)?)?|\.env(?:\.[A-Za-z0-9._-]+)?|\.netrc|\.npmrc|\.pypirc)(?=[/\\.:]|$|\s|[\"';&|)<>,{}])"
    r"|\b(?:claude|ssh|aws|gnupg|env|netrc|npmrc|pypirc)~\d"
    r"|pipe[/\\]claude-watch"
    r"|program ?files[%}\"']*[/\\]claudecode|id_rsa|id_ed25519",
    re.IGNORECASE,
)
MANAGED_SETTINGS_DIR = "program files/claudecode"
SECRET_BASENAME_GLOBS = (
    ".env", ".env.*", "*.pem", "*.key", "*.p12", "*.pfx", "*.jks", "*.keystore",
    "*id_rsa*", "*id_ed25519*", "*id_ecdsa*", "*credentials*", "*secret*",
    ".netrc", ".npmrc", ".pypirc",
)
PS_ENV_RE = re.compile(r"\$\{?env:(\w+)\}?", re.IGNORECASE)
MSYS_DRIVE_RE = re.compile(r"^/([a-zA-Z])(?=/|$)")


def _send_and_ack(cfg: HostConfig, payload: dict[str, Any], timeout_s: float = 0.8) -> None:
    """Send one JSON line to the daemon over the bridge pipe and wait (bounded) for its 1-byte ack.

    cfg: locates the pipe and daemon.pid. Silently skipped when the daemon is down, when any other
    process serves the pipe name, or when the exchange exceeds timeout_s.
    """
    daemon_pid = read_daemon_pid(cfg.pid_file_path)
    if daemon_pid is None:
        return
    raw = (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")
    if len(raw) > 900_000:
        # Cap oversized hook payloads cleanly so daemon escalates to Tier 2 without hitting readline limit
        payload = {**payload, "tool_input": {"_oversized": True}}
        raw = (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")

    def exchange() -> None:
        try:
            handle = open_bridge_pipe(cfg.bridge_pipe_name, daemon_pid)
            with os.fdopen(msvcrt.open_osfhandle(handle, 0), "r+b", buffering=0) as pipe:
                pipe.write(raw)
                # Wait for the ack so this PID stays alive during client-PID ancestry inspection
                pipe.read(1)
        except OSError:
            pass

    # Synchronous pipe I/O has no timeout; a daemon thread bounds it and is abandoned at exit.
    worker = threading.Thread(target=exchange, daemon=True)
    worker.start()
    worker.join(timeout_s)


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
    # POSIX shlex treats "\" as an escape ("C:\Git\cmd\git" -> "C:Gitcmdgit"), so normalize Windows separators first.
    cmd = cmd.replace("\\", "/")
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
        if base in GIT_EXE_NAMES:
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
        if tok.startswith(("--force=", "--force-with-lease=")):
            return True
        if tok.startswith("-") and not tok.startswith("--") and "f" in tok[1:]:
            return True
        if tok.startswith("+") and len(tok) > 1:
            return True
    return False


def _ntfs_name(seg: str) -> str:
    """Name NTFS actually opens for a path segment: drops ":stream" suffixes and trailing dots/spaces."""
    return seg.split(":", 1)[0].rstrip(". ").casefold()


def _path_hits_secret(raw_val: str, cwd: str = "", cfg: HostConfig | None = None) -> bool:
    cfg = cfg or HostConfig()
    # PowerShell "$env:X" and Git Bash "/c/..." forms, then the usual %X%, $X and ~ expansions.
    val = MSYS_DRIVE_RE.sub(r"\1:", PS_ENV_RE.sub(r"%\1%", raw_val))
    expanded = os.path.expanduser(os.path.expandvars(val)).replace("\\", "/")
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
    secret_roots = [Path(os.path.realpath(d)) for d in (cfg.home_dir, cfg.runtime_dir)]
    for p in candidates:
        low = p.casefold()
        if MANAGED_SETTINGS_DIR in low:
            return True
        if any(Path(p).is_relative_to(root) for root in secret_roots):
            return True
        parts = [_ntfs_name(seg) for seg in Path(p).parts]
        if any(seg in SENSITIVE_DIR_SEGMENTS for seg in parts):
            return True
        if parts:
            name = parts[-1]
            if any(fnmatch.fnmatch(name, pat.casefold()) for pat in SECRET_BASENAME_GLOBS):
                return True
    return False


def handle_permission_request(cfg: HostConfig, payload: dict[str, Any]) -> int:
    _send_and_ack(
        cfg,
        {
            "kind": "hook_permission_request",
            "session_id": payload.get("session_id", ""),
            "tool_name": payload.get("tool_name", ""),
            "tool_input": payload.get("tool_input", {}),
            "cwd": payload.get("cwd", ""),
        },
    )
    return 0


def handle_post_tool_use(cfg: HostConfig, payload: dict[str, Any]) -> int:
    ti = payload.get("tool_input")
    fp = ""
    if isinstance(ti, dict):
        fp = str(ti.get("file_path") or ti.get("path") or "")
    _send_and_ack(
        cfg,
        {
            "kind": "hook_post_tool_use",
            "session_id": payload.get("session_id", ""),
            "tool_name": payload.get("tool_name", ""),
            "file_path": fp,
            "cwd": payload.get("cwd", ""),
        },
    )
    return 0


def _pre_tool_use_violation(payload: dict[str, Any], cfg: HostConfig | None = None) -> str | None:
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
        # Drop PowerShell (`) and cmd (^) escape characters that split names without changing them.
        if SENSITIVE_BASH_RE.search(cmd.replace("`", "").replace("^", "")):
            return "sensitive credential path referenced."
        return None

    # Check Glob's `pattern` as a path glob, but NOT Grep's regex `pattern` (so searching code for "secret" works!)
    keys = ("file_path", "path", "notebook_path", "glob", "pattern") if tool_name == "Glob" else ("file_path", "path", "notebook_path", "glob")
    for key in keys:
        val = tool_input.get(key)
        if isinstance(val, str) and val and _path_hits_secret(val, cwd=cwd, cfg=cfg):
            return f"sensitive path/pattern ({key})"
    return None


def handle_pre_tool_use(payload: dict[str, Any], cfg: HostConfig | None = None) -> int:
    """Print Claude Code's JSON deny decision for a violating call; return 2 when denied, else 0.

    The hook process itself always exits 0: the JSON decision is honored in every hook shell, whereas
    PowerShell (Claude Code's fallback hook shell) reports a native exit code 2 as 1, which would allow the call.
    """
    reason = _pre_tool_use_violation(payload, cfg)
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


def handle_stop(cfg: HostConfig, payload: dict[str, Any]) -> int:
    _send_and_ack(
        cfg,
        {
            "kind": "hook_stop",
            "session_id": payload.get("session_id", ""),
            "cwd": payload.get("cwd", ""),
            "summary": "Turn complete.",
        },
    )
    return 0


def handle_notification(cfg: HostConfig, payload: dict[str, Any]) -> int:
    _send_and_ack(
        cfg,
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
    cfg = HostConfig(runtime_dir=Path(sys.argv[2])) if len(sys.argv) > 2 else HostConfig()
    payload = _read_stdin_json()

    if mode == "permission_request":
        rc = handle_permission_request(cfg, payload)
    elif mode == "post_tool_use":
        rc = handle_post_tool_use(cfg, payload)
    elif mode == "pre_tool_use":
        handle_pre_tool_use(payload, cfg)
        rc = 0
    elif mode == "stop":
        rc = handle_stop(cfg, payload)
    elif mode == "notification":
        rc = handle_notification(cfg, payload)
    else:
        rc = 0
    sys.exit(rc)


if __name__ == "__main__":
    main()
