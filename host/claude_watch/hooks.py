"""Hardened pure-stdlib non-blocking Claude Code hooks (invoked via `python3 -I -m claude_watch.hooks`).

Entrypoints:
- `permission_request`: forwards FULL raw `tool_input` to bridge.sock, waits for 1-byte ack
  (keeping /proc/<pid> alive for SO_PEERCRED ancestor verification), exits 0 with empty stdout.
- `post_tool_use`: clears resolved pending slot on daemon & sends card_cancel to Watch, exits 0.
- `stop` / `notification`: forwards bound session lifecycle events, exits 0.
- `pre_tool_use`: hardened secondary deterministic deny guard (shlex git force-push parser,
  realpath + casefolded secret dir checks including `.claude-watch` & `.git`, checks `file_path`,
  `path`, `notebook_path`, `glob`, and `pattern`) plus optional PreToolUse long-poll.
"""
from __future__ import annotations

import fnmatch
import json
import os
import re
import shlex
import socket
import sys
import time
from pathlib import Path
from typing import Any

SENSITIVE_DIR_SEGMENTS = frozenset({
    ".ssh", ".aws", ".gnupg", ".claude", ".claude-watch", ".claude-watch-run",
    ".git", ".azure", ".kube",
})
SENSITIVE_BASH_RE = re.compile(
    r"(?:^|[/\s\"'=~:;<>(){},`])(?:\.ssh|\.aws|\.gnupg|\.azure|\.kube|\.claude(?:-watch(?:-run)?)?|\.claude\.json|\.credentials\.json|\.env(?:\.[A-Za-z0-9._-]+)?|\.netrc|\.git-credentials|\.npmrc|\.pypirc|\.config/(?:gh|gcloud)|\.docker/config\.json)(?=/|$|\s|[\"';&|<>(){},`])"
    r"|(?:^|[/\s\"'=~:;<>(){},`])(?:[^\s\"';&|<>(){},`/]*\.(?:pem|key|p12|pfx|jks|keystore))(?=$|\s|[\"';&|<>(){},`])"
    r"|(?:/etc/claude-code|/mnt/[a-z]/users/[^/\s\"'`;&|<>()]+/appdata(?:/|$|\s|[\"';&|<>(){},`])|id_rsa|id_ed25519|id_ecdsa)",
    re.IGNORECASE,
)
# Safe runtime ~/.claude/ subpaths & explicit find/grep exclusion patterns stripped before SENSITIVE_BASH_RE
_SAFE_CLAUDE_BASH_SUBPATH_RE = re.compile(
    r"(?:/home/[^/\s\"'`;&|<>()]+|~|\$HOME)/\.claude/(?:skills(?:/[^\s\"'`;&|<>()]*)?|plugins/[^\s\"'`;&|<>()]*/skills(?:/[^\s\"'`;&|<>()]*)?|projects/(?:[^/\s\"'`;&|<>()]+/){1,2}(?:memory|tool-results)(?:/[^\s\"'`;&|<>()]*)?)",
)
_SAFE_CLAUDE_EXCLUDE_FLAG_RE = re.compile(
    r"(?:-(?:not|!)\s+-(?:i?name|i?path)\s+['\"]?(?:\*/)?\.claude(?:/\*|\*)?['\"]?|\\\.claude)",
)
_WIN_APPDATA_RE = re.compile(r"^/mnt/[a-z]/users/[^/]+/appdata(?:/|$)", re.IGNORECASE)


def strip_safe_claude_bash_refs(cmd: str) -> str:
    """Remove strictly safe ~/.claude/(skills|projects/*/memory|tool-results) refs (no '..') and find/grep exclusions."""
    def _clean_subpath(m: re.Match[str]) -> str:
        tok = m.group(0)
        if ".." in tok or ".claude-watch" in tok.casefold():
            return tok
        return "/__safe_claude_runtime__"

    cleaned = _SAFE_CLAUDE_BASH_SUBPATH_RE.sub(_clean_subpath, cmd)
    cleaned = _SAFE_CLAUDE_EXCLUDE_FLAG_RE.sub("__safe_exclude__", cleaned)
    return cleaned


def is_safe_claude_runtime_path(raw_val: str, *, cwd: str = "", for_write: bool = False) -> bool:
    """Allow safe non-secret ~/.claude/(skills|projects/*/memory|tool-results) paths without '..' or symlink escape."""
    expanded = os.path.expanduser(os.path.expandvars(raw_val)).replace("\\", "/")
    if ".." in Path(expanded).parts:
        return False
    try:
        claude_root = os.path.realpath(str(Path.home() / ".claude")).replace("\\", "/")
        candidate = expanded if os.path.isabs(expanded) else (os.path.join(cwd, expanded) if cwd else expanded)
        if os.path.lexists(candidate):
            real_target = os.path.realpath(candidate).replace("\\", "/")
        else:
            parent = os.path.dirname(candidate)
            if not parent:
                return False
            real_target = os.path.join(os.path.realpath(parent), os.path.basename(candidate)).replace("\\", "/")
    except OSError:
        return False

    if not _is_under_dir(real_target, claude_root):
        return False
    rel = real_target[len(claude_root):].lstrip("/")
    parts = [seg for seg in rel.split("/") if seg]
    if not parts:
        return False
    # Never allow secret basenames even inside safe runtime folders
    for seg in parts:
        if any(fnmatch.fnmatch(seg.casefold(), pat.casefold()) for pat in SECRET_BASENAME_GLOBS):
            return False
    if for_write:
        # Writes under ~/.claude/ allowed ONLY for Claude Code's own auto-memory Markdown files
        return (
            len(parts) >= 4
            and parts[0] == "projects"
            and parts[2] == "memory"
            and parts[-1].casefold().endswith(".md")
        )
    if parts[0] == "skills":
        return True
    if parts[0] == "plugins" and "skills" in parts[1:]:
        return True
    if len(parts) >= 3 and parts[0] == "projects" and parts[2] in ("memory", "tool-results"):
        return True
    if len(parts) >= 4 and parts[0] == "projects" and parts[3] == "tool-results":
        return True
    return False
# Hard exit-2 secret basenames (always denied even at desk); softer *secret*/*credentials*
# patterns are left to policy.py Tier 2 so legitimate code like secret_manager.py is usable.
SECRET_BASENAME_GLOBS = (
    ".env", ".env*", "*.pem", "*.key", "*.p12", "*.pfx", "*.jks", "*.keystore",
    "*id_rsa*", "*id_ed25519*", "*id_ecdsa*",
    ".netrc", ".git-credentials", ".npmrc", ".pypirc",
    ".credentials.json", ".claude.json",
)
# Tools that may safely fail-open if daemon is momentarily unavailable on a hidden managed PTY
_MANAGED_PTY_FAILOPEN_TOOLS = frozenset({"mcp__watch-channel__reply", "WebSearch", "ToolSearch"})
# Git global options that consume a separate following argument before the subcommand
_GIT_FLAGS_WITH_ARG = frozenset({"-c", "-C", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env"})


def _opt_str(d: dict[str, Any], key: str, default: str = "") -> str:
    val = d.get(key)
    return default if val is None else str(val)


def _opt_dict(d: dict[str, Any], key: str) -> dict[str, Any]:
    val = d.get(key)
    return val if isinstance(val, dict) else {}


def _run_dir() -> Path:
    return Path(os.environ.get("CLAUDE_WATCH_RUN_DIR") or (Path.home() / ".claude-watch-run"))


def _home_dir() -> Path:
    return Path(os.environ.get("CLAUDE_WATCH_HOME") or (Path.home() / ".claude-watch"))


def _socket_path() -> Path:
    return _run_dir() / "bridge.sock"


def _desk_presence_path() -> Path:
    return _run_dir() / "at_desk"


def _encode_capped_payload(payload: dict[str, Any], max_bytes: int = 900_000) -> bytes:
    raw = (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")
    if len(raw) <= max_bytes:
        return raw
    if "tool_input" in payload:
        capped = {**payload, "tool_input": {"_oversized": True}}
    elif "raw" in payload:
        capped = {**payload, "raw": {"_oversized": True}}
    elif "last_assistant_message" in payload:
        capped = {**payload, "last_assistant_message": str(payload.get("last_assistant_message") or "")[:16_000]}
    else:
        capped = {"kind": payload.get("kind", "unknown"), "_oversized": True}
    return (json.dumps(capped, ensure_ascii=False) + "\n").encode("utf-8")


def _send_and_ack(sock_path: Path, payload: dict[str, Any], timeout_s: float = 0.8) -> None:
    if not sock_path.exists():
        return
    deadline = time.monotonic() + max(0.01, timeout_s)
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            rem = deadline - time.monotonic()
            if rem <= 0:
                return
            s.settimeout(rem)
            s.connect(str(sock_path))
            raw = _encode_capped_payload(payload)
            rem = deadline - time.monotonic()
            if rem <= 0:
                return
            s.settimeout(rem)
            s.sendall(raw)
            # Wait briefly for 1-byte daemon ack so /proc/<pid> exists during SO_PEERCRED inspection
            rem = deadline - time.monotonic()
            if rem > 0:
                s.settimeout(rem)
                try:
                    s.recv(1)
                except OSError:
                    pass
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
    # Normalize subshell/grouping/newline boundaries into ';' separators so nested `$(git push -f)` is caught
    normalized = re.sub(r"\$\(|[()`{}\r\n]", " ; ", cmd)
    try:
        lexer = shlex.shlex(normalized, posix=True, punctuation_chars=";&|")
        lexer.whitespace_split = True
        tokens = list(lexer)
    except ValueError:
        tokens = re.split(r"(\s+|&&|\|\||[;|&])", normalized)
        tokens = [t for t in tokens if t and not t.isspace()]

    in_git = False
    subcmd: str | None = None
    skip_next_git_arg = False
    for tok in tokens:
        if tok in ("&&", "||", ";", "|", "&") or all(ch in ";&|" for ch in tok):
            in_git = False
            subcmd = None
            skip_next_git_arg = False
            continue
        if not in_git:
            base = os.path.basename(tok).lower()
            if base == "git":
                in_git = True
                subcmd = None
                skip_next_git_arg = False
            continue
        if subcmd is None:
            if skip_next_git_arg:
                skip_next_git_arg = False
                continue
            if tok in _GIT_FLAGS_WITH_ARG:
                skip_next_git_arg = True
                continue
            if tok.startswith("-"):
                continue
            subcmd = tok.lower()
            continue
        if subcmd != "push":
            continue
        if tok in ("--force", "--force-with-lease", "--force-if-includes"):
            return True
        if tok.startswith(("--force=", "--force-with-lease=", "--force-if-includes=")):
            return True
        if tok.startswith("-") and not tok.startswith("--") and "f" in tok[1:]:
            return True
        if tok.startswith("+") and len(tok) > 1:
            return True
    return False


def _is_under_dir(path_real: str, root_real: str) -> bool:
    if not path_real or not root_real:
        return False
    p = path_real.rstrip("/").casefold()
    r = root_real.rstrip("/").casefold()
    return p == r or p.startswith(r + "/")


def _path_hits_secret(raw_val: str, cwd: str = "") -> bool:
    expanded = os.path.expanduser(os.path.expandvars(raw_val)).replace("\\", "/")
    candidates = [expanded]
    try:
        if not os.path.isabs(expanded) and cwd:
            joined = os.path.join(cwd, expanded)
            candidates.append(joined.replace("\\", "/"))
            candidates.append(os.path.realpath(joined).replace("\\", "/"))
            parent = os.path.dirname(joined)
            if parent:
                candidates.append(os.path.realpath(parent).replace("\\", "/"))
        else:
            candidates.append(os.path.realpath(expanded).replace("\\", "/"))
            parent = os.path.dirname(expanded)
            if parent:
                candidates.append(os.path.realpath(parent).replace("\\", "/"))
    except OSError:
        pass

    cw_home_real = ""
    cw_run_real = ""
    home_real = ""
    try:
        cw_home_real = os.path.realpath(str(_home_dir())).replace("\\", "/")
        cw_run_real = os.path.realpath(str(_run_dir())).replace("\\", "/")
        home_real = os.path.realpath(str(Path.home())).replace("\\", "/")
    except OSError:
        pass

    sensitive_user_dirs = [
        f"{home_real}/.config/gh",
        f"{home_real}/.config/gcloud",
        f"{home_real}/.docker/config.json",
    ] if home_real else []

    for p in candidates:
        low = p.casefold()
        if "/etc/claude-code" in low:
            return True
        if _WIN_APPDATA_RE.match(p):
            return True
        if _is_under_dir(p, cw_home_real) or _is_under_dir(p, cw_run_real):
            return True
        if any(_is_under_dir(p, sdir) for sdir in sensitive_user_dirs):
            return True
        parts = [seg.casefold() for seg in Path(p).parts]
        if any(seg in SENSITIVE_DIR_SEGMENTS for seg in parts):
            return True
        for seg in parts:
            if not seg or seg in ("/", ".", ".."):
                continue
            if any(fnmatch.fnmatch(seg, pat.casefold()) for pat in SECRET_BASENAME_GLOBS):
                return True
    return False


def handle_permission_request(sock_path: Path, payload: dict[str, Any]) -> int:
    _send_and_ack(
        sock_path,
        {
            "kind": "hook_permission_request",
            "session_id": _opt_str(payload, "session_id"),
            "tool_use_id": _opt_str(payload, "tool_use_id"),
            "tool_name": _opt_str(payload, "tool_name"),
            "tool_input": _opt_dict(payload, "tool_input"),
            "cwd": _opt_str(payload, "cwd"),
            "is_managed_pty": os.environ.get("CLAUDE_WATCH_MANAGED_PTY") == "1",
        },
    )
    return 0


def handle_post_tool_use(sock_path: Path, payload: dict[str, Any]) -> int:
    ti = _opt_dict(payload, "tool_input")
    fp = _opt_str(ti, "file_path") or _opt_str(ti, "path")
    _send_and_ack(
        sock_path,
        {
            "kind": "hook_post_tool_use",
            "session_id": _opt_str(payload, "session_id"),
            "tool_use_id": _opt_str(payload, "tool_use_id"),
            "tool_name": _opt_str(payload, "tool_name"),
            "file_path": fp,
            "cwd": _opt_str(payload, "cwd"),
        },
    )
    return 0


def _send_and_read_json(sock_path: Path, payload: dict[str, Any], timeout_s: float = 550.0) -> dict[str, Any] | None:
    if not sock_path.exists():
        return None
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(2.0)
            s.connect(str(sock_path))
            raw = _encode_capped_payload(payload)
            s.sendall(raw)
            deadline = time.monotonic() + max(0.5, timeout_s)
            buf = b""
            while b"\n" not in buf and len(buf) < 65_536:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    return None
                s.settimeout(rem)
                chunk = s.recv(4096)
                if not chunk:
                    break
                buf += chunk
        if not buf.strip():
            return None
        val = json.loads(buf.split(b"\n", 1)[0].decode("utf-8"))
        return val if isinstance(val, dict) else None
    except (OSError, ValueError):
        return None


def _emit_pretool_decision(decision: str, reason: str = "") -> None:
    if decision not in ("allow", "deny", "ask"):
        return
    out: dict[str, Any] = {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": decision,
        }
    }
    if reason:
        out["hookSpecificOutput"]["permissionDecisionReason"] = reason[:400]
    sys.stdout.write(json.dumps(out, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def handle_message_display(sock_path: Path, payload: dict[str, Any]) -> int:
    # Fail-open non-blocking display hook: hard 50ms ceiling, always exit 0!
    _send_and_ack(
        sock_path,
        {"kind": "hook_message_display", "raw": payload},
        timeout_s=0.05,
    )
    return 0


def handle_pre_tool_use(payload: dict[str, Any], sock_path: Path | None = None) -> int:
    tool_name = _opt_str(payload, "tool_name")
    raw_ti = payload.get("tool_input")
    tool_input = raw_ti if isinstance(raw_ti, dict) else {}
    cwd = _opt_str(payload, "cwd")
    is_managed_pty = os.environ.get("CLAUDE_WATCH_MANAGED_PTY") == "1"

    if tool_name == "Bash":
        cmd = _opt_str(tool_input, "command")
        if _is_force_push_command(cmd):
            sys.stderr.write("Blocked by Claude Watch PreToolUse policy: force git push is denied.\n")
            return 2
        if SENSITIVE_BASH_RE.search(strip_safe_claude_bash_refs(cmd)):
            sys.stderr.write("Blocked by Claude Watch PreToolUse policy: sensitive credential path referenced.\n")
            return 2
    else:
        # Check Glob's `pattern` as a path glob, but NOT Grep's regex `pattern` (so searching code for "secret" works!)
        keys = ("file_path", "path", "notebook_path", "glob", "pattern") if tool_name == "Glob" else ("file_path", "path", "notebook_path", "glob")
        for_write = tool_name in ("Write", "Edit", "MultiEdit", "NotebookEdit")
        for key in keys:
            val = tool_input.get(key)
            if isinstance(val, str) and val:
                if for_write and os.path.basename(val.replace("\\", "/")).casefold() == ".mcp.json":
                    sys.stderr.write(f"Blocked by Claude Watch PreToolUse policy: sensitive path/pattern ({key})\n")
                    return 2
                if _path_hits_secret(val, cwd=cwd):
                    if is_safe_claude_runtime_path(val, cwd=cwd, for_write=for_write):
                        continue
                    sys.stderr.write(f"Blocked by Claude Watch PreToolUse policy: sensitive path/pattern ({key})\n")
                    return 2

    # Converged v2: optional PreToolUse long-poll for exact tool_use_id + untruncated tool_input!
    if os.environ.get("CLAUDE_WATCH_PRETOOL_LONGPOLL", "0") == "1" and sock_path is not None:
        # Desk presence bypass applies ONLY to interactive terminal sessions (never hidden managed PTYs)
        if not is_managed_pty and _desk_presence_path().exists():
            return 0
        resp = _send_and_read_json(
            sock_path,
            {
                "kind": "hook_pre_tool_poll",
                "session_id": _opt_str(payload, "session_id"),
                "tool_use_id": _opt_str(payload, "tool_use_id"),
                "tool_name": tool_name,
                "tool_input": tool_input,
                "cwd": cwd,
                "bridge_session_id": os.environ.get("CLAUDE_CODE_BRIDGE_SESSION_ID") or "",
                "is_managed_pty": is_managed_pty,
            },
            timeout_s=550.0,
        )
        if isinstance(resp, dict):
            decision = _opt_str(resp, "decision")
            reason = _opt_str(resp, "reason")
            if decision in ("allow", "deny", "ask"):
                _emit_pretool_decision(decision, reason)
            elif is_managed_pty and tool_name not in _MANAGED_PTY_FAILOPEN_TOOLS:
                # Managed PTY must NEVER fall through silently with empty stdout!
                _emit_pretool_decision("deny", f"Watch policy returned unexpected decision ({decision or 'empty'}).")
        elif is_managed_pty and tool_name not in _MANAGED_PTY_FAILOPEN_TOOLS:
            # Hidden managed PTY has no terminal to answer a prompt; fail closed instead of wedging!
            _emit_pretool_decision("deny", "Watch bridge unavailable for hidden managed session.")
    return 0


def handle_stop(sock_path: Path, payload: dict[str, Any]) -> int:
    last_msg = _opt_str(payload, "last_assistant_message")[:16_000]
    _send_and_ack(
        sock_path,
        {
            "kind": "hook_stop",
            "session_id": _opt_str(payload, "session_id"),
            "cwd": _opt_str(payload, "cwd"),
            "last_assistant_message": last_msg,
            "summary": "Turn complete.",
        },
    )
    return 0


def handle_notification(sock_path: Path, payload: dict[str, Any]) -> int:
    _send_and_ack(
        sock_path,
        {
            "kind": "hook_notification",
            "session_id": _opt_str(payload, "session_id"),
            "cwd": _opt_str(payload, "cwd"),
            "notification_type": _opt_str(payload, "notification_type"),
            "message": _opt_str(payload, "message"),
        },
    )
    return 0


def handle_user_prompt_submit(sock_path: Path, payload: dict[str, Any]) -> int:
    """Stamp turn start on PC prompts without ever forwarding prompt content or writing stdout."""
    _send_and_ack(
        sock_path,
        {
            "kind": "hook_user_prompt_submit",
            "session_id": _opt_str(payload, "session_id"),
            "cwd": _opt_str(payload, "cwd"),
        },
        timeout_s=0.2,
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
        rc = handle_pre_tool_use(payload, sock_path=sock_path)
    elif mode == "message_display":
        rc = handle_message_display(sock_path, payload)
    elif mode == "stop":
        rc = handle_stop(sock_path, payload)
    elif mode == "notification":
        rc = handle_notification(sock_path, payload)
    elif mode == "user_prompt_submit":
        rc = handle_user_prompt_submit(sock_path, payload)
    else:
        rc = 0
    sys.exit(rc)


if __name__ == "__main__":
    main()
