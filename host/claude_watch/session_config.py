"""Write the per-session MCP config and scoped settings (hooks, deny rules) used by the launch scripts.

Run by launch_code.ps1 / launch_chat.ps1 with the venv interpreter:
    python.exe -I -m claude_watch.session_config <code|chat> <out_dir> <worktree_dir>
Writes <out_dir>/mcp.json and <out_dir>/settings.json (and CLAUDE.md into the chat directory).
Hook commands run in Claude Code's default Windows hook shell (Git Bash); the interpreter path uses
forward slashes and stays unquoted when it has no spaces, so it also parses in PowerShell and cmd.
"""
from __future__ import annotations

import json
import shlex
import sys
from pathlib import Path
from typing import Any

from claude_watch.config import HostConfig

CODE_DENY_RULES = [
    "Read(**/.env)", "Read(**/.env.*)", "Read(**/*.pem)", "Read(**/*.key)",
    "Read(**/*id_rsa*)", "Read(**/*id_ed25519*)",
    "Read(~/.ssh/**)", "Read(~/.aws/**)", "Read(~/.gnupg/**)",
    "Read(~/.claude-watch/**)", "Read(~/.claude-watch-run/**)",
    "Grep(~/.ssh/**)", "Grep(~/.aws/**)",
    "Grep(~/.claude-watch/**)", "Grep(~/.claude-watch-run/**)",
    "Glob(~/.ssh/**)", "Glob(~/.claude-watch/**)", "Glob(~/.claude-watch-run/**)",
    "Edit(**/.env)", "Edit(**/.env.*)", "Edit(**/.claude/**)", "Edit(**/.git/**)",
    "Edit(**/.husky/**)", "Edit(**/.github/workflows/**)",
    "Edit(~/.claude-watch/**)", "Edit(~/.claude-watch-run/**)",
    "MultiEdit(**/.env)", "MultiEdit(**/.env.*)", "MultiEdit(**/.claude/**)", "MultiEdit(**/.git/**)",
    "MultiEdit(**/.husky/**)", "MultiEdit(**/.github/workflows/**)",
    "MultiEdit(~/.claude-watch/**)", "MultiEdit(~/.claude-watch-run/**)",
    "Write(**/.env)", "Write(**/.env.*)", "Write(**/.claude/**)", "Write(**/.git/**)",
    "Write(**/.husky/**)", "Write(**/.github/workflows/**)",
    "Write(~/.claude-watch/**)", "Write(~/.claude-watch-run/**)",
    "Bash(git push --force*)", "Bash(git push -f*)",
]

CHAT_CLAUDE_MD = """# Watch Speaker Voice Chat Mode (Restricted)
- You are answering general conversational questions spoken by the user on their Samsung Galaxy Watch.
- Always answer via the `reply` tool in 1 to 2 short, plain spoken sentences suitable for a watch speaker.
- Do not output markdown, bullet lists, or code fences unless explicitly asked.
"""


def hook_command(python: str, sub: str) -> str:
    """Build one hook command line.

    python: interpreter path (venv python.exe).
    sub: claude_watch.hooks entrypoint, e.g. "pre_tool_use".
    """
    return f"{shlex.quote(python.replace(chr(92), '/'))} -I -m claude_watch.hooks {sub}"


def _hook(python: str, sub: str) -> list[dict[str, Any]]:
    return [{"matcher": "*", "hooks": [{"type": "command", "command": hook_command(python, sub), "timeout": 2}]}]


def write_session_config(mode: str, out_dir: Path, worktree: Path) -> None:
    """Write mcp.json + settings.json for one watch session.

    mode: "code" (all watch hooks, deny rules, sandbox) or "chat" (Stop hook only, writes CLAUDE.md).
    out_dir: private temp directory the launch script deletes after claude exits.
    worktree: the session working directory the shim registers with the daemon.
    """
    cfg = HostConfig()
    python = sys.executable
    mcp_cfg = {
        "mcpServers": {
            "watch-channel": {
                "command": python,
                "args": ["-I", "-m", "claude_watch.mcp_shim"],
                "env": {
                    "CLAUDE_WATCH_HOME": str(cfg.home_dir),
                    "CLAUDE_WATCH_RUN_DIR": str(cfg.runtime_dir),
                    "CLAUDE_WATCH_MODE": mode,
                    "CLAUDE_WATCH_WORKTREE": str(worktree),
                },
            }
        }
    }
    if mode == "code":
        settings_cfg: dict[str, Any] = {
            "permissions": {
                "defaultMode": "default",
                "allow": ["mcp__watch-channel__reply"],
                "deny": CODE_DENY_RULES,
            },
            "sandbox": {
                "enabled": True,
                "autoAllowBashIfSandboxed": False,
                "allowUnsandboxedCommands": False,
            },
            "hooks": {
                "PreToolUse": _hook(python, "pre_tool_use"),
                "PermissionRequest": _hook(python, "permission_request"),
                "PostToolUse": _hook(python, "post_tool_use"),
                "Stop": _hook(python, "stop"),
                "Notification": _hook(python, "notification"),
            },
        }
    else:
        settings_cfg = {
            "permissions": {"defaultMode": "default", "allow": ["mcp__watch-channel__reply"]},
            "hooks": {"Stop": _hook(python, "stop")},
        }
        (worktree / "CLAUDE.md").write_text(CHAT_CLAUDE_MD, encoding="utf-8")

    (out_dir / "mcp.json").write_text(json.dumps(mcp_cfg, indent=2), encoding="utf-8")
    (out_dir / "settings.json").write_text(json.dumps(settings_cfg, indent=2), encoding="utf-8")


if __name__ == "__main__":
    write_session_config(sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3]))
