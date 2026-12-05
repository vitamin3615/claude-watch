#!/usr/bin/env bash
# Launch interactive Goal B (Code mode) Claude Code session in an isolated git worktree
# created OUTSIDE dot-prefixed directories ($HOME/claude-watch-worktrees), with co-running
# `/remote-control`, scoped `--settings` watch hooks/sandbox, `--strict-mcp-config`,
# and isolated `python3 -I` MCP shim.
set -euo pipefail

PROJECT_DIR="$(realpath -e "${1:-$PWD}")"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HOST_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
PYTHON_BIN="${CLAUDE_WATCH_PYTHON:-$HOST_DIR/../.venv/bin/python3}"
if [[ ! -x "$PYTHON_BIN" ]]; then
  echo "[launch_code] Error: install the venv first (.venv/bin/python3 missing)." >&2
  exit 1
fi

if ! git -C "$PROJECT_DIR" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  echo "[launch_code] Error: $PROJECT_DIR is not a git repository." >&2
  exit 1
fi

WORKTREE_BASE="${CLAUDE_WATCH_WORKTREE_BASE:-$HOME/claude-watch-worktrees}"
mkdir -p "$WORKTREE_BASE"
STAMP="$(date +%Y%m%d-%H%M%S)"
REPO_NAME="$(basename "$PROJECT_DIR" | tr -cd 'A-Za-z0-9._-')"
WORKTREE_DIR="$WORKTREE_BASE/${REPO_NAME}-${STAMP}"
BRANCH_NAME="watch/${REPO_NAME}-${STAMP}"

echo "[launch_code] Creating isolated worktree: $WORKTREE_DIR"
git -C "$PROJECT_DIR" worktree add -b "$BRANCH_NAME" "$WORKTREE_DIR" HEAD

SESSION_NAME="${CLAUDE_WATCH_SESSION_NAME:-watch-code-${REPO_NAME}}"
MCP_JSON="$(mktemp /tmp/claude-watch-mcp-XXXXXX.json)"
SETTINGS_JSON="$(mktemp /tmp/claude-watch-settings-XXXXXX.json)"
chmod 600 "$MCP_JSON" "$SETTINGS_JSON"
trap 'rm -f "$MCP_JSON" "$SETTINGS_JSON"' EXIT

CW_HOME="${CLAUDE_WATCH_HOME:-$HOME/.claude-watch}"
CW_RUN="${CLAUDE_WATCH_RUN_DIR:-$HOME/.claude-watch-run}"

# Safe JSON generation via python3 -I (zero bash heredoc injection; watch policy scoped via --settings!)
"$PYTHON_BIN" -I - "$MCP_JSON" "$SETTINGS_JSON" "$PYTHON_BIN" "$WORKTREE_DIR" "$CW_HOME" "$CW_RUN" <<'PY'
import json, shlex, sys
mcp_path, settings_path, py_bin, wt_dir, cw_home, cw_run = sys.argv[1:7]

mcp_cfg = {
    "mcpServers": {
        "watch-channel": {
            "command": py_bin,
            "args": ["-I", "-m", "claude_watch.mcp_shim"],
            "env": {
                "CLAUDE_WATCH_HOME": cw_home,
                "CLAUDE_WATCH_RUN_DIR": cw_run,
                "CLAUDE_WATCH_MODE": "code",
                "CLAUDE_WATCH_WORKTREE": wt_dir,
            },
        }
    }
}
with open(mcp_path, "w", encoding="utf-8") as f:
    json.dump(mcp_cfg, f, indent=2)

def hook_cmd(sub: str) -> str:
    return f"cd / && CLAUDE_WATCH_RUN_DIR={shlex.quote(cw_run)} {shlex.quote(py_bin)} -I -m claude_watch.hooks {sub}"

settings_cfg = {
    "permissions": {
        "defaultMode": "default",
        "allow": ["mcp__watch-channel__reply"],
        "deny": [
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
        ],
    },
    "sandbox": {
        "enabled": True,
        "autoAllowBashIfSandboxed": False,
        "allowUnsandboxedCommands": False,
    },
    "hooks": {
        "PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": hook_cmd("pre_tool_use"), "timeout": 2}]}],
        "PermissionRequest": [{"matcher": "*", "hooks": [{"type": "command", "command": hook_cmd("permission_request"), "timeout": 2}]}],
        "PostToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": hook_cmd("post_tool_use"), "timeout": 2}]}],
        "Stop": [{"matcher": "*", "hooks": [{"type": "command", "command": hook_cmd("stop"), "timeout": 2}]}],
        "Notification": [{"matcher": "*", "hooks": [{"type": "command", "command": hook_cmd("notification"), "timeout": 2}]}],
    },
}
with open(settings_path, "w", encoding="utf-8") as f:
    json.dump(settings_cfg, f, indent=2)
PY

export DISABLE_AUTOUPDATER=1
echo "[launch_code] Starting interactive Claude Code in worktree: $WORKTREE_DIR"
echo "[launch_code] Remember: keep the out-of-sandbox bridge daemon running!"
cd "$WORKTREE_DIR"
# Run without `exec` so the EXIT trap cleans up temp JSON files cleanly on exit
claude \
  --permission-mode default \
  --remote-control "$SESSION_NAME" \
  --settings "$SETTINGS_JSON" \
  --strict-mcp-config \
  --mcp-config "$MCP_JSON" \
  --dangerously-load-development-channels server:watch-channel
