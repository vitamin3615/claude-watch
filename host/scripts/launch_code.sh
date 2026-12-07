#!/usr/bin/env bash
# Launch interactive Goal B (Code mode) Claude Code session in an isolated git worktree
# created OUTSIDE dot-prefixed directories ($HOME/claude-watch-worktrees), with co-running
# `/remote-control`, scoped `--settings` watch hooks/sandbox, and isolated `python3 -I` MCP shim.
set -euo pipefail

PROJECT_DIR="$(realpath -e "$PWD")"
EXTRA_ARGS=()
if [[ $# -gt 0 && -d "$1" ]]; then
  PROJECT_DIR="$(realpath -e "$1")"
  shift
fi
if [[ $# -gt 0 ]]; then
  EXTRA_ARGS=("$@")
fi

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
STAMP="$(date +%Y%m%d-%H%M%S)-$$"
REPO_NAME="$(basename "$PROJECT_DIR" | tr -cd 'A-Za-z0-9._-')"
WORKTREE_DIR="$WORKTREE_BASE/${REPO_NAME}-${STAMP}"
BRANCH_NAME="watch/${REPO_NAME}-${STAMP}"

MCP_JSON=""
SETTINGS_JSON=""
WORKTREE_CREATED=0
CLAUDE_LAUNCHED=0
cleanup() {
  rm -f "${MCP_JSON:-}" "${SETTINGS_JSON:-}"
  if [[ "$WORKTREE_CREATED" -eq 1 && "$CLAUDE_LAUNCHED" -eq 0 ]]; then
    git -C "$PROJECT_DIR" worktree remove --force "$WORKTREE_DIR" >/dev/null 2>&1 || true
    git -C "$PROJECT_DIR" branch -D "$BRANCH_NAME" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

echo "[launch_code] Creating isolated worktree: $WORKTREE_DIR"
git -C "$PROJECT_DIR" worktree add -b "$BRANCH_NAME" "$WORKTREE_DIR" HEAD
WORKTREE_CREATED=1

SESSION_NAME="${CLAUDE_WATCH_SESSION_NAME:-watch-code-${REPO_NAME}}"
MCP_JSON="$(mktemp /tmp/claude-watch-mcp-XXXXXX.json)"
SETTINGS_JSON="$(mktemp /tmp/claude-watch-settings-XXXXXX.json)"
chmod 600 "$MCP_JSON" "$SETTINGS_JSON"

CW_HOME="${CLAUDE_WATCH_HOME:-$HOME/.claude-watch}"
CW_RUN="${CLAUDE_WATCH_RUN_DIR:-$HOME/.claude-watch-run}"

# Compile fast <1ms C MessageDisplay helper atomically if gcc is available
MD_HELPER="$SCRIPT_DIR/cw_md_hook"
if [[ ! -x "$MD_HELPER" && -f "$SCRIPT_DIR/cw_md_hook.c" ]] && command -v gcc >/dev/null 2>&1; then
  TMP_BIN="${MD_HELPER}.tmp.$$"
  if gcc -O2 -Wall -Wextra -o "$TMP_BIN" "$SCRIPT_DIR/cw_md_hook.c" 2>/dev/null; then
    mv -f "$TMP_BIN" "$MD_HELPER"
  else
    rm -f "$TMP_BIN"
  fi
fi

# Safe JSON generation via python3 -I
"$PYTHON_BIN" -I - "$MCP_JSON" "$SETTINGS_JSON" "$PYTHON_BIN" "$WORKTREE_DIR" "$CW_HOME" "$CW_RUN" "$MD_HELPER" "$HOST_DIR" <<'PY'
import json, os, shlex, sys
mcp_path, settings_path, py_bin, wt_dir, cw_home, cw_run, md_helper, host_dir = sys.argv[1:9]
sys.path.insert(0, host_dir)
from pathlib import Path
from claude_watch.sessions import build_watch_code_permissions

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

def hook_cmd(sub: str, extra_env: str = "") -> str:
    env_part = f"CLAUDE_WATCH_RUN_DIR={shlex.quote(cw_run)} CLAUDE_WATCH_HOME={shlex.quote(cw_home)}"
    if extra_env:
        env_part = f"{env_part} {extra_env}"
    return f"cd / && {env_part} {shlex.quote(py_bin)} -I -m claude_watch.hooks {sub}"

md_cmd = (
    f"cd / && CLAUDE_WATCH_RUN_DIR={shlex.quote(cw_run)} {shlex.quote(md_helper)}"
    if (md_helper and os.path.isfile(md_helper) and os.access(md_helper, os.X_OK))
    else hook_cmd("message_display")
)

perms = build_watch_code_permissions(Path(cw_home), Path(cw_run))
perms["defaultMode"] = "default"

settings_cfg = {
    "remoteControlAtStartup": True,
    "permissions": perms,
    "sandbox": {
        "enabled": True,
        "autoAllowBashIfSandboxed": False,
        "allowUnsandboxedCommands": False,
    },
    "hooks": {
        "PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": hook_cmd("pre_tool_use", "CLAUDE_WATCH_PRETOOL_LONGPOLL=1"), "timeout": 560}]}],
        "MessageDisplay": [{"hooks": [{"type": "command", "command": md_cmd, "timeout": 2}]}],
        "UserPromptSubmit": [{"hooks": [{"type": "command", "command": hook_cmd("user_prompt_submit"), "timeout": 2}]}],
        "PostToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": hook_cmd("post_tool_use"), "timeout": 2}]}],
        "Stop": [{"matcher": "*", "hooks": [{"type": "command", "command": hook_cmd("stop"), "timeout": 2}]}],
        "Notification": [{"matcher": "*", "hooks": [{"type": "command", "command": hook_cmd("notification"), "timeout": 2}]}],
    },
}
with open(settings_path, "w", encoding="utf-8") as f:
    json.dump(settings_cfg, f, indent=2)
PY

export DISABLE_AUTOUPDATER=1
export MCP_PROTOCOL_NEGOTIATION=legacy
echo "[launch_code] Starting interactive Claude Code (v2 MessageDisplay + PreToolUse long-poll) in worktree: $WORKTREE_DIR"
echo "[launch_code] Remember: keep the out-of-sandbox bridge daemon running!"
cd "$WORKTREE_DIR"
CLAUDE_LAUNCHED=1
claude \
  --model "${CLAUDE_WATCH_CODE_MODEL:-sonnet}" \
  --effort "${CLAUDE_WATCH_CODE_EFFORT:-medium}" \
  --permission-mode default \
  --remote-control "$SESSION_NAME" \
  --settings "$SETTINGS_JSON" \
  --strict-mcp-config \
  --mcp-config "$MCP_JSON" \
  --dangerously-load-development-channels server:watch-channel \
  "${EXTRA_ARGS[@]}"
