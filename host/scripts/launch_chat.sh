#!/usr/bin/env bash
# Launch ultrafast isolated Goal A (Chat Restricted mode) session in an empty directory
# with ZERO built-in tools (`--restricted --tools ""`), fast `--effort low`, scoped `--settings`,
# and ONLY the watch-channel reply tool.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HOST_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
PYTHON_BIN="${CLAUDE_WATCH_PYTHON:-$HOST_DIR/../.venv/bin/python3}"
if [[ ! -x "$PYTHON_BIN" ]]; then
  echo "[launch_chat] Error: install the venv first (.venv/bin/python3 missing)." >&2
  exit 1
fi

CHAT_DIR="${CLAUDE_WATCH_CHAT_DIR:-$HOME/claude-watch-chat-empty}"
mkdir -p "$CHAT_DIR"
cat > "$CHAT_DIR/CLAUDE.md" <<'EOF'
# Watch Speaker Voice Chat Mode (Restricted)
- You are answering general conversational questions spoken by the user on their Samsung Galaxy Watch.
- Always answer via the `reply` tool in 1 to 2 short, plain spoken sentences suitable for a watch speaker.
- Do not output markdown, bullet lists, or code fences unless explicitly asked.
EOF

MCP_JSON="$(mktemp /tmp/claude-watch-chat-mcp-XXXXXX.json)"
SETTINGS_JSON="$(mktemp /tmp/claude-watch-chat-settings-XXXXXX.json)"
chmod 600 "$MCP_JSON" "$SETTINGS_JSON"
trap 'rm -f "$MCP_JSON" "$SETTINGS_JSON"' EXIT

CW_HOME="${CLAUDE_WATCH_HOME:-$HOME/.claude-watch}"
CW_RUN="${CLAUDE_WATCH_RUN_DIR:-$HOME/.claude-watch-run}"

"$PYTHON_BIN" -I - "$MCP_JSON" "$SETTINGS_JSON" "$PYTHON_BIN" "$CHAT_DIR" "$CW_HOME" "$CW_RUN" <<'PY'
import json, shlex, sys
mcp_path, settings_path, py_bin, chat_dir, cw_home, cw_run = sys.argv[1:7]

mcp_cfg = {
    "mcpServers": {
        "watch-channel": {
            "command": py_bin,
            "args": ["-I", "-m", "claude_watch.mcp_shim"],
            "env": {
                "CLAUDE_WATCH_HOME": cw_home,
                "CLAUDE_WATCH_RUN_DIR": cw_run,
                "CLAUDE_WATCH_MODE": "chat",
                "CLAUDE_WATCH_WORKTREE": chat_dir,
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
    },
    "hooks": {
        "Stop": [{"matcher": "*", "hooks": [{"type": "command", "command": hook_cmd("stop"), "timeout": 2}]}],
    },
}
with open(settings_path, "w", encoding="utf-8") as f:
    json.dump(settings_cfg, f, indent=2)
PY

export DISABLE_AUTOUPDATER=1
echo "[launch_chat] Starting fast locked-down Chat (Restricted) session in: $CHAT_DIR"
cd "$CHAT_DIR"
claude \
  --model "${CLAUDE_WATCH_CHAT_MODEL:-claude-sonnet-5-5}" \
  --effort "${CLAUDE_WATCH_CHAT_EFFORT:-low}" \
  --restricted \
  --tools "" \
  --permission-mode default \
  --settings "$SETTINGS_JSON" \
  --strict-mcp-config \
  --mcp-config "$MCP_JSON" \
  --dangerously-load-development-channels server:watch-channel
