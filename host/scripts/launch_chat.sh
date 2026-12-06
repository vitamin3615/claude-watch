#!/usr/bin/env bash
# Launch interactive Chat mode session inheriting your PC ~/.claude/settings.json,
# plugins, and WebSearch (while keeping --restricted so Bash/code execution stays off).
# Optional: pass `--resume <claude-session-id>` to continue a past Chat conversation.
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
if [[ ! -f "$CHAT_DIR/CLAUDE.md" ]]; then
  cat > "$CHAT_DIR/CLAUDE.md" <<'EOF'
# Watch Speaker Voice Chat Mode
- You are answering conversational questions spoken by the user on their Samsung Galaxy Watch.
- Use WebSearch whenever the user asks about live info (weather, news, current facts).
- Reply concisely in 1 to 2 short plain spoken sentences, each on its own line starting with `>> `.
- Do not output markdown, bullet lists, URLs, or code fences unless explicitly asked.
EOF
fi

RESUME_SID=""
ARGS=("$@")
for ((i = 0; i < ${#ARGS[@]}; i++)); do
  if [[ "${ARGS[$i]}" == "--resume" || "${ARGS[$i]}" == "-r" ]]; then
    if ((i + 1 < ${#ARGS[@]})); then
      RESUME_SID="${ARGS[$((i + 1))]}"
    fi
  fi
done

MCP_JSON=""
SETTINGS_JSON=""
trap 'rm -f "${MCP_JSON:-}" "${SETTINGS_JSON:-}"' EXIT
MCP_JSON="$(mktemp /tmp/claude-watch-chat-mcp-XXXXXX.json)"
SETTINGS_JSON="$(mktemp /tmp/claude-watch-chat-settings-XXXXXX.json)"
chmod 600 "$MCP_JSON" "$SETTINGS_JSON"

CW_HOME="${CLAUDE_WATCH_HOME:-$HOME/.claude-watch}"
CW_RUN="${CLAUDE_WATCH_RUN_DIR:-$HOME/.claude-watch-run}"

MD_HELPER="$SCRIPT_DIR/cw_md_hook"
if [[ ! -x "$MD_HELPER" && -f "$SCRIPT_DIR/cw_md_hook.c" ]] && command -v gcc >/dev/null 2>&1; then
  TMP_BIN="${MD_HELPER}.tmp.$$"
  if gcc -O2 -Wall -Wextra -o "$TMP_BIN" "$SCRIPT_DIR/cw_md_hook.c" 2>/dev/null; then
    mv -f "$TMP_BIN" "$MD_HELPER"
  else
    rm -f "$TMP_BIN"
  fi
fi

"$PYTHON_BIN" -I - "$MCP_JSON" "$SETTINGS_JSON" "$PYTHON_BIN" "$CHAT_DIR" "$CW_HOME" "$CW_RUN" "$MD_HELPER" "$RESUME_SID" <<'PY'
import json, os, shlex, sys
mcp_path, settings_path, py_bin, chat_dir, cw_home, cw_run, md_helper, resume_sid = sys.argv[1:9]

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
                "CLAUDE_WATCH_CLAUDE_SESSION_ID": resume_sid,
            },
        }
    }
}
with open(mcp_path, "w", encoding="utf-8") as f:
    json.dump(mcp_cfg, f, indent=2)

def hook_cmd(sub: str) -> str:
    return f"cd / && CLAUDE_WATCH_RUN_DIR={shlex.quote(cw_run)} CLAUDE_WATCH_HOME={shlex.quote(cw_home)} {shlex.quote(py_bin)} -I -m claude_watch.hooks {sub}"

md_cmd = (
    f"cd / && CLAUDE_WATCH_RUN_DIR={shlex.quote(cw_run)} {shlex.quote(md_helper)}"
    if (md_helper and os.path.isfile(md_helper) and os.access(md_helper, os.X_OK))
    else hook_cmd("message_display")
)

settings_cfg = {
    "permissions": {
        "defaultMode": "default",
        "allow": ["mcp__watch-channel__reply", "WebSearch", "ToolSearch"],
    },
    "hooks": {
        "MessageDisplay": [{"hooks": [{"type": "command", "command": md_cmd, "timeout": 2}]}],
        "Stop": [{"matcher": "*", "hooks": [{"type": "command", "command": hook_cmd("stop"), "timeout": 2}]}],
    },
}
with open(settings_path, "w", encoding="utf-8") as f:
    json.dump(settings_cfg, f, indent=2)
PY

export DISABLE_AUTOUPDATER=1
export MCP_PROTOCOL_NEGOTIATION=legacy
echo "[launch_chat] Starting Watch Chat (WebSearch enabled, inherits PC settings) in: $CHAT_DIR"
cd "$CHAT_DIR"
claude \
  --model "${CLAUDE_WATCH_CHAT_MODEL:-haiku}" \
  --effort "${CLAUDE_WATCH_CHAT_EFFORT:-low}" \
  --restricted \
  --tools "WebSearch" \
  --permission-mode default \
  --settings "$SETTINGS_JSON" \
  --strict-mcp-config \
  --mcp-config "$MCP_JSON" \
  --dangerously-load-development-channels server:watch-channel \
  "$@"
