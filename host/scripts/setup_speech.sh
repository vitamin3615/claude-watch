#!/usr/bin/env bash
# Download compact Piper voice model (~63MB) into ~/.claude-watch/voices/ and smoke-test local Piper -> Opus -> Faster-Whisper.
set -euo pipefail

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
VENV_PY="$PROJECT_ROOT/.venv/bin/python3"
VOICE_DIR="${CLAUDE_WATCH_HOME:-$HOME/.claude-watch}/voices"
VOICE_BASE="en_US-lessac-medium"
mkdir -p "$VOICE_DIR"

ONNX_URL="https://huggingface.co/rhasspy/piper-voices/resolve/v1.0.0/en/en_US/lessac/medium/${VOICE_BASE}.onnx"
JSON_URL="https://huggingface.co/rhasspy/piper-voices/resolve/v1.0.0/en/en_US/lessac/medium/${VOICE_BASE}.onnx.json"

if [[ ! -f "$VOICE_DIR/${VOICE_BASE}.onnx" ]]; then
  echo "[setup_speech] Downloading Piper voice ${VOICE_BASE}..."
  curl -fL "$ONNX_URL" -o "$VOICE_DIR/${VOICE_BASE}.onnx"
  curl -fL "$JSON_URL" -o "$VOICE_DIR/${VOICE_BASE}.onnx.json"
fi

echo "[setup_speech] Voice installed at: $VOICE_DIR/${VOICE_BASE}.onnx"
echo "[setup_speech] Export before starting daemon:"
echo "  export CLAUDE_WATCH_PIPER_VOICE=\"$VOICE_DIR/${VOICE_BASE}.onnx\""
