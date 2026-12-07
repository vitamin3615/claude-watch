#!/usr/bin/env bash
# Install Claude Watch Host Bridge as a self-contained, repo-independent runtime in
# ~/.local/share/claude-watch (plus ~/.local/bin/{cw,claude-watch-*} and systemd --user).
#
# After running this script, you can freely delete the cloned git repository folder
# (e.g. Temp/claude-watch) without breaking the background daemon or CLI tools!
#
# To upgrade later: git clone / pull anywhere -> run ./host/scripts/install_host.sh -> delete clone.
#
# Usage:
#   ./host/scripts/install_host.sh [--install-dir DIR] [--bin-dir DIR] [--python BIN] [--no-systemd] [--no-speech]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HOST_SRC="$(cd "$SCRIPT_DIR/.." && pwd)"
REPO_ROOT="$(cd "$HOST_SRC/.." && pwd)"

INSTALL_DIR="${CLAUDE_WATCH_INSTALL_DIR:-$HOME/.local/share/claude-watch}"
BIN_DIR="${CLAUDE_WATCH_BIN_DIR:-$HOME/.local/bin}"
PYTHON_BIN="${CLAUDE_WATCH_INSTALL_PYTHON:-}"
WITH_SYSTEMD=1
WITH_SPEECH=1

while [[ $# -gt 0 ]]; do
  case "$1" in
    --install-dir)
      INSTALL_DIR="$2"
      shift 2
      ;;
    --bin-dir)
      BIN_DIR="$2"
      shift 2
      ;;
    --python)
      PYTHON_BIN="$2"
      shift 2
      ;;
    --no-systemd)
      WITH_SYSTEMD=0
      shift
      ;;
    --no-speech)
      WITH_SPEECH=0
      shift
      ;;
    -h|--help)
      sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      echo "[install_host] Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

# 1. Pick a Python >= 3.11 interpreter with working venv + ensurepip
pick_python() {
  local cand
  for cand in "$PYTHON_BIN" "$(command -v python3 2>/dev/null || true)" \
    "$(command -v python3.13 2>/dev/null || true)" \
    "$(command -v python3.12 2>/dev/null || true)" \
    "$(command -v python3.11 2>/dev/null || true)" \
    /usr/bin/python3; do
    [[ -n "$cand" && -x "$cand" ]] || continue
    if "$cand" -c 'import sys, venv, ensurepip; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)' 2>/dev/null; then
      echo "$cand"
      return 0
    fi
  done
  return 1
}

if ! PYTHON_BIN="$(pick_python)"; then
  echo "[install_host] Error: need Python >= 3.11 with venv + ensurepip (install python3-venv or use conda/pyenv)." >&2
  exit 1
fi

mkdir -p "$INSTALL_DIR" "$BIN_DIR"
INSTALL_DIR="$(realpath -e "$INSTALL_DIR")"
BIN_DIR="$(realpath -e "$BIN_DIR")"

echo "[install_host] Installing self-contained runtime into: $INSTALL_DIR"
echo "[install_host] Using Python: $PYTHON_BIN"

# 2. Create or reuse isolated .venv inside INSTALL_DIR (never editable!)
VENV_DIR="$INSTALL_DIR/.venv"
if [[ ! -x "$VENV_DIR/bin/python3" ]]; then
  "$PYTHON_BIN" -m venv "$VENV_DIR"
fi

VENV_PY="$VENV_DIR/bin/python3"
VENV_PIP="$VENV_DIR/bin/pip"

"$VENV_PIP" install --upgrade pip >/dev/null

# Install dependencies + non-editable wheel so zero references point back to REPO_ROOT
EXTRAS=""
if [[ "$WITH_SPEECH" -eq 1 ]]; then
  EXTRAS="[speech]"
fi
"$VENV_PIP" install --upgrade "${HOST_SRC}${EXTRAS}"
# Always force-reinstall the local package wheel without touching deps so same-version commits update cleanly
"$VENV_PIP" install --force-reinstall --no-deps "$HOST_SRC"

# Remove any stale editable finder files if upgrading from an older editable venv
rm -f "$VENV_DIR"/lib/python*/site-packages/__editable__.claude_watch_host* 2>/dev/null || true

# Verify installed module resolves strictly inside INSTALL_DIR/.venv (zero dependency on REPO_ROOT)
INSTALLED_PKG_PATH="$("$VENV_PY" -I -c 'import claude_watch, pathlib; print(pathlib.Path(claude_watch.__file__).resolve())')"
case "$INSTALLED_PKG_PATH" in
  "$VENV_DIR"/*)
    echo "[install_host] Verified standalone package: $INSTALLED_PKG_PATH"
    ;;
  *)
    echo "[install_host] Error: claude_watch resolved outside $VENV_DIR ($INSTALLED_PKG_PATH)!" >&2
    exit 1
    ;;
esac

# 3. Copy runtime scripts and compile cw_md_hook directly into INSTALL_DIR
DEST_SCRIPTS="$INSTALL_DIR/host/scripts"
mkdir -p "$DEST_SCRIPTS"
for fn in cw pair_watch.py revoke_watch.py setup_relay.py setup_notify.py launch_chat.sh launch_code.sh cw_md_hook.c; do
  if [[ -f "$SCRIPT_DIR/$fn" ]]; then
    cp -f "$SCRIPT_DIR/$fn" "$DEST_SCRIPTS/$fn"
  fi
done
chmod +x "$DEST_SCRIPTS"/cw "$DEST_SCRIPTS"/launch_*.sh "$DEST_SCRIPTS"/*.py 2>/dev/null || true

if command -v gcc >/dev/null 2>&1 && [[ -f "$DEST_SCRIPTS/cw_md_hook.c" ]]; then
  TMP_MD="$VENV_DIR/bin/cw_md_hook.tmp.$$"
  if gcc -O2 -Wall -Wextra -o "$TMP_MD" "$DEST_SCRIPTS/cw_md_hook.c"; then
    mv -f "$TMP_MD" "$VENV_DIR/bin/cw_md_hook"
    cp -f "$VENV_DIR/bin/cw_md_hook" "$DEST_SCRIPTS/cw_md_hook"
    chmod 755 "$VENV_DIR/bin/cw_md_hook" "$DEST_SCRIPTS/cw_md_hook"
    echo "[install_host] Built C MessageDisplay helper: $VENV_DIR/bin/cw_md_hook"
  else
    rm -f "$TMP_MD"
    echo "[install_host] Warning: gcc failed to compile cw_md_hook; falling back to Python hook." >&2
  fi
fi

# 4. Install ~/.local/bin convenience launchers (all point solely into INSTALL_DIR)
ln -sfn "$DEST_SCRIPTS/cw" "$BIN_DIR/cw"

write_wrapper() {
  local name="$1"
  local script_file="$2"
  local target="$BIN_DIR/$name"
  cat >"$target" <<EOF
#!/usr/bin/env bash
set -euo pipefail
exec "$VENV_PY" "$DEST_SCRIPTS/$script_file" "\$@"
EOF
  chmod 755 "$target"
}

write_wrapper "claude-watch-pair" "pair_watch.py"
write_wrapper "claude-watch-notify" "setup_notify.py"
write_wrapper "claude-watch-relay" "setup_relay.py"
write_wrapper "claude-watch-revoke" "revoke_watch.py"
echo "[install_host] Installed CLI commands in $BIN_DIR: cw, claude-watch-pair, claude-watch-notify, claude-watch-relay, claude-watch-revoke"

# 5. Install or update ~/.config/systemd/user/claude-watch.service (preserving existing Environment= lines)
if [[ "$WITH_SYSTEMD" -eq 1 ]] && command -v systemctl >/dev/null 2>&1; then
  UNIT_DIR="$HOME/.config/systemd/user"
  UNIT_FILE="$UNIT_DIR/claude-watch.service"
  mkdir -p "$UNIT_DIR"

  ENV_LINES=""
  if [[ -f "$UNIT_FILE" ]]; then
    ENV_LINES="$(grep -E '^Environment=' "$UNIT_FILE" || true)"
  fi
  if [[ -z "$ENV_LINES" ]]; then
    # Auto-build PATH containing node/claude/local bin
    CLAUDE_BIN_DIR="$(dirname "$(command -v claude 2>/dev/null || echo /usr/local/bin/claude)")"
    NODE_BIN_DIR="$(dirname "$(command -v node 2>/dev/null || echo /usr/local/bin/node)")"
    SVC_PATH="$NODE_BIN_DIR:$CLAUDE_BIN_DIR:$BIN_DIR:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/lib/wsl/lib"
    ENV_LINES="Environment=\"PATH=$SVC_PATH\""
    for var in NODE_EXTRA_CA_CERTS CURL_CA_BUNDLE SSL_CERT_FILE REQUESTS_CA_BUNDLE; do
      if [[ -n "${!var:-}" ]]; then
        ENV_LINES+=$'\n'"Environment=\"${var}=${!var}\""
      fi
    done
  fi

  TMP_UNIT="${UNIT_FILE}.tmp.$$"
  {
    echo "[Unit]"
    echo "Description=Claude Watch Host Bridge Daemon"
    echo "After=network-online.target"
    echo ""
    echo "[Service]"
    echo "Type=simple"
    echo "WorkingDirectory=$INSTALL_DIR"
    printf '%s\n' "$ENV_LINES"
    echo "ExecStart=$VENV_PY -m claude_watch.daemon --bind-host 0.0.0.0 --port 8765"
    echo "Restart=on-failure"
    echo "RestartSec=3"
    echo "TimeoutStopSec=10"
    echo ""
    echo "[Install]"
    echo "WantedBy=default.target"
  } >"$TMP_UNIT"
  mv -f "$TMP_UNIT" "$UNIT_FILE"
  echo "[install_host] Updated systemd unit: $UNIT_FILE"

  if systemctl --user daemon-reload 2>/dev/null; then
    systemctl --user enable claude-watch.service >/dev/null 2>&1 || true
    systemctl --user restart claude-watch.service
    echo "[install_host] Restarted claude-watch.service ($(systemctl --user is-active claude-watch.service || true))"
  else
    echo "[install_host] Note: systemd --user bus unavailable in this shell; start manually with:" >&2
    echo "  systemctl --user daemon-reload && systemctl --user enable --now claude-watch.service" >&2
  fi
fi

echo ""
echo "[install_host] Done! Runtime is 100% self-contained in: $INSTALL_DIR"
echo "[install_host] You can now safely delete this repository folder ($REPO_ROOT) anytime."
