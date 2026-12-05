# Claude Watch — Standalone Samsung Galaxy Watch (Wear OS 5/6) + Remote-Controlled Claude Code

Private, single-operator, **standalone Galaxy Watch app (zero custom phone companion APK, no earbuds required)** for conversing with your unmodified local `claude` CLI using your own Claude Pro/Max subscription — with **zero API keys** and **zero Anthropic credentials ever leaving your workstation**.

## Highlights
- **Standalone Watch-Only:** Connects directly over **Home Wi-Fi** (`wss://<HOME_LAN_IP>:8765`) or via **Bluetooth through your phone + Tailscale** (`wss://<TAILSCALE_IP>:8765`) when you're out and about.
- **Speaker-First & Animated Logo:** Built-in Galaxy Watch mic + speaker (plus 1-tap Mute/Text-Only) with a custom Claude-inspired animated logo that reacts live to your voice while listening, sweeps its watch bezel while Claude thinks, and blooms with Claude's speaker audio.
- **Two Modes:**
  - **Code Mode:** Live interactive `claude --remote-control` in an isolated git worktree (`~/claude-watch-worktrees`), with strict off-LLM-context 3-tier tool approval (`Tier 1` scoped source edits approvable once on wrist; `Tier 2` `Bash`, `git push`, build/CI/secret files hard-blocked on wrist with 1-tap phone handoff to the official Claude app).
  - **Chat (Restricted) Mode:** Isolated `claude --model claude-sonnet-5-5 --effort low --restricted --tools ""` in an empty directory with zero file/shell tools for ultrafast everyday voice Q&A.
- **Hardware-Adaptive Local Speech:** Automatically uses CUDA `large-v3-turbo` (`float16`) on NVIDIA GPUs, or fast 8-thread CPU `int8` (`base.en` ~200–320 ms, optional `--whisper-model small.en`) on AMD/Intel mini PCs (e.g., GEEKOM A8 Max) + CPU-native Piper ONNX TTS (~130 ms).
- **Hardened Security (2-Round Multi-Agent Audited):** Hardware-backed AndroidKeyStore ECDSA P-256 keys, TLS 1.3 SPKI pinning, 3-strike pairing burn + 80-bit fingerprints + live mutual 6-digit SAS confirmation on both PC & Watch, `SO_PEERCRED` parent-PID hook binding, and strict TOCTOU inode/symlink/hardlink verification.

---

## 1. Quick Setup on a Fresh Home PC (Linux or WSL2, e.g. GEEKOM A8 Max)

```bash
git clone git@github.com:vitamin3615/claude-watch.git
cd claude-watch

# 1. Create isolated Python venv & install host bridge + local speech engines
python3 -m venv .venv
.venv/bin/pip install --upgrade pip
.venv/bin/pip install -e "./host[speech,dev]"

# 2. Download local Piper neural TTS voice (~60 MB)
./host/scripts/setup_speech.sh

# 3. Verify host unit & security regression tests
.venv/bin/pytest -v host/tests
```

*(Ensure `claude` CLI is installed and logged into your Claude Pro/Max account on the machine.)*

---

## 2. Run on Your Home Network (+ Tailscale for Away-From-Home Use)

1. **(Optional, recommended for using Watch while out shopping):** Install **Tailscale** on your Home PC (`curl -fsSL https://tailscale.com/install.sh | sh && sudo tailscale up`) and the official **Tailscale** app on your Samsung phone (signed into the same account).
2. **If running inside WSL2 on Windows and using Home Wi-Fi:** Forward port `8765` in Windows PowerShell (Admin), or set `networkingMode=mirrored` in `%UserProfile%\.wslconfig`. *(Tailscale inside WSL2 needs no Windows port-forwarding.)*
3. **Start the host bridge daemon (Terminal 1):**
   ```bash
   export CLAUDE_WATCH_PIPER_VOICE="$HOME/.claude-watch/voices/en_US-lessac-medium.onnx"
   .venv/bin/python3 -m claude_watch.daemon \
     --bind-host 0.0.0.0 --port 8765 \
     --tls-san <YOUR_HOME_LAN_IP> --tls-san <YOUR_TAILSCALE_IP> \
     --preload-speech
   ```
   *(Optional: add `--whisper-model small.en` on fast AMD/Intel CPUs for higher technical-jargon accuracy, or keep the default auto `base.en` for fastest CPU latency.)*
4. **Launch Chat mode and/or Code mode (Terminal 2):**
   ```bash
   # Everyday voice Q&A (zero tools, fast --effort low):
   ./host/scripts/launch_chat.sh

   # Remote-controlled coding in an isolated git worktree:
   ./host/scripts/launch_code.sh /path/to/your/git/repo
   ```
5. **Pair your Galaxy Watch (Terminal 3, one-time only):**
   ```bash
   .venv/bin/python3 host/scripts/pair_watch.py \
     --lan-ip <YOUR_HOME_LAN_IP> \
     --tailscale-ip <YOUR_TAILSCALE_IP>
   ```
   On your Watch → open **Claude Watch** → enter `<YOUR_HOME_LAN_IP>:8765` + the **6-digit Pair Code** (+ optional Tailscale IP) → verify the **6-digit SAS** and **80-bit TLS/Host fingerprints** match both screens → type **`y`** in Terminal 3 and tap **Confirm** on your Watch.

---

## 3. Simulate Locally Without a Watch

1. Terminal 1:
   ```bash
   CLAUDE_WATCH_HOME=~/.claude-watch-sim CLAUDE_WATCH_RUN_DIR=~/.claude-watch-sim-run \
     .venv/bin/python3 -m claude_watch.daemon --bind-host 127.0.0.1 --port 8765 --mock-speech
   ```
2. Terminal 2:
   ```bash
   CLAUDE_WATCH_HOME=~/.claude-watch-sim CLAUDE_WATCH_RUN_DIR=~/.claude-watch-sim-run \
     ./host/scripts/launch_chat.sh
   ```
3. Terminal 3:
   ```bash
   .venv/bin/python3 host/scripts/watch_simulator.py --auto-pair
   ```

---

## 4. Rebuilding & Sideloading the Standalone Watch APK

Requires JDK 21, Gradle 8.11+, and Android SDK 35 (`ANDROID_HOME`):
```bash
./android/build_apks.sh
# Outputs: android/wear/build/outputs/apk/debug/wear-debug.apk
```

Sideload directly when Watch & PC share Wi-Fi (enable Developer Options → Wireless Debugging on Watch, then disable immediately after installing):
```bash
adb pair <WATCH_IP>:<PAIR_PORT>
adb connect <WATCH_IP>:<DEBUG_PORT>
adb -s <WATCH_IP>:<DEBUG_PORT> install -r android/wear/build/outputs/apk/debug/wear-debug.apk
```

Interactive 60 fps browser preview of the animated Watch logo: open `preview/logo_motion_preview.html`.

---

## 5. Optional Security Floor & Emergency Kill Switch

- **Optional machine-wide secret floor:** Watch hooks are already scoped per-session via `--settings` inside `launch_code.sh`/`launch_chat.sh` (leaving normal non-watch Claude sessions untouched). You may optionally install `host/scripts/managed-settings.example.json` to `/etc/claude-code/managed-settings.json` (`root:root 644`) for an extra machine-wide deny floor on `~/.claude-watch/**` and `~/.ssh/**`.
- **Emergency revoke (lost watch):**
  ```bash
  .venv/bin/python3 host/scripts/revoke_watch.py
  ```
  If your phone was also lost, revoke sessions at `https://claude.ai/settings` and remove the device from Tailscale.
