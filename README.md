# Claude Watch — Standalone Samsung Galaxy Watch (Wear OS 5/6) + Remote-Controlled Claude Code on Windows

Private, single-operator, **standalone Galaxy Watch app (zero custom phone companion APK, no earbuds required)** for conversing with your unmodified local `claude.exe` on a **Windows 11 PC** using your own Claude Pro/Max subscription — with **zero API keys** and **zero Anthropic credentials ever leaving your workstation**. The host runs natively on Windows (no WSL).

## Highlights
- **Standalone Watch-Only:** Connects directly over **Home Wi-Fi** (`wss://<HOME_LAN_IP>:8765`) or via **Bluetooth through your phone + Tailscale** (`wss://<TAILSCALE_IP>:8765`) when you're out and about.
- **Speaker-First & Animated Logo:** Built-in Galaxy Watch mic + speaker (plus 1-tap Mute/Text-Only) with a custom Claude-inspired animated logo that reacts live to your voice while listening, sweeps its watch bezel while Claude thinks, and blooms with Claude's speaker audio.
- **Two Modes:**
  - **Code Mode:** Live interactive `claude --remote-control` in an isolated git worktree (`%USERPROFILE%\claude-watch-worktrees`), with strict off-LLM-context 3-tier tool approval (`Tier 1` scoped source edits approvable once on wrist; `Tier 2` `Bash`/`PowerShell`, `git push`, build/CI/secret files hard-blocked on wrist with 1-tap phone handoff to the official Claude app).
  - **Chat (Restricted) Mode:** Isolated `claude --model claude-sonnet-5-5 --effort low --restricted --tools=` in an empty directory with zero file/shell tools for ultrafast everyday voice Q&A.
- **Hardware-Adaptive Local Speech:** Automatically uses CUDA `large-v3-turbo` (`float16`) on NVIDIA GPUs, or fast CPU `int8` (`base.en` ~200–320 ms, optional `--whisper-model small.en`) on AMD/Intel mini PCs (e.g., GEEKOM A8 Max) + CPU-native Piper ONNX TTS (~130 ms).
- **Hardened Security:** Hardware-backed AndroidKeyStore ECDSA P-256 keys, TLS 1.3 SPKI pinning, 3-strike pairing burn + 80-bit fingerprints + live mutual 6-digit SAS confirmation on both PC & Watch. Hooks and the MCP shim reach the daemon only through an **owner-only named pipe** (protected single-SID DACL, remote clients rejected, first-instance lock); the daemon binds every caller to its `claude.exe` via `GetNamedPipeClientProcessId` + creation-time-verified parent-PID ancestry. State/key folders get an owner-only ACL, and Tier 1 rejects junctions/symlinks, hard links, NTFS alternate data streams and DOS device names.

---

## 1. Setup on Windows 11 (e.g. GEEKOM A8 Max)

Requires Python 3.12 (`uv` shown; `python -m venv` works too), **Git for Windows** (Claude Code runs hooks in Git Bash), and `claude.exe` logged into your Claude Pro/Max account. Clone to a path without spaces (or on a volume with 8.3 short names): hook commands must parse identically in Git Bash, PowerShell and cmd, and the launch scripts refuse paths that would need quoting.

```powershell
git clone git@github.com:vitamin3615/claude-watch.git
cd claude-watch

# 1. Isolated venv with the host bridge + local speech engines
uv venv --python 3.12 .venv
uv pip install --python .venv\Scripts\python.exe -e ".\host[speech,dev]"

# 2. Local Piper neural TTS voice (~60 MB) into %USERPROFILE%\.claude-watch\voices
.\host\scripts\setup_speech.ps1

# 3. Host unit, security and Windows plumbing tests
.venv\Scripts\python -m pytest -q host\tests
```

---

## 2. Network: Firewall + Tailscale

1. **Allow the watch to reach port 8765** (PowerShell as Administrator, once). Scope each rule to its adapter so the port stays closed on other networks and on non-Tailscale CGNAT ranges:
   ```powershell
   New-NetFirewallRule -Name ClaudeWatchLan -DisplayName 'Claude Watch bridge (Wi-Fi LAN)' -Direction Inbound `
     -Protocol TCP -LocalPort 8765 -InterfaceAlias 'Wi-Fi' -RemoteAddress LocalSubnet -Action Allow
   New-NetFirewallRule -Name ClaudeWatchTailscale -DisplayName 'Claude Watch bridge (Tailscale)' -Direction Inbound `
     -Protocol TCP -LocalPort 8765 -InterfaceAlias 'Tailscale' -RemoteAddress 100.64.0.0/10 -Action Allow
   ```
   If your home Wi-Fi is marked Private you can add `-Profile Private` to the first rule. If Windows also pops a firewall prompt for `python.exe`, allow it; cancelling creates a block rule that overrides the allow rule.
2. **(Optional, for using the Watch while out):** install Tailscale for Windows (`winget install Tailscale.Tailscale`), sign in, and install the **Tailscale** app on your Samsung phone with the same account. `tailscale ip -4` prints your Tailscale IP.

---

## 3. Run

1. **Start the host bridge daemon (Terminal 1):**
   ```powershell
   $env:CLAUDE_WATCH_PIPER_VOICE = "$HOME\.claude-watch\voices\en_US-lessac-medium.onnx"
   .venv\Scripts\python -m claude_watch.daemon `
     --bind-host 0.0.0.0 --port 8765 `
     --tls-san <YOUR_HOME_LAN_IP> --tls-san <YOUR_TAILSCALE_IP> `
     --preload-speech
   ```
   *(Optional: `--whisper-model small.en` for higher technical-jargon accuracy on fast CPUs.)* Stop with Ctrl+C.
2. **Launch Chat mode and/or Code mode (Terminal 2):**
   ```powershell
   # Everyday voice Q&A (zero tools, fast --effort low):
   .\host\scripts\launch_chat.ps1

   # Remote-controlled coding in an isolated git worktree:
   .\host\scripts\launch_code.ps1 C:\path\to\your\git\repo
   ```
   If script execution is disabled, run them with `powershell -ExecutionPolicy Bypass -File <script>`.
3. **Pair your Galaxy Watch (Terminal 3, one-time only):**
   ```powershell
   .venv\Scripts\python host\scripts\pair_watch.py --lan-ip <YOUR_HOME_LAN_IP> --tailscale-ip <YOUR_TAILSCALE_IP>
   ```
   On your Watch → open **Claude Watch** → enter `<YOUR_HOME_LAN_IP>:8765` + the **6-digit Pair Code** (+ optional Tailscale IP) → verify the **6-digit SAS** and **80-bit TLS/Host fingerprints** match both screens → type **`y`** in Terminal 3 and tap **Confirm** on your Watch.

---

## 4. Simulate Locally Without a Watch

```powershell
# Terminal 1
$env:CLAUDE_WATCH_HOME = "$HOME\.claude-watch-sim"; $env:CLAUDE_WATCH_RUN_DIR = "$HOME\.claude-watch-sim-run"
.venv\Scripts\python -m claude_watch.daemon --bind-host 127.0.0.1 --port 8765 --mock-speech
# Terminal 2 (same two env vars)
.\host\scripts\launch_chat.ps1
# Terminal 3
.venv\Scripts\python host\scripts\watch_simulator.py --auto-pair
```

Live end-to-end test against real `claude.exe` (uses one short Sonnet turn): `$env:CLAUDE_WATCH_RUN_LIVE = "1"; .venv\Scripts\python -m pytest -v host\tests\test_live_claude_e2e.py`.

---

## 5. Rebuilding & Sideloading the Standalone Watch APK

Requires JDK 21, Gradle 8.11.1 and Android SDK 35. `build_apks.ps1` defaults to a portable layout (`~\.local\jdks\jdk-21`, `~\.local\gradle-8.11.1`, `~\Android\Sdk`) or uses `JAVA_HOME`/`ANDROID_HOME`:
```powershell
.\android\build_apks.ps1
# Output: android\wear\build\outputs\apk\debug\wear-debug.apk
```

Sideload when Watch & PC share Wi-Fi (Watch: Developer Options → Wireless Debugging; turn it off after installing):
```powershell
.\android\install_watch.ps1              # newest of the built APK and ~\Downloads\claude-watch*.apk
.\android\install_watch.ps1 path\to.apk  # a specific APK
```
The first run asks for the Watch's pairing address and code (Wireless Debugging → Pair new device); later runs find the Watch by mDNS. It installs with `install -r`, which keeps the Watch's host pairing; an APK signed with a different key fails with `INSTALL_FAILED_UPDATE_INCOMPATIBLE` and would need an uninstall plus re-pairing.

Interactive 60 fps browser preview of the animated Watch logo: open `preview/logo_motion_preview.html`.

---

## 6. Optional Security Floor & Emergency Kill Switch

- **Optional machine-wide secret floor:** Watch hooks are scoped per session via `--settings` from `launch_code.ps1`/`launch_chat.ps1`, so normal Claude sessions are untouched. For an extra machine-wide deny floor on `~/.claude-watch/**` and `~/.ssh/**`, copy `host\scripts\managed-settings.example.json` (as Administrator) to `C:\Program Files\ClaudeCode\managed-settings.json`.
- **Sandbox & trust boundary:** Code mode requests Claude Code's command sandbox. Where it is unavailable, Claude Code warns and runs commands unsandboxed; every `Bash`/`PowerShell` call stays Tier 2 (never approvable on the wrist). An approved command then runs as you, inside the same trust boundary as the daemon: it could forge hook messages (a forged hook racing a real one escalates to Tier 2 as "ambiguous", but one sent alone is accepted) or edit the venv outright. Approve shell commands, especially long-running/background ones, as carefully as you would at the terminal. Other Windows users and Low-integrity (sandboxed) processes are kept out by the owner-only pipe/folder ACLs, the integrity label, and the clients' daemon-PID check.
- **Emergency revoke (lost watch):**
  ```powershell
  .venv\Scripts\python host\scripts\revoke_watch.py
  ```
  If your phone was also lost, revoke sessions at `https://claude.ai/settings` and remove the device from Tailscale.
