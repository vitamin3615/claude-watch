# Claude Watch v1.2.1

**Standalone Samsung Galaxy Watch (Wear OS 5/6) voice client + remote host bridge for local `claude` CLI.**

Talk directly to Claude Code from your wrist anywhere (home Wi-Fi, work, or LTE) using your existing **Claude Pro / Max subscription** — with **zero Anthropic API keys**, **zero custom phone companion APK**, **zero Tailscale**, **zero PC TTS models**, and **no earbuds required**.

> **Zero Android Build Tools Needed:** You do **not** need Java, Gradle, or Android Studio to use Claude Watch — just download the prebuilt secret-free APK from [GitHub Releases](https://github.com/vitamin3615/claude-watch/releases/latest) and install it onto your Galaxy Watch over Wi-Fi ADB!

---

## Architecture & Security Highlights

- **100% Standalone Watch App:** Connects directly to your server PC over **Home LAN** (500 ms fast probe) with automatic failover to a **$0 Zero-Knowledge Cloudflare Workers + SQLite Durable Objects Relay** (`relay/`, no credit card required).
- **Mandatory End-to-End Encryption (E2EE):** Every WebSocket connection negotiates per-session **X25519 + HKDF-SHA256 + AES-256-GCM** signed by hardware-backed **AndroidKeyStore ECDSA P-256** (Watch) and **ECDSA P-256** (Host), plus mutual 6-digit SAS verification during pairing.
- **Zero-API-Key Consumer CLI Sessions:** Runs your unmodified local `claude` CLI via interactive MCP channel sessions (`watch-channel`) with live sentence streaming (`MessageDisplay` C hook `cw_md_hook`).
- **Speaker-First Hands-Free & Push-to-Talk:** Built-in Watch microphone (`AudioRecord` + energy VAD + 60 ms Opus) → local PC `faster-whisper` (`large-v3-turbo`, auto CUDA/CPU, lazy-loaded for zero idle VRAM) → Watch-native `TextToSpeech` (EN/ZH auto-tagged, `<20 ms` barge-in, full scrollable Response Reader with rotary bezel support).
- **Safety Guardrails (Never 1-Tap `Bash` on Wrist):**
  - **Tier 0 (Auto-allowed):** Read-only tools & web search.
  - **Tier 1 (Wrist Approve/Deny):** Scoped file edits inside trusted worktrees with cryptographic approval cards (`PreToolUse` long-poll).
  - **Tier 2 (Phone/Desk Review Only):** Shell/Bash & sensitive ops offer **Open on Phone**, **Skip & Keep Coding**, **Say Instead**, **Hold**, or **Deny**.
- **Watch Face Complication:** Supports `SHORT_TEXT`, `LONG_TEXT`, `ICON` (`MONOCHROMATIC_IMAGE`), and `SMALL_IMAGE` slots for 1-tap launch right from your watch face.

> **Important Samsung Watch Tip:** In the **Galaxy Wearable** app on your phone, keep notification mirroring for the official **Claude** phone app (`com.anthropic.claude`) **OFF** so phone notifications don't collide with `claude-watch` wrist approvals.

---

## Part 1 — Server Computer Setup (Ubuntu / Linux / WSL2)

### Prerequisites
- **Linux or Windows WSL2 (Ubuntu 22.04/24.04)** with Python 3.11+, `gcc`, and `git`
- **Node.js 22+** (e.g. via `nvm`) and **`claude` CLI** logged into your Claude Pro/Max account (`claude login`) — run `claude` once inside any project folder you plan to use so Claude's trust dialog is accepted
- **Samsung Galaxy Watch (Wear OS 5/6)** with a **Watch screen lock PIN/pattern** enabled (required by Android KeyStore hardware signing)
- *(Optional for NVIDIA GPU acceleration)* CUDA drivers available to Python (`faster-whisper` auto-detects CUDA float16 and falls back to CPU int8 automatically)
- *(Optional — only if building the Watch APK from source)* **JDK 21**, **Gradle 8.11+**, and **Android SDK Platform 35** (`ANDROID_HOME`)

### Step 1: Clone & Install the Self-Contained Host Runtime

```bash
git clone https://github.com/vitamin3615/claude-watch.git
cd claude-watch

# Recommended: installs a standalone, repo-independent runtime into ~/.local/share/claude-watch,
# builds cw_md_hook, installs ~/.local/bin/{cw,claude-watch-*}, and configures systemd --user.
# After Step 2 (deploying your Relay), you can freely delete the cloned folder!
./host/scripts/install_host.sh
```

*(Prefer a dev/editable checkout to run tests? Use `python3 -m venv .venv && .venv/bin/pip install -e "./host[speech,dev]" && .venv/bin/pytest -v host/tests && (cd relay && npm test)`.)*

*(Note: `claude-watch` defaults to `--tts-mode watch`, using the Galaxy Watch's built-in TTS engine so you do **not** need any PC TTS models. Local Piper audio via `./host/scripts/setup_speech.sh` is optional.)*

### Step 2: Deploy Your Private `$0` Cloudflare Relay (One-Time, ~2 Minutes)

This lets your Watch connect from **anywhere** (home, office, LTE, Wi-Fi) without opening firewall ports or installing Tailscale.

```bash
# 1. Generate a random room ID and 32-byte gate secret (~/.claude-watch/relay.json, mode 0600)
claude-watch-relay --init

# 2. Copy wrangler.toml to a gitignored local config and give it a random unguessable worker name
cd relay
cp wrangler.toml wrangler.local.toml
# Edit `name = "cw-relay-<random-hex>"` in wrangler.local.toml (keep wrangler.local.toml gitignored!)

# 3. Install Wrangler, sign into Cloudflare (Free plan, no credit card), set secret, and deploy
npm install
npx wrangler login
npx wrangler secret put RELAY_GATE_SECRET --config wrangler.local.toml   # paste Gate Secret from step 1
npx wrangler deploy --config wrangler.local.toml                         # note the https://<worker>.workers.dev URL

# 4. Save your deployed Relay URL into ~/.claude-watch/relay.json and restart the daemon
cd ..
claude-watch-relay --relay-url wss://<your-worker>.workers.dev
systemctl --user restart claude-watch.service
```

*(Keep `~/.claude-watch/relay.json` and `relay/wrangler.local.toml` strictly private — both are gitignored. Once installed via `install_host.sh`, you can delete the cloned `claude-watch` folder anytime; to upgrade later, re-clone and re-run `./host/scripts/install_host.sh`.)*

### Step 3: Verify the Background Service (`systemd --user`)

`install_host.sh` automatically creates/updates `~/.config/systemd/user/claude-watch.service` pointing at `~/.local/share/claude-watch` (preserving any custom `Environment=` entries such as corporate CA bundles) and enables it — keeping Claude Watch online even when you close your terminal/IDE, with lazy-loaded Whisper (**0 MB idle GPU VRAM**):

```bash
systemctl --user status claude-watch.service
```

If you need to customize `PATH` or add corporate TLS inspection CA variables (e.g. Zscaler), edit `~/.config/systemd/user/claude-watch.service` and run `systemctl --user daemon-reload && systemctl --user restart claude-watch.service`:

```ini
[Unit]
Description=Claude Watch Host Bridge Daemon
After=network-online.target

[Service]
Type=simple
WorkingDirectory=%h/.local/share/claude-watch
# Include your Node/nvm bin dir so the daemon can spawn `claude` CLI directly:
Environment="PATH=/home/<USER>/.nvm/versions/node/<NODE_VER>/bin:/home/<USER>/.local/bin:/usr/local/bin:/usr/bin:/bin"
# Optional: if behind a corporate TLS inspection proxy (e.g. Zscaler), point to your combined CA bundle:
# Environment="NODE_EXTRA_CA_CERTS=/home/<USER>/ca_certs/combined-ca-bundle.pem"
# Environment="CURL_CA_BUNDLE=/home/<USER>/ca_certs/combined-ca-bundle.pem"
# Environment="SSL_CERT_FILE=/home/<USER>/ca_certs/combined-ca-bundle.pem"
# Environment="REQUESTS_CA_BUNDLE=/home/<USER>/ca_certs/combined-ca-bundle.pem"
ExecStart=%h/.local/share/claude-watch/.venv/bin/python3 -m claude_watch.daemon --bind-host 0.0.0.0 --port 8765
Restart=on-failure
RestartSec=3
TimeoutStopSec=10

[Install]
WantedBy=default.target
```

*(On WSL2, ensure `systemd=true` is enabled in `/etc/wsl.conf`. To keep `claude-watch.service` running even after closing terminals/VS Code, run `loginctl enable-linger "$USER"` — and optionally register a user-level Windows logon task to keep WSL2 booted; note corporate EDR tools may flag headless scheduled tasks, so letting VS Code start WSL is a simpler alternative on managed work PCs. Inspect live logs anytime via `journalctl --user -u claude-watch.service -f` or `tail -f ~/.claude-watch/audit.jsonl`.)*

*(Or run manually in a terminal instead of systemd: `~/.local/share/claude-watch/.venv/bin/python3 -m claude_watch.daemon --bind-host 0.0.0.0 --port 8765`.)*

### Step 4: Using `cw` and CLI Helpers

`install_host.sh` installs `cw`, `claude-watch-pair`, `claude-watch-notify`, `claude-watch-relay`, and `claude-watch-revoke` into `~/.local/bin/`:

- **Chat mode (automatic):** Just speak from your Watch — if no session is open, the daemon auto-spawns a clean Chat session in an empty sandbox folder (`~/claude-watch-chat-empty`) so stray repo files never leak into casual Q&A.
- **Coding mode (`cw`):** Launch any project terminal with Watch voice control + full PC MCP/plugin inheritance:
  ```bash
  cd /path/to/your/project
  cw
  ```

---

## Part 2 — Getting the Galaxy Watch APK

### Option A (Recommended — Fastest): Download Prebuilt APK from GitHub Releases
No JDK, Gradle, or Android SDK required:
1. Download **`claude-watch-v1.2.1.apk`** (clean, secret-free standalone Wear OS APK) from https://github.com/vitamin3615/claude-watch/releases/latest.
2. Jump straight to **Part 3** below to install it onto your Galaxy Watch via `adb install -r claude-watch-v1.2.1.apk`.

### Option B: Build Clean APK from Source (No Secrets Embedded)
```bash
./android/build_apks.sh
# Runs :shared:test (crypto/E2EE/protocol tests) and builds:
# android/wear/build/outputs/apk/debug/wear-debug.apk
```

### Option C: Build Pre-Filled APK for Your Own Watch (Zero Typing on First Pair)
Before running `./android/build_apks.sh`, create the **gitignored** file `android/wear/local_pair.properties` using values from `~/.claude-watch/relay.json`:

```properties
relay_url=wss://<your-worker>.workers.dev/r/<your-room-id>
relay_gate_key=<your-gate-secret>
```

> **Security:** Never commit `local_pair.properties` and never upload a pre-filled APK to a public site or public GitHub repo. Once your Watch is paired, future **clean** (zero-secret) builds installed with `adb install -r` automatically keep your saved Relay URL, gate key, and pairing keys.

---

## Part 3 — Convenient ADB Installation on Galaxy Watch (Over Wi-Fi)

No USB cable needed — Samsung Galaxy Watch uses ADB over Wi-Fi.

### 1. Install `adb` Once on Your Computer
- **Windows:** Download Google's official [Platform Tools for Windows](https://dl.google.com/android/repository/platform-tools-latest-windows.zip), unzip it (e.g. `C:\platform-tools`), and open PowerShell inside that folder (use `.\adb` — or add `C:\platform-tools` to your Windows System `Path` so `adb` works from any terminal).
- **macOS:** `brew install android-platform-tools`
- **Ubuntu / Debian / WSL2:** `sudo apt install android-tools-adb` *(Note: on WSL2, running Windows `adb.exe` directly is usually easiest because Windows sits directly on your Wi-Fi LAN.)*

### 2. Enable Wireless Debugging on Your Galaxy Watch (One-Time)
1. Ensure your Galaxy Watch and computer are on the **same Wi-Fi network** (on the Watch: **Settings → Connections → Wi-Fi** → connect to Wi-Fi; temporarily turn Bluetooth off if the Watch stays on phone proxy).
2. On the Watch: **Settings → About watch → Software information** → tap **Software version** 7 times until *"Developer mode turned on"* appears.
3. Back in **Settings → Developer options**:
   - Turn ON **ADB debugging**.
   - Tap **Wireless debugging** → turn it ON.

### 3. Pair & Connect ADB (One-Time Pairing per Computer)
1. On the Watch inside **Wireless debugging**, tap **Pair new device** — note the **IP:PairPort** and **6-digit Wi-Fi pairing code**.
2. On your computer:
   ```bash
   adb pair <WATCH_IP>:<PAIR_PORT>
   # Enter the 6-digit Wi-Fi pairing code when prompted
   ```
3. Go back one screen to **Wireless debugging** — note the main **IP address & port** (this port is different from the pairing port!). Connect to it:
   ```bash
   adb connect <WATCH_IP>:<CONNECT_PORT>
   adb devices   # should show <WATCH_IP>:<CONNECT_PORT>  device
   ```

### 4. Install or Upgrade Claude Watch (Preserves Pairing!)
Always use **`-r`** when upgrading so your Watch keeps its paired keys, Relay URL, and gate key:

```bash
adb install -r claude-watch-v1.2.1.apk   # or wear-debug.apk if built from source
```

*(Tip: Turn **Wireless debugging** back OFF on the Watch when finished installing to save battery.)*

---

## Part 4 — Pairing Your Galaxy Watch with the Server PC

1. On your **Server PC**, start a 5-minute pairing window:
   ```bash
   claude-watch-pair --ttl 300
   ```
   It prints your **Relay WSS URL**, **Relay Gate Key**, **6-Digit Pair Code**, and **80-bit Host Fingerprint**.

2. On your **Galaxy Watch**, open **Claude Watch** (ensure your Watch has a screen lock PIN/pattern enabled — required for hardware TEE signing — and grant **Microphone** and **Notifications** permissions when prompted).

3. **Zero-Typing Shortcut via ADB (if Relay URL & Gate Key aren't pre-filled):**
   Tap each input box on the Watch so the cursor is inside it, then paste from your computer's terminal:
   ```bash
   adb shell input text "wss://<your-worker>.workers.dev/r/<your-room-id>"
   adb shell input text "<your-gate-secret>"
   adb shell input text "<6-DIGIT-PAIR-CODE>"
   ```
   *(Alternatively, tap the phone keyboard icon on the Watch keyboard and copy-paste from your paired Galaxy phone!)*

4. Tap **Connect & Verify** on the Watch.
5. Verify the **6-digit SAS code** (e.g. `203-478`) and **80-bit Host fingerprint** match both screens → type **`y`** on the PC and tap **Confirm** on the Watch.

You only need to do this **once**. From then on, Claude Watch reconnects automatically over Home LAN or Cloudflare Relay whenever you open it.

### Quick 30-Second Verification Checklist
1. **PC daemon online:** `systemctl --user is-active claude-watch.service` prints `active`, and `tail -n 5 ~/.claude-watch/audit.jsonl` shows `relay_connected`.
2. **Watch connected:** Open **Claude Watch** → top session pill shows a green `●` dot (and **Settings `⚙`** shows `v1.2.1 (#15)`).
3. **First voice turn:** Tap the center orb and say *"Hello, what can you help me with?"* — it auto-sends ~0.9 s after you finish speaking (or tap again to send immediately). *(The very first voice turn downloads the local Whisper speech model automatically — ~15–30 s once — then future turns load straight from local cache and transcribe in <1 s.)*
4. **Optional `ntfy` test:** If you configure `ntfy` below, `claude-watch-notify --test` buzzes your phone/Watch with `"Task complete — check Watch"`.

---

## Part 5 — Watch Face Complication & Daily Use

### Add 1-Tap Watch Face Shortcut
1. Long-press your Galaxy Watch face → **Customize** → swipe to **Complications**.
2. Tap any supported slot (`SHORT_TEXT`, `LONG_TEXT`, `ICON`, or `SMALL_IMAGE`) → choose **Claude Watch**.
3. Tap **Save** — you'll see the Claude starburst icon + live status (`Ready`, `Live`, `Speak`, `Appr!`), and one tap opens the app.

### Everyday Controls on the Wrist
- **Top Session Pill:** Shows connection status dot (`●` green = connected) + active session (`Chat` or project name) — tap to switch between live PC sessions, start **+ New Chat**, or resume recent history.
  - **Long-Press Session Delete (`v1.2.0`):** Inside the **Sessions** screen, **long-press** any Watch-spawned live session or closed recent session to move it to Trash (`~/.claude-watch/trash/<timestamp>_<uuid>/`, mode `0700`, auto-pruned after 30 days / 512 MiB). Each trashed slot includes a `meta.json` with a ready-to-run `restore_cmd` so you can undo any accidental delete on your PC. Sessions currently open in VS Code or a PC terminal (`· On PC` / `· Fork`) are strictly protected and cannot be deleted from the Watch until closed on PC.
- **Center Emblem (Orb):**
  - Tap once to speak — adaptive noise-resilient VAD auto-sends ~0.9 s after you finish speaking (or tap again to send immediately).
  - Tap while Claude is speaking for `<20 ms` instant barge-in.
- **Response Text Card:** Streams Claude's reply live on the home screen (isolated per session) — tap to open the full **Response Reader** (scroll with rotating bezel or finger, with **Replay**, **Reply**, and **Clear** buttons).
- **Bottom Dock:**
  - **Live:** Hands-free continuous conversation mode (auto-sends on speech pause, waits for echo decay, silent haptic cue, then re-listens automatically).
  - **Settings (`⚙`):** Check link status / tap to force-reconnect, toggle Watch speaker mute, **Type / Dictate**, **Test Sound**, re-pair PC, and view installed version (e.g., `v1.2.1 (#15)`).

### Why Watch Voice Speaks Only Part of the Full CLI / Web Reply
Watch TTS is deliberately **speaker-first and concise** so a smartwatch doesn't read pages of markdown, tables, or code diffs aloud. Four Host-side rules control what gets spoken while the full reply stays in your PC terminal / web session:

1. **`>> ` spoken-summary prefix (`host/claude_watch/mcp_shim.py`, `host/claude_watch/text_pipeline.py`):**
   - For Watch-originated turns, the MCP channel instructs Claude to begin with **1–2 plain spoken sentences prefixed with `>> `**, placing detailed notes or code below them.
   - In **Code mode**, only `>> ` lines are streamed to Watch TTS. In **Chat mode**, unprefixed prose lines are also spoken up to the per-turn budget below.
2. **Per-turn streaming budget (`MessageDisplayTracker` in `host/claude_watch/text_pipeline.py`):**
   - Live streaming caps spoken output at **4 sentences** and **560 characters per turn** (`240` characters per individual sentence). Any prose beyond that remains in the CLI/web chatbox.
3. **`Stop`-hook fallback cap (`_handle_hook_stop` in `host/claude_watch/daemon.py`):**
   - If nothing was streamed during the turn, the fallback speaks at most the first **2 sentences / 300 characters**.
4. **Code-fence, URL & duplicate-reply filtering (`host/claude_watch/text_pipeline.py`):**
   - Fenced code blocks (` ``` `) are skipped, URLs are shortened to `"link"`, secrets are redacted to `[redacted]`, and if Claude calls the concise `reply` tool, further streaming chunks for that turn are suppressed to prevent duplicate speech.

*Tip:* All four limits live on the **Host PC daemon** — you can adjust `max_sentences_per_turn` / `max_chars_per_turn` in `host/claude_watch/text_pipeline.py` (or the `Stop` fallback in `host/claude_watch/daemon.py`) and run `systemctl --user restart claude-watch.service` without rebuilding the Watch APK.

### Long-Running Task Notifications (Option 1 + Optional Zero-Content `ntfy` Wake Ping)
For multi-minute or multi-hour agent tasks:
- **Under 5 minutes (Watch awake / wrist down):** The Watch screen turns off after 20 s to save OLED battery, while `PttForegroundService` (`MEDIA_PLAYBACK`, mic indicator cleared) keeps the E2EE link alive up to **5 minutes** so live speech, approval cards, and a DND-respecting `"Task complete"` notification arrive directly on your wrist.
- **Over 5 minutes or Watch in Doze / offline (Optional 2-Minute `ntfy` Setup):** Claude Watch **always** gets first priority (up to an 8 s `notify_ack` window); only when your Watch is asleep or offline does the Host send a **strictly zero-content** HTTPS wake ping (`"Task complete — check Watch"`, `"Approval needed — check Watch"`, or `"Needs your attention — check Watch"` — **never** prompts, code, paths, repo names, or links) to your phone's `ntfy` app, which Samsung Galaxy Wearable mirrors straight to your Galaxy Watch over BLE with zero double-buzz.

**One-time 2-minute setup (optional):**
```bash
# 1. Generate a private 128-bit random topic in ~/.claude-watch/notify.json (mode 0600, gitignored)
claude-watch-notify --init

# 2. On your Android phone: install the free 'ntfy' app (Google Play), tap '+', paste the topic, tap Subscribe.
#    Leave "Use another server" OFF and "Instant delivery" OFF (Google Play ntfy uses FCM with zero battery drain).
# 3. In Galaxy Wearable -> Watch settings -> Notifications -> App notifications -> turn ON 'ntfy'
#    (and enable 'Show alerts even when phone is in use'; keep the official 'Claude' phone app OFF).

# 4. Verify end-to-end delivery (no daemon restart required):
claude-watch-notify --test
```
*(Behind a corporate CA / Zscaler? Prefix `--test` with `SSL_CERT_FILE=/path/to/ca-bundle.pem`. For a self-hosted or token-protected `ntfy` server, pass `--server https://... --prompt-token` — tokens are prompted securely and never logged or passed via argv. Genuine Claude Watch pings **never** contain clickable links or action buttons.)*

### Optional Local Tool-Approval Policy (`~/.claude-watch/policy.json`, Mode `0600`)
By default (when `~/.claude-watch/policy.json` is absent), Claude Watch runs in **`strict`** fail-closed mode: all external MCP tools and `Bash` require approval. For trusted personal setups, you can create a `0600` `~/.claude-watch/policy.json` (live-reloaded automatically — no daemon restart or Watch APK rebuild needed):

- **Strict + Trusted Read-Only MCP / Notes:**
  ```json
  {
    "mode": "strict",
    "auto_allow_mcp_tools": ["mcp__plaud__get_*", "mcp__plaud__list_*", "mcp__plaud__read_*", "mcp__plaud__search_*"],
    "auto_allow_note_extensions": [".md"],
    "auto_allow_worktrees": ["/path/to/your/notes-repo"]
  }
  ```
- **Personal `allow_unless_dangerous` mode (opt-in):** Auto-allows routine MCP tools, routine Bash (`pytest`, `python3`, `git status`/`diff`, `ls`, `mkdir`, etc.), non-secret reads, in-worktree edits, and optional extra `auto_allow_write_roots` directories while still excluding highly dangerous commands (`rm`, `sudo`, `chmod -R`/`777`, `git push`/`reset --hard`/`clean -f`, `curl|bash`, HTTP uploads, `ssh`/`scp`, destructive cloud/DB ops, `env`/`printenv`, system redirects, destructive/auth MCP actions, `CLAUDE.md`/`AGENTS.md`, build files like `package.json`/`Makefile`, dotfiles, symlinks, and secret paths):
  ```json
  {
    "mode": "allow_unless_dangerous",
    "auto_allow_write_roots": ["/path/to/your/notes-tree"],
    "deny_mcp_tools": ["mcp__plaud__login", "mcp__plaud__logout"]
  }
  ```
  *(Always enforce `chmod 600 ~/.claude-watch/policy.json` — files with looser permissions or symlinks are rejected fail-closed.)*

---

## Part 6 — Troubleshooting & Emergency Controls

- **Watch shows `Offline` after switching networks (e.g. work → home):** Open **Settings** (`⚙`) on the Watch and tap the top link chip (**Tap to reconnect**), which cancels any stale socket and immediately fails over to the Cloudflare Relay.
- **Check server daemon health on PC:**
  ```bash
  systemctl --user status claude-watch.service
  journalctl --user -u claude-watch.service -n 30 --no-pager
  tail -n 20 ~/.claude-watch/audit.jsonl
  ```
- **Sitting at your desk (temporarily bypass wrist approvals):**
  ```bash
  touch ~/.claude-watch-run/at_desk    # prompts go straight to your PC terminal
  rm ~/.claude-watch-run/at_desk       # re-enable wrist approvals when walking away
  ```
- **Lost Watch emergency kill switch:**
  ```bash
  claude-watch-revoke
  ```
  Then rotate your Relay secret (`cd relay && npx wrangler secret put RELAY_GATE_SECRET --config wrangler.local.toml`) and revoke remote sessions at https://claude.ai/settings if your phone was lost too.
