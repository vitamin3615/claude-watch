#!/usr/bin/env python3
"""Initialize or update ~/.claude-watch/relay.json (0o600) for Zero-Tailscale Cloudflare Relay."""
from __future__ import annotations

import argparse
import json
import os
import secrets
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from claude_watch.config import HostConfig


def main() -> None:
    ap = argparse.ArgumentParser(description="Configure zero-knowledge Cloudflare Workers DO relay credentials")
    ap.add_argument("--init", action="store_true", help="Generate a fresh random room_id and 32-byte gate_secret")
    ap.add_argument("--relay-url", default="", help="Deployed worker URL (e.g. wss://cw-xxxx.workers.dev or wss://.../r/<room>)")
    ap.add_argument("--room-id", default="", help="Override room_id (8-64 URL-safe chars)")
    ap.add_argument("--gate-secret", default="", help="Override RELAY_GATE_SECRET")
    ap.add_argument("--show", action="store_true", help="Display current relay config")
    args = ap.parse_args()

    cfg = HostConfig()
    cfg.ensure_dirs()
    relay_file = cfg.relay_config_path

    data: dict[str, str] = {}
    if relay_file.exists():
        try:
            data = json.loads(relay_file.read_text(encoding="utf-8"))
        except Exception:
            data = {}

    if args.init or not data.get("room_id"):
        data["room_id"] = args.room_id or f"cw_{secrets.token_urlsafe(16)}"
    elif args.room_id:
        data["room_id"] = args.room_id

    if args.init or not data.get("gate_secret"):
        data["gate_secret"] = args.gate_secret or secrets.token_hex(24)
    elif args.gate_secret:
        data["gate_secret"] = args.gate_secret

    if args.relay_url:
        url = args.relay_url.strip().rstrip("/")
        if url.startswith("https://"):
            url = "wss://" + url[len("https://"):]
        if "/r/" not in url:
            url = f"{url}/r/{data['room_id']}"
        data["relay_url"] = url
    elif "relay_url" not in data:
        data["relay_url"] = ""

    fd = os.open(str(relay_file), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    os.chmod(relay_file, 0o600)

    print("================================================================")
    print("  CLAUDE WATCH ZERO-KNOWLEDGE RELAY CONFIG")
    print(f"  Saved to       : {relay_file} (mode 0600)")
    print(f"  Room ID        : {data['room_id']}")
    print(f"  Gate Secret    : {data['gate_secret']}")
    print(f"  Relay WSS URL  : {data.get('relay_url') or '(deploy worker, then run with --relay-url)'}")
    print("----------------------------------------------------------------")
    print("Next steps (one-time, $0 Cloudflare Workers Free Plan, no CC):")
    print("  1. cd relay && npm install && npx wrangler login")
    print("  2. npx wrangler secret put RELAY_GATE_SECRET   # paste Gate Secret above")
    print("  3. npx wrangler deploy                         # copy your *.workers.dev URL")
    print("  4. python3 host/scripts/setup_relay.py --relay-url wss://<your-worker>.workers.dev")
    print("================================================================")


if __name__ == "__main__":
    main()
