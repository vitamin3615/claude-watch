#!/usr/bin/env python3
"""Create a 6-digit pairing code + 80-bit fingerprints and confirm live mutual SAS on the Host."""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from claude_watch.config import HostConfig
from claude_watch.crypto import (
    EcdsaKeyPair,
    ensure_self_signed_tls_cert,
    format_fingerprint_80,
    generate_nonce_b64,
    generate_pair_code,
    read_existing_tls_spki_sha256,
)
from claude_watch.e2ee import detect_primary_lan_ip
from claude_watch.store import AuditLogger, StateStore


def main() -> None:
    ap = argparse.ArgumentParser(description="Pair a standalone Galaxy Watch via Zero-Knowledge Relay and/or Home Wi-Fi LAN")
    ap.add_argument("--lan-ip", default="", help="Optional Workstation Home Wi-Fi LAN IP (auto-detected if omitted)")
    ap.add_argument("--relay-url", default="", help="Optional Cloudflare DO Relay URL (auto-loaded from ~/.claude-watch/relay.json)")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--ttl", type=int, default=180, help="Pairing window TTL in seconds (default 180, range 30-300)")
    ap.add_argument("--non-interactive", action="store_true", help="Skip interactive Host [y/N] SAS confirmation prompt (less secure)")
    args = ap.parse_args()
    if args.ttl < 30 or args.ttl > 300:
        ap.error("--ttl must be between 30 and 300 seconds.")

    lan_ip = args.lan_ip.strip() or detect_primary_lan_ip() or "127.0.0.1"
    if "x" in lan_ip.lower():
        ap.error("Pass a real IP address, not a placeholder like 100.x.y.z.")

    cfg = HostConfig(ws_bind_host=lan_ip, ws_bind_port=args.port, tls_extra_sans=(lan_ip,))
    cfg.ensure_dirs()
    host_keys = EcdsaKeyPair.load_or_create(cfg.host_key_path)

    relay_url = args.relay_url.strip()
    gate_secret = ""
    if cfg.relay_config_path.exists():
        try:
            rdata = json.loads(cfg.relay_config_path.read_text(encoding="utf-8"))
            relay_url = relay_url or str(rdata.get("relay_url", ""))
            gate_secret = str(rdata.get("gate_secret", ""))
        except Exception:
            pass

    # Read-only on existing TLS cert so we NEVER rotate or overwrite the live daemon's cert on disk!
    tls_fp = read_existing_tls_spki_sha256(cfg.tls_cert_path)
    if tls_fp is None:
        tls_fp = ensure_self_signed_tls_cert(cfg.tls_cert_path, cfg.tls_key_path, lan_ip, extra_sans=(lan_ip,))

    nonce = generate_nonce_b64(32)
    pair_code = generate_pair_code()
    expires_at = int(time.time()) + args.ttl
    require_confirm = not args.non_interactive

    store = StateStore(cfg.state_db_path)
    audit = AuditLogger(cfg.audit_log_path)
    try:
        store.create_pairing_challenge(
            nonce,
            expires_at,
            pair_code=pair_code,
            require_host_confirm=require_confirm,
        )
        audit.log("pairing_challenge_created", {"expires_at": expires_at, "lan_ip": lan_ip, "relay": bool(relay_url), "require_host_confirm": require_confirm})

        host_pub = host_keys.public_spki_b64()
        tls_fp_80 = format_fingerprint_80(tls_fp, is_hex=True)
        host_fp_80 = format_fingerprint_80(host_pub, is_hex=False)

        print("================================================================")
        print(f"  CLAUDE WATCH v2 STANDALONE PAIRING (valid {args.ttl}s, max 3 tries)")
        print("================================================================")
        if relay_url:
            print(f"  Relay WSS URL    : {relay_url}")
            if gate_secret:
                print(f"  Relay Gate Key   : {gate_secret}")
        print(f"  Home Wi-Fi Host  : {lan_ip}:{args.port}")
        print(f"  6-Digit Code     : {pair_code}")
        print(f"  TLS SPKI (80-bit): {tls_fp_80}")
        print(f"  Host Key (80-bit): {host_fp_80}")
        print("----------------------------------------------------------------")
        print("1. On your Galaxy Watch -> enter Relay URL + Gate Key (or LAN IP:Port) + 6-Digit Code.")
        print("2. Verify the 80-bit Host fingerprint & mutual 6-digit SAS match on your Watch.")
        if not require_confirm:
            print("3. Tap Confirm on your Watch (--non-interactive enabled).")
            print("================================================================")
            return

        print("3. Waiting here for Watch connection so you can verify the live SAS...")
        print("================================================================", flush=True)

        while time.time() < expires_at:
            ch = store.get_pairing_challenge(nonce, int(time.time()))
            if ch is None:
                print("\n[PAIRING ENDED] Challenge was burned (too many bad codes) or expired.")
                return
            if ch.pending_sas and ch.pending_watch_id:
                sas_fmt = f"{ch.pending_sas[:3]}-{ch.pending_sas[3:]}"
                print("\n================================================================")
                print("  WATCH CONNECTED — CONFIRM LIVE MUTUAL SAS")
                print(f"  Watch ID : {ch.pending_watch_id}")
                print(f"  SAS Code : {sas_fmt}")
                print("================================================================")
                try:
                    ans = input(f"Does SAS {sas_fmt} match your Galaxy Watch screen? [y/N]: ").strip().lower()
                except (EOFError, KeyboardInterrupt):
                    ans = "n"
                if ans in ("y", "yes"):
                    store.set_host_pair_approval(nonce, approved=True)
                    print("[HOST APPROVED] Now tap 'Confirm' on your Galaxy Watch to finish pairing!")
                else:
                    store.set_host_pair_approval(nonce, approved=False)
                    print("[HOST REJECTED] Pairing aborted and challenge burned.")
                return
            time.sleep(0.3)

        print("\n[TIMEOUT] Pairing window expired without a Watch connecting.")
    finally:
        store.close()


if __name__ == "__main__":
    main()
