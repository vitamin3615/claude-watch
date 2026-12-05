#!/usr/bin/env python3
"""Create a 6-digit pairing code + 80-bit fingerprints and confirm live mutual SAS on the Host."""
from __future__ import annotations

import argparse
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
from claude_watch.store import AuditLogger, StateStore


def main() -> None:
    ap = argparse.ArgumentParser(description="Pair a standalone Galaxy Watch with 80-bit FPs & live mutual SAS confirmation")
    ap.add_argument("--lan-ip", required=True, help="Workstation Home Wi-Fi LAN IP (e.g. 192.168.1.50)")
    ap.add_argument("--tailscale-ip", default="", help="Optional Workstation Tailscale IP (e.g. 100.88.12.34)")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--ttl", type=int, default=180, help="Pairing window TTL in seconds (default 180)")
    ap.add_argument("--non-interactive", action="store_true", help="Skip interactive Host [y/N] SAS confirmation prompt (less secure)")
    args = ap.parse_args()

    if "x" in args.lan_ip.lower() or "x" in args.tailscale_ip.lower():
        ap.error("Pass real IP addresses, not placeholder values like 100.x.y.z.")

    extra_sans = tuple(ip for ip in (args.lan_ip, args.tailscale_ip) if ip)
    cfg = HostConfig(ws_bind_host=args.lan_ip, ws_bind_port=args.port, tls_extra_sans=extra_sans)
    cfg.ensure_dirs()
    host_keys = EcdsaKeyPair.load_or_create(cfg.host_key_path)

    # Read-only on existing TLS cert so we NEVER rotate or overwrite the live daemon's cert on disk!
    tls_fp = read_existing_tls_spki_sha256(cfg.tls_cert_path)
    if tls_fp is None:
        tls_fp = ensure_self_signed_tls_cert(cfg.tls_cert_path, cfg.tls_key_path, args.lan_ip, extra_sans=extra_sans)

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
        audit.log("pairing_challenge_created", {"expires_at": expires_at, "lan_ip": args.lan_ip, "require_host_confirm": require_confirm})

        host_pub = host_keys.public_spki_b64()
        tls_fp_80 = format_fingerprint_80(tls_fp, is_hex=True)
        host_fp_80 = format_fingerprint_80(host_pub, is_hex=False)

        print("================================================================")
        print(f"  CLAUDE WATCH STANDALONE PAIRING (valid {args.ttl}s, max 3 tries)")
        print("================================================================")
        print(f"  Home Wi-Fi Host  : {args.lan_ip}:{args.port}")
        if args.tailscale_ip:
            print(f"  Tailscale Host   : {args.tailscale_ip}:{args.port}")
        print(f"  6-Digit Code     : {pair_code}")
        print(f"  TLS SPKI (80-bit): {tls_fp_80}")
        print(f"  Host Key (80-bit): {host_fp_80}")
        print("----------------------------------------------------------------")
        print("1. On your Galaxy Watch -> enter Host IP + 6-Digit Code -> Connect.")
        print("2. Verify the 80-bit TLS & Host fingerprints match on your Watch.")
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
