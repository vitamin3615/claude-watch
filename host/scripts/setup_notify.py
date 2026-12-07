#!/usr/bin/env python3
"""Initialize, inspect, or test ~/.claude-watch/notify.json (0o600) for zero-content ntfy offline wake pings."""
from __future__ import annotations

import argparse
import getpass
import os
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from claude_watch.config import HostConfig
from claude_watch.notify import (
    DEFAULT_NTFY_SERVER,
    NotifyConfig,
    generate_topic,
    http_send_ntfy,
    load_notify_config,
    mask_topic,
    save_notify_config,
    validate_server_url,
    validate_token,
    validate_topic,
)


def _print_qr_stdin(text: str) -> None:
    """Render an ASCII QR code by feeding the topic strictly on stdin (never argv!)."""
    qrencode = shutil.which("qrencode")
    if not qrencode:
        return
    try:
        proc = subprocess.run(
            [qrencode, "-t", "ANSIUTF8", "-m", "1"],
            input=text,
            text=True,
            capture_output=True,
            timeout=5,
        )
        if proc.returncode == 0 and proc.stdout:
            print(proc.stdout, end="")
    except Exception:
        pass


def _print_summary(cfg_path: Path, cfg: NotifyConfig, *, reveal: bool, show_qr: bool) -> None:
    shown_topic = cfg.topic if reveal else mask_topic(cfg.topic)
    print("================================================================")
    print("  CLAUDE WATCH ZERO-CONTENT NTFY WAKE PING CONFIG")
    print(f"  Config file : {cfg_path} (mode 0600)")
    print(f"  Enabled     : {'YES' if cfg.enabled else 'NO (disabled)'}")
    print(f"  Server      : {cfg.server}")
    print(f"  Topic       : {shown_topic}")
    print(f"  Auth Token  : {'configured (Bearer)' if cfg.token else 'none (secret random topic)'}")
    print("----------------------------------------------------------------")
    if cfg.enabled and reveal:
        if show_qr:
            _print_qr_stdin(cfg.topic)
        print("2-minute Phone + Galaxy Watch setup:")
        print("  1. Install the free 'ntfy' app on your Android phone (Google Play / F-Droid).")
        print("  2. Tap '+' in ntfy -> paste the Topic above -> Subscribe.")
        print("     (If using a custom server, set Server URL to match above.)")
        print("  3. Open Galaxy Wearable -> Watch settings -> Notifications -> App notifications")
        print("     -> turn ON 'ntfy' (and enable 'Show alerts even when phone is in use').")
        print("  4. Verify right now:  python3 host/scripts/setup_notify.py --test")
        print("  Security note: Genuine Claude Watch pings NEVER contain links or action buttons.")
    elif not reveal:
        print("  (Run with --show --reveal to display the full topic for subscribing.)")
    print("================================================================")


def main() -> None:
    ap = argparse.ArgumentParser(
        description="Configure zero-content ntfy offline wake pings (~/.claude-watch/notify.json, mode 0600)."
    )
    ap.add_argument("--init", action="store_true", help="Generate a fresh random 128-bit topic (rotates if already configured)")
    ap.add_argument("--server", default="", help=f"HTTPS ntfy server URL (default: {DEFAULT_NTFY_SERVER})")
    ap.add_argument("--topic", default="", help="Custom topic (24-64 chars [A-Za-z0-9_-]; prefer --init for high entropy)")
    ap.add_argument("--prompt-token", action="store_true", help="Interactively prompt for optional Bearer token via getpass")
    ap.add_argument("--token-stdin", action="store_true", help="Read optional Bearer token from stdin (never pass tokens in argv)")
    ap.add_argument("--clear-token", action="store_true", help="Remove any stored Bearer token")
    ap.add_argument("--enable", action="store_true", help="Re-enable notifications using existing config")
    ap.add_argument("--disable", action="store_true", help="Disable ntfy notifications without deleting topic")
    ap.add_argument("--show", action="store_true", help="Display current config (topic masked unless --reveal)")
    ap.add_argument("--reveal", action="store_true", help="Reveal full topic (and QR if qrencode is installed)")
    ap.add_argument("--test", action="store_true", help="Send a live zero-content test ping through the exact daemon sender")
    args = ap.parse_args()

    cfg_host = HostConfig()
    cfg_host.ensure_dirs()
    notify_file = cfg_host.notify_config_path

    existing, reason = load_notify_config(notify_file)
    if existing is None and reason not in ("missing",):
        print(f"[setup_notify] Warning: existing {notify_file} invalid ({reason}).", file=sys.stderr)

    if args.test:
        if existing is None or not existing.enabled:
            print(f"[setup_notify] Cannot test: notify config is {reason}. Run --init first.", file=sys.stderr)
            sys.exit(1)
        res = http_send_ntfy(existing, "done")
        if res.ok:
            print(f"[setup_notify] Test ping sent successfully (HTTP {res.http_status}, {res.ms} ms).")
            print("[setup_notify] Check your phone & Galaxy Watch for: 'Task complete — check Watch'")
            return
        print(f"[setup_notify] Test ping failed ({res.err}, HTTP {res.http_status}, {res.ms} ms).", file=sys.stderr)
        if res.err in ("URLError", "SSLCertVerificationError", "SSLError") and not os.environ.get("SSL_CERT_FILE"):
            print(
                "[setup_notify] Hint: Behind a corporate CA/Zscaler? Re-run with your service CA bundle, e.g.:\n"
                "  SSL_CERT_FILE=~/ca_certs/combined-ca-bundle.pem python3 host/scripts/setup_notify.py --test",
                file=sys.stderr,
            )
        sys.exit(1)

    mutating = any(
        [
            args.init,
            bool(args.server),
            bool(args.topic),
            args.prompt_token,
            args.token_stdin,
            args.clear_token,
            args.enable,
            args.disable,
            existing is None and not args.show,
        ]
    )

    if not mutating:
        if existing is None:
            print(f"[setup_notify] Not configured ({notify_file} missing). Run without flags or with --init.")
            return
        _print_summary(notify_file, existing, reveal=bool(args.reveal), show_qr=bool(args.reveal))
        return

    server = existing.server if existing is not None else DEFAULT_NTFY_SERVER
    if args.server:
        validated_server = validate_server_url(args.server)
        if validated_server is None:
            print("[setup_notify] Error: --server must be a valid https:// URL with no userinfo, query, or fragment.", file=sys.stderr)
            sys.exit(2)
        server = validated_server

    topic = existing.topic if existing is not None else ""
    if args.topic:
        validated_topic = validate_topic(args.topic.strip())
        if validated_topic is None:
            print("[setup_notify] Error: --topic must be 24-64 chars matching [A-Za-z0-9_-].", file=sys.stderr)
            sys.exit(2)
        topic = validated_topic
    elif args.init or not topic:
        topic = generate_topic()

    token = existing.token if existing is not None else ""
    if args.clear_token:
        token = ""
    elif args.token_stdin:
        raw_tok = sys.stdin.read().strip()
        validated_tok = validate_token(raw_tok)
        if validated_tok is None:
            print("[setup_notify] Error: invalid token on stdin (control chars/CR/LF rejected).", file=sys.stderr)
            sys.exit(2)
        token = validated_tok
    elif args.prompt_token:
        raw_tok = getpass.getpass("Optional ntfy Bearer token (leave blank for none): ").strip()
        validated_tok = validate_token(raw_tok)
        if validated_tok is None:
            print("[setup_notify] Error: invalid token.", file=sys.stderr)
            sys.exit(2)
        token = validated_tok

    enabled = existing.enabled if existing is not None else True
    if args.disable:
        enabled = False
    elif args.enable or args.init or existing is None:
        enabled = True

    new_cfg = NotifyConfig(enabled=enabled, server=server, topic=topic, token=token)
    save_notify_config(notify_file, new_cfg)
    # Reveal topic automatically on first creation or explicit --init rotation (or --reveal)
    auto_reveal = bool(args.reveal or args.init or existing is None)
    _print_summary(notify_file, new_cfg, reveal=auto_reveal, show_qr=auto_reveal)


if __name__ == "__main__":
    main()
