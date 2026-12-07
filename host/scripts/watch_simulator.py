#!/usr/bin/env python3
"""Interactive Desktop Watch Simulator (Hardened: uses isolated ~/.claude-watch-sim by default,
never overwrites a real paired Watch unless --auto-pair is explicitly passed, speaks mandatory
ws_auth challenge-response and verifies persisted host_seq anti-replay!)."""
from __future__ import annotations

import argparse
import asyncio
import base64
import json
import os
import ssl
import sys
import time
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from claude_watch.config import HostConfig
from claude_watch.crypto import (
    EcdsaKeyPair,
    build_decision_signing_bytes,
    build_host_card_signing_bytes,
    build_pairing_ack_bytes,
    build_ptt_signing_bytes,
    build_ws_auth_signing_bytes,
    generate_nonce_b64,
    generate_pair_code,
    read_existing_tls_spki_sha256,
    sha256_hex,
    verify_ecdsa_p256_b64,
)
from claude_watch.speech import pack_opus_frames
from claude_watch.store import StateStore
import websockets


async def run_simulator(ws_url: str, cert_path: Path, watch_id: str, auto_pair: bool, *, ack_notifications: bool = True) -> None:
    cfg = HostConfig()
    watch_key_path = cfg.home_dir / "sim_watch_ecdsa_p256.pem"
    watch = EcdsaKeyPair.load_or_create(watch_key_path)
    host_pub = EcdsaKeyPair.load_or_create(cfg.host_key_path).public_spki_b64()
    ssl_ctx = ssl.create_default_context(cafile=str(cert_path)) if ws_url.startswith("wss://") else None

    mode = "code"
    muted = False
    seq = 1
    last_host_boot = ""
    last_host_seq = 0
    session_ids_by_mode: dict[str, str] = {"code": "", "chat": ""}
    pending_card: dict | None = None
    card_rendered_mono: float = 0.0
    tls_spki_sha = read_existing_tls_spki_sha256(cert_path) or "" if ws_url.startswith("wss://") else ""

    def verify_host_msg(raw: str) -> dict | None:
        nonlocal last_host_boot, last_host_seq
        env = json.loads(raw)
        body = env["body"]
        if not verify_ecdsa_p256_b64(host_pub, build_host_card_signing_bytes(body), env["host_sig"]):
            print("\n[SECURITY ALERT] Host signature verification FAILED!")
            return None
        ts = int(body.get("ts", 0))
        if abs(int(time.time()) - ts) > 60:
            print("\n[SECURITY ALERT] Stale Host envelope rejected!")
            return None
        boot = str(body.get("host_boot_id", ""))
        hseq = int(body.get("host_seq", 0))
        if boot == last_host_boot and hseq <= last_host_seq:
            print(f"\n[SECURITY ALERT] Replayed host_seq={hseq} <= {last_host_seq} rejected!")
            return None
        last_host_boot = boot
        last_host_seq = hseq
        return body

    async with websockets.connect(ws_url, ssl=ssl_ctx) as ws:
        # 1. Read mandatory ws_auth_challenge
        chal = verify_host_msg(await ws.recv())
        assert chal and chal["type"] == "ws_auth_challenge"

        store = StateStore(cfg.state_db_path)
        existing = store.get_paired_watch()
        if auto_pair:
            if existing is not None and existing.watch_id != watch_id:
                store.close()
                raise RuntimeError(f"Refusing to overwrite real paired watch '{existing.watch_id}'. Use CLAUDE_WATCH_HOME=~/.claude-watch-sim!")
            nonce = generate_nonce_b64()
            store.create_pairing_challenge(
                nonce,
                int(time.time()) + 120,
                pair_code=generate_pair_code(),
                require_host_confirm=False,
            )
            store.close()
            ack_sig = watch.sign_b64(
                build_pairing_ack_bytes(
                    challenge_nonce_b64=nonce,
                    watch_id=watch_id,
                    watch_pub_spki_b64=watch.public_spki_b64(),
                    tls_spki_sha256=tls_spki_sha,
                )
            )
            await ws.send(
                json.dumps(
                    {
                        "type": "pair_complete",
                        "challenge_nonce_b64": nonce,
                        "watch_id": watch_id,
                        "watch_pub_spki_b64": watch.public_spki_b64(),
                        "watch_sig": ack_sig,
                    }
                )
            )
            resp = verify_host_msg(await ws.recv())
            assert resp and resp["type"] == "pair_ok"
            assert resp.get("challenge_nonce_b64") == nonce and resp.get("watch_pub_spki_b64") == watch.public_spki_b64()
            print(f"[SIM-WATCH] Paired as '{watch_id}' (SAS={resp.get('sas')}, Host_PK + TLS SPKI + host_seq verified).")
        else:
            store.close()
            ts_now = int(time.time())
            auth_sig = watch.sign_b64(
                build_ws_auth_signing_bytes(
                    auth_nonce_b64=chal["auth_nonce_b64"],
                    watch_id=watch_id,
                    timestamp=ts_now,
                )
            )
            auth_payload: dict[str, object] = {"type": "ws_auth", "watch_id": watch_id, "ts": ts_now, "watch_sig": auth_sig}
            if ack_notifications:
                auth_payload["caps"] = ["notify_ack"]
            await ws.send(json.dumps(auth_payload))
            resp = verify_host_msg(await ws.recv())
            assert resp and resp["type"] == "ws_auth_ok", f"WS auth failed: {resp}"
            print(f"[SIM-WATCH] Authenticated as '{watch_id}' (sessions={resp.get('sessions')}).")

        store = StateStore(cfg.state_db_path)
        paired = store.get_paired_watch()
        seq = (paired.last_monotonic_seq + 1) if paired else 1
        store.close()

        print("\nCommands: <text> | /mode code | /mode chat | /mute | /allow | /deny | /quit\n")

        async def receiver():
            nonlocal pending_card, card_rendered_mono
            async for raw in ws:
                body = verify_host_msg(raw)
                if body is None:
                    continue
                nid = body.get("notify_id")
                if ack_notifications and isinstance(nid, str) and nid.strip():
                    await ws.send(json.dumps({"type": "notify_ack", "notify_id": nid.strip(), "delivered": True}))
                t = body["type"]
                msg_mode = str(body.get("mode", ""))
                if body.get("session_id") and msg_mode in session_ids_by_mode:
                    session_ids_by_mode[msg_mode] = str(body["session_id"])
                if t == "approval_card":
                    pending_card = body
                    card_rendered_mono = time.monotonic()
                    ow = " [OVERWRITE!]" if body.get("is_overwrite") else ""
                    if body["allow_permitted"]:
                        print(
                            f"\n╔══ [WATCH CARD: TIER 1{ow}] ══╗\n"
                            f"  Tool:   {body['tool_name']}\n"
                            f"  File:   {body['relative_path']}\n"
                            f"  Delta:  +{body['added_lines']} / -{body['removed_lines']}  (sha={body['args_sha256_short']})\n"
                            f"  Action: /allow (after 1.5s guard) or /deny\n"
                            f"╚═════════════════════════════╝"
                        )
                    else:
                        print(
                            f"\n╔══ [WATCH CARD: TIER 2 — HARD BLOCKED] ══╗\n"
                            f"  Tool:   {body['tool_name']} ({body['reason']})\n"
                            f"  Action: REVIEW ON PHONE -> {body.get('remote_url', 'https://claude.ai/code')}\n"
                            f"          Or type /deny to reject from wrist.\n"
                            f"╚═════════════════════════════════════════╝"
                        )
                elif t == "card_cancel":
                    if pending_card and pending_card.get("request_id") == body.get("request_id"):
                        pending_card = None
                        print(f"\n[WATCH CARD CLEARED] {body.get('request_id')} resolved elsewhere.")
                elif t == "reply_audio":
                    tag = "[MUTED/TEXT]" if muted else f"[WATCH SPEAKER {len(body.get('opus_b64', ''))}b opus]"
                    print(f"\n{tag} Claude: {body['text']}")
                elif t == "turn_ack":
                    print(f"\n[WATCH STATE: THINKING] Transcript: {body['transcript']}")
                elif t == "session_status":
                    print(f"\n[WATCH STATUS] {body.get('state')} {body.get('summary', '')}")
                elif t == "error":
                    print(f"\n[HOST REJECTED] {body['code']}")
                elif t == "decision_ack":
                    if pending_card and pending_card.get("request_id") == body.get("request_id"):
                        pending_card = None
                    print(f"\n[DECISION APPLIED] {body['request_id']} -> {body['decision']}")

        recv_task = asyncio.create_task(receiver())
        loop = asyncio.get_running_loop()
        try:
            while True:
                line = (await loop.run_in_executor(None, input, f"\nwatch[{mode}{'🔇' if muted else '🔊'}]> ")).strip()
                if not line:
                    continue
                if line == "/quit":
                    break
                if line == "/mode code":
                    mode = "code"
                    print("Switched to CODE mode.")
                    continue
                if line == "/mode chat":
                    mode = "chat"
                    print("Switched to CHAT (Restricted) mode.")
                    continue
                if line == "/mute":
                    muted = not muted
                    print(f"Speaker mute = {muted}")
                    continue
                if line in ("/allow", "/deny"):
                    if not pending_card:
                        print("No active approval card.")
                        continue
                    decision = "allow" if line == "/allow" else "deny"
                    if decision == "allow":
                        if not pending_card.get("allow_permitted"):
                            print("[WATCH UI BLOCK] Tier 2 cannot be approved on watch — review on phone!")
                            continue
                        elapsed_ms = (time.monotonic() - card_rendered_mono) * 1000.0
                        if elapsed_ms < max(1500, pending_card.get("tap_guard_ms", 1500)):
                            print(f"[TAP GUARD] Wait {int(1500 - elapsed_ms)}ms before allowing.")
                            continue
                    sig = watch.sign_b64(
                        build_decision_signing_bytes(
                            session_id=pending_card["session_id"],
                            request_id=pending_card["request_id"],
                            monotonic_seq=seq,
                            tool_name=pending_card["tool_name"],
                            canonical_args_hash=pending_card["canonical_args_sha256"],
                            expires_at=pending_card["expires_at"],
                            decision=decision,
                        )
                    )
                    await ws.send(
                        json.dumps(
                            {
                                "type": "decision",
                                "session_id": pending_card["session_id"],
                                "request_id": pending_card["request_id"],
                                "monotonic_seq": seq,
                                "decision": decision,
                                "watch_sig": sig,
                            }
                        )
                    )
                    seq += 1
                    continue

                framed = pack_opus_frames([f"MOCKTXT:{line}".encode("utf-8")])
                turn_id = f"sim-{uuid.uuid4().hex[:8]}"
                ts_now = int(time.time())
                bound_sid = session_ids_by_mode.get(mode, "")
                sig = watch.sign_b64(
                    build_ptt_signing_bytes(
                        session_id=bound_sid,
                        turn_id=turn_id,
                        monotonic_seq=seq,
                        mode=mode,
                        opus_audio_sha256=sha256_hex(framed),
                        timestamp=ts_now,
                    )
                )
                await ws.send(
                    json.dumps(
                        {
                            "type": "ptt_turn",
                            "session_id": bound_sid,
                            "turn_id": turn_id,
                            "monotonic_seq": seq,
                            "mode": mode,
                            "ts": ts_now,
                            "opus_b64": base64.b64encode(framed).decode("ascii"),
                            "watch_sig": sig,
                        }
                    )
                )
                seq += 1
        finally:
            recv_task.cancel()


def main() -> None:
    os.environ.setdefault("CLAUDE_WATCH_HOME", str(Path.home() / ".claude-watch-sim"))
    os.environ.setdefault("CLAUDE_WATCH_RUN_DIR", str(Path.home() / ".claude-watch-sim-run"))
    cfg = HostConfig()
    ap = argparse.ArgumentParser(description="Interactive Desktop Galaxy Watch Simulator (Isolated Home)")
    ap.add_argument("--ws-url", default=f"wss://{cfg.ws_bind_host}:{cfg.ws_bind_port}")
    ap.add_argument("--cert", default=str(cfg.tls_cert_path))
    ap.add_argument("--watch-id", default="desktop-sim-watch")
    ap.add_argument("--auto-pair", action="store_true", help="Explicitly pair simulator key (refuses overwriting real watch)")
    ap.add_argument("--no-ack", action="store_true", help="Do not advertise or send notify_ack (simulates Watch in Doze)")
    args = ap.parse_args()
    asyncio.run(run_simulator(args.ws_url, Path(args.cert), args.watch_id, args.auto_pair, ack_notifications=not args.no_ack))


if __name__ == "__main__":
    main()
