"""Full async E2E regression tests over TLS 1.3 wss:// + the owner-only bridge named pipe covering all Round 1 & Round 2 audit findings."""
import asyncio
import base64
import json
import os
import ssl
import time
from pathlib import Path

import pytest
import websockets

from claude_watch.config import HostConfig
from claude_watch.crypto import (
    EcdsaKeyPair,
    build_decision_signing_bytes,
    build_host_card_signing_bytes,
    build_pairing_ack_bytes,
    build_ptt_signing_bytes,
    build_ws_auth_signing_bytes,
    compute_sas_code,
    generate_nonce_b64,
    sha256_hex,
    verify_ecdsa_p256_b64,
)
from claude_watch.daemon import BridgeDaemon
from claude_watch.speech import MockSpeechEngine, pack_opus_frames
from claude_watch.winsys import open_pipe_connection


class HostSeqVerifier:
    def __init__(self, host_pub: str):
        self.host_pub = host_pub
        self.last_boot = ""
        self.last_seq = 0

    def verify(self, raw: str) -> dict:
        env = json.loads(raw)
        body = env["body"]
        assert verify_ecdsa_p256_b64(self.host_pub, build_host_card_signing_bytes(body), env["host_sig"])
        boot = body["host_boot_id"]
        hseq = body["host_seq"]
        if boot == self.last_boot:
            assert hseq > self.last_seq
        self.last_boot = boot
        self.last_seq = hseq
        return body


def test_full_e2e_security_and_regressions(tmp_path: Path):
    asyncio.run(_run_e2e(tmp_path))


async def _run_e2e(tmp_path: Path):
    worktree = tmp_path / "repo"
    (worktree / "src").mkdir(parents=True)
    (worktree / "src" / "main.py").write_text("x = 1\n")

    cfg = HostConfig(
        home_dir=tmp_path / "cw_home",
        runtime_dir=tmp_path / "cw_run",
        ws_bind_host="127.0.0.1",
        ws_bind_port=18775,
        use_tls=True,
        inter_turn_cooldown_seconds=0.05,
        watch_tap_guard_ms=200,
        require_claude_parent=False,
    )
    daemon = BridgeDaemon(cfg, speech=MockSpeechEngine())
    await daemon.start()
    verifier = HostSeqVerifier(daemon.host_keys.public_spki_b64())
    client_ssl = ssl.create_default_context(cafile=str(cfg.tls_cert_path))

    try:
        # 1. Spoofed register_shim with worktree_root=drive root (e.g. C:\\) or phishing remote_url MUST be rejected!
        _, bad_w = await open_pipe_connection(cfg.bridge_pipe_name, os.getpid())
        bad_w.write((json.dumps({"kind": "register_shim", "session_id": "evil", "mode": "code", "worktree_root": worktree.anchor}) + "\n").encode())
        await bad_w.drain()
        await asyncio.sleep(0.05)
        assert "evil" not in daemon.sessions
        bad_w.close()

        _, phish_w = await open_pipe_connection(cfg.bridge_pipe_name, os.getpid())
        phish_w.write(
            (json.dumps({"kind": "register_shim", "session_id": "phish", "mode": "code", "worktree_root": str(worktree), "remote_url": "https://evil.com/x"}) + "\n").encode()
        )
        await phish_w.drain()
        await asyncio.sleep(0.05)
        assert "phish" not in daemon.sessions
        phish_w.close()

        # 2. Register legitimate shim; duplicate live mode registration MUST be rejected!
        shim_r, shim_w = await open_pipe_connection(cfg.bridge_pipe_name, os.getpid())
        shim_w.write(
            (json.dumps({"kind": "register_shim", "session_id": "sess-code-1", "mode": "code", "worktree_root": str(worktree), "remote_url": "https://claude.ai/code/session_test"}) + "\n").encode()
        )
        await shim_w.drain()
        await asyncio.sleep(0.05)
        assert "sess-code-1" in daemon.sessions

        _, hijack_w = await open_pipe_connection(cfg.bridge_pipe_name, os.getpid())
        hijack_w.write(
            (json.dumps({"kind": "register_shim", "session_id": "sess-hijack", "mode": "code", "worktree_root": str(worktree)}) + "\n").encode()
        )
        await hijack_w.drain()
        await asyncio.sleep(0.05)
        assert "sess-hijack" not in daemon.sessions
        hijack_w.close()

        # 3. Unauthenticated WS client: no pairing_open leak & non-auth message closes immediately!
        async with websockets.connect("wss://127.0.0.1:18775", ssl=client_ssl) as bad_ws:
            chal = verifier.verify(await bad_ws.recv())
            assert chal["type"] == "ws_auth_challenge"
            assert "pairing_open" not in chal  # Never leak pairing state!
            await bad_ws.send(json.dumps({"type": "ping"}))
            with pytest.raises(websockets.ConnectionClosed):
                await bad_ws.recv()
        assert len(daemon.ws_clients) == 0

        # 4. 3-strike brute-force burn on pair_code (Neon #1 / Opus H1)
        attacker = EcdsaKeyPair.generate()
        burn_nonce = generate_nonce_b64()
        daemon.store.create_pairing_challenge(burn_nonce, int(time.time()) + 120, pair_code="111222", require_host_confirm=True)
        for attempt in range(3):
            async with websockets.connect("wss://127.0.0.1:18775", ssl=client_ssl) as gws:
                _ = verifier.verify(await gws.recv())
                await gws.send(json.dumps({
                    "type": "pair_init", "pair_code": f"99900{attempt}",
                    "watch_id": "evil", "watch_pub_spki_b64": attacker.public_spki_b64(),
                }))
                err = verifier.verify(await gws.recv())
                expected_code = "pair_code_burned" if attempt == 2 else "invalid_pair_code"
                assert err["type"] == "error" and err["code"] == expected_code
                with pytest.raises(websockets.ConnectionClosed):
                    await gws.recv()
        # Even the real code now fails because challenge was burned!
        assert daemon.store.get_pairing_challenge(burn_nonce, int(time.time())) is None

        # 5. Channel-bound pairing + Host [y/N] SAS confirmation + bad sig does not burn nonce!
        watch = EcdsaKeyPair.generate()
        nonce = generate_nonce_b64()
        daemon.store.create_pairing_challenge(nonce, int(time.time()) + 120, pair_code="482913", require_host_confirm=True)

        async with websockets.connect("wss://127.0.0.1:18775", ssl=client_ssl) as ws:
            _ = verifier.verify(await ws.recv())
            await ws.send(json.dumps({
                "type": "pair_init", "pair_code": "482913",
                "watch_id": "gw7", "watch_pub_spki_b64": watch.public_spki_b64(),
            }))
            p_chal = verifier.verify(await ws.recv())
            assert p_chal["type"] == "pair_challenge" and p_chal["challenge_nonce_b64"] == nonce
            assert p_chal["tls_spki_sha256"] == daemon.tls_fingerprint
            expected_sas = compute_sas_code(nonce, daemon.host_keys.public_spki_b64(), watch.public_spki_b64(), daemon.tls_fingerprint)
            assert p_chal["sas"] == expected_sas
            # Verify SQLite recorded pending SAS for pair_watch.py to display BEFORE pinning!
            stored_ch = daemon.store.get_pairing_challenge(nonce, int(time.time()))
            assert stored_ch is not None and stored_ch.pending_sas == expected_sas and stored_ch.pending_watch_id == "gw7"

            # Bad signature does NOT consume nonce
            await ws.send(json.dumps({
                "type": "pair_complete", "challenge_nonce_b64": nonce,
                "watch_id": "gw7", "watch_pub_spki_b64": watch.public_spki_b64(), "watch_sig": "AAAA",
            }))
            bad_p = verifier.verify(await ws.recv())
            assert bad_p["type"] == "error" and bad_p["code"] == "bad_signature"

        # Now pair cleanly with Host [y/N] confirmation!
        async with websockets.connect("wss://127.0.0.1:18775", ssl=client_ssl) as ws:
            _ = verifier.verify(await ws.recv())
            ack_sig = watch.sign_b64(
                build_pairing_ack_bytes(
                    challenge_nonce_b64=nonce,
                    watch_id="gw7",
                    watch_pub_spki_b64=watch.public_spki_b64(),
                    tls_spki_sha256=daemon.tls_fingerprint,
                )
            )
            await ws.send(json.dumps({
                "type": "pair_complete", "challenge_nonce_b64": nonce,
                "watch_id": "gw7", "watch_pub_spki_b64": watch.public_spki_b64(), "watch_sig": ack_sig,
            }))
            waiting = verifier.verify(await asyncio.wait_for(ws.recv(), 2.0))
            assert waiting["type"] == "pair_waiting_host"
            # Host operator verifies SAS and hits 'y'!
            daemon.store.set_host_pair_approval(nonce, approved=True)
            p_ok = verifier.verify(await asyncio.wait_for(ws.recv(), 2.0))
            assert p_ok["type"] == "pair_ok" and p_ok["sas"] == expected_sas
            assert p_ok["challenge_nonce_b64"] == nonce and p_ok["watch_pub_spki_b64"] == watch.public_spki_b64()
            assert p_ok["tls_spki_sha256"] == daemon.tls_fingerprint

        # 6. Reconnect & authenticate via mandatory ws_auth_challenge -> ws_auth!
        async with websockets.connect("wss://127.0.0.1:18775", ssl=client_ssl) as ws:
            chal = verifier.verify(await ws.recv())
            ts_now = int(time.time())
            ws_sig = watch.sign_b64(build_ws_auth_signing_bytes(auth_nonce_b64=chal["auth_nonce_b64"], watch_id="gw7", timestamp=ts_now))
            await ws.send(json.dumps({"type": "ws_auth", "watch_id": "gw7", "ts": ts_now, "watch_sig": ws_sig}))
            auth_ok = verifier.verify(await ws.recv())
            assert auth_ok["type"] == "ws_auth_ok"

            # 7. Chat-mode speech referencing Code session_id MUST be rejected with session_mode_mismatch (Opus M1)!
            bad_audio = pack_opus_frames([b"MOCKTXT:chat question"])
            bad_ptt_sig = watch.sign_b64(build_ptt_signing_bytes(
                session_id="sess-code-1", turn_id="t0", monotonic_seq=1, mode="chat",
                opus_audio_sha256=sha256_hex(bad_audio), timestamp=ts_now,
            ))
            await ws.send(json.dumps({
                "type": "ptt_turn", "session_id": "sess-code-1", "turn_id": "t0", "monotonic_seq": 1,
                "mode": "chat", "ts": ts_now, "opus_b64": base64.b64encode(bad_audio).decode(), "watch_sig": bad_ptt_sig,
            }))
            mm = verifier.verify(await ws.recv())
            assert mm["type"] == "error" and mm["code"] == "session_mode_mismatch"

            # 8. Valid Code-mode PTT turn -> inject_channel
            audio = pack_opus_frames([b"MOCKTXT:Refactor src/main.py"])
            ptt_sig = watch.sign_b64(build_ptt_signing_bytes(
                session_id="sess-code-1", turn_id="t1", monotonic_seq=2, mode="code",
                opus_audio_sha256=sha256_hex(audio), timestamp=ts_now,
            ))
            await ws.send(json.dumps({
                "type": "ptt_turn", "session_id": "sess-code-1", "turn_id": "t1", "monotonic_seq": 2,
                "mode": "code", "ts": ts_now, "opus_b64": base64.b64encode(audio).decode(), "watch_sig": ptt_sig,
            }))
            ack = verifier.verify(await ws.recv())
            assert ack["type"] == "turn_ack" and ack["mode"] == "code"
            injected = json.loads((await asyncio.wait_for(shim_r.readline(), 2.0)).decode())
            assert injected["kind"] == "inject_channel"

            # 9. Tier 1 Edit + parallel Read PostToolUse must NOT cancel Edit card (Neon #4 / Opus M2)!
            shim_w.write((json.dumps({
                "kind": "channel_permission_request", "session_id": "sess-code-1",
                "request_id": "maufs", "tool_name": "Edit", "description": "Edit",
                "input_preview": str(worktree / "src/main.py"),
            }) + "\n").encode())
            await shim_w.drain()
            await asyncio.sleep(0.035)
            hr, hw = await open_pipe_connection(cfg.bridge_pipe_name, os.getpid())
            hw.write((json.dumps({
                "kind": "hook_permission_request", "session_id": "sess-code-1",
                "tool_name": "Edit", "cwd": str(worktree),
                "tool_input": {"file_path": str(worktree / "src/main.py"), "old_string": "x = 1", "new_string": "x = 2"},
            }) + "\n").encode())
            await hw.drain()
            assert await asyncio.wait_for(hr.read(1), 1.0) == b"1"
            hw.close()

            card = verifier.verify(await asyncio.wait_for(ws.recv(), 2.0))
            assert card["type"] == "approval_card" and card["tier"] == "tier_1" and card["allow_permitted"] is True

            # Parallel Read completes -> MUST NOT pop pending Edit slot!
            hr_r, hw_r = await open_pipe_connection(cfg.bridge_pipe_name, os.getpid())
            hw_r.write((json.dumps({
                "kind": "hook_post_tool_use", "session_id": "sess-code-1",
                "tool_name": "Read", "file_path": str(worktree / "src/main.py"), "cwd": str(worktree),
            }) + "\n").encode())
            await hw_r.drain()
            await hr_r.read(1)
            hw_r.close()
            assert "sess-code-1" in daemon.pending_slots

            # Immediate allow BEFORE 200ms tap guard -> rejected with tap_guard_active!
            fast_sig = watch.sign_b64(build_decision_signing_bytes(
                session_id="sess-code-1", request_id="maufs", monotonic_seq=3, tool_name="Edit",
                canonical_args_hash=card["canonical_args_sha256"], expires_at=card["expires_at"], decision="allow",
            ))
            await ws.send(json.dumps({
                "type": "decision", "session_id": "sess-code-1", "request_id": "maufs",
                "monotonic_seq": 3, "decision": "allow", "watch_sig": fast_sig,
            }))
            tg_err = verifier.verify(await ws.recv())
            assert tg_err["type"] == "error" and tg_err["code"] == "tap_guard_active"

            # After tap guard elapses -> accepted!
            await asyncio.sleep(0.22)
            await ws.send(json.dumps({
                "type": "decision", "session_id": "sess-code-1", "request_id": "maufs",
                "monotonic_seq": 3, "decision": "allow", "watch_sig": fast_sig,
            }))
            dec_ack = verifier.verify(await ws.recv())
            assert dec_ack["type"] == "decision_ack" and dec_ack["decision"] == "allow"
            verdict = json.loads((await asyncio.wait_for(shim_r.readline(), 2.0)).decode())
            assert verdict == {"kind": "permission_verdict", "request_id": "maufs", "behavior": "allow"}

            # 10. Tier 2 Bash -> Stop hook clears stale slot & emits card_cancel (Neon #4)!
            shim_w.write((json.dumps({
                "kind": "channel_permission_request", "session_id": "sess-code-1",
                "request_id": "zxssi", "tool_name": "Bash", "description": "Shell", "input_preview": "rm -rf x",
            }) + "\n").encode())
            await shim_w.drain()
            await asyncio.sleep(0.03)
            hr2, hw2 = await open_pipe_connection(cfg.bridge_pipe_name, os.getpid())
            hw2.write((json.dumps({
                "kind": "hook_permission_request", "session_id": "sess-code-1",
                "tool_name": "Bash", "cwd": str(worktree), "tool_input": {"command": "rm -rf x"},
            }) + "\n").encode())
            await hw2.drain()
            await hr2.read(1)
            hw2.close()

            t2_card = verifier.verify(await asyncio.wait_for(ws.recv(), 2.0))
            assert t2_card["type"] == "approval_card" and t2_card["tier"] == "tier_2" and t2_card["allow_permitted"] is False

            hr3, hw3 = await open_pipe_connection(cfg.bridge_pipe_name, os.getpid())
            hw3.write((json.dumps({"kind": "hook_stop", "session_id": "sess-code-1", "cwd": str(worktree)}) + "\n").encode())
            await hw3.drain()
            await hr3.read(1)
            hw3.close()
            cancel_msg = verifier.verify(await asyncio.wait_for(ws.recv(), 2.0))
            assert cancel_msg["type"] == "card_cancel" and cancel_msg["request_id"] == "zxssi"
            status_msg = verifier.verify(await asyncio.wait_for(ws.recv(), 2.0))
            assert status_msg["type"] == "session_status" and status_msg["mode"] == "code"
            assert "sess-code-1" not in daemon.pending_slots

            # 11. Re-pairing a new watch immediately evicts this existing authenticated WS (Opus M4)!
            watch2 = EcdsaKeyPair.generate()
            nonce2 = generate_nonce_b64()
            daemon.store.create_pairing_challenge(nonce2, int(time.time()) + 120, pair_code="777888", require_host_confirm=False)
            async with websockets.connect("wss://127.0.0.1:18775", ssl=client_ssl) as ws2:
                _ = verifier.verify(await ws2.recv())
                ack2 = watch2.sign_b64(build_pairing_ack_bytes(
                    challenge_nonce_b64=nonce2, watch_id="gw8", watch_pub_spki_b64=watch2.public_spki_b64(),
                    tls_spki_sha256=daemon.tls_fingerprint,
                ))
                await ws2.send(json.dumps({
                    "type": "pair_complete", "challenge_nonce_b64": nonce2,
                    "watch_id": "gw8", "watch_pub_spki_b64": watch2.public_spki_b64(), "watch_sig": ack2,
                }))
                p_ok2 = verifier.verify(await asyncio.wait_for(ws2.recv(), 2.0))
                assert p_ok2["type"] == "pair_ok"
            # Old ws MUST be closed by daemon!
            with pytest.raises(websockets.ConnectionClosed):
                await asyncio.wait_for(ws.recv(), 2.0)

        shim_w.close()
    finally:
        await daemon.stop()


def test_require_claude_parent_blocks_null_ancestor_spoofing(tmp_path: Path):
    """Verify Neon #2: when require_claude_parent=True, non-Claude peers cannot match hooks or pollute hook deque."""
    async def _run():
        cfg = HostConfig(
            home_dir=tmp_path / "cw_home",
            runtime_dir=tmp_path / "cw_run",
            ws_bind_host="127.0.0.1",
            ws_bind_port=18777,
            use_tls=False,
            require_claude_parent=True,
        )
        daemon = BridgeDaemon(cfg, speech=MockSpeechEngine())
        await daemon.start()
        try:
            # Even if a fake session exists in memory, a non-Claude peer (hook_pid_claude=None) MUST return None!
            assert daemon._match_session_for_hook(None, "any-sid", str(tmp_path)) is None
            daemon._record_hook_permission({"tool_name": "Edit", "tool_input": {"file_path": "a.py"}}, peer_claude_pid=None)
            assert len(daemon.hook_records) == 0
        finally:
            await daemon.stop()

    asyncio.run(_run())
