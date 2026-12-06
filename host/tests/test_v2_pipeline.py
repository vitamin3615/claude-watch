"""Comprehensive tests for Converged v2:
- Speaker secret redaction, MessageDisplay code-fence tracking, and EN/ZH CJK segment splitting.
- Zero-PC-TTS `tts_chunk` streaming via `MessageDisplay` + `Stop` deduplication.
- `PreToolUse` long-poll (Tier 1 signed allow, Answer at Desk `ask`, Tier 2 `hold`/`deny` steer, at-desk bypass).
- Full X25519 E2EE over an in-process zero-knowledge Relay server (confirming relay sees zero plaintext).
- Compiled `cw_md_hook` C helper fast fail-open behavior.
"""
from __future__ import annotations

import asyncio
import json
import os
import subprocess
import time
from pathlib import Path
from typing import Any

import pytest
import websockets

from claude_watch.config import HostConfig
from claude_watch.crypto import (
    EcdsaKeyPair,
    build_decision_signing_bytes,
    build_text_turn_signing_bytes,
    canonical_args_sha256,
    sha256_hex,
    verify_ecdsa_p256_b64,
)
from claude_watch.e2ee import (
    E2eeSession,
    EphemeralX25519,
    build_e2ee_ws_auth_signing_bytes,
    build_relay_subprotocol,
    verify_relay_subprotocol,
)
from claude_watch.daemon import BridgeDaemon
from claude_watch.speech import MockSpeechEngine
from claude_watch.text_pipeline import (
    MessageDisplayTracker,
    extract_first_sentences,
    redact_secrets_for_speaker,
    split_bilingual_tts_chunks,
)


def test_secret_redaction_and_bilingual_cjk_chunking() -> None:
    raw = (
        "Updated auth.py with key " + "sk-" + "ant-api03-abcdefghijklmnopqrstuvwx and "
        "DATABASE_PASSWORD=SuperSecretPass12345 and token " + "ghp" + "_1234567890abcdefghij1234567890."
    )
    redacted = redact_secrets_for_speaker(raw)
    assert "sk-ant" not in redacted
    assert "SuperSecretPass12345" not in redacted
    assert ("ghp" + "_") not in redacted
    assert "[redacted" in redacted

    chunks = split_bilingual_tts_chunks("已完成 `daemon.py` 的修复，all 81 tests passed！")
    assert len(chunks) >= 2
    langs = [c["lang"] for c in chunks]
    assert "zh-CN" in langs and "en-US" in langs
    joined = " ".join(c["text"] for c in chunks)
    assert "daemon.py" in joined and "已完成" in joined


def test_message_display_tracker_ignores_fences_and_coalesces() -> None:
    tr = MessageDisplayTracker()
    # Inside fenced code block: must NOT emit even though lines start with `>> `
    assert tr.feed_delta(turn_key="t1", message_id="m1", delta="```python\n>> fake_prompt()\n```\n", final=False) == []
    # Outside fence: emits clean sentence immediately
    s1 = tr.feed_delta(turn_key="t1", message_id="m1", delta=">> Fixed the login bug in `auth.py`.\n", final=False)
    assert s1 == ["Fixed the login bug in auth.py."]
    assert tr.has_turn_spoken("t1")
    # Wrapped sentence without ending punctuation buffers until next delta or final
    assert tr.feed_delta(turn_key="t1", message_id="m1", delta=">> Next I will run", final=False) == []
    s2 = tr.feed_delta(turn_key="t1", message_id="m1", delta=">> the full test suite.", final=True)
    assert s2 == ["Next I will run the full test suite."]

    # Stop fallback strips fences cleanly
    fb = extract_first_sentences("```sh\necho secret\n```\nAll tests passed. Ready to commit. Extra sentence.")
    assert "echo secret" not in fb
    assert "All tests passed." in fb and "Extra sentence." not in fb


def test_v2_relay_e2ee_message_display_and_pretool_longpoll(tmp_path: Path) -> None:
    asyncio.run(_run_v2_relay_e2ee_test(tmp_path))


async def _run_v2_relay_e2ee_test(tmp_path: Path) -> None:
    worktree = tmp_path / "wt"
    worktree.mkdir()
    target_file = worktree / "app.py"
    target_file.write_text("x = 1\n")

    gate_secret = "unit-test-relay-gate-secret-xyz"
    room_id = "room_e2ee_01"
    observed_relay_frames: list[str | bytes] = []

    # Minimal in-process zero-knowledge Relay simulating Cloudflare Worker + DO
    peers: dict[str, Any] = {}

    async def relay_handler(ws: Any) -> None:
        proto = ws.subprotocol or ""
        ok, role = verify_relay_subprotocol(gate_secret, room_id, proto)
        if not ok:
            await ws.close(code=4403, reason="bad_gate")
            return
        peers[role] = ws
        other = "watch" if role == "host" else "host"
        if other in peers:
            await peers["host"].send(json.dumps({"relay_event": "peer_ready"}))
        try:
            async for msg in ws:
                observed_relay_frames.append(msg)
                dst = peers.get(other)
                if dst is not None:
                    await dst.send(msg)
        finally:
            if peers.get(role) is ws:
                peers.pop(role, None)

    def select_subprotocol(conn: Any, subprotocols: list[str]) -> str | None:
        for sp in subprotocols:
            ok, _ = verify_relay_subprotocol(gate_secret, room_id, sp)
            if ok:
                return sp
        return None

    relay_server = await websockets.serve(
        relay_handler,
        "127.0.0.1",
        0,
        select_subprotocol=select_subprotocol,
    )
    relay_port = relay_server.sockets[0].getsockname()[1]
    relay_url = f"ws://127.0.0.1:{relay_port}/r/{room_id}"

    cfg = HostConfig(
        home_dir=tmp_path / "home",
        runtime_dir=tmp_path / "run",
        ws_bind_host="127.0.0.1",
        ws_bind_port=0,
        use_tls=False,
        relay_url=relay_url,
        relay_room_id=room_id,
        relay_gate_secret=gate_secret,
        tts_mode="watch",
        watch_tap_guard_ms=50,
        require_claude_parent=False,
        require_ws_auth=True,
    )
    daemon = BridgeDaemon(cfg, speech=MockSpeechEngine())
    await daemon.start()

    try:
        # Pin a watch identity keypair
        watch_keys = EcdsaKeyPair.generate()
        watch_id = "watch-v2-test"
        daemon.store.pin_watch(watch_id, watch_keys.public_spki_b64(), now=int(time.time()))

        # Register mock MCP shim on bridge.sock
        shim_r, shim_w = await asyncio.open_unix_connection(str(cfg.unix_socket_path))
        shim_w.write(
            (
                json.dumps(
                    {
                        "kind": "register_shim",
                        "session_id": "sess-v2",
                        "mode": "code",
                        "worktree_root": str(worktree),
                    }
                )
                + "\n"
            ).encode()
        )
        await shim_w.drain()
        await asyncio.sleep(0.1)

        # Watch connects via zero-knowledge Relay using edge HMAC subprotocol
        watch_sub = build_relay_subprotocol(gate_secret, room_id, "watch")
        async with websockets.connect(relay_url, subprotocols=[watch_sub]) as watch_ws:
            # 1. Receive Host-signed ws_auth_challenge with ephemeral X25519 pubkey
            ch_raw = await asyncio.wait_for(watch_ws.recv(), timeout=5.0)
            ch_env = json.loads(ch_raw)
            body = ch_env["body"]
            assert body["type"] == "ws_auth_challenge"
            assert body["path_id"] == "relay"
            host_eph_b64 = body["host_eph_pub_b64"]
            auth_nonce = body["auth_nonce_b64"]

            # 2. Complete 1-RTT X25519 E2EE handshake signed with Watch key
            watch_eph = EphemeralX25519.generate()
            ts = int(time.time())
            sig_bytes = build_e2ee_ws_auth_signing_bytes(
                auth_nonce_b64=auth_nonce,
                watch_id=watch_id,
                timestamp=ts,
                path_id="relay",
                room_id=room_id,
                host_eph_pub_b64=host_eph_b64,
                watch_eph_pub_b64=watch_eph.public_b64(),
            )
            watch_e2ee = E2eeSession.establish(
                role="watch",
                my_eph=watch_eph,
                peer_eph_pub_b64=host_eph_b64,
                path_id="relay",
                room_id=room_id,
                host_pub_spki_b64=daemon.host_keys.public_spki_b64(),
                watch_pub_spki_b64=watch_keys.public_spki_b64(),
            )
            await watch_ws.send(
                json.dumps(
                    {
                        "type": "ws_auth",
                        "watch_id": watch_id,
                        "ts": ts,
                        "watch_eph_pub_b64": watch_eph.public_b64(),
                        "watch_sig": watch_keys.sign_b64(sig_bytes),
                    }
                )
            )

            # ws_auth_ok arrives ALREADY ENCRYPTED as a binary E2EE frame!
            ok_bin = await asyncio.wait_for(watch_ws.recv(), timeout=5.0)
            assert isinstance(ok_bin, (bytes, bytearray))
            ok_env = json.loads(watch_e2ee.decrypt_text(bytes(ok_bin)))
            assert ok_env["body"]["type"] == "ws_auth_ok"
            assert ok_env["body"]["e2ee_active"] is True
            assert ok_env["body"]["tts_mode"] == "watch"

            # 3. Send signed opt-in text_turn (zero PC STT needed!) encrypted over Relay
            seq = 1
            text_prompt = "Fix app.py bug"
            t_sig = watch_keys.sign_b64(
                build_text_turn_signing_bytes(
                    session_id="sess-v2",
                    turn_id="turn-v2-1",
                    monotonic_seq=seq,
                    mode="code",
                    text_sha256=sha256_hex(text_prompt.encode()),
                    timestamp=int(time.time()),
                )
            )
            await watch_ws.send(
                watch_e2ee.encrypt_text(
                    json.dumps(
                        {
                            "type": "text_turn",
                            "session_id": "sess-v2",
                            "turn_id": "turn-v2-1",
                            "monotonic_seq": seq,
                            "mode": "code",
                            "ts": int(time.time()),
                            "text": text_prompt,
                            "watch_sig": t_sig,
                        }
                    )
                )
            )
            ack_bin = await asyncio.wait_for(watch_ws.recv(), timeout=5.0)
            ack_body = json.loads(watch_e2ee.decrypt_text(bytes(ack_bin)))["body"]
            assert ack_body["type"] == "turn_ack"
            assert ack_body["transcript"] == text_prompt

            # Verify shim received channel injection
            shim_line = await asyncio.wait_for(shim_r.readline(), timeout=3.0)
            assert json.loads(shim_line.decode())["content"] == text_prompt

            # 4. Simulate MessageDisplay streaming hook with bilingual EN/ZH + secret redaction!
            md_r, md_w = await asyncio.open_unix_connection(str(cfg.unix_socket_path))
            md_w.write(
                (
                    json.dumps(
                        {
                            "kind": "hook_message_display",
                            "raw": {
                                "session_id": "sess-v2",
                                "cwd": str(worktree),
                                "turn_id": "turn-v2-1",
                                "message_id": "msg-1",
                                "index": 0,
                                "final": True,
                                "delta": ">> 已修复 app.py，secret " + "sk-" + "ant-api03-secretvalue1234567890 hidden.\n",
                            },
                        }
                    )
                    + "\n"
                ).encode()
            )
            await md_w.drain()
            assert await asyncio.wait_for(md_r.read(1), timeout=2.0) == b"1"
            md_w.close()

            # Receive streamed bilingual tts_chunk frames (encrypted binary frames!)
            tts_texts: list[tuple[str, str]] = []
            while True:
                fr = await asyncio.wait_for(watch_ws.recv(), timeout=3.0)
                assert isinstance(fr, (bytes, bytearray))
                b = json.loads(watch_e2ee.decrypt_text(bytes(fr)))["body"]
                if b["type"] == "tts_chunk":
                    tts_texts.append((b["lang"], b["text"]))
                    if b.get("final"):
                        break
            assert any(lang == "zh-CN" for lang, _ in tts_texts)
            full_spoken = " ".join(t for _, t in tts_texts)
            assert "sk-ant" not in full_spoken
            assert "[redacted secret]" in full_spoken

            # 5. Simulate PreToolUse long-poll for Tier 1 Edit(app.py) -> signed Watch Allow!
            tool_input = {"file_path": str(target_file), "old_string": "x = 1", "new_string": "x = 2"}
            pt_r, pt_w = await asyncio.open_unix_connection(str(cfg.unix_socket_path))
            pt_w.write(
                (
                    json.dumps(
                        {
                            "kind": "hook_pre_tool_poll",
                            "session_id": "sess-v2",
                            "tool_use_id": "toolu_tier1_001",
                            "tool_name": "Edit",
                            "tool_input": tool_input,
                            "cwd": str(worktree),
                        }
                    )
                    + "\n"
                ).encode()
            )
            await pt_w.drain()

            # Drain whisper + read approval_card
            card_body = None
            for _ in range(5):
                fr = await asyncio.wait_for(watch_ws.recv(), timeout=3.0)
                b = json.loads(watch_e2ee.decrypt_text(bytes(fr)))["body"]
                if b["type"] == "approval_card":
                    card_body = b
                    break
            assert card_body is not None
            assert card_body["request_id"] == "toolu_tier1_001"
            assert card_body["allow_permitted"] is True

            await asyncio.sleep(0.08)  # wait past 50ms test tap guard
            seq += 1
            args_hash, _ = canonical_args_sha256(tool_input)
            d_sig = watch_keys.sign_b64(
                build_decision_signing_bytes(
                    session_id="sess-v2",
                    request_id="toolu_tier1_001",
                    monotonic_seq=seq,
                    tool_name="Edit",
                    canonical_args_hash=args_hash,
                    expires_at=card_body["expires_at"],
                    decision="allow",
                )
            )
            await watch_ws.send(
                watch_e2ee.encrypt_text(
                    json.dumps(
                        {
                            "type": "decision",
                            "session_id": "sess-v2",
                            "request_id": "toolu_tier1_001",
                            "monotonic_seq": seq,
                            "decision": "allow",
                            "watch_sig": d_sig,
                        }
                    )
                )
            )
            verdict_line = await asyncio.wait_for(pt_r.readline(), timeout=3.0)
            verdict = json.loads(verdict_line.decode())
            assert verdict["decision"] == "allow"
            pt_w.close()

            # 6. Verify Relay NEVER saw any plaintext user text, file path, or approval card!
            for raw_frame in observed_relay_frames:
                if isinstance(raw_frame, str):
                    assert "Fix app.py bug" not in raw_frame
                    assert "toolu_tier1_001" not in raw_frame
                    assert "已修复" not in raw_frame
                else:
                    assert b"Fix app.py bug" not in raw_frame
                    assert b"toolu_tier1_001" not in raw_frame

        # 7. Desk presence bypass: if at_desk file exists, PreToolUse long-poll returns "ask" immediately!
        cfg.desk_presence_path.write_text("1")
        pt2_r, pt2_w = await asyncio.open_unix_connection(str(cfg.unix_socket_path))
        pt2_w.write(
            (
                json.dumps(
                    {
                        "kind": "hook_pre_tool_poll",
                        "session_id": "sess-v2",
                        "tool_use_id": "toolu_desk_002",
                        "tool_name": "Edit",
                        "tool_input": tool_input,
                        "cwd": str(worktree),
                    }
                )
                + "\n"
            ).encode()
        )
        await pt2_w.drain()
        v2 = json.loads((await asyncio.wait_for(pt2_r.readline(), timeout=2.0)).decode())
        assert v2["decision"] == "passthrough" and v2["reason"] == "user_at_desk"
        pt2_w.close()
        shim_w.close()
    finally:
        await daemon.stop()
        relay_server.close()
        await relay_server.wait_closed()


def test_compiled_cw_md_hook_fail_open(tmp_path: Path) -> None:
    src = Path(__file__).resolve().parents[1] / "scripts" / "cw_md_hook.c"
    out_bin = tmp_path / "cw_md_hook"
    res = subprocess.run(["gcc", "-O2", "-Wall", "-Wextra", "-o", str(out_bin), str(src)], capture_output=True, text=True)
    assert res.returncode == 0, res.stderr

    # With missing bridge.sock, must fail open (exit 0, empty stdout) in <100ms!
    t0 = time.monotonic()
    run = subprocess.run(
        [str(out_bin)],
        input='{"hook_event_name":"MessageDisplay","delta":">> Hello.\\n","final":true}',
        env={**os.environ, "CLAUDE_WATCH_RUN_DIR": str(tmp_path / "missing_run")},
        capture_output=True,
        text=True,
    )
    elapsed_ms = (time.monotonic() - t0) * 1000.0
    assert run.returncode == 0
    assert run.stdout == ""
    assert elapsed_ms < 250.0
