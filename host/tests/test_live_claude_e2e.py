"""Live E2E integration test driving real `claude.exe` in a Windows ConPTY with the production Code-mode
session config (Git Bash hooks, deny rules), real pipe client-PID ancestry binding, and WS auth.

Run with: $env:CLAUDE_WATCH_RUN_LIVE = "1"; .venv\\Scripts\\python -m pytest -v host/tests/test_live_claude_e2e.py
"""
import asyncio
import base64
import json
import os
import re
import shutil
import ssl
import subprocess
import threading
import time
from pathlib import Path

import psutil
import pytest
import websockets
from winpty import PtyProcess

from claude_watch.config import HostConfig
from claude_watch.crypto import (
    EcdsaKeyPair,
    build_decision_signing_bytes,
    build_host_card_signing_bytes,
    build_pairing_ack_bytes,
    build_ptt_signing_bytes,
    generate_nonce_b64,
    sha256_hex,
    verify_ecdsa_p256_b64,
)
from claude_watch.daemon import BridgeDaemon
from claude_watch.session_config import write_session_config
from claude_watch.speech import MockSpeechEngine, pack_opus_frames

ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[a-zA-Z]|\x1b\][^\x07]*\x07|\x1b[()][AB012]")


@pytest.mark.skipif(os.environ.get("CLAUDE_WATCH_RUN_LIVE") != "1", reason="Set CLAUDE_WATCH_RUN_LIVE=1 to run live Claude CLI E2E")
def test_live_claude_code_e2e(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    # Hooks inherit these through claude.exe, so they reach this test daemon's pipe.
    monkeypatch.setenv("CLAUDE_WATCH_HOME", str(tmp_path / "cw_home"))
    monkeypatch.setenv("CLAUDE_WATCH_RUN_DIR", str(tmp_path / "cw_run"))
    asyncio.run(_run_live_claude_code_e2e(tmp_path))


async def _run_live_claude_code_e2e(tmp_path: Path):
    repo = tmp_path / "live_repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "test@local"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
    (repo / "app.py").write_text("GREETING = 'hello'\n")
    subprocess.run(["git", "add", "app.py"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)

    cfg = HostConfig(
        ws_bind_host="127.0.0.1",
        ws_bind_port=18776,
        use_tls=True,
        inter_turn_cooldown_seconds=0.1,
        watch_tap_guard_ms=200,
        require_claude_parent=True,  # Real pipe client-PID + claude.exe ancestry binding!
    )
    daemon = BridgeDaemon(cfg, speech=MockSpeechEngine())
    await daemon.start()
    host_pub = daemon.host_keys.public_spki_b64()

    conf_dir = tmp_path / "conf"
    conf_dir.mkdir()
    write_session_config("code", conf_dir, repo)

    env = os.environ.copy()
    env["DISABLE_AUTOUPDATER"] = "1"
    proc = PtyProcess.spawn(
        [
            shutil.which("claude"),
            "--model", "claude-sonnet-5-5",
            "--effort", "low",
            "--permission-mode", "default",
            "--mcp-config", str(conf_dir / "mcp.json"),
            "--strict-mcp-config",
            "--dangerously-load-development-channels", "server:watch-channel",
            "--settings", str(conf_dir / "settings.json"),
            "--remote-control", "live-e2e-windows",
        ],
        cwd=str(repo),
        env=env,
        dimensions=(40, 120),
    )

    chunks: list[str] = []

    def pump() -> None:
        while True:
            try:
                chunks.append(proc.read(65536))
            except EOFError:
                return

    threading.Thread(target=pump, daemon=True).start()

    try:
        trust_done = False
        dev_done = False
        deadline = time.time() + 60
        while time.time() < deadline and not daemon.sessions and proc.isalive():
            buf = ANSI_RE.sub("", "".join(chunks))
            compact = re.sub(r"\s+", "", buf[-3000:].lower())
            if not trust_done and ("trustthisfolder" in compact or "quicksafetycheck" in compact) and "entertoconfirm" in compact:
                # Trust dialog defaults to "No, exit": move down to "Yes, I trust this folder" first.
                await asyncio.sleep(0.5)
                proc.write("\x1b[B")
                await asyncio.sleep(0.3)
                proc.write("\r")
                trust_done = True
                await asyncio.sleep(1.5)
            elif not dev_done and ("developmentchannel" in compact or "iamusingthisforlocaldevelopment" in compact) and "entertoconfirm" in compact:
                await asyncio.sleep(0.5)
                proc.write("\r")
                dev_done = True
                await asyncio.sleep(1.5)
            await asyncio.sleep(0.2)

        screen = ANSI_RE.sub("", "".join(chunks))[-1500:]
        assert daemon.sessions, f"watch-channel shim failed to register (alive={proc.isalive()}): {screen}"
        sid, sess = next(iter(daemon.sessions.items()))
        assert sess.claude_pid is not None and psutil.Process(sess.claude_pid).name().casefold() == "claude.exe"
        await asyncio.sleep(2.0)

        watch = EcdsaKeyPair.generate()
        nonce = generate_nonce_b64()
        daemon.store.create_pairing_challenge(nonce, int(time.time()) + 120, pair_code="654321", require_host_confirm=False)
        client_ssl = ssl.create_default_context(cafile=str(cfg.tls_cert_path))

        async with websockets.connect("wss://127.0.0.1:18776", ssl=client_ssl) as ws:
            chal = json.loads(await asyncio.wait_for(ws.recv(), 5.0))
            assert chal["body"]["type"] == "ws_auth_challenge"

            ack_sig = watch.sign_b64(
                build_pairing_ack_bytes(
                    challenge_nonce_b64=nonce,
                    watch_id="sim-watch",
                    watch_pub_spki_b64=watch.public_spki_b64(),
                    tls_spki_sha256=daemon.tls_fingerprint,
                )
            )
            await ws.send(json.dumps({
                "type": "pair_complete", "challenge_nonce_b64": nonce,
                "watch_id": "sim-watch", "watch_pub_spki_b64": watch.public_spki_b64(), "watch_sig": ack_sig,
            }))
            p_env = json.loads(await asyncio.wait_for(ws.recv(), 5.0))
            assert p_env["body"]["type"] == "pair_ok"

            audio = pack_opus_frames([b"MOCKTXT:Use the Read tool then the Edit tool (never Bash or PowerShell) on app.py to replace 'hello' with 'galaxy_windows', then call reply with DONE_WINDOWS."])
            ts_now = int(time.time())
            ptt_sig = watch.sign_b64(build_ptt_signing_bytes(
                session_id=sid, turn_id="live-t1", monotonic_seq=1, mode="code",
                opus_audio_sha256=sha256_hex(audio), timestamp=ts_now,
            ))
            await ws.send(json.dumps({
                "type": "ptt_turn", "session_id": sid, "turn_id": "live-t1", "monotonic_seq": 1,
                "mode": "code", "ts": ts_now, "opus_b64": base64.b64encode(audio).decode(), "watch_sig": ptt_sig,
            }))

            got_reply = False
            approved_edit = False
            loop_end = time.time() + 90
            while time.time() < loop_end and not (got_reply and approved_edit):
                try:
                    raw = await asyncio.wait_for(ws.recv(), 2.0)
                except asyncio.TimeoutError:
                    continue
                env_msg = json.loads(raw)
                body = env_msg["body"]
                print("LIVE_WS:", body, flush=True)
                assert verify_ecdsa_p256_b64(host_pub, build_host_card_signing_bytes(body), env_msg["host_sig"])
                if body["type"] == "approval_card" and body["tier"] == "tier_1":
                    assert body["relative_path"] == "app.py"
                    await asyncio.sleep(0.25)  # Respect server-side tap guard
                    sig = watch.sign_b64(build_decision_signing_bytes(
                        session_id=body["session_id"], request_id=body["request_id"], monotonic_seq=2,
                        tool_name=body["tool_name"], canonical_args_hash=body["canonical_args_sha256"],
                        expires_at=body["expires_at"], decision="allow",
                    ))
                    await ws.send(json.dumps({
                        "type": "decision", "session_id": body["session_id"], "request_id": body["request_id"],
                        "monotonic_seq": 2, "decision": "allow", "watch_sig": sig,
                    }))
                    approved_edit = True
                elif body["type"] == "reply_audio":
                    got_reply = True

            audit_dump = cfg.audit_log_path.read_text(encoding="utf-8") if cfg.audit_log_path.exists() else ""
            screen = ANSI_RE.sub("", "".join(chunks))[-1500:]
            assert approved_edit, f"Did not receive Tier 1 Edit approval card. audit:\n{audit_dump}\nscreen:\n{screen}"
            assert got_reply, f"Did not receive spoken reply_audio from live Claude. screen:\n{screen}"
            assert "galaxy_windows" in (repo / "app.py").read_text()
    finally:
        try:
            root = psutil.Process(proc.pid)
            for child in root.children(recursive=True):
                child.kill()
            root.kill()
        except psutil.Error:
            pass
        await daemon.stop()
