"""Live E2E integration test driving real `claude 2.1.337` with SO_PEERCRED parent-PID binding & WS auth.

Run with: CLAUDE_WATCH_RUN_LIVE=1 .venv/bin/pytest -v host/tests/test_live_claude_e2e.py
"""
import asyncio
import base64
import fcntl
import json
import os
import pty
import re
import select
import signal
import ssl
import struct
import subprocess
import sys
import termios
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
    generate_nonce_b64,
    sha256_hex,
    verify_ecdsa_p256_b64,
)
from claude_watch.daemon import BridgeDaemon
from claude_watch.speech import MockSpeechEngine, pack_opus_frames

ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[a-zA-Z]|\x1b\][^\x07]*\x07|\x1b[()][AB012]")


@pytest.mark.skipif(os.environ.get("CLAUDE_WATCH_RUN_LIVE") != "1", reason="Set CLAUDE_WATCH_RUN_LIVE=1 to run live Claude CLI E2E")
def test_live_claude_code_e2e(tmp_path: Path):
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

    cw_home = tmp_path / "cw_home"
    cw_run = tmp_path / "cw_run"
    cfg = HostConfig(
        home_dir=cw_home,
        runtime_dir=cw_run,
        ws_bind_host="127.0.0.1",
        ws_bind_port=18776,
        use_tls=True,
        tts_mode="watch",  # Converged v2: zero PC TTS, streams tts_chunk via MessageDisplay!
        inter_turn_cooldown_seconds=0.1,
        watch_tap_guard_ms=200,
        require_claude_parent=True,  # Real SO_PEERCRED + /proc parent-PID binding!
    )
    daemon = BridgeDaemon(cfg, speech=MockSpeechEngine())
    await daemon.start()
    host_pub = daemon.host_keys.public_spki_b64()

    py_bin = sys.executable
    mcp_json = tmp_path / "mcp.json"
    mcp_json.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "watch-channel": {
                        "command": py_bin,
                        "args": ["-I", "-m", "claude_watch.mcp_shim"],
                        "env": {
                            "CLAUDE_WATCH_HOME": str(cw_home),
                            "CLAUDE_WATCH_RUN_DIR": str(cw_run),
                            "CLAUDE_WATCH_SESSION_ID": "live-code-1",
                            "CLAUDE_WATCH_MODE": "code",
                            "CLAUDE_WATCH_WORKTREE": str(repo),
                        },
                    }
                }
            }
        )
    )
    settings_json = tmp_path / "settings.json"
    settings_json.write_text(
        json.dumps(
            {
                "permissions": {
                    "defaultMode": "default",
                    "allow": ["mcp__watch-channel__reply"],
                    "ask": ["Bash(*)"],
                },
                "hooks": {
                    "PreToolUse": [
                        {
                            "matcher": "*",
                            "hooks": [
                                {
                                    "type": "command",
                                    "command": f"CLAUDE_WATCH_RUN_DIR={cw_run} CLAUDE_WATCH_PRETOOL_LONGPOLL=1 {py_bin} -I -m claude_watch.hooks pre_tool_use",
                                    "timeout": 120,
                                }
                            ],
                        }
                    ],
                    "MessageDisplay": [
                        {
                            "hooks": [
                                {
                                    "type": "command",
                                    "command": f"CLAUDE_WATCH_RUN_DIR={cw_run} {py_bin} -I -m claude_watch.hooks message_display",
                                    "timeout": 2,
                                }
                            ],
                        }
                    ],
                    "PostToolUse": [
                        {
                            "matcher": "*",
                            "hooks": [
                                {
                                    "type": "command",
                                    "command": f"CLAUDE_WATCH_RUN_DIR={cw_run} {py_bin} -I -m claude_watch.hooks post_tool_use",
                                    "timeout": 2,
                                }
                            ],
                        }
                    ],
                    "Stop": [
                        {
                            "matcher": "*",
                            "hooks": [
                                {
                                    "type": "command",
                                    "command": f"CLAUDE_WATCH_RUN_DIR={cw_run} {py_bin} -I -m claude_watch.hooks stop",
                                    "timeout": 2,
                                }
                            ],
                        }
                    ],
                },
            }
        )
    )

    master_fd, slave_fd = pty.openpty()
    fcntl.ioctl(slave_fd, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 120, 0, 0))
    env = os.environ.copy()
    env["TERM"] = "xterm-256color"
    env["MCP_PROTOCOL_NEGOTIATION"] = "legacy"
    proc = subprocess.Popen(
        [
            "claude",
            "--model", "claude-sonnet-5-5",
            "--effort", "low",
            "--permission-mode", "default",
            "--mcp-config", str(mcp_json),
            "--strict-mcp-config",
            "--dangerously-load-development-channels", "server:watch-channel",
            "--settings", str(settings_json),
            "--remote-control", "live-e2e-hardened",
        ],
        cwd=str(repo),
        stdin=slave_fd,
        stdout=slave_fd,
        stderr=slave_fd,
        env=env,
        preexec_fn=os.setsid,
    )
    os.close(slave_fd)

    try:
        buf = ""
        trust_done = False
        dev_done = False
        deadline = time.time() + 45
        while time.time() < deadline and "live-code-1" not in daemon.sessions:
            r, _, _ = select.select([master_fd], [], [], 0.25)
            if r:
                try:
                    chunk = os.read(master_fd, 65536)
                except OSError:
                    break
                if chunk:
                    buf += ANSI_RE.sub("", chunk.decode("utf-8", errors="replace"))
            compact = re.sub(r"\s+", "", buf[-3000:].lower())
            if not trust_done and ("trustthisfolder" in compact or "quicksafetycheck" in compact) and "entertoconfirm" in compact:
                await asyncio.sleep(0.5)
                os.write(master_fd, b"\x1b[B")
                await asyncio.sleep(0.3)
                os.write(master_fd, b"\r")
                trust_done = True
                await asyncio.sleep(1.5)
            elif not dev_done and ("developmentchannel" in compact or "iamusingthisforlocaldevelopment" in compact) and "entertoconfirm" in compact:
                await asyncio.sleep(0.5)
                os.write(master_fd, b"\r")
                dev_done = True
                await asyncio.sleep(1.5)
            await asyncio.sleep(0.1)

        assert "live-code-1" in daemon.sessions, f"watch-channel shim failed to register (rc={proc.poll()}): {buf[-1200:]}"
        assert daemon.sessions["live-code-1"].claude_pid is not None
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

            audio = pack_opus_frames([b"MOCKTXT:Use the Read tool then the Edit tool (never Bash) on app.py to replace 'hello' with 'galaxy_hardened', then reply with a single line starting with '>> ' saying DONE_HARDENED."])
            ts_now = int(time.time())
            ptt_sig = watch.sign_b64(build_ptt_signing_bytes(
                session_id="live-code-1", turn_id="live-t1", monotonic_seq=1, mode="code",
                opus_audio_sha256=sha256_hex(audio), timestamp=ts_now,
            ))
            await ws.send(json.dumps({
                "type": "ptt_turn", "session_id": "live-code-1", "turn_id": "live-t1", "monotonic_seq": 1,
                "mode": "code", "ts": ts_now, "opus_b64": base64.b64encode(audio).decode(), "watch_sig": ptt_sig,
            }))

            got_reply = False
            approved_edit = False
            loop_end = time.time() + 50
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
                elif body["type"] == "tts_chunk" and not body.get("is_whisper", False):
                    got_reply = True
                elif body["type"] == "reply_audio":
                    got_reply = True

            audit_dump = cfg.audit_log_path.read_text() if cfg.audit_log_path.exists() else ""
            assert approved_edit, f"Did not receive Tier 1 Edit approval card. audit:\n{audit_dump}"
            assert got_reply, "Did not receive streamed tts_chunk from live Claude MessageDisplay"
            assert "galaxy_hardened" in (repo / "app.py").read_text()
    finally:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        except Exception:
            pass
        try:
            os.close(master_fd)
        except Exception:
            pass
        await daemon.stop()
