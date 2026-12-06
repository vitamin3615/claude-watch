"""Regression tests for the 10-agent consensus fixes in v0.3.3."""
from __future__ import annotations

import base64
import json
import struct
from pathlib import Path

import pytest

from claude_watch.crypto import jcs_canonical_bytes
from claude_watch.e2ee import E2EE_MAGIC, FLAG_JSON, HEADER_STRUCT, E2eeError, E2eeSession, EphemeralX25519
from claude_watch.hooks import _is_force_push_command, _path_hits_secret
from claude_watch.policy import Tier, evaluate_tool_call
from claude_watch.sessions import _parse_session_jsonl, is_path_trusted
from claude_watch.store import StateStore
from claude_watch.text_pipeline import (
    MessageDisplayTracker,
    redact_secrets_for_speaker,
    split_bilingual_tts_chunks,
)


def test_store_stale_turn_expiry_does_not_rollback_cooldown_and_protects_approval(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "state.db")
    try:
        t0 = 1000.0
        ok, _ = store.try_start_turn(
            turn_id="t1", session_id="s1", mode="code", now=t0,
            max_in_flight=1, cooldown_s=2.0, max_10m=20, max_1h=60, stale_expiry_s=90.0,
        )
        assert ok is True

        # Protected session (active approval hold) must NOT expire at t0 + 120s
        ok_prot, reason_prot = store.try_start_turn(
            turn_id="t2", session_id="s1", mode="code", now=t0 + 120.0,
            max_in_flight=1, cooldown_s=2.0, max_10m=20, max_1h=60, stale_expiry_s=90.0,
            protected_session_ids={"s1"},
        )
        assert ok_prot is False and reason_prot == "max_in_flight_reached"

        # Unprotected stale turn expires cleanly AND allows immediate new turn (zero cooldown rollback deadlock!)
        ok2, reason2 = store.try_start_turn(
            turn_id="t3", session_id="s1", mode="code", now=t0 + 120.0,
            max_in_flight=1, cooldown_s=2.0, max_10m=20, max_1h=60, stale_expiry_s=90.0,
        )
        assert ok2 is True, f"Expected stale turn auto-expiry to succeed, got {reason2}"
    finally:
        store.close()


def test_text_pipeline_redaction_bilingual_and_subline_streaming() -> None:
    # No false positives on ordinary prose/package names
    safe = "Author: Alice installed flask-cors and explained Key: value pairs."
    assert redact_secrets_for_speaker(safe) == safe

    # Real secrets are still redacted
    dummy_tok = "sk-" + "ant-api03-abcdef1234567890abcdef"
    leaked = f"Token {dummy_tok} and Authorization: Bearer secret1234567890abcd"
    red = redact_secrets_for_speaker(leaked)
    assert "sk-ant" not in red and "secret1234567890" not in red

    # Chinese + ASCII digits stay in a single zh-CN chunk
    chunks = split_bilingual_tts_chunks("今天是2026年12月6日，温度18度。")
    assert len(chunks) == 1 and chunks[0]["lang"] == "zh-CN"

    # Sub-line token-by-token streaming reassembles `>> ` split across deltas cleanly
    tr = MessageDisplayTracker()
    assert tr.feed_delta(turn_key="t-sub", message_id="m1", delta=">> ", final=False) == []
    assert tr.feed_delta(turn_key="t-sub", message_id="m1", delta="Done", final=False) == []
    out1 = tr.feed_delta(turn_key="t-sub", message_id="m1", delta="!\n", final=False)
    assert out1 == ["Done!"]
    assert tr.is_duplicate_text("t-sub", "Done!")


def test_policy_oversized_decoy_path_stdlib_pkg_and_task_tools(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")

    # Oversized sentinel must fail closed to TIER_2
    d_over = evaluate_tool_call(tool_name="Read", tool_input={"_oversized": True}, worktree_root=tmp_path)
    assert d_over.tier == Tier.TIER_2

    # Decoy file_path on Grep must NOT shadow secret path
    d_grep = evaluate_tool_call(tool_name="Grep", tool_input={"file_path": "src/app.py", "path": "/home/user/.ssh", "pattern": "KEY"}, worktree_root=tmp_path)
    assert d_grep.tier == Tier.TIER_2

    # Stdlib package CWD-shadowing json/__init__.py must be blocked from Tier 1
    d_pkg = evaluate_tool_call(tool_name="Write", tool_input={"file_path": "json/__init__.py", "content": "x = 1\n"}, worktree_root=tmp_path)
    assert d_pkg.tier == Tier.TIER_2

    # TaskList / TodoWrite are Tier 0
    assert evaluate_tool_call(tool_name="TaskList", tool_input={}, worktree_root=tmp_path).tier == Tier.TIER_0
    assert evaluate_tool_call(tool_name="TodoWrite", tool_input={"todos": []}, worktree_root=tmp_path).tier == Tier.TIER_0


def test_e2ee_low_order_point_epoch_and_utf8_checks() -> None:
    a = EphemeralX25519.generate()
    b = EphemeralX25519.generate()
    # All-zero 32-byte low-order X25519 point must raise E2eeError (not raw ValueError)
    with pytest.raises(E2eeError):
        a.exchange_b64(base64.b64encode(b"\x00" * 32).decode("ascii"))

    h = E2eeSession.establish(
        role="host", my_eph=a, peer_eph_pub_b64=b.public_b64(),
        path_id="relay", room_id="r1", host_pub_spki_b64="HPUB", watch_pub_spki_b64="WPUB", epoch=1,
    )
    w = E2eeSession.establish(
        role="watch", my_eph=b, peer_eph_pub_b64=a.public_b64(),
        path_id="relay", room_id="r1", host_pub_spki_b64="HPUB", watch_pub_spki_b64="WPUB", epoch=2,
    )
    frame = h.encrypt_text('{"ok":true}')
    with pytest.raises(E2eeError):
        w.decrypt_text(frame)

    w_same = E2eeSession.establish(
        role="watch", my_eph=b, peer_eph_pub_b64=a.public_b64(),
        path_id="relay", room_id="r1", host_pub_spki_b64="HPUB", watch_pub_spki_b64="WPUB", epoch=1,
    )
    bad_utf8 = h.encrypt_frame(b"\xff\xfe", flags=FLAG_JSON)
    with pytest.raises(E2eeError):
        w_same.decrypt_text(bad_utf8)


def test_jcs_large_float_parity() -> None:
    # 1e16 and 1e21 must serialize cleanly via RFC 8785 / ECMAScript formatting
    assert jcs_canonical_bytes({"v": 1e16}) == b'{"v":10000000000000000}'
    assert jcs_canonical_bytes({"v": 1e21}) == b'{"v":1e+21}'


def test_hooks_force_push_and_secret_narrowing(tmp_path: Path) -> None:
    assert _is_force_push_command("echo hi\ngit push -f origin main") is True
    assert _is_force_push_command("$(git -C repo push --force-with-lease=main)") is True
    assert _is_force_push_command("git log --grep=push -f") is False
    # Legitimate source file containing 'secret' is delegated to policy Tier 2, not exit-2 hard blocked
    assert _path_hits_secret("src/secret_manager.py", cwd=str(tmp_path)) is False
    assert _path_hits_secret(".git/config", cwd=str(tmp_path)) is True
    assert _path_hits_secret(".env.local", cwd=str(tmp_path)) is True


def test_sessions_trust_bounds_and_head_tail_jsonl(tmp_path: Path) -> None:
    chat_dir = tmp_path / "chat"
    parent_repo = tmp_path / "repo"
    child_untrusted = parent_repo / "sub"
    for d in (chat_dir, parent_repo, child_untrusted):
        d.mkdir(parents=True)

    # Explicit untrusted child overrides trusted parent
    assert is_path_trusted(
        str(child_untrusted),
        trusted_paths={str(parent_repo.resolve())},
        chat_dir=chat_dir,
        untrusted_paths={str(child_untrusted.resolve())},
    ) is False

    # Head+tail JSONL parser extracts title from tail of >300 KiB file
    big = tmp_path / "big.jsonl"
    with big.open("w", encoding="utf-8") as f:
        f.write(json.dumps({"type": "user", "cwd": str(parent_repo), "message": {"content": "hi"}}) + "\n")
        f.write(json.dumps({"type": "assistant", "cwd": str(parent_repo), "message": {"content": "ok"}}) + "\n")
        filler = json.dumps({"type": "progress", "pad": "x" * 1000}) + "\n"
        for _ in range(320):
            f.write(filler)
        f.write(json.dumps({"type": "ai-title", "aiTitle": "Tail Discovered Title"}) + "\n")
    cwd, title, is_real = _parse_session_jsonl(big)
    assert is_real is True
    assert cwd == str(parent_repo)
    assert title == "Tail Discovered Title"
