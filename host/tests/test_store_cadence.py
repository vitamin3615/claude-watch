"""Tests for SQLite WAL replay protection, monotonic sequences, and ToS cadence guardrails."""
from pathlib import Path

from claude_watch.store import AuditLogger, StateStore


def test_pairing_and_atomic_replay_guard(tmp_path: Path):
    db = tmp_path / "state.db"
    store = StateStore(db)
    store.create_pairing_challenge("nonce1", expires_at=2000, require_host_confirm=False)
    assert not store.consume_pairing_challenge("nonce1", now=2001)  # expired
    store.create_pairing_challenge("nonce2", expires_at=2000, require_host_confirm=True)
    assert not store.consume_pairing_challenge("nonce2", now=1999)  # blocked until Host approves!
    assert store.set_host_pair_approval("nonce2", approved=True)
    assert store.consume_pairing_challenge("nonce2", now=1999)
    assert not store.consume_pairing_challenge("nonce2", now=1999)  # single-use

    store.pin_watch("watch-1", "pub-b64", now=1000)
    assert store.consume_request_and_seq(session_id="s1", request_id="abcde", monotonic_seq=1, decision="allow", now=1001)
    # Replay same request_id even with higher seq -> rejected
    assert not store.consume_request_and_seq(session_id="s1", request_id="abcde", monotonic_seq=2, decision="allow", now=1002)
    # Reused or lower seq -> rejected
    assert not store.consume_request_and_seq(session_id="s1", request_id="fghij", monotonic_seq=1, decision="allow", now=1003)
    store.close()

    # Persists across daemon restart!
    store2 = StateStore(db)
    assert not store2.consume_request_and_seq(session_id="s1", request_id="abcde", monotonic_seq=99, decision="allow", now=1004)
    assert store2.consume_request_and_seq(session_id="s1", request_id="fghij", monotonic_seq=2, decision="deny", now=1005)
    store2.close()


def test_tos_cadence_caps(tmp_path: Path):
    store = StateStore(tmp_path / "state.db")
    t = 10_000.0
    # Turn 1 starts
    ok, reason = store.try_start_turn(turn_id="t0", mode="code", now=t)
    assert ok and reason == "ok"
    # Concurrency = 1 blocks parallel turn
    ok2, reason2 = store.try_start_turn(turn_id="t1", mode="code", now=t + 1.0)
    assert not ok2 and reason2 == "max_in_flight_reached"
    store.finish_turn("t0", now=t + 2.0)

    # 3s cooldown blocks immediate retry
    ok3, reason3 = store.try_start_turn(turn_id="t1", mode="code", now=t + 4.0)
    assert not ok3 and reason3 == "inter_turn_cooldown_active"

    # Run up to 12 turns inside 10 min -> 13th blocked
    cur = t + 10.0
    for i in range(1, 12):
        ok_i, _ = store.try_start_turn(turn_id=f"turn-{i}", mode="code", now=cur)
        assert ok_i
        store.finish_turn(f"turn-{i}", now=cur + 1.0)
        cur += 10.0

    ok_13, reason_13 = store.try_start_turn(turn_id="turn-13", mode="code", now=cur)
    assert not ok_13 and reason_13 == "rate_limit_10m_exceeded"
    store.close()


def test_audit_logger_appends(tmp_path: Path):
    log_path = tmp_path / "audit.jsonl"
    audit = AuditLogger(log_path)
    audit.log("evt1", {"a": 1})
    audit.log("evt2", {"b": 2})
    lines = log_path.read_text().splitlines()
    assert len(lines) == 2
    assert '"evt1"' in lines[0] and '"evt2"' in lines[1]
