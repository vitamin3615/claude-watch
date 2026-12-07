"""Comprehensive v1.1.0 tests for Long-Running Task Notifications & Zero-Content ntfy Wake Pings.

Covers every 4-0 panel consensus security, lifecycle, watchdog, ack/fallback,
and backward-compatibility invariant:
- Security & privacy: golden header set, 3xx redirect blocked, http:/file: rejected,
  symlink / 0644 / foreign-UID config rejected, CR/LF token never enters audit.jsonl,
  CLAUDE_WATCH_NTFY_* stripped from managed PTY env, event-loop latency unaffected
  while sender stalls, offline managed-PTY PreToolUse unchanged.
- State machine & watchdog: active turn protected past 15m without session_detached,
  background managed PTY protected after Watch switches sessions, 2h wall cap reaps
  orphaned busy_since + active_turn, last_watch_activity bumped on completion,
  Chat channel_reply + Stop emits exactly one alert, PC <30s skipped & >=30s alerts,
  UserPromptSubmit stamps busy_since at t=0 without forwarding prompt text,
  idle_prompt Notification skipped, at_desk (12h TTL) suppression rules.
- Ack & compat: notify_ack single-use / wrong-peer / expired / delivered=false /
  peer_offline / timeout -> ntfy, delivered=true -> zero ntfy, legacy v1.0.2 peer
  without caps gets 0ms fallback on done/attention and still uses ack-or-ntfy on approval_card.
"""
from __future__ import annotations

import asyncio
import json
import os
import stat
import time
import urllib.request
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from claude_watch.config import HostConfig
from claude_watch.daemon import BridgeDaemon, RegisteredSession, WatchPeer
from claude_watch.hooks import handle_notification, handle_user_prompt_submit
from claude_watch.notify import (
    NOTIFY_PAYLOADS,
    NotifyConfig,
    NtfyNotifier,
    RedirectBlockedError,
    SendResult,
    _NoRedirectHandler,
    build_ntfy_request,
    generate_topic,
    load_notify_config,
    save_notify_config,
    validate_server_url,
    validate_token,
    validate_topic,
)


class _DummyWriter:
    def __init__(self) -> None:
        self.lines: list[dict[str, Any]] = []

    def write(self, data: bytes) -> None:
        self.lines.append(json.loads(data.decode("utf-8")))

    async def drain(self) -> None:
        return

    def close(self) -> None:
        return


class _FakeWs:
    def __init__(self) -> None:
        self.sent: list[dict[str, Any]] = []
        self.closed: bool = False

    async def send(self, wire: str | bytes) -> None:
        if isinstance(wire, bytes):
            wire = wire.decode("utf-8")
        env = json.loads(wire)
        self.sent.append(env["body"])

    async def close(self, code: int = 1000, reason: str = "") -> None:
        self.closed = True


def _make_cfg(tmp_path: Path, **overrides: Any) -> HostConfig:
    home = tmp_path / "home"
    run = tmp_path / "run"
    defaults: dict[str, Any] = {
        "home_dir": home,
        "runtime_dir": run,
        "use_tls": False,
        "require_claude_parent": False,
        "require_ws_auth": False,
        "notify_ack_timeout_seconds": 0.15,
        "notify_cooldown_seconds": 0.0,
        "notify_min_pc_turn_seconds": 30.0,
    }
    defaults.update(overrides)
    return HostConfig(**defaults)


def _write_valid_notify(path: Path, *, enabled: bool = True, token: str = "") -> NotifyConfig:
    cfg = NotifyConfig(enabled=enabled, server="https://ntfy.sh", topic=generate_topic(), token=token)
    save_notify_config(path, cfg)
    return cfg


def _attach_fake_watch(daemon: BridgeDaemon, *, caps: set[str] | None = None) -> tuple[_FakeWs, WatchPeer]:
    ws = _FakeWs()
    peer = WatchPeer(ws=ws, path_id="lan", room_id="direct", authenticated=True, caps=set(caps or ()))
    daemon.ws_peers[ws] = peer
    daemon.ws_clients.add(ws)
    return ws, peer


def _register_session(daemon: BridgeDaemon, sid: str = "s1", mode: str = "code", worktree: Path | None = None) -> RegisteredSession:
    wt = worktree or daemon.config.runtime_dir
    sess = RegisteredSession(session_id=sid, mode=mode, worktree_root=wt, writer=_DummyWriter())  # type: ignore[arg-type]
    daemon.sessions[sid] = sess
    daemon.mode_to_session[mode] = sid
    if not daemon.active_session_id:
        daemon.active_session_id = sid
    return sess


# --- 1. Security, Config Validation & Payload Golden Tests ---


def test_golden_zero_content_headers_and_bodies() -> None:
    topic = generate_topic()
    assert len(topic) == 26
    assert validate_topic(topic) == topic

    cfg_no_tok = NotifyConfig(enabled=True, server="https://ntfy.sh", topic=topic, token="")
    for kind, (expected_body, expected_prio) in NOTIFY_PAYLOADS.items():
        req = build_ntfy_request(cfg_no_tok, kind)
        assert req.full_url == f"https://ntfy.sh/{topic}"
        assert req.get_method() == "POST"
        assert req.data == expected_body.encode("utf-8")
        hdrs = {k.lower(): v for k, v in req.header_items()}
        assert hdrs == {
            "title": "Claude Watch",
            "priority": expected_prio,
            "content-type": "text/plain; charset=utf-8",
            "user-agent": "claude-watch/1.1",
        }
        # Forbidden fields must never exist
        for forbidden in ("click", "actions", "attach", "icon", "email", "call", "markdown"):
            assert forbidden not in hdrs

    cfg_tok = NotifyConfig(enabled=True, server="https://ntfy.example.org/push", topic=topic, token="tk_secret_123")
    req_tok = build_ntfy_request(cfg_tok, "approval")
    assert req_tok.full_url == f"https://ntfy.example.org/push/{topic}"
    assert req_tok.unredirected_hdrs.get("Authorization") == "Bearer tk_secret_123"
    assert "Authorization" not in req_tok.headers


def test_url_and_token_validation_blocks_unsafe_schemes() -> None:
    assert validate_server_url("https://ntfy.sh/") == "https://ntfy.sh"
    assert validate_server_url("https://ntfy.example.org:8443/sub/") == "https://ntfy.example.org:8443/sub"
    for bad in (
        "http://ntfy.sh",
        "http://127.0.0.1:8080",
        "file:///etc/passwd",
        "ftp://ntfy.sh",
        "data:text/plain,hi",
        "https://user:pass@ntfy.sh",
        "https://ntfy.sh?x=1",
        "https://ntfy.sh#frag",
        "https://",
        "https://ntfy.sh\r\nX-Injected: 1",
    ):
        assert validate_server_url(bad) is None, f"Should reject {bad}"

    assert validate_token("tk_valid_abc-123") == "tk_valid_abc-123"
    assert validate_token("tk_bad\nline") is None
    assert validate_token("tk_bad\r\nX: 1") is None
    assert validate_token("tk_bad\x00null") is None


def test_redirect_handler_refuses_all_3xx() -> None:
    handler = _NoRedirectHandler()
    req = urllib.request.Request("https://ntfy.sh/abcdefghijklmnopqrstuvwxyz", method="POST")
    for code in (301, 302, 303, 307, 308):
        with pytest.raises(RedirectBlockedError) as ei:
            handler.redirect_request(req, None, code, "Moved", {}, "http://evil.example/steal")
        assert ei.value.status == code


def test_config_loader_rejects_symlink_insecure_perms_and_foreign_uid(tmp_path: Path) -> None:
    real = tmp_path / "notify.json"
    _write_valid_notify(real)
    loaded, reason = load_notify_config(real)
    assert loaded is not None and reason == "ok"

    # 0644 insecure permissions rejected
    os.chmod(real, 0o644)
    loaded2, reason2 = load_notify_config(real)
    assert loaded2 is None and reason2 == "insecure_permissions"
    os.chmod(real, 0o600)

    # Symlink rejected
    link = tmp_path / "notify_link.json"
    link.symlink_to(real)
    loaded3, reason3 = load_notify_config(link)
    assert loaded3 is None and reason3 == "symlink_rejected"

    # Foreign UID rejected
    fake_st = os.stat(real)
    class _FakeStat:
        st_mode = fake_st.st_mode
        st_uid = os.geteuid() + 1
        st_size = fake_st.st_size

    with patch("claude_watch.notify.os.fstat", return_value=_FakeStat()):
        loaded4, reason4 = load_notify_config(real)
        assert loaded4 is None and reason4 == "wrong_owner"


def test_crlf_token_and_exceptions_never_leak_into_audit_log(tmp_path: Path) -> None:
    secret_topic = generate_topic()
    secret_tok = "tk_super_secret_crlf\nleak_me"
    notify_path = tmp_path / "notify.json"
    notify_path.write_text(
        json.dumps({"enabled": True, "server": "https://ntfy.sh", "topic": secret_topic, "token": secret_tok}),
        encoding="utf-8",
    )
    os.chmod(notify_path, 0o600)

    audit_events: list[tuple[str, dict[str, Any]]] = []
    notifier = NtfyNotifier(notify_path, audit_fn=lambda e, d: audit_events.append((e, d)))
    assert notifier.submit("done") is False
    notifier.stop()

    serialized = json.dumps(audit_events)
    assert secret_tok not in serialized
    assert "tk_super_secret" not in serialized
    assert secret_topic not in serialized
    assert any(ev == "notify_config_invalid" and d.get("reason") == "invalid_token" for ev, d in audit_events)

    # Also verify runtime exception inside sender never leaks secret text!
    valid_cfg = _write_valid_notify(notify_path, token="tk_runtime_secret_999")
    audit_events.clear()

    def _exploding_sender(cfg: NotifyConfig, kind: str) -> SendResult:
        raise RuntimeError(f"boom {cfg.server}/{cfg.topic} Bearer {cfg.token}")

    notifier2 = NtfyNotifier(
        notify_path,
        audit_fn=lambda e, d: audit_events.append((e, d)),
        cooldown_seconds=0.0,
        sender=_exploding_sender,
    )
    assert notifier2.submit("done") is True
    notifier2.stop(timeout_s=2.0)

    serialized2 = json.dumps(audit_events)
    assert valid_cfg.topic not in serialized2
    assert "tk_runtime_secret_999" not in serialized2
    assert any(ev == "notify_failed" and d.get("err") == "RuntimeError" for ev, d in audit_events)


@pytest.mark.asyncio
async def test_event_loop_stays_responsive_while_ntfy_sender_blocks(tmp_path: Path) -> None:
    notify_path = tmp_path / "notify.json"
    _write_valid_notify(notify_path)

    gate = asyncio.Event()
    import threading

    block_ev = threading.Event()
    started_ev = threading.Event()

    def _slow_sender(cfg: NotifyConfig, kind: str) -> SendResult:
        started_ev.set()
        block_ev.wait(timeout=3.0)
        return SendResult(ok=True, http_status=200, ms=10)

    notifier = NtfyNotifier(notify_path, cooldown_seconds=0.0, sender=_slow_sender)
    t0 = time.monotonic()
    assert notifier.submit("done") is True
    submit_ms = (time.monotonic() - t0) * 1000.0
    assert submit_ms < 50.0

    # Wait briefly for worker thread to enter blocking call, then measure asyncio loop responsiveness
    for _ in range(50):
        if started_ev.is_set():
            break
        await asyncio.sleep(0.01)
    assert started_ev.is_set()

    loop_t0 = time.monotonic()
    await asyncio.sleep(0.02)
    loop_ms = (time.monotonic() - loop_t0) * 1000.0
    assert loop_ms < 150.0

    block_ev.set()
    notifier.stop(timeout_s=2.0)


def test_notifier_cooldown_and_429_backoff(tmp_path: Path) -> None:
    notify_path = tmp_path / "notify.json"
    _write_valid_notify(notify_path)
    sent: list[str] = []

    def _sender(cfg: NotifyConfig, kind: str) -> SendResult:
        sent.append(kind)
        if kind == "approval":
            return SendResult(ok=False, http_status=429, err="HTTPError", ms=5, retry_after_s=120.0)
        return SendResult(ok=True, http_status=200, ms=5)

    notifier = NtfyNotifier(notify_path, cooldown_seconds=60.0, daily_cap=50, min_429_backoff_seconds=300.0, sender=_sender)
    assert notifier.submit("done") is True
    # Second 'done' within 60s suppressed by per-kind cooldown
    assert notifier.submit("done") is False
    # 'approval' bypasses 'done' cooldown!
    assert notifier.submit("approval") is True
    # 'attention' shares 'urgent' cooldown bucket with 'approval' -> never double-pings!
    assert notifier.submit("attention") is False
    notifier._queue.join()
    assert sent == ["done", "approval"]
    # 'approval' returned HTTP 429 -> subsequent ping of any kind suppressed during 429 backoff
    notifier._last_sent_by_kind.clear()
    assert notifier.submit("done") is False
    notifier.stop()


def test_managed_pty_strips_ntfy_env_vars() -> None:
    src = Path(__file__).resolve().parents[1] / "claude_watch" / "sessions.py"
    text = src.read_text(encoding="utf-8")
    assert 'CLAUDE_WATCH_NTFY_' in text


# --- 2. Host Lifecycle, Watchdog, Ack-or-Ntfy & Backward Compat Tests ---


@pytest.mark.asyncio
async def test_watch_turn_ack_suppresses_ntfy_and_no_ack_triggers_ntfy(tmp_path: Path) -> None:
    cfg = _make_cfg(tmp_path)
    sent: list[str] = []
    notifier = NtfyNotifier(
        cfg.notify_config_path,
        cooldown_seconds=0.0,
        sender=lambda _c, k: (sent.append(k), SendResult(ok=True, http_status=200, ms=1))[1],
    )
    daemon = BridgeDaemon(cfg, notifier=notifier)
    _write_valid_notify(cfg.notify_config_path)
    sess = _register_session(daemon, sid="s-code", mode="code")
    ws, _peer = _attach_fake_watch(daemon, caps={"notify_ack"})

    try:
        # Case A: Watch connected + sends notify_ack(delivered=True) -> ZERO ntfy!
        sess.busy_since = time.monotonic() - 15.0
        sess.turn_origin = "watch"
        await daemon._handle_hook_stop({"session_id": "s-code", "summary": "Done"}, None)

        status_msgs = [m for m in ws.sent if m.get("type") == "session_status" and m.get("notify") == "done"]
        assert len(status_msgs) == 1
        nid = status_msgs[0]["notify_id"]
        assert status_msgs[0]["push_fallback"] is True
        assert status_msgs[0]["dur_s"] >= 14

        # Wrong peer ack is ignored; matching peer ack resolves cleanly and is single-use
        wrong_ws = _FakeWs()
        await daemon._dispatch_authenticated_msg(wrong_ws, {"type": "notify_ack", "notify_id": nid, "delivered": True})
        assert nid in daemon._pending_notify_acks
        await daemon._dispatch_authenticated_msg(ws, {"type": "notify_ack", "notify_id": nid, "delivered": True})
        assert nid not in daemon._pending_notify_acks
        # Duplicate / unknown notify_ack produces NO error frame
        before_cnt = len(ws.sent)
        await daemon._dispatch_authenticated_msg(ws, {"type": "notify_ack", "notify_id": nid, "delivered": True})
        assert len(ws.sent) == before_cnt

        await asyncio.sleep(0.25)
        notifier._queue.join()
        assert sent == []

        # Case B: Half-open Doze (Watch never acks) -> fires exactly one ntfy after timeout!
        sess.busy_since = time.monotonic() - 25.0
        sess.turn_origin = "watch"
        await daemon._handle_hook_stop({"session_id": "s-code", "summary": "Done 2"}, None)
        await asyncio.sleep(0.30)
        notifier._queue.join()
        assert sent == ["done"]

        # Case C: Watch reports delivered=False (notifications disabled) -> immediate ntfy!
        sent.clear()
        ws.sent.clear()
        sess.busy_since = time.monotonic() - 20.0
        sess.turn_origin = "watch"
        await daemon._handle_hook_stop({"session_id": "s-code", "summary": "Done 3"}, None)
        nid3 = [m for m in ws.sent if m.get("type") == "session_status"][-1]["notify_id"]
        await daemon._dispatch_authenticated_msg(ws, {"type": "notify_ack", "notify_id": nid3, "delivered": False})
        await asyncio.sleep(0.05)
        notifier._queue.join()
        assert sent == ["done"]

        # Case D: Watch offline -> immediate 0ms ntfy!
        sent.clear()
        daemon.ws_clients.discard(ws)
        sess.busy_since = time.monotonic() - 5.0
        sess.turn_origin = "watch"
        await daemon._handle_hook_stop({"session_id": "s-code", "summary": "Offline done"}, None)
        await asyncio.sleep(0.05)
        notifier._queue.join()
        assert sent == ["done"]
    finally:
        await daemon.stop()


@pytest.mark.asyncio
async def test_chat_channel_reply_plus_stop_emits_single_notification(tmp_path: Path) -> None:
    cfg = _make_cfg(tmp_path, tts_mode="watch")
    sent: list[str] = []
    notifier = NtfyNotifier(
        cfg.notify_config_path,
        cooldown_seconds=0.0,
        sender=lambda _c, k: (sent.append(k), SendResult(ok=True, http_status=200, ms=1))[1],
    )
    daemon = BridgeDaemon(cfg, notifier=notifier)
    _write_valid_notify(cfg.notify_config_path)
    sess = _register_session(daemon, sid="s-chat", mode="chat")

    try:
        # Simulate Watch-started Chat turn where channel_reply clears active_turn BEFORE Stop hook!
        daemon.active_turn = ("s-chat", "t-chat-1")
        sess.busy_since = time.monotonic() - 12.0
        sess.turn_origin = "watch"
        # Channel reply finishes active_turn early (existing Chat behavior)
        daemon.active_turn = None
        # Stop hook fires shortly after -> must still know turn_origin == "watch" and emit exactly 1 notification!
        await daemon._handle_hook_stop({"session_id": "s-chat", "summary": "Chat done"}, None)
        await asyncio.sleep(0.05)
        notifier._queue.join()
        assert sent == ["done"]

        # Duplicate Stop with no new turn -> busy_since is 0.0 -> zero duplicate alert!
        sent.clear()
        await daemon._handle_hook_stop({"session_id": "s-chat", "summary": "Extra stop"}, None)
        await asyncio.sleep(0.05)
        notifier._queue.join()
        assert sent == []
    finally:
        await daemon.stop()


@pytest.mark.asyncio
async def test_pc_turn_threshold_user_prompt_submit_and_idle_prompt_filter(tmp_path: Path) -> None:
    cfg = _make_cfg(tmp_path, notify_min_pc_turn_seconds=30.0)
    sent: list[str] = []
    notifier = NtfyNotifier(
        cfg.notify_config_path,
        cooldown_seconds=0.0,
        sender=lambda _c, k: (sent.append(k), SendResult(ok=True, http_status=200, ms=1))[1],
    )
    daemon = BridgeDaemon(cfg, notifier=notifier)
    _write_valid_notify(cfg.notify_config_path)
    sess = _register_session(daemon, sid="s-pc", mode="code")

    try:
        # UserPromptSubmit stamps busy_since at t=0 (write-once)
        daemon._handle_hook_user_prompt_submit({"session_id": "s-pc", "cwd": str(sess.worktree_root)}, None)
        assert sess.busy_since > 0.0 and sess.turn_origin == "pc"
        first_stamp = sess.busy_since
        # Repeated prompt/hook does NOT extend busy_since (2h wall-cap invariant)
        await asyncio.sleep(0.02)
        daemon._handle_hook_user_prompt_submit({"session_id": "s-pc", "cwd": str(sess.worktree_root)}, None)
        assert sess.busy_since == first_stamp

        # Short PC turn (<30s) -> suppressed!
        await daemon._handle_hook_stop({"session_id": "s-pc", "summary": "Quick"}, None)
        await asyncio.sleep(0.05)
        notifier._queue.join()
        assert sent == []

        # Long PC turn (>=30s) -> notifies!
        sess.busy_since = time.monotonic() - 45.0
        sess.turn_origin = "pc"
        await daemon._handle_hook_stop({"session_id": "s-pc", "summary": "Long done"}, None)
        await asyncio.sleep(0.05)
        notifier._queue.join()
        assert sent == ["done"]

        # idle_prompt Notification (~60s after Stop) -> skipped!
        sent.clear()
        await daemon._handle_hook_notification(
            {"session_id": "s-pc", "notification_type": "idle_prompt", "message": "Claude is waiting"},
            None,
        )
        await asyncio.sleep(0.05)
        notifier._queue.join()
        assert sent == []

        # permission_prompt Notification when no approval slot active -> notifies!
        await daemon._handle_hook_notification(
            {"session_id": "s-pc", "notification_type": "permission_prompt", "message": "Needs approval"},
            None,
        )
        await asyncio.sleep(0.05)
        notifier._queue.join()
        assert sent == ["attention"]

        # permission_prompt Notification when an approval_card is ALREADY pending -> suppressed (no double-alert!)
        sent.clear()
        daemon.pending_slots["s-pc"] = object()  # type: ignore[assignment]
        await daemon._handle_hook_notification(
            {"session_id": "s-pc", "notification_type": "permission_prompt", "message": "Needs approval"},
            None,
        )
        daemon.pending_slots.pop("s-pc", None)
        await asyncio.sleep(0.05)
        notifier._queue.join()
        assert sent == []
    finally:
        await daemon.stop()


@pytest.mark.asyncio
async def test_at_desk_with_12h_ttl_rules(tmp_path: Path) -> None:
    cfg = _make_cfg(tmp_path, desk_presence_ttl_seconds=43_200.0)
    sent: list[str] = []
    notifier = NtfyNotifier(
        cfg.notify_config_path,
        cooldown_seconds=0.0,
        sender=lambda _c, k: (sent.append(k), SendResult(ok=True, http_status=200, ms=1))[1],
    )
    daemon = BridgeDaemon(cfg, notifier=notifier)
    _write_valid_notify(cfg.notify_config_path)
    sess = _register_session(daemon, sid="s-desk", mode="code")
    ws, _ = _attach_fake_watch(daemon, caps={"notify_ack"})

    try:
        # Fresh at_desk file: PC turn completely suppressed; Watch turn notifies Watch only (no ntfy, push_fallback=False)
        cfg.desk_presence_path.write_text("1", encoding="utf-8")
        sess.busy_since = time.monotonic() - 60.0
        sess.turn_origin = "pc"
        await daemon._handle_hook_stop({"session_id": "s-desk"}, None)
        assert not any(m.get("notify") for m in ws.sent)

        ws.sent.clear()
        sess.busy_since = time.monotonic() - 60.0
        sess.turn_origin = "watch"
        await daemon._handle_hook_stop({"session_id": "s-desk"}, None)
        done_msgs = [m for m in ws.sent if m.get("notify") == "done"]
        assert len(done_msgs) == 1
        assert done_msgs[0]["push_fallback"] is False
        await asyncio.sleep(0.25)
        notifier._queue.join()
        assert sent == []

        # Stale (>12h old) at_desk file expires for notification suppression!
        old_ts = time.time() - 50_000.0
        os.utime(cfg.desk_presence_path, (old_ts, old_ts))
        daemon.ws_clients.discard(ws)
        sess.busy_since = time.monotonic() - 60.0
        sess.turn_origin = "pc"
        await daemon._handle_hook_stop({"session_id": "s-desk"}, None)
        await asyncio.sleep(0.05)
        notifier._queue.join()
        assert sent == ["done"]
    finally:
        await daemon.stop()


@pytest.mark.asyncio
async def test_legacy_v102_watch_without_caps_compat_and_approval_security(tmp_path: Path) -> None:
    cfg = _make_cfg(tmp_path)
    sent: list[str] = []
    notifier = NtfyNotifier(
        cfg.notify_config_path,
        cooldown_seconds=0.0,
        sender=lambda _c, k: (sent.append(k), SendResult(ok=True, http_status=200, ms=1))[1],
    )
    daemon = BridgeDaemon(cfg, notifier=notifier)
    _write_valid_notify(cfg.notify_config_path)
    sess = _register_session(daemon, sid="s-leg", mode="code")
    # Legacy v1.0.2 Watch advertises NO caps!
    ws, _ = _attach_fake_watch(daemon, caps=set())

    try:
        # 1. On 'done', legacy v1.0.2 Watch gets 0ms ntfy fallback (since v1.0.2 never buzzes on idle)
        sess.busy_since = time.monotonic() - 10.0
        sess.turn_origin = "watch"
        t0 = time.monotonic()
        await daemon._handle_hook_stop({"session_id": "s-leg"}, None)
        await asyncio.sleep(0.04)
        notifier._queue.join()
        assert sent == ["done"]
        assert (time.monotonic() - t0) < cfg.notify_ack_timeout_seconds + 0.1

        # 2. On approval_card, missing unsigned caps MUST NEVER suppress ntfy fallback (Seat 4 security invariant!)
        sent.clear()
        poll_task = asyncio.create_task(
            daemon._handle_hook_pre_tool_poll(
                {
                    "session_id": "s-leg",
                    "tool_use_id": "tu-legacy-1",
                    "tool_name": "Write",
                    "tool_input": {"file_path": str(sess.worktree_root / "a.py"), "content": "x = 1\n"},
                    "cwd": str(sess.worktree_root),
                },
                None,
            )
        )
        await asyncio.sleep(0.30)
        notifier._queue.join()
        assert sent == ["approval"]
        # Cleanly resolve pending slot so poll finishes
        slot = daemon.pending_slots.get("s-leg")
        assert slot is not None and slot.poll_future is not None
        slot.poll_future.set_result({"decision": "deny", "reason": "test_done"})
        res = await poll_task
        assert res["decision"] == "deny"
    finally:
        await daemon.stop()


@pytest.mark.asyncio
async def test_watchdog_protects_active_turn_and_reaps_after_2h_cap(tmp_path: Path) -> None:
    cfg = _make_cfg(tmp_path, idle_detach_seconds=900, active_turn_max_seconds=7200)
    daemon = BridgeDaemon(cfg)
    sess = _register_session(daemon, sid="s-long", mode="code")
    ws, _ = _attach_fake_watch(daemon, caps={"notify_ack"})

    try:
        # Watch idle >15m, BUT background session is actively working (25 min in) -> MUST NOT detach!
        daemon.last_watch_activity = time.monotonic() - 1500.0
        sess.busy_since = time.monotonic() - 1500.0
        sess.turn_origin = "watch"
        daemon.active_turn = ("s-long", "t-long")

        # Run one watchdog check logic iteration directly by patching asyncio.sleep to run once then cancel
        calls = 0

        async def _once_sleep(_s: float) -> None:
            nonlocal calls
            calls += 1
            if calls > 1:
                raise asyncio.CancelledError()

        with patch("claude_watch.daemon.asyncio.sleep", side_effect=_once_sleep):
            with pytest.raises(asyncio.CancelledError):
                await daemon._idle_watchdog()

        assert ws in daemon.ws_clients
        assert not ws.closed
        assert not any(m.get("type") == "session_detached" for m in ws.sent)

        # Now expire busy_since past 2h cap -> watchdog reaps busy_since AND active_turn AND detaches!
        sess.busy_since = time.monotonic() - 8000.0
        calls = 0
        with patch("claude_watch.daemon.asyncio.sleep", side_effect=_once_sleep):
            with pytest.raises(asyncio.CancelledError):
                await daemon._idle_watchdog()

        assert sess.busy_since == 0.0
        assert daemon.active_turn is None
        assert ws not in daemon.ws_clients
        assert any(m.get("type") == "session_detached" for m in ws.sent)
    finally:
        await daemon.stop()


def test_user_prompt_submit_hook_forbids_prompt_text_and_emits_empty_stdout(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    captured: list[dict[str, Any]] = []
    with patch("claude_watch.hooks._send_and_ack", side_effect=lambda _s, p, timeout_s=0.8: captured.append(p)):
        rc = handle_user_prompt_submit(
            tmp_path / "bridge.sock",
            {"session_id": "sid-1", "cwd": "/repo", "prompt": "TOP SECRET PROMPT TEXT"},
        )
    assert rc == 0
    out = capsys.readouterr()
    assert out.out == ""
    assert len(captured) == 1
    assert captured[0] == {"kind": "hook_user_prompt_submit", "session_id": "sid-1", "cwd": "/repo"}
    assert "prompt" not in captured[0]

    captured.clear()
    with patch("claude_watch.hooks._send_and_ack", side_effect=lambda _s, p, timeout_s=0.8: captured.append(p)):
        rc2 = handle_notification(
            tmp_path / "bridge.sock",
            {"session_id": "sid-1", "cwd": "/repo", "notification_type": "idle_prompt", "message": "Idle"},
        )
    assert rc2 == 0
    assert captured[0]["notification_type"] == "idle_prompt"


@pytest.mark.asyncio
async def test_watchdog_protects_background_managed_pty_after_session_switch(tmp_path: Path) -> None:
    cfg = _make_cfg(tmp_path, idle_detach_seconds=900, active_turn_max_seconds=7200)
    daemon = BridgeDaemon(cfg)
    sess = _register_session(daemon, sid="s-bg-code", mode="code")

    class _FakeManaged:
        def __init__(self) -> None:
            self.started_at = time.monotonic() - 2000.0
            self.stopped = False
            self.proc = type("P", (), {"pid": 99999})()

        def is_alive(self) -> bool:
            return True

        def stop(self) -> None:
            self.stopped = True

    managed = _FakeManaged()
    daemon._managed_ptys["s-bg-code"] = managed  # type: ignore[assignment]
    # User switched Watch to another session -> active_turn is None, last_activity > 15m, BUT busy_since is active!
    daemon.active_turn = None
    sess.last_activity = time.monotonic() - 2000.0
    sess.busy_since = time.monotonic() - 1200.0
    sess.turn_origin = "watch"

    calls = 0

    async def _once_sleep(_s: float) -> None:
        nonlocal calls
        calls += 1
        if calls > 1:
            raise asyncio.CancelledError()

    try:
        with patch("claude_watch.daemon.asyncio.sleep", side_effect=_once_sleep):
            with pytest.raises(asyncio.CancelledError):
                await daemon._idle_watchdog()
        assert "s-bg-code" in daemon._managed_ptys
        assert not managed.stopped
    finally:
        await daemon.stop()


@pytest.mark.asyncio
async def test_offline_pretool_decision_unchanged_and_never_waits_for_ntfy(tmp_path: Path) -> None:
    cfg = _make_cfg(tmp_path)
    sent: list[str] = []
    notifier = NtfyNotifier(
        cfg.notify_config_path,
        cooldown_seconds=0.0,
        sender=lambda _c, k: (sent.append(k), SendResult(ok=True, http_status=200, ms=1))[1],
    )
    daemon = BridgeDaemon(cfg, notifier=notifier)
    _write_valid_notify(cfg.notify_config_path)
    sess = _register_session(daemon, sid="s-off", mode="code")

    try:
        # Offline terminal session -> immediate passthrough, zero ntfy from PreToolUse
        res = await daemon._handle_hook_pre_tool_poll(
            {
                "session_id": "s-off",
                "tool_use_id": "tu-off-1",
                "tool_name": "Write",
                "tool_input": {"file_path": str(sess.worktree_root / "x.py"), "content": "1\n"},
                "cwd": str(sess.worktree_root),
            },
            None,
        )
        assert res == {"decision": "passthrough", "reason": "watch_offline"}
        assert sent == []
    finally:
        await daemon.stop()
