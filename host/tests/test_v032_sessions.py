"""Tests for v0.3.2 features: WebSearch Tier 0, session history redaction/trust, and session_action signing."""
from __future__ import annotations

import json
from pathlib import Path

from claude_watch.config import HostConfig
from claude_watch.crypto import build_session_action_signing_bytes
from claude_watch.daemon import BridgeDaemon, RegisteredSession
from claude_watch.policy import Tier, evaluate_tool_call
from claude_watch.sessions import extract_last_exchange, list_recent_conversations


def test_web_search_is_tier0_and_bash_remains_tier2(tmp_path: Path) -> None:
    d_ws = evaluate_tool_call(tool_name="WebSearch", tool_input={"query": "weather today"}, worktree_root=tmp_path)
    assert d_ws.tier == Tier.TIER_0
    assert d_ws.reason == "safe_web_search"

    d_ts = evaluate_tool_call(tool_name="ToolSearch", tool_input={"query": "select:WebSearch"}, worktree_root=tmp_path)
    assert d_ts.tier == Tier.TIER_0
    assert d_ts.reason == "safe_tool_search"

    d_wf = evaluate_tool_call(tool_name="WebFetch", tool_input={"url": "https://example.com"}, worktree_root=tmp_path)
    assert d_wf.tier == Tier.TIER_2

    d_bash = evaluate_tool_call(tool_name="Bash", tool_input={"command": "pytest"}, worktree_root=tmp_path)
    assert d_bash.tier == Tier.TIER_2


def test_session_action_signing_bytes_matches_kotlin_vector() -> None:
    raw = build_session_action_signing_bytes(
        action="resume",
        target_id="0980b192-b0fa-41ac-8140-8e488dd20073",
        mode="chat",
        monotonic_seq=7,
        timestamp=1796574400,
    )
    assert raw == b"claude-watch-v2|session|resume|0980b192-b0fa-41ac-8140-8e488dd20073|chat|7|1796574400"


def test_list_recent_conversations_enforces_trust_and_redacts_secrets(tmp_path: Path) -> None:
    chat_dir = tmp_path / "chat-empty"
    trusted_repo = tmp_path / "DailyUse"
    untrusted_repo = tmp_path / "UntrustedDir"
    for d in (chat_dir, trusted_repo, untrusted_repo):
        d.mkdir()

    proot = tmp_path / "projects"
    p_chat = proot / "-chat"
    p_trusted = proot / "-trusted"
    p_untrusted = proot / "-untrusted"
    for d in (p_chat, p_trusted, p_untrusted):
        d.mkdir(parents=True)

    def write_jsonl(folder: Path, sid: str, cwd: Path, title: str) -> None:
        lines = [
            json.dumps({"type": "user", "cwd": str(cwd), "message": {"role": "user", "content": "hi" + ("x" * 1200)}}),
            json.dumps({"type": "assistant", "cwd": str(cwd), "message": {"role": "assistant", "content": "hello"}}),
            json.dumps({"type": "ai-title", "aiTitle": title, "sessionId": sid}),
        ]
        (folder / f"{sid}.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")

    sid_chat = "11111111-1111-4111-8111-111111111111"
    sid_trusted = "22222222-2222-4222-8222-222222222222"
    sid_untrusted = "33333333-3333-4333-8333-333333333333"
    write_jsonl(p_chat, sid_chat, chat_dir, "Weather lookup")
    dummy_tok = "sk-" + "ant-api03-secretvalue1234567890"
    write_jsonl(p_trusted, sid_trusted, trusted_repo, f"Fix {dummy_tok} bug")
    write_jsonl(p_untrusted, sid_untrusted, untrusted_repo, "Untrusted secret repo")

    items = list_recent_conversations(
        limit=10,
        chat_dir=chat_dir,
        projects_root=proot,
        trusted_paths={str(trusted_repo.resolve())},
        agents=[{"sessionId": sid_trusted, "status": "idle"}],
    )
    by_id = {e.claude_session_id: e for e in items}
    assert sid_chat in by_id
    assert by_id[sid_chat].mode == "chat"
    assert sid_trusted in by_id
    assert by_id[sid_trusted].mode == "code"
    assert by_id[sid_trusted].is_open_elsewhere is True
    assert "sk-ant" not in by_id[sid_trusted].title
    assert sid_untrusted not in by_id


def test_list_recent_conversations_dedupes_forks_and_excludes_live(tmp_path: Path) -> None:
    chat_dir = tmp_path / "chat-empty"
    trusted_repo = tmp_path / "DailyUse"
    chat_dir.mkdir()
    trusted_repo.mkdir()
    proot = tmp_path / "projects"
    p_trusted = proot / "-trusted"
    p_chat = proot / "-chat"
    p_trusted.mkdir(parents=True)
    p_chat.mkdir(parents=True)

    def write_jsonl(folder: Path, sid: str, cwd: Path, title: str | None) -> Path:
        lines = [
            json.dumps({"type": "user", "cwd": str(cwd), "message": {"role": "user", "content": "q" * 18_000}}),
            json.dumps({"type": "assistant", "cwd": str(cwd), "message": {"role": "assistant", "content": "a"}}),
        ]
        if title is not None:
            lines.append(json.dumps({"type": "ai-title", "aiTitle": title, "sessionId": sid}))
        p = folder / f"{sid}.jsonl"
        p.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return p

    sid_a = "aaaaaaaa-1111-4111-8111-111111111111"
    sid_b = "bbbbbbbb-1111-4111-8111-111111111111"
    sid_c = "cccccccc-1111-4111-8111-111111111111"
    sid_u1 = "dddddddd-1111-4111-8111-111111111111"
    sid_u2 = "eeeeeeee-1111-4111-8111-111111111111"
    write_jsonl(p_trusted, sid_a, trusted_repo, "Plasma VLDL figures")
    write_jsonl(p_trusted, sid_b, trusted_repo, "Plasma VLDL figures")
    write_jsonl(p_trusted, sid_c, trusted_repo, "Live session")
    write_jsonl(p_chat, sid_u1, chat_dir, None)
    write_jsonl(p_chat, sid_u2, chat_dir, None)

    deduped = list_recent_conversations(
        limit=10,
        chat_dir=chat_dir,
        projects_root=proot,
        trusted_paths={str(trusted_repo.resolve())},
        agents=[],
        exclude_claude_sids={sid_c},
        dedupe=True,
    )
    titles = [e.title for e in deduped]
    assert titles.count("Plasma VLDL figures") == 1
    assert all(e.claude_session_id != sid_c for e in deduped)
    assert len([e for e in deduped if e.mode == "chat"]) == 1

    raw = list_recent_conversations(
        limit=10,
        chat_dir=chat_dir,
        projects_root=proot,
        trusted_paths={str(trusted_repo.resolve())},
        agents=[],
        dedupe=False,
    )
    assert len([e for e in raw if e.title == "Plasma VLDL figures"]) == 2


def test_extract_last_exchange_unwraps_channel_redacts_and_handles_empty(tmp_path: Path) -> None:
    proot = tmp_path / "projects"
    pdir = proot / "-chat"
    pdir.mkdir(parents=True)
    sid = "44444444-1111-4111-8111-111111111111"
    dummy_tok = "sk-" + "ant-api03-secretvalue1234567890"
    lines = [
        json.dumps({"type": "user", "message": {"role": "user", "content": "Old question"}}),
        json.dumps({"type": "assistant", "message": {"role": "assistant", "content": [{"type": "text", "text": "Old answer"}]}}),
        json.dumps({
            "type": "user",
            "message": {
                "role": "user",
                "content": f'<channel source="watch-channel" sender="w1" mode="chat">Check {dummy_tok} status</channel>',
            },
        }),
        json.dumps({"type": "api-request-blob", "message": {"role": "assistant", "content": [{"type": "text", "text": "Ignore blob"}]}}),
        json.dumps({"type": "user", "message": {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": "ok"}]}}),
        json.dumps({"type": "assistant", "message": {"role": "assistant", "content": [{"type": "text", "text": ">> All checks passed cleanly."}]}}),
    ]
    (pdir / f"{sid}.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")

    q, a = extract_last_exchange(sid, projects_root=proot)
    assert "Check" in q and "status" in q
    assert "sk-ant" not in q
    assert "<channel" not in q
    assert a == "All checks passed cleanly."

    # Invalid / missing UUID returns empty cleanly (new/unknown session)
    assert extract_last_exchange("not-a-uuid", projects_root=proot) == ("", "")
    assert extract_last_exchange("55555555-1111-4111-8111-111111111111", projects_root=proot) == ("", "")


def test_daemon_sessions_payload_isolates_per_session_last_exchange(tmp_path: Path) -> None:
    import asyncio

    cfg = HostConfig(home_dir=tmp_path / "cw-home", runtime_dir=tmp_path / "cw-run")
    daemon = BridgeDaemon(cfg)
    s1 = RegisteredSession(
        session_id="cw-chat-1",
        mode="chat",
        worktree_root=tmp_path,
        writer=None,  # type: ignore[arg-type]
        title="Chat A",
        last_transcript="How is the weather?",
        last_reply="Sunny and 72 degrees.",
        last_reply_lang="en-US",
    )
    s2 = RegisteredSession(
        session_id="cw-chat-2",
        mode="chat",
        worktree_root=tmp_path,
        writer=None,  # type: ignore[arg-type]
        title="New Chat",
    )
    daemon.sessions = {"cw-chat-1": s1, "cw-chat-2": s2}
    daemon.active_session_id = "cw-chat-2"

    payload = asyncio.run(daemon._build_sessions_payload(include_history=False))
    by_id = {item["session_id"]: item for item in payload["live"]}
    assert by_id["cw-chat-1"]["last_transcript"] == "How is the weather?"
    assert by_id["cw-chat-1"]["last_reply"] == "Sunny and 72 degrees."
    # New/fresh session must carry empty conversation fields, never leaking Chat A's text!
    assert by_id["cw-chat-2"]["last_transcript"] == ""
    assert by_id["cw-chat-2"]["last_reply"] == ""

    # Recording multi-chunk reply on s2 only updates s2 and replaces cleanly on new turn_id
    daemon._record_session_reply(s2, "turn-1", [{"lang": "en-US", "text": "Hello"}])
    daemon._record_session_reply(s2, "turn-1", [{"lang": "en-US", "text": "world."}])
    assert s2.last_reply == "Hello world."
    assert s1.last_reply == "Sunny and 72 degrees."
    daemon._record_session_reply(s2, "turn-2", [{"lang": "zh-CN", "text": "你好"}])
    assert s2.last_reply == "你好"
    assert s2.last_reply_lang == "zh-CN"


def test_query_claude_agents_uses_existing_cwd_and_python_resolver_fails_fast(tmp_path: Path, monkeypatch) -> None:
    import os
    import sys
    import pytest
    from claude_watch import sessions as sess_mod

    seen_cwd: list[str | None] = []

    def fake_check_output(cmd, **kwargs):
        seen_cwd.append(kwargs.get("cwd"))
        return "[]"

    monkeypatch.setattr(sess_mod.subprocess, "check_output", fake_check_output)
    sess_mod.invalidate_agents_cache()
    agents, ok = sess_mod.query_claude_agents_checked(0.0)
    assert ok is True
    assert agents == []
    assert len(seen_cwd) == 1
    assert seen_cwd[0] is not None and os.path.isdir(seen_cwd[0])

    # Simulate a deleted venv/repo while the daemon is still running in memory:
    # _resolve_watch_python_bin must fail fast instead of falling back to a broken system python3!
    missing_host = tmp_path / "deleted-repo" / "host"
    monkeypatch.delenv("CLAUDE_WATCH_PYTHON", raising=False)
    monkeypatch.setattr(sys, "executable", str(tmp_path / "deleted-repo" / ".venv" / "bin" / "python3"))
    monkeypatch.setattr(sess_mod, "_python_can_import_watch_shim", lambda _p: False)
    with pytest.raises(RuntimeError, match="venv missing"):
        sess_mod._resolve_watch_python_bin(missing_host)


def test_list_recent_conversations_dedupe_preserves_path_on_open_override(tmp_path: Path) -> None:
    import os

    chat_dir = tmp_path / "chat-empty"
    trusted_repo = tmp_path / "DailyUse"
    chat_dir.mkdir()
    trusted_repo.mkdir()
    proot = tmp_path / "projects"
    p_trusted = proot / "-trusted"
    p_trusted.mkdir(parents=True)

    def write_jsonl(sid: str, title: str, mtime: float) -> Path:
        lines = [
            json.dumps({"type": "user", "cwd": str(trusted_repo), "message": {"role": "user", "content": "q" * 18_000}}),
            json.dumps({"type": "assistant", "cwd": str(trusted_repo), "message": {"role": "assistant", "content": "a"}}),
            json.dumps({"type": "ai-title", "aiTitle": title, "sessionId": sid}),
        ]
        p = p_trusted / f"{sid}.jsonl"
        p.write_text("\n".join(lines) + "\n", encoding="utf-8")
        os.utime(p, (mtime, mtime))
        return p

    sid_open = "11111111-aaaa-4111-8111-111111111111"
    sid_newer_fork = "22222222-bbbb-4111-8111-111111111111"
    p_open = write_jsonl(sid_open, "Google Calendar access", 1_700_000_000.0)
    write_jsonl(sid_newer_fork, "Google Calendar access", 1_700_000_100.0)

    deduped = list_recent_conversations(
        limit=10,
        chat_dir=chat_dir,
        projects_root=proot,
        trusted_paths={str(trusted_repo.resolve())},
        agents=[{"sessionId": sid_open, "status": "idle"}],
        dedupe=True,
    )
    assert len(deduped) == 1
    assert deduped[0].claude_session_id == sid_open
    assert deduped[0].is_open_elsewhere is True
    assert deduped[0].path == p_open


def test_resolve_md_helper_finds_venv_bin_in_non_editable_install(tmp_path: Path, monkeypatch) -> None:
    from claude_watch import sessions as sess_mod

    fake_site_pkgs = tmp_path / ".venv" / "lib" / "python3.12" / "site-packages"
    fake_venv_bin = tmp_path / ".venv" / "bin"
    fake_site_pkgs.mkdir(parents=True)
    fake_venv_bin.mkdir(parents=True)
    fake_py = fake_venv_bin / "python3"
    fake_py.write_text("#!/bin/sh\n", encoding="utf-8")
    fake_py.chmod(0o755)
    md_bin = fake_venv_bin / "cw_md_hook"
    md_bin.write_text("#!/bin/sh\n", encoding="utf-8")
    md_bin.chmod(0o755)

    monkeypatch.delenv("CLAUDE_WATCH_MD_HELPER", raising=False)
    found = sess_mod._resolve_md_helper(fake_site_pkgs, str(fake_py))
    assert found == str(md_bin)
