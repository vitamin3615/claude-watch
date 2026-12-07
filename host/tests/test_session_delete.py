"""Comprehensive security, concurrency, and recovery tests for v1.2.0 Long-Press Session Delete."""
from __future__ import annotations

import asyncio
import errno
import json
import os
import stat
import subprocess
import time
from pathlib import Path
from typing import Any

import pytest

from claude_watch.config import HostConfig
from claude_watch.crypto import (
    EcdsaKeyPair,
    build_host_card_signing_bytes,
    build_session_action_signing_bytes,
    verify_ecdsa_p256_b64,
)
from claude_watch.daemon import BridgeDaemon, PendingSlot, RegisteredSession, WatchPeer
from claude_watch.policy import PolicyDecision, Tier
from claude_watch.sessions import (
    ManagedPtySession,
    is_canonical_uuid,
    list_recent_conversations,
    prune_trash_dir,
    trash_claude_session,
)


class FakeWs:
    """In-memory authenticated Watch WebSocket capturing Host-signed envelopes."""

    def __init__(self, host_pub_b64: str) -> None:
        self.host_pub_b64 = host_pub_b64
        self.sent: list[dict[str, Any]] = []

    async def send(self, raw: str | bytes) -> None:
        assert isinstance(raw, str)
        env = json.loads(raw)
        body = env["body"]
        assert verify_ecdsa_p256_b64(self.host_pub_b64, build_host_card_signing_bytes(body), env["host_sig"])
        self.sent.append(body)

    async def close(self, *args: Any, **kwargs: Any) -> None:
        return None


class FakeWriter:
    def __init__(self) -> None:
        self.closed = False

    def write(self, data: bytes) -> None:
        return None

    async def drain(self) -> None:
        return None

    def close(self) -> None:
        self.closed = True

    async def wait_closed(self) -> None:
        return None


class FakeProc:
    def __init__(self, pid: int = 999991, alive_after_stop: bool = False) -> None:
        self.pid = pid
        self._alive = True
        self.alive_after_stop = alive_after_stop

    def poll(self) -> int | None:
        return None if self._alive else 0

    def terminate(self) -> None:
        if not self.alive_after_stop:
            self._alive = False

    def kill(self) -> None:
        if not self.alive_after_stop:
            self._alive = False

    def wait(self, timeout: float | None = None) -> int:
        if self.alive_after_stop:
            raise subprocess.TimeoutExpired(cmd="claude", timeout=timeout or 1.0)
        self._alive = False
        return 0


def _write_session_jsonl(folder: Path, sid: str, cwd: Path, title: str) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    lines = [
        json.dumps({"type": "user", "cwd": str(cwd), "message": {"role": "user", "content": "prompt " + ("x" * 1200)}}),
        json.dumps({"type": "assistant", "cwd": str(cwd), "message": {"role": "assistant", "content": "answer"}}),
        json.dumps({"type": "ai-title", "aiTitle": title, "sessionId": sid}),
    ]
    p = folder / f"{sid}.jsonl"
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return p


def _make_daemon_with_watch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[BridgeDaemon, FakeWs, EcdsaKeyPair, Path, Path]:
    fake_home = tmp_path / "home"
    fake_home.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("HOME", str(fake_home))

    trusted_repo = fake_home / "Projects" / "DemoRepo"
    trusted_repo.mkdir(parents=True, exist_ok=True)
    claude_json = fake_home / ".claude.json"
    claude_json.write_text(
        json.dumps({"projects": {str(trusted_repo.resolve()): {"hasTrustDialogAccepted": True}}}),
        encoding="utf-8",
    )

    cfg = HostConfig(
        home_dir=fake_home / ".claude-watch",
        runtime_dir=tmp_path / "cw-run",
        require_claude_parent=False,
    )
    daemon = BridgeDaemon(cfg)
    watch_keys = EcdsaKeyPair.generate()
    daemon.store.pin_watch(
        watch_id="galaxy-watch-test",
        watch_pub_spki_b64=watch_keys.public_spki_b64(),
    )
    ws = FakeWs(daemon.host_keys.public_spki_b64())
    daemon.ws_clients.add(ws)
    daemon.ws_peers[ws] = WatchPeer(ws=ws, path_id="lan", room_id="direct", authenticated=True)
    return daemon, ws, watch_keys, fake_home, trusted_repo


def _signed_action_msg(
    watch_keys: EcdsaKeyPair,
    *,
    action: str,
    target_id: str,
    mode: str = "",
    seq: int = 1,
    ts: int | None = None,
    sig_override: str | None = None,
) -> dict[str, Any]:
    now_ts = int(time.time()) if ts is None else ts
    sig = sig_override
    if sig is None:
        raw = build_session_action_signing_bytes(
            action=action,
            target_id=target_id,
            mode=mode,
            monotonic_seq=seq,
            timestamp=now_ts,
        )
        sig = watch_keys.sign_b64(raw)
    return {
        "type": "session_action",
        "action": action,
        "target_id": target_id,
        "mode": mode,
        "monotonic_seq": seq,
        "ts": now_ts,
        "watch_sig": sig,
    }


async def _drain_bg(daemon: BridgeDaemon) -> None:
    for _ in range(20):
        tasks = list(daemon._bg_tasks)
        if not tasks:
            break
        await asyncio.gather(*tasks, return_exceptions=True)


# --- 0. Signing vector parity ---

def test_delete_signing_bytes_matches_kotlin_vector_and_rejects_nonempty_mode() -> None:
    raw = build_session_action_signing_bytes(
        action="delete",
        target_id="0980b192-b0fa-41ac-8140-8e488dd20073",
        mode="",
        monotonic_seq=9,
        timestamp=1796574500,
    )
    assert raw == b"claude-watch-v2|session|delete|0980b192-b0fa-41ac-8140-8e488dd20073||9|1796574500"
    with pytest.raises(ValueError):
        build_session_action_signing_bytes(
            action="delete",
            target_id="0980b192-b0fa-41ac-8140-8e488dd20073",
            mode="chat",
            monotonic_seq=10,
            timestamp=1796574501,
        )


# --- 1. Bad signature & replay seq rejected ---

def test_delete_rejects_bad_signature_and_replay_seq(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    daemon, ws, watch_keys, fake_home, trusted_repo = _make_daemon_with_watch(tmp_path, monkeypatch)
    sid = "11111111-1111-4111-8111-111111111111"
    pdir = fake_home / ".claude" / "projects" / "-demo"
    target = _write_session_jsonl(pdir, sid, trusted_repo, "Auth check")
    monkeypatch.setattr("claude_watch.daemon.query_claude_agents_checked", lambda max_age_s=0.0: ([], True))
    monkeypatch.setattr("claude_watch.daemon.is_uuid_in_other_proc_cmdline", lambda *a, **kw: False)

    async def run() -> None:
        bad = _signed_action_msg(watch_keys, action="delete", target_id=sid, seq=1, sig_override="AAAA")
        await daemon._handle_session_action(ws, bad)
        await _drain_bg(daemon)
        assert ws.sent[-1]["type"] == "error" and ws.sent[-1]["code"] == "bad_signature"
        assert target.exists()

        # Non-empty mode rejected with invalid_session_action
        bad_mode = _signed_action_msg(watch_keys, action="delete", target_id=sid, mode="chat", seq=2, sig_override="AAAA")
        await daemon._handle_session_action(ws, bad_mode)
        await _drain_bg(daemon)
        assert ws.sent[-1]["type"] == "error" and ws.sent[-1]["code"] == "invalid_session_action"
        assert target.exists()

        # Valid seq=5 succeeds
        ok_msg = _signed_action_msg(watch_keys, action="delete", target_id=sid, seq=5)
        await daemon._handle_session_action(ws, ok_msg)
        await _drain_bg(daemon)
        assert any(m["type"] == "session_deleted" and m["target_id"] == sid and m["trashed"] is True for m in ws.sent)
        assert not target.exists()

        # Replay seq=5 rejected
        await daemon._handle_session_action(ws, ok_msg)
        await _drain_bg(daemon)
        assert ws.sent[-1]["type"] == "error" and ws.sent[-1]["code"] == "replay_seq"

    asyncio.run(run())


# --- 2. Path traversal and uppercase UUID rejected ---

def test_delete_rejects_path_traversal_and_uppercase_uuid(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    daemon, ws, watch_keys, fake_home, trusted_repo = _make_daemon_with_watch(tmp_path, monkeypatch)
    upper_sid = "AAAAAAAA-1111-4111-8111-111111111111"
    assert not is_canonical_uuid(upper_sid)
    assert not is_canonical_uuid("../etc/passwd")
    assert is_canonical_uuid(upper_sid.lower())

    async def run() -> None:
        for idx, bad_target in enumerate(["../etc/passwd", "a/b", upper_sid], start=1):
            msg = _signed_action_msg(watch_keys, action="delete", target_id=bad_target, seq=idx)
            await daemon._handle_session_action(ws, msg)
            await _drain_bg(daemon)
            assert ws.sent[-1]["type"] == "error" and ws.sent[-1]["code"] == "session_protected"

    asyncio.run(run())


# --- 3. Symlinked project dir, .jsonl, companion dir, and hardlink refused ---

def test_trash_refuses_symlinks_and_hardlinks(tmp_path: Path) -> None:
    proot = tmp_path / "projects"
    proot.mkdir()
    trash_root = tmp_path / "trash"
    outside = tmp_path / "outside"
    outside.mkdir()
    victim = outside / "secret.txt"
    victim.write_text("do-not-move", encoding="utf-8")

    # 3a. Symlinked project directory
    sid_a = "11111111-2222-4333-8444-555555555551"
    real_proj = outside / "proj"
    real_proj.mkdir()
    (real_proj / f"{sid_a}.jsonl").write_text("data", encoding="utf-8")
    sym_proj = proot / "-symproj"
    os.symlink(real_proj, sym_proj)
    ok, code, _ = trash_claude_session(
        claude_session_id=sid_a,
        trash_root=trash_root,
        projects_root=proot,
        entry_path=sym_proj / f"{sid_a}.jsonl",
    )
    assert not ok and code == "session_protected"
    assert (real_proj / f"{sid_a}.jsonl").exists()

    # 3b. Symlinked .jsonl inside real project dir
    sid_b = "11111111-2222-4333-8444-555555555552"
    pdir = proot / "-realproj"
    pdir.mkdir()
    os.symlink(victim, pdir / f"{sid_b}.jsonl")
    ok, code, _ = trash_claude_session(
        claude_session_id=sid_b,
        trash_root=trash_root,
        projects_root=proot,
        entry_path=pdir / f"{sid_b}.jsonl",
    )
    assert not ok and code == "session_protected"
    assert victim.exists()

    # 3c. Symlinked companion directory
    sid_c = "11111111-2222-4333-8444-555555555553"
    (pdir / f"{sid_c}.jsonl").write_text("ok", encoding="utf-8")
    os.symlink(outside, pdir / sid_c)
    ok, code, _ = trash_claude_session(
        claude_session_id=sid_c,
        trash_root=trash_root,
        projects_root=proot,
        entry_path=pdir / f"{sid_c}.jsonl",
    )
    assert not ok and code == "session_protected"
    assert (pdir / f"{sid_c}.jsonl").exists()
    assert outside.exists()

    # 3d. Hardlinked .jsonl (st_nlink > 1) refused
    sid_d = "11111111-2222-4333-8444-555555555554"
    os.link(victim, pdir / f"{sid_d}.jsonl")
    ok, code, _ = trash_claude_session(
        claude_session_id=sid_d,
        trash_root=trash_root,
        projects_root=proot,
        entry_path=pdir / f"{sid_d}.jsonl",
    )
    assert not ok and code == "session_protected"
    assert (pdir / f"{sid_d}.jsonl").exists()


# --- 4. TOCTOU directory-to-symlink swap defeated by O_NOFOLLOW ---

def test_trash_defeats_toctou_directory_symlink_swap(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    proot = tmp_path / "projects"
    pdir = proot / "-swap"
    pdir.mkdir(parents=True)
    outside = tmp_path / "outside"
    outside.mkdir()
    sid = "22222222-2222-4333-8444-555555555555"
    (pdir / f"{sid}.jsonl").write_text("orig", encoding="utf-8")
    (outside / f"{sid}.jsonl").write_text("victim", encoding="utf-8")
    trash_root = tmp_path / "trash"

    real_open = os.open
    swapped = False

    def racing_open(path: Any, flags: int, mode: int = 0o777, *, dir_fd: int | None = None) -> int:
        nonlocal swapped
        if not swapped and dir_fd is not None and path == "-swap":
            swapped = True
            # Attacker swaps project dir with a symlink right before dir_fd open!
            (pdir / f"{sid}.jsonl").unlink()
            pdir.rmdir()
            os.symlink(outside, pdir)
        if dir_fd is not None:
            return real_open(path, flags, mode, dir_fd=dir_fd)
        return real_open(path, flags, mode)

    monkeypatch.setattr(os, "open", racing_open)
    ok, code, _ = trash_claude_session(
        claude_session_id=sid,
        trash_root=trash_root,
        projects_root=proot,
        entry_path=pdir / f"{sid}.jsonl",
    )
    assert not ok and code == "session_protected"
    assert (outside / f"{sid}.jsonl").read_text(encoding="utf-8") == "victim"


# --- 5. EXDEV cross-filesystem fallback ---

def test_trash_exdev_cross_filesystem_fallback(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    proot = tmp_path / "projects"
    pdir = proot / "-exdev"
    pdir.mkdir(parents=True)
    sid = "33333333-2222-4333-8444-555555555555"
    payload = "line1\nline2\n" * 200
    (pdir / f"{sid}.jsonl").write_text(payload, encoding="utf-8")
    comp = pdir / sid
    comp.mkdir()
    (comp / "subagent.jsonl").write_text("child-data", encoding="utf-8")
    os.symlink("/nonexistent-target", comp / "dangling-link")
    trash_root = tmp_path / "trash"

    def raise_exdev(*args: Any, **kwargs: Any) -> None:
        raise OSError(errno.EXDEV, "Invalid cross-device link")

    monkeypatch.setattr(os, "rename", raise_exdev)
    ok, status, slot_dir = trash_claude_session(
        claude_session_id=sid,
        trash_root=trash_root,
        projects_root=proot,
        entry_path=pdir / f"{sid}.jsonl",
    )
    assert ok and status == "trashed" and slot_dir is not None
    assert not (pdir / f"{sid}.jsonl").exists()
    assert not comp.exists()
    assert (slot_dir / "-exdev" / f"{sid}.jsonl").read_text(encoding="utf-8") == payload
    assert (slot_dir / "-exdev" / sid / "subagent.jsonl").read_text(encoding="utf-8") == "child-data"
    assert os.path.islink(slot_dir / "-exdev" / sid / "dangling-link")


# --- 6. Failure on second rename (.jsonl) rolls back companion dir ---

def test_trash_rolls_back_companion_dir_when_jsonl_move_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    proot = tmp_path / "projects"
    pdir = proot / "-rollback"
    pdir.mkdir(parents=True)
    sid = "44444444-2222-4333-8444-555555555555"
    (pdir / f"{sid}.jsonl").write_text("keep-me", encoding="utf-8")
    comp = pdir / sid
    comp.mkdir()
    (comp / "notes.txt").write_text("companion", encoding="utf-8")
    trash_root = tmp_path / "trash"

    real_rename = os.rename

    def failing_jsonl_rename(src: Any, dst: Any, **kwargs: Any) -> None:
        if str(src) == f"{sid}.jsonl":
            raise OSError(errno.EIO, "Simulated disk error")
        real_rename(src, dst, **kwargs)

    monkeypatch.setattr(os, "rename", failing_jsonl_rename)
    ok, status, slot_dir = trash_claude_session(
        claude_session_id=sid,
        trash_root=trash_root,
        projects_root=proot,
        entry_path=pdir / f"{sid}.jsonl",
    )
    assert not ok and status == "trash_failed" and slot_dir is None
    assert (pdir / f"{sid}.jsonl").read_text(encoding="utf-8") == "keep-me"
    assert (comp / "notes.txt").read_text(encoding="utf-8") == "companion"
    assert list(trash_root.iterdir()) == []


# --- 7. Permissions (0o700 / 0o600) and meta.json restore_cmd round-trip ---

def test_trash_permissions_and_meta_json_restore_round_trip(tmp_path: Path) -> None:
    proot = tmp_path / "projects"
    pdir = proot / "-my-proj with spaces"
    pdir.mkdir(parents=True)
    sid = "55555555-2222-4333-8444-555555555555"
    (pdir / f"{sid}.jsonl").write_text("recoverable-content", encoding="utf-8")
    comp = pdir / sid
    comp.mkdir()
    (comp / "artifact.txt").write_text("comp-artifact", encoding="utf-8")
    trash_root = tmp_path / "trash"

    ok, status, slot_dir = trash_claude_session(
        claude_session_id=sid,
        trash_root=trash_root,
        projects_root=proot,
        entry_path=pdir / f"{sid}.jsonl",
        cwd="/home/user/demo",
        title="Important Chat",
        watch_id="watch-1",
    )
    assert ok and status == "trashed" and slot_dir is not None
    assert stat.S_IMODE(os.lstat(trash_root).st_mode) == 0o700
    assert stat.S_IMODE(os.lstat(slot_dir).st_mode) == 0o700
    meta_path = slot_dir / "meta.json"
    assert stat.S_IMODE(os.lstat(meta_path).st_mode) == 0o600
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    assert meta["claude_session_id"] == sid
    assert meta["title"] == "Important Chat"
    assert meta["watch_id"] == "watch-1"
    assert not (pdir / f"{sid}.jsonl").exists()
    assert not comp.exists()

    # Execute generated restore_cmd directly in sh and verify exact recovery!
    subprocess.run(meta["restore_cmd"], shell=True, check=True)
    assert (pdir / f"{sid}.jsonl").read_text(encoding="utf-8") == "recoverable-content"
    assert (comp / "artifact.txt").read_text(encoding="utf-8") == "comp-artifact"


# --- 8. Failed agents check or exact UUID open leaves file untouched ---

def test_delete_refuses_when_agents_check_fails_or_uuid_open(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    daemon, ws, watch_keys, fake_home, trusted_repo = _make_daemon_with_watch(tmp_path, monkeypatch)
    sid = "66666666-2222-4333-8444-555555555555"
    target = _write_session_jsonl(fake_home / ".claude" / "projects" / "-demo", sid, trusted_repo, "Active PC Chat")
    monkeypatch.setattr("claude_watch.daemon.is_uuid_in_other_proc_cmdline", lambda *a, **kw: False)

    async def run() -> None:
        # 8a. agents check fails -> fail closed
        monkeypatch.setattr("claude_watch.daemon.query_claude_agents_checked", lambda max_age_s=0.0: ([], False))
        await daemon._handle_session_action(ws, _signed_action_msg(watch_keys, action="delete", target_id=sid, seq=1))
        await _drain_bg(daemon)
        assert ws.sent[-1]["type"] == "error" and ws.sent[-1]["code"] == "session_open_elsewhere"
        assert target.exists()

        # 8b. exact UUID reported open -> refused
        monkeypatch.setattr(
            "claude_watch.daemon.query_claude_agents_checked",
            lambda max_age_s=0.0: ([{"sessionId": sid, "status": "idle", "pid": 4242}], True),
        )
        await daemon._handle_session_action(ws, _signed_action_msg(watch_keys, action="delete", target_id=sid, seq=2))
        await _drain_bg(daemon)
        assert ws.sent[-1]["type"] == "error" and ws.sent[-1]["code"] == "session_open_elsewhere"
        assert target.exists()

    asyncio.run(run())


# --- 9. Sibling UUID with same title is NOT wrongly refused ---

def test_delete_allows_sibling_uuid_with_same_title(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    daemon, ws, watch_keys, fake_home, trusted_repo = _make_daemon_with_watch(tmp_path, monkeypatch)
    sid_open = "77777771-2222-4333-8444-555555555555"
    sid_closed = "77777772-2222-4333-8444-555555555555"
    pdir = fake_home / ".claude" / "projects" / "-demo"
    f_open = _write_session_jsonl(pdir, sid_open, trusted_repo, "Duplicate Title")
    f_closed = _write_session_jsonl(pdir, sid_closed, trusted_repo, "Duplicate Title")

    monkeypatch.setattr(
        "claude_watch.daemon.query_claude_agents_checked",
        lambda max_age_s=0.0: ([{"sessionId": sid_open, "status": "busy", "pid": 5555}], True),
    )
    monkeypatch.setattr("claude_watch.daemon.is_uuid_in_other_proc_cmdline", lambda *a, **kw: False)

    async def run() -> None:
        await daemon._handle_session_action(ws, _signed_action_msg(watch_keys, action="delete", target_id=sid_closed, seq=1))
        await _drain_bg(daemon)
        assert any(m["type"] == "session_deleted" and m["target_id"] == sid_closed and m["trashed"] is True for m in ws.sent)
        assert not f_closed.exists()
        assert f_open.exists()

    asyncio.run(run())


# --- 10. Live non-bg `cw` session returns session_protected ---

def test_delete_live_non_bg_session_returns_session_protected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    daemon, ws, watch_keys, fake_home, trusted_repo = _make_daemon_with_watch(tmp_path, monkeypatch)
    sid_uuid = "88888888-2222-4333-8444-555555555555"
    target = _write_session_jsonl(fake_home / ".claude" / "projects" / "-demo", sid_uuid, trusted_repo, "PC Terminal")
    daemon.sessions["cw-pc-1"] = RegisteredSession(
        session_id="cw-pc-1",
        mode="code",
        worktree_root=trusted_repo,
        writer=FakeWriter(),  # type: ignore[arg-type]
        title="PC Terminal",
        bg_agent_id="",
        claude_session_id=sid_uuid,
    )

    async def run() -> None:
        await daemon._handle_session_action(ws, _signed_action_msg(watch_keys, action="delete", target_id="cw-pc-1", seq=1))
        await _drain_bg(daemon)
        assert ws.sent[-1]["type"] == "error" and ws.sent[-1]["code"] == "session_protected"
        assert "cw-pc-1" in daemon.sessions
        assert target.exists()

        # Also refusing if Watch sends the non-bg live session's Claude UUID directly
        await daemon._handle_session_action(ws, _signed_action_msg(watch_keys, action="delete", target_id=sid_uuid, seq=2))
        await _drain_bg(daemon)
        assert ws.sent[-1]["type"] == "error" and ws.sent[-1]["code"] == "session_protected"
        assert target.exists()

    asyncio.run(run())


# --- 11. Live bg session: deny approval, card_cancel, process exits BEFORE rename, excluded from history ---

def test_delete_live_bg_session_denies_approval_and_exits_before_trash(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    daemon, ws, watch_keys, fake_home, trusted_repo = _make_daemon_with_watch(tmp_path, monkeypatch)
    watch_sid = "cw-bg-1"
    claude_sid = "99999991-2222-4333-8444-555555555555"
    target = _write_session_jsonl(fake_home / ".claude" / "projects" / "-demo", claude_sid, trusted_repo, "Watch Chat")

    order: list[str] = []
    proc = FakeProc(pid=88101)
    r_fd, w_fd = os.pipe()
    os.close(w_fd)
    cfg_dir = tmp_path / "bg-cfg-1"
    cfg_dir.mkdir()
    managed = ManagedPtySession(
        watch_session_id=watch_sid,
        mode="chat",
        title="Watch Chat",
        cwd=str(trusted_repo),
        proc=proc,  # type: ignore[arg-type]
        master_fd=r_fd,
        cfg_dir=cfg_dir,
        claude_session_id=claude_sid,
    )
    orig_stop = managed.stop

    def tracked_stop() -> None:
        orig_stop()
        assert proc.poll() is not None
        order.append("proc_stopped")

    managed.stop = tracked_stop  # type: ignore[method-assign]
    real_trash = trash_claude_session

    def tracked_trash(**kwargs: Any) -> Any:
        assert proc.poll() is not None, "Process must have exited BEFORE trashing .jsonl!"
        order.append("trashed")
        return real_trash(**kwargs)

    monkeypatch.setattr("claude_watch.daemon.trash_claude_session", tracked_trash)
    monkeypatch.setattr(
        "claude_watch.daemon.query_claude_agents_checked",
        lambda max_age_s=0.0: ([{"sessionId": claude_sid, "pid": proc.pid, "status": "idle"}], True),
    )
    monkeypatch.setattr("claude_watch.daemon.is_uuid_in_other_proc_cmdline", lambda *a, **kw: False)

    async def run() -> None:
        loop = asyncio.get_running_loop()
        poll_fut: asyncio.Future[dict[str, str]] = loop.create_future()
        daemon.sessions[watch_sid] = RegisteredSession(
            session_id=watch_sid,
            mode="chat",
            worktree_root=trusted_repo,
            writer=FakeWriter(),  # type: ignore[arg-type]
            title="Watch Chat",
            bg_agent_id=watch_sid,
            claude_session_id=claude_sid,
        )
        daemon._managed_ptys[watch_sid] = managed
        daemon.active_session_id = watch_sid
        daemon.pending_slots[watch_sid] = PendingSlot(
            session_id=watch_sid,
            request_id="req-99",
            decision=PolicyDecision(tier=Tier.TIER_1, tool_name="Edit", reason="edit", canonical_args_sha256="0" * 64),
            expires_at=int(time.time()) + 60,
            created_at_mono=time.monotonic(),
            poll_future=poll_fut,
            is_long_poll=True,
            is_managed_pty=True,
        )

        await daemon._handle_session_action(ws, _signed_action_msg(watch_keys, action="delete", target_id=watch_sid, seq=1))
        await _drain_bg(daemon)

        assert poll_fut.done()
        assert poll_fut.result() == {"decision": "deny", "reason": "session_deleted"}
        assert order == ["proc_stopped", "trashed"]
        assert any(m["type"] == "card_cancel" and m["request_id"] == "req-99" for m in ws.sent)
        assert any(m["type"] == "session_deleted" and m["target_id"] == watch_sid and m["trashed"] is True for m in ws.sent)
        assert not target.exists()
        updates = [m for m in ws.sent if m["type"] == "sessions_update"]
        assert updates
        last_update = updates[-1]
        assert all(h["claude_session_id"] != claude_sid for h in last_update.get("history", []))
        assert all(l["session_id"] != watch_sid for l in last_update.get("live", []))

    asyncio.run(run())


# --- 12. stop() returning with process alive returns session_stop_failed and trashes nothing ---

def test_delete_live_bg_stop_still_alive_returns_session_stop_failed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    daemon, ws, watch_keys, fake_home, trusted_repo = _make_daemon_with_watch(tmp_path, monkeypatch)
    watch_sid = "cw-stuck"
    claude_sid = "99999992-2222-4333-8444-555555555555"
    target = _write_session_jsonl(fake_home / ".claude" / "projects" / "-demo", claude_sid, trusted_repo, "Stuck PTY")

    proc = FakeProc(pid=88102, alive_after_stop=True)
    r_fd, w_fd = os.pipe()
    os.close(w_fd)
    cfg_dir = tmp_path / "bg-cfg-stuck"
    cfg_dir.mkdir()
    managed = ManagedPtySession(
        watch_session_id=watch_sid,
        mode="chat",
        title="Stuck PTY",
        cwd=str(trusted_repo),
        proc=proc,  # type: ignore[arg-type]
        master_fd=r_fd,
        cfg_dir=cfg_dir,
        claude_session_id=claude_sid,
    )
    # Fast-forward stop() without 5s sleep while leaving proc.poll() == None
    managed.stop = lambda: None  # type: ignore[method-assign]

    async def run() -> None:
        daemon._managed_ptys[watch_sid] = managed
        daemon.sessions[watch_sid] = RegisteredSession(
            session_id=watch_sid,
            mode="chat",
            worktree_root=trusted_repo,
            writer=FakeWriter(),  # type: ignore[arg-type]
            title="Stuck PTY",
            bg_agent_id=watch_sid,
            claude_session_id=claude_sid,
        )
        await daemon._handle_session_action(ws, _signed_action_msg(watch_keys, action="delete", target_id=watch_sid, seq=1))
        await _drain_bg(daemon)
        assert any(m["type"] == "error" and m["code"] == "session_stop_failed" for m in ws.sent)
        assert target.exists()
        os.close(r_fd)

    asyncio.run(run())


# --- 13. New bg session with no .jsonl succeeds without session_start_timeout ---

def test_delete_new_bg_session_without_jsonl_succeeds_without_timeout(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    daemon, ws, watch_keys, _fake_home, trusted_repo = _make_daemon_with_watch(tmp_path, monkeypatch)
    watch_sid = "cw-new-empty"
    claude_sid = "99999993-2222-4333-8444-555555555555"

    proc = FakeProc(pid=88103)
    r_fd, w_fd = os.pipe()
    os.close(w_fd)
    cfg_dir = tmp_path / "bg-cfg-empty"
    cfg_dir.mkdir()
    managed = ManagedPtySession(
        watch_session_id=watch_sid,
        mode="chat",
        title="New Chat",
        cwd=str(trusted_repo),
        proc=proc,  # type: ignore[arg-type]
        master_fd=r_fd,
        cfg_dir=cfg_dir,
        claude_session_id=claude_sid,
    )
    monkeypatch.setattr("claude_watch.daemon.query_claude_agents_checked", lambda max_age_s=0.0: ([], True))
    monkeypatch.setattr("claude_watch.daemon.is_uuid_in_other_proc_cmdline", lambda *a, **kw: False)

    async def run() -> None:
        daemon._managed_ptys[watch_sid] = managed
        daemon._expected_bg_sessions[watch_sid] = (watch_sid, cfg_dir, "New Chat", claude_sid)
        watcher = daemon._spawn(daemon._watch_spawned_pty_startup(ws, watch_sid, managed, "new_chat"))
        await asyncio.sleep(0.05)

        await daemon._handle_session_action(ws, _signed_action_msg(watch_keys, action="delete", target_id=watch_sid, seq=1))
        await _drain_bg(daemon)
        await watcher

        assert any(m["type"] == "session_deleted" and m["target_id"] == watch_sid and m["trashed"] is False for m in ws.sent)
        assert not any(m["type"] == "error" and m.get("code") == "session_start_timeout" for m in ws.sent)

    asyncio.run(run())


# --- 14. Delete followed by shim finally cleans up once idempotently ---

def test_delete_followed_by_shim_finally_is_idempotent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    daemon, ws, watch_keys, fake_home, trusted_repo = _make_daemon_with_watch(tmp_path, monkeypatch)
    watch_sid = "cw-idem"
    claude_sid = "99999994-2222-4333-8444-555555555555"
    _write_session_jsonl(fake_home / ".claude" / "projects" / "-demo", claude_sid, trusted_repo, "Idem Chat")

    proc = FakeProc(pid=88104)
    r_fd, w_fd = os.pipe()
    os.close(w_fd)
    cfg_dir = tmp_path / "bg-cfg-idem"
    cfg_dir.mkdir()
    managed = ManagedPtySession(
        watch_session_id=watch_sid,
        mode="chat",
        title="Idem Chat",
        cwd=str(trusted_repo),
        proc=proc,  # type: ignore[arg-type]
        master_fd=r_fd,
        cfg_dir=cfg_dir,
        claude_session_id=claude_sid,
    )
    monkeypatch.setattr("claude_watch.daemon.query_claude_agents_checked", lambda max_age_s=0.0: ([], True))
    monkeypatch.setattr("claude_watch.daemon.is_uuid_in_other_proc_cmdline", lambda *a, **kw: False)

    async def run() -> None:
        sess = RegisteredSession(
            session_id=watch_sid,
            mode="chat",
            worktree_root=trusted_repo,
            writer=FakeWriter(),  # type: ignore[arg-type]
            title="Idem Chat",
            bg_agent_id=watch_sid,
            claude_session_id=claude_sid,
        )
        daemon.sessions[watch_sid] = sess
        daemon.mode_to_session["chat"] = watch_sid
        daemon.active_session_id = watch_sid
        daemon._managed_ptys[watch_sid] = managed

        await daemon._handle_session_action(ws, _signed_action_msg(watch_keys, action="delete", target_id=watch_sid, seq=1))
        await _drain_bg(daemon)

        sent_before = len(ws.sent)
        # Mimic unix handler's `finally:` firing right after delete stopped the shim
        second = daemon._drop_session_state(watch_sid, expected_sess=sess, reason="session_disconnected", broadcast_update=True)
        await _drain_bg(daemon)
        assert second is None
        assert len(ws.sent) == sent_before
        assert watch_sid not in daemon.sessions
        assert "chat" not in daemon.mode_to_session
        assert daemon.active_session_id == ""

    asyncio.run(run())


# --- 15. Delete & resume serialized; resume after delete returns history_not_found ---

def test_delete_and_resume_serialized_and_resume_after_delete_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    daemon, ws, watch_keys, fake_home, trusted_repo = _make_daemon_with_watch(tmp_path, monkeypatch)
    sid = "99999995-2222-4333-8444-555555555555"
    _write_session_jsonl(fake_home / ".claude" / "projects" / "-demo", sid, trusted_repo, "Race Resume")
    monkeypatch.setattr("claude_watch.daemon.query_claude_agents_checked", lambda max_age_s=0.0: ([], True))
    monkeypatch.setattr("claude_watch.daemon.is_uuid_in_other_proc_cmdline", lambda *a, **kw: False)

    spawn_called = False

    def fail_if_spawned(**kwargs: Any) -> Any:
        nonlocal spawn_called
        spawn_called = True
        raise AssertionError("Resume must NOT spawn after delete!")

    monkeypatch.setattr("claude_watch.daemon.spawn_managed_watch_session", fail_if_spawned)

    async def run() -> None:
        del_msg = _signed_action_msg(watch_keys, action="delete", target_id=sid, seq=1)
        res_msg = _signed_action_msg(watch_keys, action="resume", target_id=sid, mode="code", seq=2)
        # Dispatch delete first, then concurrent resume immediately before draining
        await daemon._handle_session_action(ws, del_msg)
        await daemon._handle_session_action(ws, res_msg)
        await _drain_bg(daemon)

        assert any(m["type"] == "session_deleted" and m["target_id"] == sid for m in ws.sent)
        assert any(m["type"] == "error" and m["code"] == "history_not_found" for m in ws.sent)
        assert not spawn_called

    asyncio.run(run())


# --- 16. Forked session delete trashes ONLY child; parent is untouched & protected ---

def test_delete_forked_bg_session_preserves_parent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    daemon, ws, watch_keys, fake_home, trusted_repo = _make_daemon_with_watch(tmp_path, monkeypatch)
    parent_sid = "aaaaaaaa-2222-4333-8444-555555555551"
    child_sid = "bbbbbbbb-2222-4333-8444-555555555552"
    pdir = fake_home / ".claude" / "projects" / "-demo"
    parent_file = _write_session_jsonl(pdir, parent_sid, trusted_repo, "Parent Desk")
    child_file = _write_session_jsonl(pdir, child_sid, trusted_repo, "Watch Fork")

    watch_sid = "cw-fork-1"
    proc = FakeProc(pid=88106)
    r_fd, w_fd = os.pipe()
    os.close(w_fd)
    cfg_dir = tmp_path / "bg-cfg-fork"
    cfg_dir.mkdir()
    managed = ManagedPtySession(
        watch_session_id=watch_sid,
        mode="code",
        title="Watch Fork",
        cwd=str(trusted_repo),
        proc=proc,  # type: ignore[arg-type]
        master_fd=r_fd,
        cfg_dir=cfg_dir,
        claude_session_id=child_sid,
        forked_from=parent_sid,
    )
    monkeypatch.setattr("claude_watch.daemon.query_claude_agents_checked", lambda max_age_s=0.0: ([], True))
    monkeypatch.setattr("claude_watch.daemon.is_uuid_in_other_proc_cmdline", lambda *a, **kw: False)

    async def run() -> None:
        daemon._managed_ptys[watch_sid] = managed
        daemon.sessions[watch_sid] = RegisteredSession(
            session_id=watch_sid,
            mode="code",
            worktree_root=trusted_repo,
            writer=FakeWriter(),  # type: ignore[arg-type]
            title="Watch Fork",
            bg_agent_id=watch_sid,
            claude_session_id=child_sid,
        )

        # Trying to delete the parent UUID while forked child is live is refused
        await daemon._handle_session_action(ws, _signed_action_msg(watch_keys, action="delete", target_id=parent_sid, seq=1))
        await _drain_bg(daemon)
        assert ws.sent[-1]["type"] == "error" and ws.sent[-1]["code"] == "session_protected"
        assert parent_file.exists()

        # Deleting the forked child live session trashes ONLY child_file, keeping parent_file intact
        await daemon._handle_session_action(ws, _signed_action_msg(watch_keys, action="delete", target_id=watch_sid, seq=2))
        await _drain_bg(daemon)
        assert any(m["type"] == "session_deleted" and m["target_id"] == watch_sid and m["trashed"] is True for m in ws.sent)
        assert not child_file.exists()
        assert parent_file.exists()

    asyncio.run(run())


# --- 17. Retention pruning skips symlinks & unrecognized names, enforces age & size ---

def test_prune_trash_skips_symlinks_and_unrecognized_names(tmp_path: Path) -> None:
    trash_root = tmp_path / "trash"
    trash_root.mkdir(mode=0o700)
    outside = tmp_path / "keep_outside"
    outside.mkdir()
    (outside / "important.txt").write_text("precious", encoding="utf-8")

    # Symlink disguised with valid slot name -> MUST be skipped!
    sym_slot = trash_root / "20200101T000000Z_11111111-1111-4111-8111-111111111111"
    os.symlink(outside, sym_slot)

    # Unrecognized directory name -> MUST be skipped!
    custom_dir = trash_root / "my_manual_backup"
    custom_dir.mkdir()
    (custom_dir / "note.txt").write_text("keep", encoding="utf-8")

    # Expired real slot -> MUST be pruned!
    old_slot = trash_root / "20200101T000000Z_22222222-2222-4222-8222-222222222222"
    old_slot.mkdir()
    (old_slot / "a.jsonl").write_text("old", encoding="utf-8")
    old_time = time.time() - (45 * 86_400)
    os.utime(old_slot, (old_time, old_time))

    # Two recent slots exceeding max_bytes -> oldest pruned, newest kept!
    s1 = trash_root / "20261201T000000Z_33333333-3333-4333-8333-333333333333"
    s2 = trash_root / "20261202T000000Z_44444444-4444-4444-8444-444444444444"
    s1.mkdir()
    s2.mkdir()
    (s1 / "f.jsonl").write_bytes(b"a" * 800)
    (s2 / "f.jsonl").write_bytes(b"b" * 800)
    now = time.time()
    os.utime(s1, (now - 100, now - 100))
    os.utime(s2, (now - 10, now - 10))

    removed = prune_trash_dir(trash_root, max_age_days=30, max_bytes=1000)
    assert removed == 2
    assert not old_slot.exists()
    assert not s1.exists()
    assert s2.exists()
    assert os.path.islink(sym_slot)
    assert (outside / "important.txt").read_text(encoding="utf-8") == "precious"
    assert (custom_dir / "note.txt").exists()


# --- 18. Live bg delete refuses BEFORE killing the managed PTY if agents check fails ---

def test_delete_live_bg_refuses_before_stopping_when_agents_check_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    daemon, ws, watch_keys, _fake_home, trusted_repo = _make_daemon_with_watch(tmp_path, monkeypatch)
    watch_sid = "cw-keepalive"
    claude_sid = "cccccccc-dddd-4eee-8fff-111111111111"

    proc = FakeProc(pid=88991)
    r_fd, w_fd = os.pipe()
    os.close(w_fd)
    managed = ManagedPtySession(
        watch_session_id=watch_sid,
        mode="chat",
        title="Healthy Chat",
        cwd=str(trusted_repo),
        proc=proc,  # type: ignore[arg-type]
        master_fd=r_fd,
        cfg_dir=tmp_path / "cfg_keep",
        claude_session_id=claude_sid,
    )
    stop_called = False

    def fail_if_stopped() -> None:
        nonlocal stop_called
        stop_called = True

    managed.stop = fail_if_stopped  # type: ignore[method-assign]
    monkeypatch.setattr("claude_watch.daemon.query_claude_agents_checked", lambda max_age_s=0.0: ([], False))

    async def run() -> None:
        daemon.sessions[watch_sid] = RegisteredSession(
            session_id=watch_sid,
            mode="chat",
            worktree_root=trusted_repo,
            writer=FakeWriter(),  # type: ignore[arg-type]
            title="Healthy Chat",
            bg_agent_id=watch_sid,
            claude_session_id=claude_sid,
        )
        daemon._managed_ptys[watch_sid] = managed
        daemon.active_session_id = watch_sid

        await daemon._handle_session_action(ws, _signed_action_msg(watch_keys, action="delete", target_id=watch_sid, seq=1))
        await _drain_bg(daemon)

        assert any(m["type"] == "error" and m["code"] == "session_open_elsewhere" for m in ws.sent)
        assert stop_called is False
        assert watch_sid in daemon.sessions
        assert watch_sid in daemon._managed_ptys
        assert proc.poll() is None

    try:
        asyncio.run(run())
    finally:
        try:
            os.close(r_fd)
        except OSError:
            pass
