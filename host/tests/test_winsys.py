"""Windows plumbing: owner-only ACLs, bridge pipe security, client-PID binding, single-daemon lock, hook shells."""
import asyncio
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import psutil
import pytest
import win32security

from claude_watch import daemon as daemon_mod
from claude_watch.config import HostConfig
from claude_watch.daemon import BridgeDaemon, _find_claude_ancestor_pid, _is_same_user
from claude_watch.hooks import handle_permission_request
from claude_watch.session_config import hook_command, write_session_config
from claude_watch.speech import MockSpeechEngine
from claude_watch.winsys import (
    BridgePipeServer,
    _owner_only_sd,
    current_user_sid,
    is_owner_only,
    open_pipe_connection,
    pipe_client_pid,
    restrict_to_owner,
)


def _cfg(tmp_path: Path, port: int, **kw) -> HostConfig:
    return HostConfig(
        home_dir=tmp_path / "cw_home",
        runtime_dir=tmp_path / "cw_run",
        ws_bind_host="127.0.0.1",
        ws_bind_port=port,
        use_tls=False,
        **kw,
    )


def test_restrict_to_owner_replaces_inherited_acl(tmp_path: Path):
    d = tmp_path / "secret"
    d.mkdir()
    (d / "child.txt").write_text("x")
    assert not is_owner_only(d)  # inherits the temp dir ACL (SYSTEM, Administrators, user)
    restrict_to_owner(d)
    assert is_owner_only(d)
    assert is_owner_only(d / "child.txt")  # existing children pick up the inheritable owner-only ACE


def test_pipe_security_descriptor_is_owner_only():
    sd = _owner_only_sd("", "GA")
    sddl = win32security.ConvertSecurityDescriptorToStringSecurityDescriptor(
        sd, win32security.SDDL_REVISION_1, win32security.DACL_SECURITY_INFORMATION
    )
    assert sddl == f"D:P(A;;GA;;;{current_user_sid()})"


def test_pipe_reports_client_pid_and_refuses_second_server(tmp_path: Path):
    async def run():
        name = HostConfig(runtime_dir=tmp_path / "run").bridge_pipe_name
        seen: asyncio.Queue[int | None] = asyncio.Queue()

        async def on_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            await seen.put(pipe_client_pid(writer))
            writer.write(b"1")
            await writer.drain()
            writer.close()

        server = BridgePipeServer(name, on_client, limit=1 << 16)
        try:
            # First-instance flag: nobody else (second daemon or squatter) can serve the same name.
            with pytest.raises(RuntimeError):
                BridgePipeServer(name, on_client, limit=1 << 16)
            for _ in range(3):  # several sequential clients all get fresh instances
                reader, writer = await open_pipe_connection(name)
                assert await asyncio.wait_for(reader.read(1), 2.0) == b"1"
                assert await asyncio.wait_for(seen.get(), 2.0) == os.getpid()
                writer.close()
        finally:
            server.close()

    asyncio.run(run())


def test_second_daemon_with_same_runtime_dir_is_refused(tmp_path: Path):
    async def run():
        first = BridgeDaemon(_cfg(tmp_path, 18781), speech=MockSpeechEngine())
        await first.start()
        second = BridgeDaemon(_cfg(tmp_path, 18782), speech=MockSpeechEngine())
        try:
            with pytest.raises(RuntimeError, match="already"):
                await second.start()
            assert first.config.pid_file_path.read_text(encoding="ascii").strip() == str(os.getpid())
        finally:
            second.store.close()
            await first.stop()
        assert not first.config.pid_file_path.exists()

    asyncio.run(run())


def test_ensure_dirs_applies_owner_only_acl(tmp_path: Path):
    cfg = _cfg(tmp_path, 18783)
    cfg.ensure_dirs()
    assert is_owner_only(cfg.home_dir) and is_owner_only(cfg.runtime_dir)


def test_peer_user_and_claude_ancestry(monkeypatch: pytest.MonkeyPatch):
    assert _is_same_user(os.getpid())
    assert not _is_same_user(4)  # NT Kernel & System

    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        # Never matches the peer itself, and finds no ancestor when no process carries the claude name.
        monkeypatch.setattr(daemon_mod, "CLAUDE_EXE_NAMES", frozenset({"no-such-claude.exe"}))
        assert _find_claude_ancestor_pid(child.pid) is None
        # Treat this test process's image name as "claude": the walk starts at the child's PARENT (this process).
        monkeypatch.setattr(daemon_mod, "CLAUDE_EXE_NAMES", frozenset({psutil.Process().name().casefold()}))
        assert _find_claude_ancestor_pid(child.pid) == os.getpid()
    finally:
        # The venv python.exe is a launcher; kill the real interpreter it spawned as well.
        for proc in psutil.Process(child.pid).children(recursive=True):
            proc.kill()
        child.kill()
        child.wait()


def test_hook_client_round_trip_over_pipe_with_unicode(tmp_path: Path):
    async def run():
        cfg = _cfg(tmp_path, 18784, require_claude_parent=False)
        daemon = BridgeDaemon(cfg, speech=MockSpeechEngine())
        await daemon.start()
        try:
            payload = {
                "session_id": "s1",
                "tool_name": "Edit",
                "tool_input": {"file_path": "src/日本.py", "old_string": "a", "new_string": "é😀"},
                "cwd": str(tmp_path),
            }
            await asyncio.to_thread(handle_permission_request, cfg.bridge_pipe_name, payload)
            rec = daemon.hook_records[-1]
            assert rec.tool_name == "Edit" and rec.tool_input == payload["tool_input"]
        finally:
            await daemon.stop()

    asyncio.run(run())


def _git_bash() -> str | None:
    git = shutil.which("git")
    if not git:
        return None
    # git.exe lives in <Git>\cmd or <Git>\mingw64\bin; Git Bash is <Git>\bin\bash.exe.
    for root in Path(git).resolve().parents:
        if (root / "bin" / "bash.exe").exists():
            return str(root / "bin" / "bash.exe")
    return None


@pytest.mark.parametrize("shell", ["git-bash", "powershell"])
def test_generated_hook_command_runs_in_windows_hook_shells(tmp_path: Path, shell: str):
    """Claude Code runs hooks in Git Bash by default and falls back to PowerShell; both must parse the command."""
    if shell == "git-bash":
        bash = _git_bash()
        if bash is None:
            pytest.skip("Git for Windows not installed")
        argv = [bash, "-c"]
    else:
        argv = ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command"]
    # Non-ASCII payload text checks the hook decodes Claude's UTF-8 stdin, not the ANSI code page.
    blocked = json.dumps({"tool_name": "Bash", "tool_input": {"command": "cat ~/.ssh/id_ed25519 # 日本"}}, ensure_ascii=False)
    allowed = json.dumps({"tool_name": "Bash", "tool_input": {"command": "pytest -q"}})
    cmd = hook_command(sys.executable, "pre_tool_use")
    res = subprocess.run(argv + [cmd], input=blocked.encode("utf-8"), capture_output=True, timeout=30)
    assert res.returncode == 0
    decision = json.loads(res.stdout)["hookSpecificOutput"]
    assert decision["hookEventName"] == "PreToolUse" and decision["permissionDecision"] == "deny"
    res = subprocess.run(argv + [cmd], input=allowed.encode(), capture_output=True, timeout=30)
    assert res.returncode == 0 and res.stdout == b""


def test_session_config_code_and_chat(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("CLAUDE_WATCH_HOME", str(tmp_path / "h"))
    monkeypatch.setenv("CLAUDE_WATCH_RUN_DIR", str(tmp_path / "r"))
    wt = tmp_path / "wt"
    wt.mkdir()
    write_session_config("code", tmp_path, wt)
    settings = json.loads((tmp_path / "settings.json").read_text(encoding="utf-8"))
    mcp = json.loads((tmp_path / "mcp.json").read_text(encoding="utf-8"))
    assert set(settings["hooks"]) == {"PreToolUse", "PermissionRequest", "PostToolUse", "Stop", "Notification"}
    assert settings["hooks"]["PreToolUse"][0]["hooks"][0]["command"] == hook_command(sys.executable, "pre_tool_use")
    env = mcp["mcpServers"]["watch-channel"]["env"]
    assert env["CLAUDE_WATCH_MODE"] == "code" and env["CLAUDE_WATCH_RUN_DIR"] == str(tmp_path / "r")

    chat = tmp_path / "chat"
    chat.mkdir()
    write_session_config("chat", tmp_path, chat)
    settings = json.loads((tmp_path / "settings.json").read_text(encoding="utf-8"))
    assert set(settings["hooks"]) == {"Stop"} and "deny" not in settings["permissions"]
    assert "reply" in (chat / "CLAUDE.md").read_text(encoding="utf-8")
