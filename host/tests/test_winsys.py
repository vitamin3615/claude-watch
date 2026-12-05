"""Windows plumbing: owner-only ACLs + integrity label, bridge pipe security, server/client PID binding,
single-daemon lock, hook shells, and session config."""
import _winapi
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
from claude_watch.pipeclient import open_bridge_pipe
from claude_watch.session_config import hook_command, shell_neutral_path, write_session_config
from claude_watch.speech import MockSpeechEngine
from claude_watch.winsys import (
    LABEL_SECURITY_INFORMATION,
    BridgePipeServer,
    _owner_only_sd,
    current_user_sid,
    is_owner_only,
    open_pipe_connection,
    pipe_client_pid,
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


def _sddl(path: Path, info: int) -> str:
    sd = win32security.GetNamedSecurityInfo(str(path), win32security.SE_FILE_OBJECT, info)
    return win32security.ConvertSecurityDescriptorToStringSecurityDescriptor(sd, win32security.SDDL_REVISION_1, info)


def test_ensure_dirs_locks_dirs_and_existing_children(tmp_path: Path):
    cfg = _cfg(tmp_path, 18780)
    cfg.home_dir.mkdir(parents=True)
    key = cfg.home_dir / "host_ecdsa_p256.pem"
    key.write_text("x")
    # A file moved in keeps an explicit, protected ACL that a parent ACL change would not touch.
    sid = current_user_sid()
    win32security.SetNamedSecurityInfo(
        str(key), win32security.SE_FILE_OBJECT,
        win32security.DACL_SECURITY_INFORMATION | win32security.PROTECTED_DACL_SECURITY_INFORMATION,
        None, None,
        win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
            f"D:P(A;;FA;;;{sid})(A;;FR;;;WD)", win32security.SDDL_REVISION_1
        ).GetSecurityDescriptorDacl(),
        None,
    )
    assert not is_owner_only(key) and not is_owner_only(cfg.home_dir)

    cfg.ensure_dirs()
    for p in (cfg.home_dir, cfg.runtime_dir, key):
        assert is_owner_only(p), p
    # Medium no-read-up/no-write-up label keeps Low-IL processes of the same user out.
    assert "ML;OICI;NWNR;;;ME" in _sddl(cfg.home_dir, LABEL_SECURITY_INFORMATION)
    assert "ML;;NWNR;;;ME" in _sddl(key, LABEL_SECURITY_INFORMATION)


def test_ensure_dirs_refuses_junction(tmp_path: Path):
    target = tmp_path / "elsewhere"
    target.mkdir()
    _winapi.CreateJunction(str(target), str(tmp_path / "cw_home"))
    with pytest.raises(PermissionError, match="reparse"):
        _cfg(tmp_path, 18780).ensure_dirs()


def test_is_owner_only_rejects_inherited_and_shared_acls(tmp_path: Path):
    d = tmp_path / "plain"
    d.mkdir()
    assert not is_owner_only(d)  # inherits the temp dir ACL (SYSTEM, Administrators, user)


def test_pipe_security_descriptor_is_owner_only_with_label():
    sd = _owner_only_sd("", "GA")
    sddl = win32security.ConvertSecurityDescriptorToStringSecurityDescriptor(
        sd, win32security.SDDL_REVISION_1, win32security.DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION
    )
    assert sddl == f"D:P(A;;GA;;;{current_user_sid()})S:(ML;;NWNR;;;ME)"


def test_pipe_client_pid_server_pid_check_and_single_server(tmp_path: Path):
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
            # First-instance flag: no second daemon can serve the same name.
            with pytest.raises(RuntimeError):
                BridgePipeServer(name, on_client, limit=1 << 16)
            for _ in range(3):  # several sequential clients all get fresh instances
                reader, writer = await open_pipe_connection(name, os.getpid())
                assert await asyncio.wait_for(reader.read(1), 2.0) == b"1"
                assert await asyncio.wait_for(seen.get(), 2.0) == os.getpid()
                writer.close()
            # A client expecting a different daemon PID (squatter / rogue instance) refuses before sending.
            with pytest.raises(PermissionError):
                await asyncio.to_thread(open_bridge_pipe, name, os.getpid() + 1)
            with pytest.raises(FileNotFoundError):
                await open_pipe_connection(name + "-missing", os.getpid())
        finally:
            server.close()

    asyncio.run(run())


def test_daemon_lock_restart_and_idle_client_release(tmp_path: Path):
    async def run():
        first = BridgeDaemon(_cfg(tmp_path, 18781), speech=MockSpeechEngine())
        await first.start()
        second = BridgeDaemon(_cfg(tmp_path, 18782), speech=MockSpeechEngine())
        try:
            with pytest.raises(RuntimeError, match="already"):
                await second.start()
            assert first.config.pid_file_path.read_text(encoding="ascii").strip() == str(os.getpid())
            # An idle connected client must not keep the pipe name alive after stop().
            _r, idle_w = await open_pipe_connection(first.config.bridge_pipe_name, os.getpid())
        finally:
            second.store.close()
            await first.stop()
        assert not first.config.pid_file_path.exists()
        idle_w.close()
        third = BridgeDaemon(_cfg(tmp_path, 18783), speech=MockSpeechEngine())
        await third.start()
        await third.stop()

    asyncio.run(run())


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
            await asyncio.to_thread(handle_permission_request, cfg, payload)
            rec = daemon.hook_records[-1]
            assert rec.tool_name == "Edit" and rec.tool_input == payload["tool_input"]
        finally:
            await daemon.stop()
        # Daemon down (pid file gone): the hook returns promptly instead of blocking Claude.
        await asyncio.wait_for(asyncio.to_thread(handle_permission_request, cfg, payload), 2.0)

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


@pytest.mark.parametrize("shell", ["git-bash", "powershell", "cmd"])
def test_generated_hook_command_runs_in_windows_hook_shells(tmp_path: Path, shell: str):
    """Claude Code runs hooks in Git Bash by default and falls back to PowerShell; every shell must parse the command."""
    if shell == "git-bash":
        bash = _git_bash()
        if bash is None:
            pytest.skip("Git for Windows not installed")
        argv = [bash, "-c"]
    elif shell == "powershell":
        argv = ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command"]
    else:
        argv = ["cmd.exe", "/d", "/c"]
    # Non-ASCII payload text checks the hook decodes Claude's UTF-8 stdin, not the ANSI code page.
    blocked = json.dumps({"tool_name": "Bash", "tool_input": {"command": "cat ~/.ssh/id_ed25519 # 日本"}}, ensure_ascii=False)
    allowed = json.dumps({"tool_name": "Bash", "tool_input": {"command": "pytest -q"}})
    cmd = hook_command(sys.executable, "pre_tool_use", tmp_path)
    res = subprocess.run(argv + [cmd], input=blocked.encode("utf-8"), capture_output=True, timeout=30)
    assert res.returncode == 0, res.stderr
    decision = json.loads(res.stdout)["hookSpecificOutput"]
    assert decision["hookEventName"] == "PreToolUse" and decision["permissionDecision"] == "deny"
    res = subprocess.run(argv + [cmd], input=allowed.encode(), capture_output=True, timeout=30)
    assert res.returncode == 0 and res.stdout == b""


def test_shell_neutral_path_uses_short_name_or_refuses(tmp_path: Path):
    spaced = tmp_path / "with space"
    spaced.mkdir()
    try:
        short = shell_neutral_path(str(spaced))
    except ValueError:
        return  # 8.3 names disabled on this volume: refusing is the safe outcome
    assert " " not in short and Path(short).resolve() == spaced.resolve()


def test_session_config_code_and_chat(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("CLAUDE_WATCH_HOME", str(Path.home() / ".claude-watch-sim"))
    monkeypatch.setenv("CLAUDE_WATCH_RUN_DIR", str(tmp_path / "r"))
    wt = tmp_path / "wt"
    wt.mkdir()
    write_session_config("code", tmp_path, wt)
    settings = json.loads((tmp_path / "settings.json").read_text(encoding="utf-8"))
    mcp = json.loads((tmp_path / "mcp.json").read_text(encoding="utf-8"))
    assert set(settings["hooks"]) == {"PreToolUse", "PermissionRequest", "PostToolUse", "Stop", "Notification"}
    cmd = settings["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
    assert cmd == hook_command(sys.executable, "pre_tool_use", tmp_path / "r") and cmd.endswith("/r")
    assert "Read(~/.claude-watch-sim/**)" in settings["permissions"]["deny"]  # custom state dir is denied too
    env = mcp["mcpServers"]["watch-channel"]["env"]
    assert env["CLAUDE_WATCH_MODE"] == "code" and env["CLAUDE_WATCH_RUN_DIR"] == str(tmp_path / "r")

    chat = tmp_path / "chat"
    chat.mkdir()
    write_session_config("chat", tmp_path, chat)
    settings = json.loads((tmp_path / "settings.json").read_text(encoding="utf-8"))
    assert set(settings["hooks"]) == {"Stop"} and "deny" not in settings["permissions"]
    assert "reply" in (chat / "CLAUDE.md").read_text(encoding="utf-8")
