#!/usr/bin/env python3
"""Hardened Emergency Kill Switch: revoke Watch_PK, then terminate (with their child trees) every
claude-watch daemon, MCP shim, and remote-control / watch-channel Claude session of this user."""
from __future__ import annotations

import os
import sys
from pathlib import Path

import psutil

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from claude_watch.config import HostConfig
from claude_watch.store import AuditLogger, StateStore


def _is_watch_process(proc: psutil.Process, me: str) -> bool:
    """True for this user's daemon/shim interpreters and claude.exe sessions with remote control or the watch channel.

    Matches whole argv tokens only, so unrelated processes that merely mention these words are spared.
    """
    try:
        if proc.pid == os.getpid() or proc.username() != me:
            return False
        argv = proc.cmdline()
        name = proc.name().casefold()
    except psutil.Error:
        return False
    if "claude_watch.daemon" in argv or "claude_watch.mcp_shim" in argv:
        return True
    is_remote = "--remote-control" in argv or argv[1:2] == ["remote-control"]
    return name == "claude.exe" and (is_remote or "server:watch-channel" in argv)


def main() -> None:
    cfg = HostConfig()
    cfg.ensure_dirs()
    store = StateStore(cfg.state_db_path)
    audit = AuditLogger(cfg.audit_log_path)

    revoked = store.revoke_watch()
    store.close()
    print(f"[revoke-watch] Watch key revoked: {revoked}")

    # TerminateProcess is a hard kill on Windows: take whole trees (venv launcher -> interpreter,
    # claude.exe -> shim/shells) so nothing keeps the bridge pipe or a remote session alive.
    me = psutil.Process().username()
    roots = [p for p in psutil.process_iter() if _is_watch_process(p, me)]
    victims: dict[int, psutil.Process] = {}
    for root in roots:
        victims[root.pid] = root
        try:
            for child in root.children(recursive=True):
                victims[child.pid] = child
        except psutil.Error:
            pass
    victims.pop(os.getpid(), None)
    for proc in victims.values():
        try:
            proc.terminate()
        except psutil.Error:
            pass
    _gone, alive = psutil.wait_procs(list(victims.values()), timeout=3.0)
    print(f"[revoke-watch] Terminated {len(victims) - len(alive)} watch processes ({len(roots)} daemon/shim/session roots)")
    if alive:
        print(f"[revoke-watch] Still running: {[p.pid for p in alive]}")

    # The daemon cannot clean up after a hard kill.
    try:
        cfg.pid_file_path.unlink()
    except OSError:
        pass

    audit.log("watch_revoked_emergency", {"key_existed": revoked, "killed_processes": len(victims) - len(alive)})

    print("\n=== LOST-WATCH / LOST-PHONE RUNBOOK ===")
    print("  1. Your Watch key is now revoked and active bridge/remote sessions were terminated.")
    print("  2. If your PHONE was also lost/compromised, revoke active sessions at https://claude.ai/settings.")
    print("  3. Remove lost devices in Tailscale admin (https://login.tailscale.com/admin/machines).")


if __name__ == "__main__":
    main()
