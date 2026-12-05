#!/usr/bin/env python3
"""Hardened Emergency Kill Switch: revoke Watch_PK, verify the daemon's command line before terminating it,
and terminate active mcp_shim and /remote-control Claude sessions."""
from __future__ import annotations

import sys
from pathlib import Path

import psutil

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from claude_watch.config import HostConfig
from claude_watch.store import AuditLogger, StateStore


def _cmdline(proc: psutil.Process) -> str:
    try:
        return " ".join(proc.cmdline())
    except psutil.Error:
        return ""


def _is_watch_session_process(proc: psutil.Process) -> bool:
    """True for the watch MCP shim and for claude.exe sessions started with remote control or the watch channel."""
    cmd = _cmdline(proc)
    if "claude_watch.mcp_shim" in cmd or "server:watch-channel" in cmd:
        return True
    try:
        is_claude = proc.name().casefold() == "claude.exe"
    except psutil.Error:
        return False
    return is_claude and ("--remote-control" in cmd or " remote-control" in cmd)


def main() -> None:
    cfg = HostConfig()
    cfg.ensure_dirs()
    store = StateStore(cfg.state_db_path)
    audit = AuditLogger(cfg.audit_log_path)

    revoked = store.revoke_watch()
    store.close()
    print(f"[revoke-watch] Watch key revoked: {revoked}")

    # 1. Stop host bridge daemon ONLY after verifying its command line (prevents PID-reuse kill!)
    if cfg.pid_file_path.exists():
        try:
            pid = int(cfg.pid_file_path.read_text(encoding="ascii").strip())
            proc = psutil.Process(pid)
            if "claude_watch.daemon" in _cmdline(proc):
                proc.terminate()
                print(f"[revoke-watch] Terminated verified bridge daemon PID {pid}")
            else:
                print(f"[revoke-watch] Skipping stale PID {pid} (not claude_watch.daemon)")
        except (ValueError, psutil.Error) as exc:
            print(f"[revoke-watch] Bridge daemon already stopped ({exc})")

    # 2. Terminate active Claude Code remote-control / watch-channel / mcp_shim processes
    killed = 0
    for proc in psutil.process_iter():
        if _is_watch_session_process(proc):
            try:
                proc.terminate()
                killed += 1
            except psutil.Error:
                pass
    print(f"[revoke-watch] Terminated active remote-control / watch-channel processes: {killed}")

    audit.log("watch_revoked_emergency", {"key_existed": revoked, "killed_processes": killed})

    print("\n=== LOST-WATCH / LOST-PHONE RUNBOOK ===")
    print("  1. Your Watch key is now revoked and active bridge/remote sessions were terminated.")
    print("  2. If your PHONE was also lost/compromised, revoke active sessions at https://claude.ai/settings.")
    print("  3. Remove lost devices in Tailscale admin (https://login.tailscale.com/admin/machines).")


if __name__ == "__main__":
    main()
