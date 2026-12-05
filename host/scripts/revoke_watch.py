#!/usr/bin/env python3
"""Hardened Emergency Kill Switch: revoke Watch_PK, verify daemon cmdline before SIGTERM,
kill active mcp_shim and /remote-control sessions cleanly (using `pkill -f --`)."""
from __future__ import annotations

import os
import signal
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from claude_watch.config import HostConfig
from claude_watch.store import AuditLogger, StateStore


def _pid_is_claude_watch_daemon(pid: int) -> bool:
    try:
        cmdline = Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\x00", b" ").decode("utf-8", errors="replace")
        return "claude_watch.daemon" in cmdline
    except OSError:
        return False


def main() -> None:
    cfg = HostConfig()
    cfg.ensure_dirs()
    store = StateStore(cfg.state_db_path)
    audit = AuditLogger(cfg.audit_log_path)

    revoked = store.revoke_watch()
    store.close()
    print(f"[revoke-watch] Watch key revoked: {revoked}")

    # 1. Stop host bridge daemon ONLY after verifying /proc/<pid>/cmdline (prevents PID-reuse kill!)
    if cfg.pid_file_path.exists():
        try:
            pid = int(cfg.pid_file_path.read_text().strip())
            if _pid_is_claude_watch_daemon(pid):
                os.kill(pid, signal.SIGTERM)
                print(f"[revoke-watch] Sent SIGTERM to verified bridge daemon PID {pid}")
            else:
                print(f"[revoke-watch] Skipping stale PID {pid} (not claude_watch.daemon)")
        except (ValueError, ProcessLookupError, PermissionError) as exc:
            print(f"[revoke-watch] Bridge daemon already stopped ({exc})")

    # 2. Terminate active Claude Code remote-control / watch-channel / mcp_shim processes (`--` prevents option parsing!)
    killed_groups = 0
    for pattern in (
        "claude_watch.mcp_shim",
        "claude remote-control",
        "claude .*--remote-control",
        "server:watch-channel",
    ):
        res = subprocess.run(["pkill", "-f", "--", pattern], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if res.returncode == 0:
            killed_groups += 1
    print(f"[revoke-watch] Signaled active remote-control / watch-channel processes (matched groups: {killed_groups})")

    audit.log("watch_revoked_emergency", {"key_existed": revoked, "killed_groups": killed_groups})

    print("\n=== LOST-WATCH / LOST-PHONE RUNBOOK ===")
    print("  1. Your Watch key is now revoked and active bridge/remote sessions were terminated.")
    print("  2. If your PHONE was also lost/compromised, revoke active sessions at https://claude.ai/settings.")
    print("  3. Remove lost devices in Tailscale admin (https://login.tailscale.com/admin/machines).")


if __name__ == "__main__":
    main()
