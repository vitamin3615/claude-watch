"""Stdlib-only client end of the bridge pipe, shared by hooks (fast startup, no pywin32) and the MCP shim.

Opens the pipe with SECURITY_IDENTIFICATION so whoever serves the name can never impersonate this
client's token, then checks GetNamedPipeServerProcessId against the daemon PID recorded in the
owner-only runtime dir. A pipe squatted by another user, or a rogue extra instance, is refused
before any byte is sent.
"""
from __future__ import annotations

import ctypes
import time
from ctypes import wintypes
from pathlib import Path

GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
OPEN_EXISTING = 3
FILE_FLAG_OVERLAPPED = 0x40000000
SECURITY_SQOS_PRESENT = 0x00100000
SECURITY_IDENTIFICATION = 0x00010000
ERROR_PIPE_BUSY = 231
INVALID_HANDLE_VALUE = wintypes.HANDLE(-1).value

_k32 = ctypes.WinDLL("kernel32", use_last_error=True)
_k32.CreateFileW.argtypes = [
    wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
]
_k32.CreateFileW.restype = wintypes.HANDLE
_k32.GetNamedPipeServerProcessId.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.ULONG)]
_k32.GetNamedPipeServerProcessId.restype = wintypes.BOOL
_k32.CloseHandle.argtypes = [wintypes.HANDLE]
_k32.CloseHandle.restype = wintypes.BOOL


def read_daemon_pid(pid_file: Path) -> int | None:
    """Return the daemon PID from daemon.pid, or None when the daemon is not running (file missing/invalid)."""
    try:
        return int(pid_file.read_text(encoding="ascii").strip())
    except (OSError, ValueError):
        return None


def open_bridge_pipe(name: str, expected_server_pid: int, *, overlapped: bool = False, busy_wait_s: float = 0.8) -> int:
    """Connect to the bridge pipe and return the raw client handle (caller owns it).

    name: \\\\.\\pipe\\claude-watch-... from HostConfig.bridge_pipe_name.
    expected_server_pid: daemon PID from daemon.pid; any other server process raises PermissionError.
    overlapped: open for IOCP (asyncio) use instead of synchronous I/O.
    busy_wait_s: how long to retry while every server instance is momentarily busy.
    Raises FileNotFoundError when nothing serves `name`.
    """
    flags = SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION | (FILE_FLAG_OVERLAPPED if overlapped else 0)
    deadline = time.monotonic() + busy_wait_s
    while True:
        handle = _k32.CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, None, OPEN_EXISTING, flags, None)
        if handle != INVALID_HANDLE_VALUE:
            break
        err = ctypes.get_last_error()
        if err == ERROR_PIPE_BUSY and time.monotonic() < deadline:
            time.sleep(0.02)
            continue
        raise ctypes.WinError(err)
    server_pid = wintypes.ULONG()
    if not _k32.GetNamedPipeServerProcessId(handle, ctypes.byref(server_pid)) or server_pid.value != expected_server_pid:
        _k32.CloseHandle(handle)
        raise PermissionError(f"{name} is served by PID {server_pid.value}, not the claude-watch daemon ({expected_server_pid})")
    return handle
