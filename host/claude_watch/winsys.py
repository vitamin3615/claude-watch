"""Windows OS plumbing for the Claude Watch host.

- Owner-only (protected, single-SID) DACLs for the secret/state directories.
- The daemon <-> hook/shim bridge: a local named pipe whose instances carry an owner-only DACL,
  reject remote (SMB) clients, and are created with FILE_FLAG_FIRST_PIPE_INSTANCE so a second daemon
  (or a squatter) can never own the same name. That first instance doubles as the single-daemon lock.
- Client process ID lookup for a connected pipe (the Windows counterpart of SO_PEERCRED).

The pipe server reuses asyncio's IOCP proactor machinery (ProactorEventLoop) so connections expose the
normal StreamReader/StreamWriter API with overlapped I/O.
"""
from __future__ import annotations

import asyncio
import functools
from asyncio import windows_events, windows_utils
from pathlib import Path
from typing import Any, Awaitable, Callable

import ntsecuritycon
import pywintypes
import win32api
import win32file
import win32pipe
import win32security

PIPE_REJECT_REMOTE_CLIENTS = 0x00000008
FILE_FLAG_FIRST_PIPE_INSTANCE = 0x00080000
PIPE_BUFSIZE = 65536

ClientConnectedCb = Callable[[asyncio.StreamReader, asyncio.StreamWriter], Awaitable[None]]


@functools.lru_cache(maxsize=1)
def current_user_sid() -> str:
    """Return the string SID (S-1-5-21-...) of the user running this process."""
    token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), ntsecuritycon.TOKEN_QUERY)
    sid, _attrs = win32security.GetTokenInformation(token, win32security.TokenUser)
    return win32security.ConvertSidToStringSid(sid)


def _owner_only_sd(ace_flags: str, rights: str) -> Any:
    """Build a security descriptor with a protected DACL granting `rights` to the current user only."""
    sddl = f"D:P(A;{ace_flags};{rights};;;{current_user_sid()})"
    return win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(sddl, win32security.SDDL_REVISION_1)


def restrict_to_owner(path: Path) -> None:
    """Replace a directory's DACL with a protected one granting full control to the current user only.

    path: existing directory; the single ACE is inheritable, so existing and future children get it too.
    """
    dacl = _owner_only_sd("OICI", "FA").GetSecurityDescriptorDacl()
    win32security.SetNamedSecurityInfo(
        str(path),
        win32security.SE_FILE_OBJECT,
        win32security.DACL_SECURITY_INFORMATION | win32security.PROTECTED_DACL_SECURITY_INFORMATION,
        None,
        None,
        dacl,
        None,
    )


def is_owner_only(path: Path) -> bool:
    """Return True when every access-allowed ACE on `path` belongs to the current user (NULL DACL -> False)."""
    sd = win32security.GetNamedSecurityInfo(str(path), win32security.SE_FILE_OBJECT, win32security.DACL_SECURITY_INFORMATION)
    dacl = sd.GetSecurityDescriptorDacl()
    if dacl is None:
        return False
    me = current_user_sid()
    for i in range(dacl.GetAceCount()):
        (ace_type, _flags), _mask, sid = dacl.GetAce(i)
        if ace_type == win32security.ACCESS_ALLOWED_ACE_TYPE and win32security.ConvertSidToStringSid(sid) != me:
            return False
    return True


class _OwnerOnlyPipeServer(windows_events.PipeServer):
    """asyncio PipeServer variant: byte-mode instances, owner-only DACL, remote clients rejected."""

    def _server_pipe_handle(self, first: bool) -> windows_utils.PipeHandle | None:
        if self.closed():
            return None
        open_mode = win32pipe.PIPE_ACCESS_DUPLEX | win32file.FILE_FLAG_OVERLAPPED
        if first:
            open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE
        sa = win32security.SECURITY_ATTRIBUTES()
        sa.SECURITY_DESCRIPTOR = _owner_only_sd("", "GA")
        try:
            handle = win32pipe.CreateNamedPipe(
                self._address,
                open_mode,
                win32pipe.PIPE_TYPE_BYTE | win32pipe.PIPE_READMODE_BYTE | win32pipe.PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                win32pipe.PIPE_UNLIMITED_INSTANCES,
                PIPE_BUFSIZE,
                PIPE_BUFSIZE,
                0,
                sa,
            )
        except pywintypes.error as exc:
            raise OSError(exc.winerror, exc.strerror) from exc
        pipe = windows_utils.PipeHandle(handle.Detach())
        self._free_instances.add(pipe)
        return pipe


class BridgePipeServer:
    """Serve the bridge pipe, calling `client_connected_cb(reader, writer)` per client like asyncio.start_server.

    Raises RuntimeError at construction when the pipe name already exists (another daemon owns it).
    Must run on the default Windows ProactorEventLoop.
    """

    def __init__(self, address: str, client_connected_cb: ClientConnectedCb, limit: int) -> None:
        self._loop = asyncio.get_running_loop()
        if not isinstance(self._loop, windows_events.ProactorEventLoop):
            raise RuntimeError("BridgePipeServer requires the Windows ProactorEventLoop")
        self._address = address
        self._cb = client_connected_cb
        self._limit = limit
        try:
            self._server = _OwnerOnlyPipeServer(address)
        except OSError as exc:
            raise RuntimeError(f"Bridge pipe {address} already exists: another claude-watch daemon is running.") from exc
        self._loop.call_soon(self._accept)

    def _protocol(self) -> asyncio.StreamReaderProtocol:
        reader = asyncio.StreamReader(limit=self._limit, loop=self._loop)
        return asyncio.StreamReaderProtocol(reader, self._cb, loop=self._loop)

    def _accept(self, fut: asyncio.Future[Any] | None = None) -> None:
        # Mirrors ProactorEventLoop.start_serving_pipe, but with _OwnerOnlyPipeServer instances.
        pipe = None
        try:
            if fut is not None:
                pipe = fut.result()
                self._server._free_instances.discard(pipe)
                if self._server.closed():
                    pipe.close()
                    return
                self._loop._make_duplex_pipe_transport(pipe, self._protocol(), extra={"addr": self._address})
            pipe = self._server._get_unconnected_pipe()
            if pipe is None:
                return
            fut = self._loop._proactor.accept_pipe(pipe)
        except asyncio.CancelledError:
            if pipe is not None:
                pipe.close()
        except OSError:
            if pipe is not None and pipe.fileno() != -1:
                pipe.close()
            self._loop.call_soon(self._accept)
        else:
            self._server._accept_pipe_future = fut
            fut.add_done_callback(self._accept)

    def close(self) -> None:
        self._server.close()


async def open_pipe_connection(address: str, limit: int = 1 << 20) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """Connect to a local named pipe with overlapped I/O; returns (reader, writer) like asyncio.open_connection.

    Raises FileNotFoundError when no daemon is serving `address`.
    """
    loop = asyncio.get_running_loop()
    reader = asyncio.StreamReader(limit=limit, loop=loop)
    protocol = asyncio.StreamReaderProtocol(reader, loop=loop)
    transport, _ = await loop.create_pipe_connection(lambda: protocol, address)
    writer = asyncio.StreamWriter(transport, protocol, reader, loop)
    return reader, writer


def pipe_client_pid(writer: asyncio.StreamWriter) -> int | None:
    """Return the OS-reported process ID of the client on a server-side pipe connection, or None."""
    pipe = writer.get_extra_info("pipe")
    if pipe is None:
        return None
    try:
        return int(win32pipe.GetNamedPipeClientProcessId(pipe.handle))
    except pywintypes.error:
        return None
