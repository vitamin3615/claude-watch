"""Windows OS plumbing for the Claude Watch host.

- Owner-only state directories: owner = current user, protected single-SID DACL, and a Medium
  no-read-up/no-write-up integrity label so Low-IL (sandboxed) processes of the same user are kept out.
- The daemon <-> hook/shim bridge: a local named pipe whose instances carry the same owner-only
  descriptor, reject remote (SMB) clients, and are created with FILE_FLAG_FIRST_PIPE_INSTANCE so a
  second daemon cannot serve the same name (the first instance doubles as the single-daemon lock).
  Clients verify the server PID (see pipeclient.py), which defeats squatters and rogue extra instances.
- Client process ID lookup for a connected pipe (the Windows counterpart of SO_PEERCRED).

The pipe server reuses asyncio's IOCP proactor machinery (ProactorEventLoop) so connections expose the
normal StreamReader/StreamWriter API with overlapped I/O.
"""
from __future__ import annotations

import asyncio
import functools
import weakref
from asyncio import windows_events, windows_utils
from pathlib import Path
from typing import Any, Awaitable, Callable

import ntsecuritycon
import pywintypes
import win32api
import win32file
import win32pipe
import win32security

from claude_watch.pipeclient import open_bridge_pipe

PIPE_REJECT_REMOTE_CLIENTS = 0x00000008
FILE_FLAG_FIRST_PIPE_INSTANCE = 0x00080000
LABEL_SECURITY_INFORMATION = 0x00000010
ERROR_ACCESS_DENIED = 5
PIPE_BUFSIZE = 65536

ClientConnectedCb = Callable[[asyncio.StreamReader, asyncio.StreamWriter], Awaitable[None]]


@functools.lru_cache(maxsize=1)
def current_user_sid() -> str:
    """Return the string SID (S-1-5-21-...) of the user running this process."""
    token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), ntsecuritycon.TOKEN_QUERY)
    sid, _attrs = win32security.GetTokenInformation(token, win32security.TokenUser)
    return win32security.ConvertSidToStringSid(sid)


def _owner_only_sd(ace_flags: str, rights: str) -> Any:
    """Security descriptor: protected DACL granting `rights` to the current user only + Medium NW/NR label.

    ace_flags: SDDL inheritance flags ("OICI" for directories, "" for files and pipes).
    rights: SDDL access rights, e.g. "FA" (file all) or "GA" (generic all).
    """
    sid = current_user_sid()
    sddl = f"O:{sid}D:P(A;{ace_flags};{rights};;;{sid})S:(ML;{ace_flags};NWNR;;;ME)"
    return win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(sddl, win32security.SDDL_REVISION_1)


def restrict_to_owner(path: Path) -> None:
    """Make the current user the owner of `path` and the only principal its DACL allows, with a Medium NR/NW label.

    path: existing file or directory (directories pass the ACE and label on to future children).
    Raises pywintypes.error when the current user lacks WRITE_OWNER/WRITE_DAC on `path`.
    """
    sd = _owner_only_sd("OICI" if path.is_dir() else "", "FA")
    win32security.SetNamedSecurityInfo(
        str(path),
        win32security.SE_FILE_OBJECT,
        win32security.OWNER_SECURITY_INFORMATION
        | win32security.DACL_SECURITY_INFORMATION
        | win32security.PROTECTED_DACL_SECURITY_INFORMATION
        | LABEL_SECURITY_INFORMATION,
        sd.GetSecurityDescriptorOwner(),
        None,
        sd.GetSecurityDescriptorDacl(),
        sd.GetSecurityDescriptorSacl(),
    )


def is_owner_only(path: Path) -> bool:
    """True when `path` is owned by the current user and its protected DACL holds only allow-ACEs for that user."""
    me = current_user_sid()
    try:
        sd = win32security.GetNamedSecurityInfo(
            str(path),
            win32security.SE_FILE_OBJECT,
            win32security.OWNER_SECURITY_INFORMATION | win32security.DACL_SECURITY_INFORMATION,
        )
        if win32security.ConvertSidToStringSid(sd.GetSecurityDescriptorOwner()) != me:
            return False
        if not sd.GetSecurityDescriptorControl()[0] & win32security.SE_DACL_PROTECTED:
            return False
        dacl = sd.GetSecurityDescriptorDacl()
        if dacl is None or dacl.GetAceCount() == 0:  # NULL DACL = everyone; empty = unusable
            return False
        for i in range(dacl.GetAceCount()):
            (ace_type, _flags), _mask, sid = dacl.GetAce(i)
            if ace_type != win32security.ACCESS_ALLOWED_ACE_TYPE or win32security.ConvertSidToStringSid(sid) != me:
                return False
    except (pywintypes.error, ValueError, NotImplementedError):  # object/conditional ACEs fail to unpack
        return False
    return True


class _OwnerOnlyPipeServer(windows_events.PipeServer):
    """asyncio PipeServer variant: byte-mode instances, owner-only descriptor, remote clients rejected."""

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
            raise OSError(None, exc.strerror, self._address, exc.winerror) from exc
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
            if exc.winerror == ERROR_ACCESS_DENIED:
                raise RuntimeError(f"Bridge pipe {address} already exists: another claude-watch daemon is running.") from exc
            raise
        self._pending: windows_utils.PipeHandle | None = None  # instance waiting in ConnectNamedPipe
        self._transports: weakref.WeakSet[asyncio.BaseTransport] = weakref.WeakSet()
        self._loop.call_soon(self._accept)

    def _protocol(self) -> asyncio.StreamReaderProtocol:
        reader = asyncio.StreamReader(limit=self._limit, loop=self._loop)
        return asyncio.StreamReaderProtocol(reader, self._cb, loop=self._loop)

    def _accept(self, fut: asyncio.Future[Any] | None = None) -> None:
        # Mirrors ProactorEventLoop.start_serving_pipe with owner-only instances, but never closes a handle
        # already handed to a transport, always closes a failed instance, and backs off on repeated errors.
        pipe, self._pending = self._pending, None
        if self._server.closed():
            if pipe is not None:
                pipe.close()
            return
        try:
            if fut is not None:
                fut.result()
                self._server._free_instances.discard(pipe)
                transport = self._loop._make_duplex_pipe_transport(pipe, self._protocol(), extra={"addr": self._address})
                self._transports.add(transport)
            pipe = None
            pipe = self._server._get_unconnected_pipe()
            if pipe is None:
                return
            fut = self._loop._proactor.accept_pipe(pipe)
        except asyncio.CancelledError:
            if pipe is not None:
                pipe.close()
        except OSError as exc:
            if pipe is not None and pipe.handle is not None:
                pipe.close()
            self._loop.call_exception_handler({"message": "bridge pipe accept failed", "exception": exc})
            self._loop.call_later(0.05, self._accept)
        else:
            self._pending = pipe
            self._server._accept_pipe_future = fut
            fut.add_done_callback(self._accept)

    def close(self) -> None:
        """Stop accepting and abort every connected client so the pipe name is released promptly."""
        self._server.close()
        if self._pending is not None:
            self._pending.close()
            self._pending = None
        for transport in list(self._transports):
            transport.abort()


async def open_pipe_connection(
    address: str, expected_server_pid: int, limit: int = 1 << 20
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """Connect to the bridge pipe with overlapped I/O and return (reader, writer) like asyncio.open_connection.

    address: pipe name. expected_server_pid: daemon PID; any other server raises PermissionError.
    Raises FileNotFoundError when nothing serves `address`.
    """
    loop = asyncio.get_running_loop()
    handle = await asyncio.to_thread(open_bridge_pipe, address, expected_server_pid, overlapped=True)
    reader = asyncio.StreamReader(limit=limit, loop=loop)
    protocol = asyncio.StreamReaderProtocol(reader, loop=loop)
    transport = loop._make_duplex_pipe_transport(windows_utils.PipeHandle(handle), protocol, extra={"addr": address})
    return reader, asyncio.StreamWriter(transport, protocol, reader, loop)


def pipe_client_pid(writer: asyncio.StreamWriter) -> int | None:
    """Return the OS-reported process ID of the client on a server-side pipe connection, or None."""
    pipe = writer.get_extra_info("pipe")
    if pipe is None:
        return None
    try:
        return int(win32pipe.GetNamedPipeClientProcessId(pipe.handle))
    except pywintypes.error:
        return None
