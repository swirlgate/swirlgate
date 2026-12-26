"""Start the console: uvicorn, with a connection that has to make progress or is closed.

uvicorn closes a connection that stays idle between two requests, but it waits without limit for a request that
never arrives or never ends: a client that opens a connection and sends nothing, sends half a header, or declares
a body and stops. Each such connection is an open file of the console, held for as long as the client likes.

The protocol below adds two limits to uvicorn's own:

- the head of a request (its request line and headers) has to arrive within HEAD_SECONDS of the connection
  opening, or of the first byte of a later request on it;
- while a request's body is still coming, no more than BODY_IDLE_SECONDS may pass between two pieces of it. A slow
  upload is fine as long as it moves.

A connection over a limit is closed without an answer. Nothing here limits the answer: a long download or an event
stream is the console sending, not the client.

Memory. Every open connection costs the process some tens of kilobytes (the TLS state and its buffers). When a few
thousand connections close, Python frees that memory, but the C library keeps the freed pages inside its heap and
the process stays as large as its busiest moment, a little larger after every such moment. So the protocol also
starts a watch: every WATCH_SECONDS it reads the process's size, and while that is GROWTH_BYTES above what the
process is known to need, it asks the C library to hand its free pages back (`malloc_trim`). What the process needs
is its size at a moment when it has few files open: a size measured while a crowd holds it is not taken for it, or
the release would come once, in the middle of the crowd, and never again. Open files, not uvicorn's own list of
connections, because a connection that has not finished its TLS handshake is not on that list yet.

The caller's address is the connection's. uvicorn can take it from `X-Forwarded-For` instead, and by default does so
for connections that come from the box itself: any local program could then name its own address, for the sign-in's wait
and for the audit trail. `main` switches that off, whatever the arguments or the environment say.

The same holds for the ciphers of the TLS listener. uvicorn's default list gives a TLS 1.2 client nothing but suites
with CBC and HMAC-SHA1; `main` sets CIPHERS instead.

The brain's agent has a listener of its own, a Unix socket (`--agent-socket PATH`), served by the same process and the
same protocol without TLS: nothing on that path leaves the box. Who may use it is not the file's mode but the kernel's
word for who opened the connection: anyone but the agent's user is disconnected before a byte is read
(swirlgate/brain_local.py). The console can do without it: when it cannot be opened, the log says so and the console
serves its port.

`python3 -m swirlgate.web.serve [--agent-socket PATH] ARGS` takes uvicorn's own arguments besides.
"""
from __future__ import annotations

import asyncio
import ctypes
import functools
import gc
import importlib
import logging
import os
import socket
import stat
import struct
import sys

import uvicorn
from uvicorn import config as uvicorn_config
from uvicorn.main import main as uvicorn_main
from uvicorn.protocols.http.h11_impl import H11Protocol

from swirlgate import brain_local

HEAD_SECONDS = 20.0
BODY_IDLE_SECONDS = 30.0
NAME = "h11"                 # the name uvicorn's --http knows; main() points it at Protocol
WATCH_SECONDS = 30.0
GROWTH_BYTES = 32 * 1024 * 1024
QUIET_FILES = 128            # with no more files open than this, the process's size is its own
AGENT_SOCKET = "--agent-socket"
# What a TLS 1.2 client may use: a fresh key for every connection (ECDHE) and an authenticated cipher. The certificate's
# key picks the half that applies: the console's own is ECDSA, one of the owner's ([console] tls = "file") may be RSA.
# TLS 1.3 has no other kind of suite and does not read this list; anything older than 1.2 Python's ssl refuses.
CIPHERS = ":".join((
    "ECDHE-ECDSA-AES256-GCM-SHA384", "ECDHE-RSA-AES256-GCM-SHA384",
    "ECDHE-ECDSA-CHACHA20-POLY1305", "ECDHE-RSA-CHACHA20-POLY1305",
    "ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-RSA-AES128-GCM-SHA256",
))

logger = logging.getLogger("uvicorn.error")            # the one uvicorn's own start and stop lines go to

_watched: asyncio.AbstractEventLoop | None = None      # the loop the watch runs on
_floor = 0                                             # what the process needs with few files open, in bytes


def resident() -> int:
    """The memory the process holds, in bytes; 0 where /proc does not say."""
    try:
        with open("/proc/self/statm") as f:
            return int(f.read().split()[1]) * os.sysconf("SC_PAGE_SIZE")
    except (OSError, ValueError, IndexError):
        return 0


def open_files() -> int:
    """How many files (connections among them) the process has open; 0 where /proc does not say."""
    try:
        return len(os.listdir("/proc/self/fd"))
    except OSError:
        return 0


def release() -> None:
    """Free what only a full collection frees, then ask the C library to give its free pages back to the system.
    A C library without the call: the collection alone."""
    gc.collect()
    try:
        ctypes.CDLL(None).malloc_trim(0)
    except (OSError, AttributeError):
        pass


def _look(loop: asyncio.AbstractEventLoop) -> None:
    global _floor
    loop.call_later(WATCH_SECONDS, _look, loop)        # first: whatever goes wrong below, the watch goes on
    size = resident()
    if size - _floor >= GROWTH_BYTES:
        release()
        if open_files() <= QUIET_FILES:
            _floor = resident()
    elif size < _floor:
        _floor = size


def watch(loop: asyncio.AbstractEventLoop) -> None:
    """Start the memory watch on this loop, once."""
    global _watched, _floor
    if _watched is loop:
        return
    _watched, _floor = loop, resident()
    loop.call_later(WATCH_SECONDS, _look, loop)


class Protocol(H11Protocol):
    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._progress: asyncio.TimerHandle | None = None
        watch(self.loop)                   # made when a connection is accepted, before its TLS handshake
        self._in_body = False
        self._refused = False              # a stranger on the agent's socket: this connection was never taken up

    def _arm(self, seconds: float) -> None:
        self._disarm()
        self._progress = self.loop.call_later(seconds, self._overdue)

    def _disarm(self) -> None:
        if self._progress is not None:
            self._progress.cancel()
            self._progress = None

    def _overdue(self) -> None:
        self._progress = None
        if self.transport is None or self.transport.is_closing():
            return
        if self._in_body and self.flow.read_paused:
            # The console itself is not reading (it has enough buffered and is busy with it): not the client's delay
            self._arm(BODY_IDLE_SECONDS)
            return
        self.transport.abort()

    def _receiving_body(self) -> bool:
        cycle = self.cycle
        return cycle is not None and not cycle.response_complete and cycle.more_body

    def _answering(self) -> bool:
        cycle = self.cycle
        return cycle is not None and not cycle.response_complete and not cycle.more_body

    def connection_made(self, transport) -> None:
        sock = transport.get_extra_info("socket")
        local = sock is not None and sock.family == socket.AF_UNIX
        if local:
            uid = peer_uid(sock)
            if uid is None or uid != brain_local.agent_uid():
                self._refused = True
                transport.close()          # inside connection_made: the loop has not begun to read
                return
        super().connection_made(transport)
        if local:
            self.client = (brain_local.peer_name(uid), 0)
        self._arm(HEAD_SECONDS)

    def connection_lost(self, exc) -> None:
        if self._refused:
            return
        self._disarm()
        super().connection_lost(exc)

    def data_received(self, data: bytes) -> None:
        was_in_body = self._in_body
        super().data_received(data)
        if self._receiving_body():
            self._in_body = True
            self._arm(BODY_IDLE_SECONDS)             # every piece of the body buys the next one its time
        elif self._answering():
            self._in_body = False
            self._disarm()                           # the whole request is here; what follows is the console's turn
        else:
            # Between requests, or inside a head that is not complete yet. A head gets one deadline from its
            # first byte, and more bytes of it do not extend it.
            self._in_body = False
            if self._progress is None or was_in_body:
                self._arm(HEAD_SECONDS)

    def on_response_complete(self) -> None:
        # An answer sent before the body ended (a refusal) closes the connection in uvicorn; one after a whole
        # request leaves the connection to uvicorn's own keep-alive timer.
        self._in_body = False
        self._disarm()
        super().on_response_complete()


def peer_uid(sock) -> int | None:
    """The user who opened this Unix connection, as the kernel recorded it then; None when it does not say."""
    try:
        _pid, uid, _gid = struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
    except (OSError, struct.error):
        return None
    return uid


class Server(uvicorn.Server):
    """uvicorn's server with the agent's socket beside its own listener. uvicorn opens everything it opens itself with
    the certificate of its configuration, so this listener is added after its start and closed with the others."""

    def __init__(self, config, agent_socket: str | None = None) -> None:
        super().__init__(config)
        self.agent_socket = agent_socket

    async def startup(self, sockets=None) -> None:
        await super().startup(sockets=sockets)
        if self.agent_socket is None or not self.started:
            return
        try:
            self.servers.append(await self._listen(self.agent_socket))
        except (OSError, ValueError) as e:             # ValueError: a path longer than a socket's name may be
            logger.error("the agent's socket %s could not be opened (%s): the brain cannot reach the console",
                         self.agent_socket, e)
            self.agent_socket = None

    async def _listen(self, path: str):
        def protocol():
            return self.config.http_protocol_class(config=self.config, server_state=self.server_state,
                                                   app_state=self.lifespan.state)

        _remove_socket(path)                           # left by a process that was killed
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.bind(path)
            os.chmod(path, 0o666)                      # anybody may knock: connection_made decides
            return await asyncio.get_running_loop().create_unix_server(protocol, sock=sock, backlog=self.config.backlog)
        except BaseException:
            sock.close()
            raise

    async def shutdown(self, sockets=None) -> None:
        if self.agent_socket is not None:
            try:
                _remove_socket(self.agent_socket)      # the file only: the agent's unit holds the directory it is in
            except OSError as e:
                logger.error("the agent's socket %s could not be removed (%s)", self.agent_socket, e)
        await super().shutdown(sockets=sockets)


def _remove_socket(path: str) -> None:
    """Remove a socket's file; anything else that stands there is left (and makes the bind fail)."""
    try:
        if stat.S_ISSOCK(os.lstat(path).st_mode):
            os.unlink(path)
    except FileNotFoundError:
        pass


def _take_agent_socket(args: list[str]) -> tuple[list[str], str | None]:
    """uvicorn's arguments without `--agent-socket PATH` (or `=PATH`), and the path."""
    rest, path, it = [], None, iter(args)
    for a in it:
        if a == AGENT_SOCKET:
            path = next(it, None)
            if not path:
                raise SystemExit(f"{AGENT_SOCKET} needs a path")
        elif a.startswith(AGENT_SOCKET + "="):
            path = a.partition("=")[2] or None
        else:
            rest.append(a)
    return rest, path


def main(argv: list[str] | None = None) -> None:
    uvicorn_config.HTTP_PROTOCOLS[NAME] = f"{__name__ if __name__ != '__main__' else 'swirlgate.web.serve'}:Protocol"
    args, agent_socket = _take_agent_socket(sys.argv[1:] if argv is None else argv)
    # uvicorn's command makes the server from this name in its module (`uvicorn.main` itself is the command)
    importlib.import_module("uvicorn.main").Server = functools.partial(Server, agent_socket=agent_socket)
    # Last, so that no earlier argument wins over them
    uvicorn_main.main(args=[*args, "--no-proxy-headers", "--http", NAME, "--ssl-ciphers", CIPHERS], prog_name="uvicorn")


if __name__ == "__main__":
    main()
