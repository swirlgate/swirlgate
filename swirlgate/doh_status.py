"""swirlgate-doh's state for the console (via `swirlgate-priv doh-status`).

Two questions: is the unit up, and does a real query through it come back answered — a unit can be
running while every server is unreachable. The query is one A record for a fixed name, sent to the
proxy's own port and read back with a few lines of byte handling: no DNS library involved. The id is
random and the socket connected, so only an answer to this query, from that port, counts.
"""
from __future__ import annotations

import os
import re
import socket
import struct
import subprocess
import time
from collections.abc import Callable

NAME = "cloudflare.com"
ADDR, PORT = "127.0.0.1", 5053


def build_query(name: str = NAME, qid: int = 0x4869, flags: int = 0x0100) -> bytes:
    """`flags`: 0x0100 asks for recursion; with 0x0020 (AD) a validating resolver also says whether it validated."""
    qname = b"".join(bytes([len(p)]) + p.encode() for p in name.rstrip(".").split(".")) + b"\x00"
    return struct.pack(">HHHHHH", qid, flags, 1, 0, 0, 0) + qname + struct.pack(">HH", 1, 1)


def answered(data: bytes, qid: int) -> bool:
    """Our id back, the response bit set, rcode 0, and at least one answer."""
    if len(data) < 12:
        return False
    rid, flags, qd, an = struct.unpack(">HHHH", data[:8])
    return rid == qid and bool(flags & 0x8000) and flags & 0x000F == 0 and qd == 1 and an >= 1


def probe(name: str = NAME, timeout: float = 2.0, sock: Callable[..., socket.socket] = socket.socket,
          qid: int | None = None) -> dict:
    qid = int.from_bytes(os.urandom(2), "big") if qid is None else qid
    started = time.monotonic()
    try:
        s = sock(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(timeout)
        s.connect((ADDR, PORT))
        try:
            s.send(build_query(name, qid))
            data, _ = s.recvfrom(4096)
        finally:
            s.close()
    except OSError as e:
        return {"answered": False, "ms": None, "error": str(e) or "the query brought nothing back"}
    ms = round((time.monotonic() - started) * 1000)
    ok = answered(data, qid)
    return {"answered": ok, "ms": ms if ok else None,
            "error": None if ok else "the proxy answered, but not with an answer"}


def status(run: Callable[[list[str]], subprocess.CompletedProcess],
           probe: Callable[[], dict] = probe) -> dict:
    try:
        r = run(["systemctl", "is-active", "-q", "swirlgate-doh.service"])
    except (OSError, subprocess.SubprocessError):
        return {"active": False, "answered": False, "ms": None, "error": "systemctl did not answer"}
    if r.returncode != 0:
        return {"active": False, "answered": False, "ms": None, "error": "the DoH service is not running"}
    return {"active": True, **probe()}


READY = "is ready - live servers:"
WAITING = "waiting for at least one server to be reachable"
# A proxy that started with no server in reach never writes READY: when the uplink comes up it writes one of these
# lines per server it now reaches, `[name] OK (DoH) - rtt: 4ms`, and nothing else.
REACHED = re.compile(r"\[([^\]\s]+)\] OK \(")


def live_servers(run: Callable[[list[str]], subprocess.CompletedProcess]) -> int | None:
    """How many of the configured servers the proxy says it can reach, read from its own log of this boot: what it
    wrote last decides, and a restart of the unit starts the story again. None when the log says nothing yet or cannot
    be read (not root, no journal). Nothing is sent to the network and no query is made."""
    try:
        r = run(["journalctl", "-u", "swirlgate-doh.service", "-b", "-n", "300", "--no-pager", "-o", "cat"])
    except (OSError, subprocess.SubprocessError):
        return None
    if r is None or r.returncode != 0:
        return None
    live = None
    late: set[str] | None = None            # the servers reached after the proxy said it was waiting
    for line in r.stdout.splitlines():
        if line.startswith(("Starting ", "Stopped ")):
            live, late = None, None
        elif WAITING in line:
            live, late = 0, set()
        elif READY in line:
            tail = line.split(READY, 1)[1].strip().split()
            if tail and tail[0].isdigit():
                live, late = int(tail[0]), None
        elif late is not None:
            m = REACHED.search(line)
            if m:
                late.add(m.group(1))
                live = len(late)
    return live
