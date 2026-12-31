"""One origin's connections from Zeek's conn.log, for the MCP `host_view` tool (via `swirlgate-priv zeek-conns`).

What an inside address sent to the outside: totals, and the outside peers with the most bytes. Addresses, ports and
numbers only; nothing in the answer is text a device chose.

Zeek writes a connection when it ends, so one that is still open is not in the log, and a connection belongs to the
window when its end does. The end is `ts` + `duration`; the line itself is written later, once Zeek's timeout for a
quiet connection has passed (a minute for UDP, five for TCP, an hour for a quiet SSH session). So one old line does
not end the read: OLD_LINES in a row do.

The log is read from its end. It rotates every hour, so when the window starts before the current file does, the newest
rotated file is read too (one, never more). A rotated file first lies beside conn.log in the logger's directory as
`conn.YYYY-MM-DD-hh-mm-ss.log`, then zeekctl archives it as `YYYY-MM-DD/conn.hh:mm:ss-hh:mm:ss.log.gz`; both names carry
the local time the file was begun. Compressed or not is told by the name's end. A name of another shape is not read,
and the answer then says that it does not cover the window.

READ_BUDGET (uncompressed bytes) and READ_SECONDS hold for both files together; `complete` and `covered_s` say what
they left. The directories are Zeek's own user's: everything is opened through safefs, any line may hold anything, and
a line that cannot be used is skipped and counted."""
from __future__ import annotations

import gzip
import io
import ipaddress
import os
import re
import statistics
import time
import zlib
from collections import deque
from collections.abc import Callable
from contextlib import suppress
from functools import lru_cache
from pathlib import Path
from typing import BinaryIO, NamedTuple

from swirlgate import safefs
from swirlgate.addon_summary import FAILED_STATES, ZEEK_LOGS, event
from swirlgate.addons import zeek_status
from swirlgate.addons.suricata_alerts import _backward, _norm, _within

READ_BUDGET = 32 * 1024 * 1024
READ_SECONDS = 2.0
CHUNK = 1024 * 1024
MINUTES_MAX = 60
PEERS = 20                  # outside peers answered, the most bytes first
GAPS_FROM = 6               # connections to one peer from which the time between them means something
GAP_NEAR = 0.2              # a gap this share of the median away from it counts as regular
OLD_LINES = 50              # lines in a row that ended before the window: what lies before them is older still
SLACK_S = 120               # ... by at least this much. Also how far ahead of now a line may be dated
PROTOS = frozenset({"tcp", "udp", "icmp"})

_NUMBER = rb"([0-9]+(?:\.[0-9]*)?(?:[eE][+-]?[0-9]+)?)"
_TS = re.compile(rb'"ts":\s*' + _NUMBER)
_DURATION = re.compile(rb'"duration":\s*' + _NUMBER)
_ORIGIN = re.compile(rb'"id\.orig_h":\s*"([0-9a-fA-F:.]{2,45})"')
_DAY = re.compile(r"\d{4}-\d\d-\d\d\Z")
_BESIDE = re.compile(r"([a-z_]+)\.(\d{4}-\d\d-\d\d-\d\d-\d\d-\d\d)\.log(\.gz)?\Z")
_ARCHIVED = re.compile(r"([a-z_]+)\.(\d\d):(\d\d):(\d\d)-\d\d:\d\d:\d\d\.log(\.gz)?\Z")
_host = lru_cache(maxsize=4096)(lambda raw: _norm(raw.decode()))


class _Rotated(NamedTuple):
    f: BinaryIO
    begun: float | None         # when the file was begun; None when its name says no time that exists
    packed: bool


def _rotated_names(logs: Path, current: int, log: str = "conn") -> list[tuple[str, bool, tuple[str, ...], str]]:
    """The rotated files of a log that were begun on the newest two days there are, as (begun, plain, the directory below `logs`, name), the newest first. Of the same hour the
    plain one comes first: its archive is still being written while both are there."""
    out = [(m[2], m[3] is None, (), n) for n in os.listdir(current) if (m := _BESIDE.match(n)) and m[1] == log]
    with suppress(OSError):
        top = safefs.descend(logs)
        try:
            days = sorted((n for n in os.listdir(top) if _DAY.match(n)), reverse=True)[:2]
        finally:
            os.close(top)
        for day in days:
            with suppress(OSError):
                fd = safefs.descend(logs, (day,))
                try:
                    out += [("-".join((day, *m.groups()[1:4])), m[5] is None, (day,), n)
                            for n in os.listdir(fd) if (m := _ARCHIVED.match(n)) and m[1] == log]
                finally:
                    os.close(fd)
    return sorted(out, reverse=True)


def _open(logs: Path) -> tuple[BinaryIO | None, _Rotated | None]:
    """conn.log (None: nothing was logged since the rotation) and the newest rotated file. Both are opened before either
    is read, so a rotation during the read moves neither away; one between the two opens would show the same file
    twice, which the inode tells. FileNotFoundError without a directory of current logs."""
    current, _ = zeek_status.open_current(logs / "current")
    live = rotated = None
    try:
        with suppress(OSError):
            live = safefs.open_regular("conn.log", current)
        for begun, plain, parts, name in _rotated_names(logs, current):
            try:
                fd = safefs.descend(logs, parts) if parts else os.dup(current)
                try:
                    f = safefs.open_regular(name, fd)
                finally:
                    os.close(fd)
            except OSError:
                continue                            # archived or trimmed since it was listed
            if live is not None and os.path.samestat(os.fstat(f.fileno()), os.fstat(live.fileno())):
                f.close()
                continue
            try:
                at = time.mktime(time.strptime(begun, "%Y-%m-%d-%H-%M-%S"))
            except (ValueError, OverflowError):
                at = None
            rotated = _Rotated(f, at, not plain or name.endswith(".gz"))
            break
    except BaseException:
        if live is not None:
            live.close()
        raise
    finally:
        os.close(current)
    return live, rotated


def _unpacked_tail(f: BinaryIO, budget: int, late: Callable[[], bool]) -> tuple[BinaryIO, bool] | None:
    """The newest `budget` bytes of a compressed file, and whether that is less than all of it. None when its end is not
    reached (time is up, a damaged or half-written file): what was unpacked by then is its oldest part."""
    parts: deque[bytes] = deque()
    size, cut = 0, False
    try:
        with gzip.GzipFile(fileobj=f) as z:
            while block := z.read(CHUNK):
                if late():
                    return None
                parts.append(block)
                size += len(block)
                while size - len(parts[0]) >= budget:
                    size, cut = size - len(parts.popleft()), True
    except (OSError, EOFError, zlib.error):
        return None
    data = b"".join(parts)
    if size > budget:
        data, cut = data[size - budget:], True
    return io.BytesIO(data[data.find(b"\n") + 1:] if cut else data), cut


def _count(value) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else 0


class _Origin:
    """What the read found of one origin."""

    def __init__(self, address: str, inside: list):
        self.address, self.inside = address, inside
        self.connections = self.failed = self.out = self.into = self.skipped = 0
        self.peers: dict[tuple, dict] = {}

    def add(self, raw: bytes, start: float, end: float) -> None:
        ev = event(raw)
        peer = _norm(ev.get("id.resp_h")) if ev is not None else None
        if ev is None or peer is None or _norm(ev.get("id.orig_h")) != self.address:
            self.skipped += 1
            return
        out, into = _count(ev.get("orig_bytes")), _count(ev.get("resp_bytes"))
        self.connections += 1
        state = ev.get("conn_state")
        self.failed += isinstance(state, str) and state in FAILED_STATES and not into      # as the `scans` row counts
        self.out += out
        self.into += into
        if not self.outside(peer):
            return
        port, proto = ev.get("id.resp_p"), ev.get("proto")
        port = port if isinstance(port, int) and not isinstance(port, bool) and 0 <= port <= 65535 else None
        proto = proto if isinstance(proto, str) and proto in PROTOS else "other"
        p = self.peers.setdefault((peer, port, proto), {"out": 0, "in": 0, "first": start, "last": end, "longest": 0.0,
                                                        "starts": []})
        p["out"] += out
        p["in"] += into
        p["first"], p["last"] = min(p["first"], start), max(p["last"], end)
        p["longest"] = max(p["longest"], end - start)
        p["starts"].append(start)

    def outside(self, peer: str) -> bool:
        """Not on a network behind this firewall, and an address packets are routed to: a multicast, broadcast or
        link-local one never leaves the network the origin is on."""
        ip = ipaddress.ip_address(peer)
        return not (_within(peer, self.inside) or ip.is_multicast or ip.is_link_local or ip.is_unspecified
                    or peer == "255.255.255.255")

    def rows(self) -> list[dict]:
        ranked = sorted(self.peers.items(), key=lambda kv: (-(kv[1]["out"] + kv[1]["in"]), -len(kv[1]["starts"]),
                                                            kv[0][0], kv[0][1] or 0, kv[0][2]))
        return [{"address": a, "port": port, "proto": proto, "connections": len(p["starts"]), "bytes_out": p["out"],
                 "bytes_in": p["in"], "first_at": int(p["first"]), "last_at": int(p["last"]),
                 "longest_s": round(p["longest"], 1), **_rhythm(p["starts"])}
                for (a, port, proto), p in ranked[:PEERS]]


def _rhythm(starts: list[float]) -> dict:
    """The median time between the starts of two connections, and the share of those times near it."""
    if len(starts) < GAPS_FROM:
        return {}
    at = sorted(starts)
    gaps = [b - a for a, b in zip(at, at[1:])]
    mid = statistics.median(gaps)
    return {"gap_seconds": round(mid, 1),
            "regular": round(sum(abs(g - mid) <= GAP_NEAR * mid for g in gaps) / len(gaps), 2)}


class _Read(NamedTuple):
    how: str                    # "old": older than the window was reached; "start": the file's first line; "cut"
    since: float | None         # how far back the file was read
    spent: int


def _read(f: BinaryIO, budget: int, since: float, now: float, late: Callable[[], bool], found: _Origin) -> _Read:
    """One file from its end into `found`."""
    size, unfinished = f.seek(0, 2), False
    if size:
        f.seek(size - 1)
        unfinished = f.read(1) != b"\n"             # the last line is being written: it counts at the next read
    ends: deque[float] = deque(maxlen=OLD_LINES)
    whole: list[bool] = []
    spent, end = 0, None
    for raw, spent in _backward(f, size, budget, whole):
        if late():
            return _Read("cut", max(ends, default=None), spent)
        if unfinished:
            unfinished = False
            continue
        m = _TS.search(raw)
        if m is None:
            found.skipped += 1
            continue
        d = _DURATION.search(raw)
        start = float(m[1])
        if start > now + SLACK_S:                   # written by a clock that was ahead: not of these minutes
            continue
        end = start + (float(d[1]) if d else 0.0)
        if end > now + SLACK_S:                     # no connection that is logged ends later than now
            found.skipped += 1
            continue
        ends.append(end)
        if end < since:
            if end < since - SLACK_S and len(ends) == OLD_LINES and max(ends) < since - SLACK_S:
                return _Read("old", since, spent)
            continue
        o = _ORIGIN.search(raw)
        if o is None:
            found.skipped += 1
        elif _host(o[1]) == found.address:
            found.add(raw, start, end)
    if size and not (whole and whole[0]):
        return _Read("cut", max(ends, default=None), spent)
    return _Read("old" if ends and max(ends) < since - SLACK_S else "start", end, spent)


def origin(address: str, minutes: int, inside: list, logs: Path = ZEEK_LOGS, now: float | None = None,
           budget: int | None = None, clock: Callable[[], float] = time.monotonic) -> dict:
    """The connections `address` started that ended in the last `minutes`. `inside`: the networks behind this firewall
    (suricata_alerts.inside_networks). `available` is false when Zeek has no directory of current logs."""
    now = time.time() if now is None else now
    left = READ_BUDGET if budget is None else budget
    since, deadline = now - minutes * 60, clock() + READ_SECONDS
    found = _Origin(address, inside)

    def late() -> bool:
        return clock() >= deadline
    try:
        live, rotated = _open(logs)
    except OSError:
        return {"available": False}
    complete, back, spent = False, None, 0
    try:
        got = _Read("start", None, 0)
        if live is not None:
            got = _read(live, left, since, now, late, found)
            spent, back = got.spent, got.since
        if got.how == "start" and rotated is not None:
            f, all_of_it = rotated.f, True
            if rotated.packed:
                tail = _unpacked_tail(f, left - spent, late) if left > spent else None
                f, all_of_it = (tail[0], not tail[1]) if tail is not None else (None, False)
            if f is None:
                got = _Read("cut", None, 0)
            else:
                got = _read(f, left - spent, since, now, late, found)
                spent += got.spent
                if got.how == "start" and all_of_it:
                    got = got._replace(since=min((t for t in (got.since, rotated.begun) if t is not None), default=None))
                elif got.how == "start":
                    got = got._replace(how="cut")
            back = min((t for t in (back, got.since) if t is not None), default=None)
        complete = got.how == "old" or got.how == "start" and back is not None and back <= since
    finally:
        for f in (live, rotated.f if rotated is not None else None):
            if f is not None:
                f.close()
    return {"available": True, "connections": found.connections, "failed": found.failed, "bytes_out": found.out,
            "bytes_in": found.into, "peers": found.rows(), "peers_total": len(found.peers), "skipped": found.skipped,
            "complete": complete, "read_bytes": spent,
            "covered_s": minutes * 60 if complete else min(max(int(now - back), 0), minutes * 60) if back is not None else 0}


def main_args(args: list[str]) -> tuple[str, int] | None:
    """`zeek-conns ADDRESS MINUTES` for swirlgate-priv: None when the arguments are not acceptable."""
    if len(args) != 2 or not re.fullmatch(r"[0-9]{1,2}", args[1]) or not 1 <= int(args[1]) <= MINUTES_MAX:
        return None
    address = _norm(args[0])
    return None if address is None else (address, int(args[1]))
