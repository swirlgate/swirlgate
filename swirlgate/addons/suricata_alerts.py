"""The recent Suricata alerts, for the console (via `swirlgate-priv suricata-alerts`).

eve.json is Suricata's; the console must not read logs at large (no `adm` group), so the root helper
returns only alert events, only these fields, only from the tail of the file. The brain's `alerts` tool reads
`window` instead.

The directory belongs to the user Suricata runs as, and that process reads what strangers send: a file there is opened
only through safefs (no link, no FIFO), a line may be anything, and no line is collected past LINE_MAX.
"""
from __future__ import annotations

import fcntl
import hashlib
import heapq
import ipaddress
import itertools
import json
import os
import re
import time
from datetime import datetime
from functools import lru_cache
from pathlib import Path

from swirlgate import safefs, textclean

EVE = Path("/var/log/suricata/eve.json")
TAIL_BYTES = 8 * 1024 * 1024
LIMIT = 200
LINE_MAX = 16 * 1024 * 1024         # far past any event; a longer line (a sparse file is one) is skipped
FIELDS = ("timestamp", "in_iface", "src_ip", "src_port", "dest_ip", "dest_port", "proto")


def _event(raw: bytes) -> dict | None:
    """The event on a line, None when it is not a JSON object."""
    try:
        ev = json.loads(raw)
    except (ValueError, RecursionError):
        return None
    return ev if isinstance(ev, dict) else None


def _alert(ev: dict) -> dict:
    a = ev.get("alert")
    return a if isinstance(a, dict) else {}


def recent(eve: Path = EVE, limit: int = LIMIT) -> list[dict]:
    try:
        with safefs.open_log(eve) as f:
            f.seek(0, 2)
            size = f.tell()
            f.seek(max(0, size - TAIL_BYTES))
            chunk = f.read(TAIL_BYTES)
    except OSError:
        return []
    lines = chunk.split(b"\n")
    if size > TAIL_BYTES:
        lines = lines[1:]
    out = []
    for raw in lines:
        if b'"event_type":"alert"' not in raw:
            continue
        ev = _event(raw)
        if ev is None:
            continue
        a = _alert(ev)
        item = {k: ev.get(k) for k in FIELDS}
        item.update(signature=a.get("signature"), signature_id=a.get("signature_id"),
                    severity=a.get("severity"), category=a.get("category"),
                    # ips: "blocked" when a drop rule stopped the packet, "allowed" otherwise
                    action=a.get("action"))
        out.append(item)
    return out[-limit:][::-1]


# The brain's window.
#
# `recent` is the console's list: the newest LIMIT alerts of the tail. Filtering that by time and host
# afterwards would let 200 newer cheap alerts hide an older severe one. `window` instead reads eve.json
# backwards from its end until the window's start, filtering by time and host while it reads, and answers rows
# (one per rule, source, destination, severity and verdict, with a count) rather than single alerts, so a flood
# of one kind is one row. The cost is bounded, and every bound says when it cut:
#
#   READ_BUDGET  bytes read back from the end (eve.json grows ~12 MB/h on a busy box: 64 MiB is about 5 h).
#   PARSE_MAX    alert lines decoded. Past it only severity-1 alerts are still decoded (a byte test first), so
#                a flood of cheap alerts cannot push a severe one out of the read.
#   ROWS_MAX     rows answered. When cut: severity 1 first, then 2, then 3. Within a severity, a row from an
#                inside source or at a protected destination first (`rank`, which swirlgate-priv builds from
#                the running config), then the newest. `cut_hosts` names the inside sources and protected
#                destinations of the severity-1 rows that were cut all the same.
#
# `complete` is false when the read stopped before the window's start (the budget ran out, or the file begins
# inside the window while an older file lies beside it). Past eve.json's first line the read goes on into the
# rotated eve.json.1 with what is left of the budget. `covered_s` says how far back it got.
#
# Severity-1 index. In a flood of tens of thousands of cheap alerts the budget is spent before the backward
# read reaches an older severe one, and raising the bounds would make every poll read hundreds of MB. So the
# severity-1 alerts get an index of their own (`_index_update`, kept in /run/swirlgate):
#   - Each call first reads only the bytes eve.json gained since the last call, forward, with a byte test
#     before any decoding, and folds its severity-1 alerts into per-minute rows.
#   - When eve.json was rotated, the rest of the old file (eve.json.1, the same inode) is read before the new
#     one. A rotation by copytruncate (the same inode, the file shrinks, or grows again with other bytes) is
#     told by a fingerprint of the FP_BYTES before the index's offset: an eve.json.1 with those bytes is a
#     copy of the old file, and its rest is read first, as after a rename.
#   - The backward read then stops at the same end, and its severity-1 rows are completed from the index (per
#     key the larger count). Counts from the index are per minute: a row at the window's start may include up
#     to a minute before it.
#   - A cold start whose look back reaches eve.json's start reads on into eve.json.1.
#   - `severe_complete` says whether the index covers the whole window. A gap is a cold start, a missed
#     rotation, more new bytes than INDEX_SCAN_MAX at once, or rows dropped past INDEX_ROWS. `complete` keeps
#     its meaning.

READ_BUDGET = 64 * 1024 * 1024
PARSE_MAX = 50_000
ROWS_MAX = 2000
CHUNK = 1024 * 1024
SLACK_S = 120          # Suricata's threads write eve.json slightly out of order: an older line ends the read only past this
_TS = re.compile(rb'^\{"timestamp":"([0-9T:.+-]{19,40})"')
_SEVERE = re.compile(rb'"severity":1[,}]')
_ALERT = b'"event_type":"alert"'

INDEX = Path("/run/swirlgate/suricata-severe.json")
INDEX_KEEP_S = 1440 * 60 + 600          # the longest window `alerts` may ask for, and a margin
INDEX_ROWS = 20_000                     # per-minute rows (minute, rule, source, destination, verdict) kept
INDEX_SCAN_MAX = 512 * 1024 * 1024      # new bytes read per call (also the first call's look back); past it a gap
_DEFAULT = object()


@lru_cache(maxsize=4096)
def _ts_base(head: str, zone: str) -> float | None:
    try:
        return datetime.strptime(head + zone, "%Y-%m-%dT%H:%M:%S%z").timestamp()
    except ValueError:
        return None


def _ts(value) -> float | None:
    """eve.json's `YYYY-MM-DDTHH:MM:SS.ffffff+0300` as seconds. The second and the zone are parsed
    once per distinct second (cached): strptime on every line dominates the cost on a large eve.json."""
    if not isinstance(value, str) or len(value) < 24 or value[10] != "T":
        return None
    head, rest = value[:19], value[19:]
    frac = 0.0
    if rest.startswith("."):
        i = 1
        while i < len(rest) and rest[i].isdecimal():
            i += 1
        if i == 1:
            return None
        frac, rest = float(rest[:i]), rest[i:]
    if not re.fullmatch(r"[+-]\d{4}|[+-]\d\d:\d\d|Z", rest):
        return None
    base = _ts_base(head, rest)
    return None if base is None else base + frac


def _backward(f, size: int, budget: int, at_start: list | None = None):
    """The file's lines from its end, newest first; the first line of a cut read is dropped. Yields (line, spent).
    `at_start` gets True appended when the read got to the file's first line (False: the budget ended it)."""
    pos, carry, spent = size, b"", 0
    cut = False                             # the end of the line `carry` belongs to was too long and is dropped
    while pos > 0 and spent < budget:
        step = min(CHUNK, pos, budget - spent)
        pos -= step
        f.seek(pos)
        block = f.read(step) + carry
        spent += step
        lines = block.split(b"\n")
        carry = lines[0]
        if cut and len(lines) > 1:
            lines.pop()                     # the start of that line
            cut = False
        for line in reversed(lines[1:]):
            if line:
                yield line, spent
        if cut or len(carry) > LINE_MAX:
            carry, cut = b"", True
    if pos == 0 and carry:
        yield carry, spent
    if at_start is not None:
        at_start.append(pos == 0)


def rotated_of(eve: Path) -> Path:
    return eve.with_name(eve.name + ".1")


def _older_than_rotated(eve: Path) -> bool:
    """Anything older than eve.json.1 beside it (eve.json.2…, a compressed eve.json.1.gz, logrotate's backups)."""
    try:
        return any(p.name != eve.name + ".1" for p in eve.parent.glob(eve.name + ".*"))
    except OSError:
        return True


def _norm(value) -> str | None:
    try:
        return str(ipaddress.ip_address(value))
    except (TypeError, ValueError):
        return None


CUT_HOSTS = 16         # inside sources / protected destinations named from the cut severity-1 rows
SEVERE_SOURCES = 200   # inside sources whose severity-1 rows the cap cut, counted per source before it
SEVERE_SOURCE_SIDS = 16
SEVERE_SOURCE_DSTS = 16


def inside_networks(cfg) -> list:
    """The networks behind this firewall: the configured networks that are not uplinks (an uplink is DHCP, PPPoE or
    has a gateway: the same test the `uplink` tool uses), by their IPv4 and IPv6 prefixes."""
    out = []
    for n in cfg.networks:
        if n.proto in ("dhcp", "pppoe") or n.gateway:
            continue
        for addr in (n.address, n.address6):
            try:
                out.append(ipaddress.ip_interface(addr).network) if addr else None
            except ValueError:
                pass
    return out


def protected_networks(cfg) -> list:
    """`[actions] protected`'s addresses and prefixes (its MACs are no address)."""
    out = []
    for item in (cfg.actions.protected if getattr(cfg, "actions", None) is not None else []):
        try:
            out.append(ipaddress.ip_network(str(item).strip(), strict=False))
        except ValueError:
            pass
    return out


def _within(addr: str | None, nets: list) -> bool:
    if addr is None:
        return False
    try:
        a = ipaddress.ip_address(addr)
    except ValueError:
        return False
    return any(a.version == n.version and a in n for n in nets)


def ranker(cfg):
    """What a cap keeps first within a severity: 0 for a row from an inside source or at a protected
    destination, 1 for the rest (outside noise). Also tells which addresses those are (`.inside`, `.protected`)."""
    inside, protected = inside_networks(cfg), protected_networks(cfg)

    def rank(src: str | None, dst: str | None) -> int:
        return 0 if _within(src, inside) or _within(dst, protected) else 1
    rank.inside = lambda a: _within(a, inside)          # type: ignore[attr-defined]
    rank.protected = lambda a: _within(a, protected)    # type: ignore[attr-defined]
    return rank


def direction(ev: dict, src: str | None, dst: str | None) -> str | None:
    """`to_client` when the alert's packet went from the flow's responder (a server answering) to
    the flow's client, `to_server` the other way, None when eve.json does not say. Suricata 7 writes `direction`; the
    alert's `flow.src_ip` (the flow's client) tells the same where it does not."""
    way = ev.get("direction")
    if way in ("to_client", "to_server"):
        return way
    flow = ev.get("flow")
    client = _norm(flow.get("src_ip")) if isinstance(flow, dict) else None
    if client is None or src is None or dst is None or src == dst:
        return None
    return "to_client" if client == dst else "to_server" if client == src else None


def window(minutes: int, host: str | None = None, eve: Path = EVE, now: float | None = None,
           budget: int | None = None, index=_DEFAULT, rank=None, *, newest: int = 0, seen=None) -> dict:
    """The alerts of the last `minutes` (of `host` only, as source or destination), as rows with counts. `index`: the
    severity-1 index's file (by default INDEX for the real eve.json, none for another file). `rank`
: ranker(cfg), so the row cap keeps inside sources and protected destinations before outside noise. `newest`: also
    answer that many of the newest single alerts (`newest`, see `_single`) and every rule's count before the row cap
    (`by_sid`); without it the answer has neither key. `seen`: an expected.Seen when the owner expects some flows; the
    answer then says which rules of an address were only seen in those (`expected`), and marks the single alerts."""
    now = time.time() if now is None else now
    budget = READ_BUDGET if budget is None else budget
    since = now - minutes * 60
    if index is _DEFAULT:
        index = INDEX if eve == EVE else None
    idx = _index_update(eve, index, now) if index is not None else None
    want = _norm(host) if host is not None else None
    # a cheap byte test before decoding, for an IPv4 host (IPv6 is written in more than one form: decoded)
    needle = f'"{want}"'.encode() if want is not None and ":" not in want else None
    rows: dict[tuple, dict] = {}
    parsed = 0
    severe_only = reached = broke = False
    oldest = None
    spent = 0
    singles: list[tuple[float, int, dict]] = []      # a heap: the oldest of the newest `newest` alerts first
    rotated = rotated_of(eve)
    try:
        f = safefs.open_log(eve)
    except OSError:
        # Just after a rename rotation Suricata has not yet written a new eve.json: read the window from
        # eve.json.1 alone, as for an empty eve.json.
        if not safefs.is_log(rotated):
            return {"available": False, "rows": [], "complete": False, "covered_s": 0}
        import io
        f = io.BytesIO(b"")
    eve_start: list = []
    old_start: list = []
    spent_eve = [0]

    def newer(f, size):
        for raw, used in _backward(f, size, budget, eve_start):
            spent_eve[0] = used
            yield raw, used

    def older():
        """The window reaches past eve.json's first line into the file rotated just before it (a
        rename and a copytruncate both leave eve.json.1): the read goes on into it with what is left of the budget."""
        if not eve_start or not eve_start[0] or spent_eve[0] >= budget:
            return
        try:
            g = safefs.open_log(rotated)
        except OSError:
            return
        with g:
            for raw, used in _backward(g, g.seek(0, 2), budget - spent_eve[0], old_start):
                yield raw, spent_eve[0] + used

    with f:
        size = f.seek(0, 2)
        if idx is not None and idx.get("end") is not None and idx["end"] <= size:
            size = idx["end"]                   # the same bytes as the index: nothing counted twice or missed between
        for raw, spent in itertools.chain(newer(f, size), older()):
            m = _TS.match(raw)
            t = _ts(m.group(1).decode()) if m else None
            if t is not None:
                oldest = t if oldest is None else min(oldest, t)
                if t < since - SLACK_S:
                    reached = broke = True
                    break
                if t < since or t > now + SLACK_S:      # a line from a clock that was ahead is not of these minutes
                    continue
            if b'"event_type":"alert"' not in raw or (needle is not None and needle not in raw):
                continue
            if severe_only and not _SEVERE.search(raw):
                continue
            ev = _event(raw)
            if ev is None:
                continue
            t = _ts(ev.get("timestamp"))
            if t is None or t < since or t > now + SLACK_S:
                continue
            src, dst = _norm(ev.get("src_ip")), _norm(ev.get("dest_ip"))
            if want is not None and want not in (src, dst):
                continue
            a = _alert(ev)
            sid, sev = a.get("signature_id"), a.get("severity")
            action = a.get("action") if isinstance(a.get("action"), str) else None
            if isinstance(sid, bool) or not isinstance(sid, int):
                continue
            sev = sev if isinstance(sev, int) and not isinstance(sev, bool) and 1 <= sev <= 3 else 3
            mark = bool(seen) and seen.see(t, sid, sev, src, dst, ev.get("src_port"), ev.get("dest_port"),
                                           direction(ev, src, dst), a)
            parsed += 1
            # Which way the packet went in its flow (a severity-1 row keeps the index's key: the
            # brain keys those on the packet's source whatever the direction)
            way = direction(ev, src, dst) if sev != 1 else None
            key = (sid, src, dst, sev, action) + ((way,) if sev != 1 else ())
            r = rows.get(key)
            if r is None:
                rows[key] = {"timestamp": ev.get("timestamp"), "first": ev.get("timestamp"), "count": 1,
                             "src_ip": src, "dest_ip": dst, "proto": ev.get("proto"), "signature_id": sid,
                             "severity": sev, "signature": a.get("signature"), "category": a.get("category"),
                             "action": action, "dir": way}
            else:
                r["count"] += 1
                r["first"] = ev.get("timestamp")      # read backwards: the last one seen is the oldest
            if newest and (len(singles) < newest or t > singles[0][0]):
                (heapq.heappush if len(singles) < newest else heapq.heapreplace)(
                    singles, (t, -parsed, _single(ev, t, want, src, dst, sid, sev) | ({"expected": True} if mark else {})))
            if parsed >= PARSE_MAX:
                severe_only = True
        else:
            # the whole budget, or the file's start: did that start lie inside the window? (eve.json.1 read to its
            # own start: did anything older lie beside it?)
            if eve_start and eve_start[0]:
                if not safefs.is_log(rotated):
                    reached = True
                elif old_start and old_start[0]:
                    reached = not _older_than_rotated(eve) or (oldest is not None and oldest < since)
                else:
                    reached = oldest is not None and oldest < since
    complete = reached and not severe_only
    severe_complete = complete
    whole = reached             # every severity-1 alert of the window went past `seen`
    if idx is not None:
        covers = _index_covers(idx, since)
        if reached and not broke and not covers:
            # the read reached the file's start and took it for the window's (no eve.json.1): the index knows of a
            # time it did not see (a rotation it missed, a cold start), so the read is not complete either
            complete = whole = False
        severe_complete = covers or (complete and broke)
        _merge_index(rows, idx, since, want, now + SLACK_S)
    out = sorted(rows.values(), key=lambda r: (r["severity"], rank(r["src_ip"], r["dest_ip"]) if rank else 1,
                                               -(_ts(r["timestamp"]) or 0)))
    kept, cut = out[:ROWS_MAX], out[ROWS_MAX:]
    hidden: set[str] = set()
    if rank is not None:
        for r in cut:
            if r["severity"] == 1:
                hidden |= {a for a in (r["src_ip"],) if a and rank.inside(a)}
                hidden |= {a for a in (r["dest_ip"],) if a and rank.protected(a)}
    hidden_list = sorted(hidden, key=lambda a: (ipaddress.ip_address(a).version, ipaddress.ip_address(a)))
    severe_sources, severe_uncounted = _severe_sources(out, cut, rank)
    rules = _by_sid(out) if newest else []
    if severe_uncounted:
        # A severity-1 alert the row cap cut and no per-source count holds (an outside source, or past
        # SEVERE_SOURCES): not every one of the window is counted in this answer, whatever the index holds
        severe_complete = False
    if seen and newest and want is not None:
        of_host = seen.rules(whole).get(want, set())
        for r in rules:
            if r["sid"] in of_host:
                r["expected"] = True
    covered = int(now - oldest) if oldest is not None else 0
    single = {"newest": [r for _, _, r in sorted(singles, key=lambda x: (-x[0], -x[1]))],
              "by_sid": rules} if newest else {}
    return {"available": True, "rows": kept, "complete": complete, **single,
            "cut_hosts": hidden_list[:CUT_HOSTS], "cut_hosts_more": max(0, len(hidden_list) - CUT_HOSTS),
            "covered_s": max(covered, 0) if not reached else minutes * 60,
            "rows_cut": len(cut), "alerts_cut": sum(r["count"] for r in cut),
            "severe_rows_cut": sum(1 for r in cut if r["severity"] == 1),
            **({"expected": seen.answer(whole, want)} if seen else {}),
            # Per inside source whose severity-1 rows were cut, all its severity-1 alerts of the window,
            # counted before the cap (rule, count, inside destinations), so a cut row still makes an incident
            "severe_sources": severe_sources, "severe_rows_uncounted": severe_uncounted,
            "severe_only_past": PARSE_MAX if severe_only else None, "read_bytes": spent,
            # Every severity-1 alert of the window is in `rows` (the read, or the index behind it)
            "severe_complete": severe_complete, "severe_indexed": idx is not None}


NAME_MAX = 253         # what is kept of a host name an alert's flow carried


def _single(ev: dict, t: float, host: str | None, src: str | None, dst: str | None, sid: int, sev: int) -> dict:
    """One alert as `host` sees it: `direction` is the packet's (`from` the host or `to` it), the peer is the other end.
    The application protocol, the HTTP host name and the TLS server name are the flow's, which Suricata writes into the
    alert itself; a record without them has no such key. The names are text a device or a server chose."""
    came = src == host
    port = ev.get("dest_port" if came else "src_port")
    out = {"at": round(t, 3), "sid": sid, "severity": sev, "direction": "from" if came else "to",
           "peer": dst if came else src,
           "peer_port": port if isinstance(port, int) and not isinstance(port, bool) and 0 <= port <= 65535 else None,
           "proto": textclean.clean(ev.get("proto"), 16) or None}
    http, tls = ev.get("http"), ev.get("tls")
    for key, text, limit in (("app_proto", ev.get("app_proto"), 32),
                             ("http_host", http.get("hostname") if isinstance(http, dict) else None, NAME_MAX),
                             ("tls_server_name", tls.get("sni") if isinstance(tls, dict) else None, NAME_MAX)):
        if (kept := textclean.clean(text, limit)):
            out[key] = kept
    return out


def _by_sid(rows: list[dict]) -> list[dict]:
    """Per rule its alerts, over every row of the window: the most severe first, then the most alerts."""
    acc: dict[int, dict] = {}
    for r in rows:
        e = acc.setdefault(r["signature_id"], {"sid": r["signature_id"], "count": 0, "severity": 3,
                                               "signature": textclean.clean(r["signature"], 120),
                                               "category": textclean.clean(r["category"], 60)})
        e["count"] += r["count"]
        e["severity"] = min(e["severity"], r["severity"])
    return sorted(acc.values(), key=lambda e: (e["severity"], -e["count"], e["sid"]))


HOST_ALERTS = 50       # single alerts of one host answered, the newest
HOST_SIDS = 50         # its rules listed; the totals count every rule


def host_window(minutes: int, host: str, eve: Path = EVE, now: float | None = None, budget: int | None = None,
                index=_DEFAULT, seen=None) -> dict:
    """One host's alerts of the last `minutes`: the totals by severity, the rules with their counts, and the newest
    single alerts. The read, its bounds and what it says about them are `window`'s. With `seen` (as there), `expected` is
    on a single alert of an expected flow, and on a rule all of whose alerts were."""
    got = window(minutes, host, eve, now, budget, index, newest=HOST_ALERTS, seen=seen)
    if not got["available"]:
        return {"available": False}
    sids = got["by_sid"]
    count = sum(e["count"] for e in sids)
    return {"available": True, "count": count,
            "severity": {name: sum(e["count"] for e in sids if e["severity"] == n)
                         for n, name in ((1, "high"), (2, "medium"), (3, "low"))},
            "sids": len(sids), "by_sid": sids[:HOST_SIDS], "rows": got["newest"],
            "rows_truncated": count > len(got["newest"]),
            "complete": got["complete"], "covered_s": got["covered_s"], "severe_complete": got["severe_complete"]}


def _severe_sources(rows: list[dict], cut: list[dict], rank) -> tuple[list[dict], int]:
    """Before the row cap is applied, every inside source that lost a severity-1 row gets its whole
    severity-1 account (from all rows, kept and cut): per rule its count and inside destinations. Without it
    a host whose one severe row lay past thousands of others would have no incident while `severe_complete`
    claimed every one was counted. Returns that list (at most SEVERE_SOURCES, the most alerts first) and how
    many cut severity-1 rows none of it holds (an outside source, a source past the list, or no ranker to tell
    inside from outside)."""
    cut_severe = [r for r in cut if r["severity"] == 1]
    if not cut_severe:
        return [], 0
    if rank is None:
        return [], len(cut_severe)
    wanted = {r["src_ip"] for r in cut_severe if r["src_ip"] and rank.inside(r["src_ip"])}
    acc: dict[str, dict[int, list]] = {}
    for r in rows:
        if r["severity"] != 1 or r["src_ip"] not in wanted:
            continue
        v = acc.setdefault(r["src_ip"], {}).setdefault(r["signature_id"], [0, set()])
        v[0] += r["count"]
        if r["dest_ip"] and r["dest_ip"] != r["src_ip"] and (rank.inside(r["dest_ip"]) or rank.protected(r["dest_ip"])):
            v[1].add(r["dest_ip"])
    order = sorted(acc.items(), key=lambda kv: (-sum(v[0] for v in kv[1].values()), kv[0]))
    listed = {a for a, _ in order[:SEVERE_SOURCES]}
    out = []
    for src, sids in order[:SEVERE_SOURCES]:
        ranked = sorted(sids.items(), key=lambda kv: (-kv[1][0], kv[0]))
        out.append({"src": src, "sids": [{"sid": sid, "count": n,
                                          "dsts": sorted(d, key=lambda a: (ipaddress.ip_address(a).version,
                                                                           ipaddress.ip_address(a)))[:SEVERE_SOURCE_DSTS]}
                                         for sid, (n, d) in ranked[:SEVERE_SOURCE_SIDS]],
                    "sids_more": max(0, len(ranked) - SEVERE_SOURCE_SIDS)})
    uncounted = sum(1 for r in cut_severe if r["src_ip"] not in listed)
    uncounted += sum(1 for a, sids in order[:SEVERE_SOURCES] if len(sids) > SEVERE_SOURCE_SIDS)
    return out, uncounted


# The severity-1 index.

def _alert_row(raw: bytes) -> tuple | None:
    """(time, key, row fields) of a severity-1 alert line, else None. Only addresses that parse are kept."""
    ev = _event(raw)
    if ev is None:
        return None
    t = _ts(ev.get("timestamp"))
    a = _alert(ev)
    sid = a.get("signature_id")
    if t is None or a.get("severity") != 1 or isinstance(sid, bool) or not isinstance(sid, int):
        return None
    src, dst = _norm(ev.get("src_ip")), _norm(ev.get("dest_ip"))
    action = a.get("action") if isinstance(a.get("action"), str) else None
    return t, (int(t // 60) * 60, sid, src, dst, action), {
        "proto": ev.get("proto") if isinstance(ev.get("proto"), str) else None,
        "signature": str(a.get("signature") or "")[:200], "category": str(a.get("category") or "")[:100],
        "ts": ev.get("timestamp")}


def _scan(path: Path, start: int, end: int | None, rows: dict, whole: bool) -> tuple[int, float | None]:
    """Read `path` forward from `start` (to `end`, or its end), folding severity-1 alerts into `rows`. Only whole lines
    count: the position after the last newline is returned (with `whole` a last line without one counts too: a
    rotated file is finished). Also returns the first line's time (where a gap ends)."""
    first_t = None
    pos = start
    with safefs.open_log(path) as f:
        f.seek(start)
        left = None if end is None else max(0, end - start)
        carry = b""
        skipped = 0                         # bytes of a line past LINE_MAX, dropped as they came
        while left is None or left > 0:
            block = f.read(CHUNK if left is None else min(CHUNK, left))
            if not block:
                break
            if left is not None:
                left -= len(block)
            data = carry + block
            lines = data.split(b"\n")
            carry = lines.pop()
            for line in lines:
                pos += skipped + len(line) + 1
                if skipped:
                    skipped = 0
                    continue
                if first_t is None:
                    m = _TS.match(line)
                    first_t = _ts(m.group(1).decode()) if m else None
                if _ALERT in line and _SEVERE.search(line):
                    _fold(rows, line)
            if len(carry) > LINE_MAX:
                skipped, carry = skipped + len(carry), b""
        if whole and (carry or skipped):
            pos += skipped + len(carry)
            if not skipped and _ALERT in carry and _SEVERE.search(carry):
                _fold(rows, carry)
    return pos, first_t


def _fold(rows: dict, line: bytes) -> None:
    got = _alert_row(line)
    if got is None:
        return
    t, key, extra = got
    k = json.dumps(key)
    r = rows.get(k)
    if r is None:
        rows[k] = {"key": list(key), "count": 1, "first": extra["ts"], "last": extra["ts"], "t_last": t,
                   "proto": extra["proto"], "signature": extra["signature"], "category": extra["category"]}
    else:
        r["count"] += 1
        if t >= r["t_last"]:
            r["last"], r["t_last"] = extra["ts"], t
        elif (_ts(r["first"]) or t) > t:
            r["first"] = extra["ts"]


def _load(index: Path) -> dict | None:
    try:
        st = json.loads(index.read_text())
    except (OSError, ValueError):
        return None
    if not isinstance(st, dict) or st.get("version") != 1 or not isinstance(st.get("rows"), dict):
        return None
    if not all(isinstance(st.get(k), int) for k in ("dev", "ino", "offset")):
        return None
    return st


def _index_update(eve: Path, index: Path, now: float) -> dict | None:
    """Bring the index up to eve.json's end and return it ({"end": the bytes of eve.json it covers, "from": the time
    from which it holds every severity-1 alert, "gaps": [[from, to], …], "rows": …}); None when it cannot be kept
    (no eve.json, the directory not writable). One caller at a time (a lock file beside it)."""
    try:
        index.parent.mkdir(parents=True, exist_ok=True)
        lock = open(index.with_name(index.name + ".lock"), "a+")
    except OSError:
        return None
    with lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX)
            st = safefs.stat_log(eve)
        except OSError:
            return None
        try:
            return _index_step(eve, index, st, now)
        except OSError:
            return None
        except (KeyError, TypeError, ValueError, IndexError):
            # an index of an unexpected shape is rebuilt (a cold start), never a failed `alerts`
            try:
                index.unlink(missing_ok=True)
                return _index_step(eve, index, st, now)
            except Exception:               # noqa: BLE001 — the read without an index
                return None


FP_BYTES = 4096                         # the bytes before the index's offset it fingerprints


def _fingerprint(path: Path, end: int) -> tuple[int, str] | None:
    """(where, sha256) of the FP_BYTES (at most) before `end` in `path`; None when they cannot be read whole."""
    start = max(0, end - FP_BYTES)
    try:
        with safefs.open_log(path) as f:
            f.seek(start)
            data = f.read(end - start)
    except OSError:
        return None
    return (start, hashlib.sha256(data).hexdigest()) if len(data) == end - start else None


def _continues(path: Path, old: dict) -> bool | None:
    """Do `path`'s bytes before the index's offset match what the index last read? None when the
    index holds no fingerprint (written by an older format)."""
    at, fp = old.get("fp_at"), old.get("fp")
    if not isinstance(at, int) or isinstance(at, bool) or not isinstance(fp, str) or not 0 <= at <= old["offset"]:
        return None
    if old["offset"] == 0:
        # The last read saw an empty eve.json, and the fingerprint of no bytes matches any file: it tells
        # nothing (it would take two rename rotations for one).
        return None
    got = _fingerprint(path, old["offset"])
    return got is not None and got == (at, fp)


def _identity(path: Path) -> list[int] | None:
    """(dev, inode, size, mtime_ns) of `path`, None when there is none."""
    try:
        st = safefs.stat_log(path)
    except OSError:
        return None
    return [st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns]


def _copied_since(rotated: Path, old: dict) -> bool:
    """After a read at offset 0 no fingerprint can tell a copytruncate (the same inode, regrown) from new
    bytes; an eve.json.1 that is not the one the last read saw beside it can: something was rotated out in between.
    False when the index holds no record of it (written by an older format) or the last read was past offset 0."""
    if old["offset"] != 0 or "rot" not in old:
        return False
    now = _identity(rotated)
    return now is not None and now != old["rot"]


def _to_next_line(f) -> int:
    """How many bytes from here to the start of the next line, or to the file's end; nothing is kept in memory."""
    n = 0
    while n < INDEX_SCAN_MAX and (block := f.read(CHUNK)):
        i = block.find(b"\n")
        if i >= 0:
            return n + i + 1
        n += len(block)
    return n


def _line_start(path: Path, pos: int) -> int:
    """`pos`, or the start of the next line when `pos` is inside one."""
    if pos <= 0:
        return 0
    with safefs.open_log(path) as f:
        f.seek(pos - 1)
        if f.read(1) == b"\n":
            return pos
        return pos + _to_next_line(f)


def _index_step(eve: Path, index: Path, st: os.stat_result, now: float) -> dict:
    old = _load(index)
    rotated = rotated_of(eve)
    rows = old["rows"] if old else {}
    gaps = [g for g in (old.get("gaps") if old else []) if isinstance(g, list) and len(g) == 2]
    segments: list[tuple[Path, int, int | None, bool]] = []
    since = old.get("from") if old else None
    gap_from = old.get("at") if old else None
    if old is None:
        # A cold start looks back at most INDEX_SCAN_MAX and is complete from the file's start only when nothing
        # is older. When that reaches eve.json's start and a rotated eve.json.1 lies beside it (a rotation by
        # rename or by copytruncate), the rest of the look back goes to the end of that file, so a severe alert
        # just before a rotation is not lost.
        start = _line_start(eve, max(0, st.st_size - INDEX_SCAN_MAX))
        since = 0.0 if start == 0 and not safefs.is_log(rotated) else None
        gap_from = None
        left = INDEX_SCAN_MAX - (st.st_size - start)
        if start == 0 and left > 0 and safefs.is_log(rotated):
            try:
                rsize = safefs.stat_log(rotated).st_size
                rstart = _line_start(rotated, max(0, rsize - left))
                segments.append((rotated, rstart, rsize, True))
                if rstart == 0 and not _older_than_rotated(eve):
                    since = 0.0                 # both files whole, nothing older beside them
            except OSError:
                pass
        segments.append((eve, start, st.st_size, False))
    elif ((old["dev"], old["ino"]) == (st.st_dev, st.st_ino) and st.st_size >= old["offset"]
          and _continues(eve, old) is not False and not _copied_since(rotated, old)):
        segments.append((eve, old["offset"], st.st_size, False))
    else:
        # rotated (a new inode), or truncated in place (copytruncate: the same inode, shorter, or grown again past
        # the old offset with other bytes before it)
        try:
            rst = safefs.stat_log(rotated)
            same = rst.st_size >= old["offset"] and (
                (rst.st_dev, rst.st_ino) == (old["dev"], old["ino"])      # renamed: the old file itself
                or _continues(rotated, old) is True)                     # a copy of it
        except OSError:
            same = False
        if same:                                # rotated once since the last call: the rest of the old file first
            segments.append((rotated, old["offset"], None, True))
        else:                                   # truncated, or rotated more than once: what was between is a gap
            gaps.append([gap_from if gap_from is not None else now, None])
        segments.append((eve, 0, st.st_size, False))
    # more new bytes than one call reads: the oldest are skipped (a gap), the newest read
    spans = [(path, b, (safefs.stat_log(path).st_size if e is None else e), whole) for path, b, e, whole in segments]
    skip = max(0, sum(e - b for _, b, e, _ in spans) - INDEX_SCAN_MAX) if old is not None else 0
    if skip:
        gaps.append([gap_from if gap_from is not None else now, None])
    end = old["offset"] if old else 0
    for path, b, e, whole in spans:
        if skip >= e - b:
            skip -= e - b
            if path == eve:                     # the next call begins at a line's start
                with safefs.open_log(path) as f:
                    f.seek(max(0, e - 1))
                    end = e if f.read(1) == b"\n" else max(b, e - len(_last_partial(path, e)))
            continue
        if skip:
            with safefs.open_log(path) as f:
                f.seek(b + skip)
                b += skip + _to_next_line(f)
            skip = 0
        pos, first_t = _scan(path, b, e, rows, whole)
        if gaps and gaps[-1][1] is None:
            gaps[-1][1] = first_t if first_t is not None else now
        if since is None and first_t is not None:
            since = first_t
        if path == eve:
            end = pos
    if gaps and gaps[-1][1] is None:
        gaps[-1][1] = now
    # prune: the longest window, then the row cap (the oldest minutes go; the index is incomplete before them)
    keep_from = now - INDEX_KEEP_S
    rows = {k: r for k, r in rows.items() if r.get("t_last", 0) >= keep_from}
    dropped_to = old.get("dropped_to") if old else None
    if len(rows) > INDEX_ROWS:
        # Rows dated after now (a clock that was ahead wrote them, or this one was set back) go first: they are the
        # last of any use, and the index is not incomplete for a minute that never was.
        order = sorted(rows, key=lambda k: (rows[k]["t_last"] <= now + SLACK_S, rows[k]["t_last"]))
        cut = order[:len(rows) - INDEX_ROWS]
        past = [rows[k]["key"][0] + 60.0 for k in cut if rows[k]["t_last"] <= now + SLACK_S]
        dropped_to = max([dropped_to or 0.0] + past) if past or dropped_to is not None else None
        for k in cut:
            del rows[k]
    gaps = [g for g in gaps if g[1] is None or g[1] >= keep_from][-20:]
    state = {"version": 1, "dev": st.st_dev, "ino": st.st_ino, "offset": end, "from": since, "gaps": gaps,
             "dropped_to": dropped_to, "at": now, "rows": rows}
    fp = _fingerprint(eve, end)                 # so a copytruncate is told from new bytes
    if fp is not None:
        state["fp_at"], state["fp"] = fp
    state["rot"] = _identity(rotated)           # so a copy made after an empty read is seen
    tmp = index.with_name(index.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(state, f, separators=(",", ":"))
    os.replace(tmp, index)
    return {**state, "end": end}


def _last_partial(path: Path, end: int) -> bytes:
    """The bytes after the last newline before `end` (a line still being written)."""
    with safefs.open_log(path) as f:
        f.seek(max(0, end - CHUNK))
        block = f.read(min(end, CHUNK))
    i = block.rfind(b"\n")
    return block[i + 1:] if i >= 0 else block


def _index_covers(idx: dict, since: float) -> bool:
    """Does the index hold every severity-1 alert from `since` on?"""
    start = idx.get("from")
    if start is None or start > since:
        return False
    if idx.get("dropped_to") is not None and idx["dropped_to"] > since:
        return False
    return not any((g[1] is None or g[1] >= since) for g in idx.get("gaps") or [])


def _merge_index(rows: dict, idx: dict, since: float, want: str | None, until: float = float("inf")) -> None:
    """The index's severity-1 rows of the window into the read's rows (same key; the larger count: the index holds at
    least what the read saw of the same bytes). A row dated after `until` is no alert of these minutes: it was written
    by a clock that was ahead, or this one was set back."""
    merged: dict[tuple, dict] = {}
    for r in idx["rows"].values():
        minute, sid, src, dst, action = r["key"]
        if r["t_last"] < since or r["t_last"] > until or (want is not None and want not in (src, dst)):
            continue
        key = (sid, src, dst, 1, action)
        m = merged.get(key)
        if m is None:
            merged[key] = m = {"timestamp": r["last"], "first": r["first"], "count": 0, "src_ip": src, "dest_ip": dst,
                               "proto": r["proto"], "signature_id": sid, "severity": 1, "signature": r["signature"],
                               "category": r["category"], "action": action, "_t": r["t_last"], "_f": _ts(r["first"])}
        m["count"] += r["count"]
        if r["t_last"] > m["_t"]:
            m["timestamp"], m["_t"] = r["last"], r["t_last"]
        f = _ts(r["first"])
        if f is not None and (m["_f"] is None or f < m["_f"]):
            m["first"], m["_f"] = r["first"], f
    for key, m in merged.items():
        m.pop("_t")
        m.pop("_f")
        have = rows.get(key)
        if have is None or have["count"] < m["count"]:
            rows[key] = m


def window_args(args: list[str]) -> tuple[int, str | None] | None:
    """`suricata-window MINUTES HOST` for swirlgate-priv (HOST `any` for every host): None when not acceptable."""
    if len(args) != 2 or not args[0].isdigit() or not 1 <= int(args[0]) <= 1440:
        return None
    if args[1] == "any":
        return int(args[0]), None
    host = _norm(args[1])
    return (int(args[0]), host) if host is not None else None
