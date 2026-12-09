"""The Status page's Suricata, Zeek and CrowdSec cards.

The Status page reloads every 10 s and its reads must be cheap, while Suricata's and Zeek's logs grow
all day (eve.json, conn.log). So a minute timer (swirlgate-addon-summary.timer, root) reads only what
was appended since its last run (a cursor per file: inode and offset) and writes a few counters to
SUMMARY, world-readable like state.json; the page reads that file and nothing else.

What it keeps, and nothing more (no addresses: the card is a glance, the add-on's own page has the
detail):
  suricata  alerts in the last 24 h by severity (hourly buckets) and by rule (sid, name, category,
            count: the Suricata page's table, where a noisy rule is turned off), the time of the
            newest one, the capture's drop share between the last two stats records, rules loaded
  zeek      connections in the last hour (per-minute buckets), local devices seen in 24 h, the
            size of its log directory, its processes running
  scans     not in the summary: per local originating address, over the last 10 minutes, what it
            did to other local hosts (distinct responders and ports, connections, failed ones), in
            SCANS, root:swirlgate 0640: inside addresses are household data. See `scans()`
  crowdsec  (only while [crowdsec] is in the running config and cscli is installed) the engine
            and the bouncer running, how many addresses are banned (from the community and its
            lists, by the Console, by this box), alerts in 24 h and the top scenario, how many lists.
            Only the cheap local cscli calls (crowdsec_status.PARTS): never `capi status`, `console
            status` or `decisions list -a`, which ask CrowdSec's servers or send megabytes."""
from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import time
import tomllib
from datetime import datetime
from pathlib import Path

from swirlgate import fsio
from swirlgate.addons import crowdsec_status as cs

SUMMARY = Path("/var/lib/swirlgate/addon-summary.json")
CURSOR = Path("/var/lib/swirlgate/addon-summary-cursor.json")     # root-only: inode, offset, buckets
SCANS = Path("/var/lib/swirlgate/zeek-scans.json")     # root:swirlgate 0640, read by `swirlgate-priv zeek-scans`
SCANS_GROUP = "swirlgate"
EVE =Path("/var/log/suricata/eve.json")
ZEEK_LOGS = Path("/opt/zeek/logs")
RUNNING_CONFIG = Path("/etc/swirlgate/swirlgate.toml")
CSCLI_PATH = Path("/usr/bin/cscli")      # the crowdsec package's CLI: there = the add-on is installed
BOUNCER_ARGV = ["systemctl", "is-active", "crowdsec-firewall-bouncer.service"]
# The card's 24 h alert count: plain `cscli alerts list` stops at cscli's default limit of 50, so a box
# under real attack would read "50". Only the summary asks this way; PARTS (the CrowdSec page) is
# unchanged. The created_at filter below stays as a second guard.
ALERTS_24H_ARGV = [cs.CSCLI, "alerts", "list", "--since", "24h", "--limit", "0", "-o", "json"]
BOUNCER_FRESH = 300         # the bouncer pulls every few seconds: none for 5 minutes = it is not enforcing
CSCLI_TIMEOUT = 30           # per call, as for crowdsec-status: a dying Local API must not hold the timer
MAX_READ = 64 << 20          # per file per run: a backlog is caught up over a few minutes, not at once
DAY = 86400

# The inside scan. An infected device mapping the house matches no Suricata rule written for
# outside -> inside, while Zeek's conn.log shows it plainly. Per local origin, per minute of the
# connection's start, only connections to a local responder count: browsing the internet never does. A
# connection failed when its state is one of FAILED_STATES and the responder sent no bytes (an RSTO that
# carried data was a conversation). The caps bound the cursor file a full-port scan would otherwise fill:
# past them the distinct counts are lower bounds and the origin says `capped`.
SCAN_WINDOW = 600            # seconds: the sliding window, in whole minutes of conn.log's `ts`
SCAN_FILE_ORIGINS = 50       # origins written to SCANS, the busiest first
SCAN_TRACKED = 256           # origins kept in the cursor (the busiest)
SCAN_RESPONDERS = 1024       # distinct responders per origin per minute
SCAN_PAIRS = 2048            # distinct (responder, port) pairs per origin per minute
SCAN_TOP = 10                # top_responders per origin
# Every responder of an origin is listed for the protected match: as many as the window can hold
# (SCAN_RESPONDERS per minute over its minutes), so one origin's list is never cut by address (a cut at
# 1024 would push a protected host out behind 1100 lower addresses). The whole file lists at most
# SCAN_LIST_TOTAL responders, the busiest origins first (an origin past it says `responder_list_cut`):
# with IPv6 addresses (up to 42 bytes each in the file) that is at most about 2.8 MB of responders,
# 1 MB with IPv4 (50 origins of 11,264 each would be 9 MB with IPv4 and 24 MB with IPv6).
SCAN_LIST = SCAN_RESPONDERS * (SCAN_WINDOW // 60 + 1)
SCAN_LIST_TOTAL = 65536
FAILED_STATES = frozenset({"S0", "REJ", "RSTO", "RSTOS0", "SH", "OTH"})
# Which inside hosts an origin reached in the last hour ({responder: minute}, under the origin's key
# SEEN beside its minutes), so a minute's "first reached" counts a host the origin had not reached for an
# hour, not merely one its 10-minute window does not hold (otherwise every minute that became the oldest
# of the window would count all its hosts again, and ordinary traffic to five hosts a minute would
# "reach" ten in twelve minutes). At most REACH_KEEP per origin, the most recent kept.
SEEN = "seen"
REACH_MINUTES = 60
REACH_KEEP = 1024
# The memory stays for its hour also while the origin is quiet (otherwise a device quiet for 10 minutes
# would forget its usual hosts, and its next connections to them would count as "first reached" and
# re-arm a release). At most REACH_ORIGINS quiet origins keep it (the most recently active); one past
# that keeps only LOST, the minute it was forgotten (at most LOST_KEEP of those), and for the hour after
# it nothing it reaches counts as first reached: a forgotten memory is unknown, not empty, so ordinary
# traffic never looks like a sweep (an unanswered scan still counts by its unanswered connections).
LOST = "lost"
REACH_ORIGINS = 512
LOST_KEEP = 4096
# A device the firewall knows (a DHCP lease or a `[[host]]` reservation of its address) is never pushed
# out by quiet origins it does not know, and an unknown origin that reached one host only (a spoofed
# source's one packet) keeps no memory at all; every memory lost is written to the journal (stderr) with
# its origin. Worst case of the memory in the root-only cursor: 512 origins x 1,024 hosts, about 20 MB;
# a home network holds a few KB.


def read_appended(path: Path, cur: dict) -> tuple[list[bytes], dict]:
    """The complete lines appended to `path` since `cur` ({"ino", "off"}). A new inode or a shorter
    file (rotated, truncated) starts from the top. A last line without its newline waits for the next
    run."""
    try:
        st = path.stat()
    except OSError:
        return [], {}
    off = cur.get("off", 0) if cur.get("ino") == st.st_ino and st.st_size >= cur.get("off", 0) else 0
    with path.open("rb") as f:
        f.seek(off)
        data = f.read(MAX_READ)
    end = data.rfind(b"\n") + 1
    return data[:end].splitlines(), {"ino": st.st_ino, "off": off + end}


def _ts(value) -> float | None:
    """eve's "YYYY-MM-DDTHH:MM:SS.ffffff+0300" or Zeek's epoch float."""
    if isinstance(value, (int, float)):
        return float(value)
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%f%z").timestamp()
    except (TypeError, ValueError):
        return None


def _running(comm: str, root: Path) -> int:
    n = 0
    for d in (root / "proc").glob("[0-9]*"):
        try:
            if (d / "comm").read_text().strip() == comm:
                n += 1
        except OSError:
            pass
    return n


def suricata(state: dict, now: float, eve: Path = EVE, root: Path = Path("/")) -> dict:
    lines, state["cur"] = read_appended(eve, state.get("cur", {}))
    hours = {int(k): v for k, v in state.get("hours", {}).items()}
    rules = state.get("rules", {})
    for raw in lines:
        if b'"alert"' not in raw and b'"stats"' not in raw:
            continue
        try:
            ev = json.loads(raw)
        except ValueError:
            continue
        kind = ev.get("event_type")
        if kind == "alert":
            t = _ts(ev.get("timestamp")) or now
            al = ev.get("alert") or {}
            sev = min(max(int(al.get("severity") or 3), 1), 3)
            hours.setdefault(int(t // 3600), [0, 0, 0])[sev - 1] += 1
            state["last_alert"] = max(state.get("last_alert") or 0, t)
            if al.get("signature_id") is not None:
                r = rules.setdefault(str(al["signature_id"]), {"hours": {}})
                r.update(sig=str(al.get("signature") or "")[:200], cat=str(al.get("category") or "")[:100],
                         sev=sev, last=max(r.get("last") or 0, t))
                h = str(int(t // 3600))
                r["hours"][h] = r["hours"].get(h, 0) + 1
        elif kind == "stats":
            s = ev.get("stats") or {}
            cap = s.get("capture") or {}
            engines = (s.get("detect") or {}).get("engines") or [{}]
            state["prev_stats"], state["stats"] = state.get("stats"), {
                "packets": cap.get("kernel_packets"), "drops": cap.get("kernel_drops"),
                "rules": engines[0].get("rules_loaded")}
    hours = {h: v for h, v in hours.items() if h * 3600 > now - DAY}
    state["hours"] = hours
    for sid in list(rules):
        rules[sid]["hours"] = {h: n for h, n in rules[sid]["hours"].items() if int(h) * 3600 > now - DAY}
        if not rules[sid]["hours"]:
            del rules[sid]
    state["rules"] = rules
    by_rule = sorted(({"sid": int(sid), "signature": r["sig"], "category": r["cat"], "severity": r["sev"],
                       "count": sum(r["hours"].values()), "last": r.get("last")} for sid, r in rules.items()),
                     key=lambda x: (-x["count"], x["sid"]))[:500]
    sev = [sum(v[i] for v in hours.values()) for i in range(3)]
    drop = None
    a, b = state.get("prev_stats") or {}, state.get("stats") or {}
    if None not in (a.get("packets"), b.get("packets"), a.get("drops"), b.get("drops")):
        seen = b["packets"] - a["packets"]
        if seen > 0:
            drop = round(100.0 * max(b["drops"] - a["drops"], 0) / seen, 2)
    return {"running": _running("Suricata-Main", root) > 0, "alerts_24h": sum(sev),
            "high": sev[0], "medium": sev[1], "low": sev[2], "last_alert": state.get("last_alert"),
            "drop_pct": drop, "rules": b.get("rules"), "by_rule": by_rule}


def zeek(state: dict, now: float, logs: Path = ZEEK_LOGS, root: Path = Path("/")) -> dict:
    own = box_addresses(root)            # the box itself is never a scanning origin (its DHCP offers, ...)
    served = box_service_ports(root)     # what it serves, from the running configuration
    bcast = broadcast_addresses(root)    # no scan evidence
    current = logs / "current"
    # Devices: the local addresses seen in the last 24 h, each with when it was last seen. Zeek's
    # known_hosts.log alone undercounts: it logs a host once per day of its own store, so a device
    # seen at 23:00 is not logged again after midnight. So every connection a local host starts
    # (conn.log's local_orig, from networks.cfg) counts too.
    seen = {h: float(t) for h, t in state.get("seen", {}).items()}

    def saw(host, t) -> None:
        if host:
            seen[host] = max(seen.get(host, 0.0), t or now)

    lines, state["conn"] = read_appended(current / "conn.log", state.get("conn", {}))
    minutes = {int(k): v for k, v in state.get("minutes", {}).items()}
    if lines:
        minutes[int(now // 60)] = minutes.get(int(now // 60), 0) + len(lines)
    scan = state.get("scan") if isinstance(state.get("scan"), dict) else {}
    for raw in lines:
        if b'"local_orig":true' not in raw and b'"local_orig": true' not in raw:
            continue
        try:
            ev = json.loads(raw)
        except ValueError:
            continue
        saw(ev.get("id.orig_h"), _ts(ev.get("ts")))
        _scan_add(scan, ev, now, own, served, bcast)
    state["scan"] = _scan_trim(scan, now, known_addresses(root))
    minutes = {m: v for m, v in minutes.items() if m * 60 > now - 3600}
    state["minutes"] = minutes
    known, state["known"] = read_appended(current / "known_hosts.log", state.get("known", {}))
    for raw in known:
        try:
            ev = json.loads(raw)
        except ValueError:
            continue
        saw(ev.get("host"), _ts(ev.get("ts")))
    seen = {h: t for h, t in seen.items() if t > now - DAY}
    state["seen"] = seen                 # root-only cursor file; the summary carries the count only
    state.pop("hosts", None), state.pop("day", None)      # an older per-day form
    size = 0
    for dirpath, _, files in os.walk(logs):
        for name in files:
            try:
                size += os.lstat(os.path.join(dirpath, name)).st_size
            except OSError:
                pass
    return {"processes": _running("zeek", root), "connections_1h": sum(minutes.values()),
            "hosts_24h": len(seen), "log_bytes": size}


def _addr(value) -> str | None:
    try:
        return str(ipaddress.ip_address(value)) if isinstance(value, str) else None
    except ValueError:
        return None


# The box's own services: an unanswered connection to one of them is ordinary traffic (a DHCP release,
# a lookup the resolver dropped), not scan evidence. Any other port of the box is. These are the ones
# every device uses towards its gateway whatever the configuration (DNS, DNS over TLS that a phone tries
# at its resolver, DHCP, NTP, mDNS, SSH and the console); the rest come from the running configuration
# (`box_service_ports`): a VPN's or the brain proxy's port only when the box serves it, so a probe of an
# unserved port is scan evidence with its time.
BOX_SERVICE_PORTS = frozenset({53, 853, 67, 68, 546, 547, 123, 5353, 22, 8443})
BRAIN_PROXY_PORT = 3128          # swirlgate.config.BRAIN_PROXY_PORT (this module reads the TOML, not Config)
IPSEC_PORTS = (500, 4500)
OPENVPN_PORT = 1194              # swirlgate/modules/openvpn.py's default


def box_service_ports(root: Path = Path("/")) -> frozenset:
    """The ports the box serves to its networks, from the running configuration: the fixed ones above,
    every WireGuard `listen_port`, IKE/NAT-T with an `[[ipsec]]`, OpenVPN's port with `[openvpn]`, the brain
    proxy's with `[brain]`. A configuration that cannot be read: the fixed ones."""
    out = set(BOX_SERVICE_PORTS)
    try:
        data = tomllib.loads((root / RUNNING_CONFIG.relative_to("/")).read_text())
    except (OSError, ValueError):
        return frozenset(out)
    for w in data.get("wireguard") or []:
        port = w.get("listen_port") if isinstance(w, dict) else None
        if isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= 65535:
            out.add(port)
    if data.get("ipsec"):
        out.update(IPSEC_PORTS)
    ovpn = data.get("openvpn")
    if isinstance(ovpn, dict):
        port = ovpn.get("port", OPENVPN_PORT)
        out.add(port if isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= 65535 else OPENVPN_PORT)
    if isinstance(data.get("brain"), dict):
        out.add(BRAIN_PROXY_PORT)
    return frozenset(out)


def _scan_add(scan: dict, ev: dict, now: float, own: frozenset = frozenset(),
              ports: frozenset = BOX_SERVICE_PORTS, bcast: frozenset = frozenset()) -> None:
    """One conn.log record of a local origin into its minute's bucket: {"c": connections, "f": failed, "sf": the
    failed ones that are scan evidence, "r": {responder: [connections, [ports]]}, "x": a cap was hit}. Not a local
    responder, not an address, the origin itself, one of the box's own addresses (`own`), or older than the window:
    nothing. `ports`: the ports the box serves (`box_service_ports`)."""
    if ev.get("local_orig") is not True or ev.get("local_resp") is not True:
        return
    orig, resp = _addr(ev.get("id.orig_h")), _addr(ev.get("id.resp_h"))
    if orig is None or resp is None or orig == resp or orig in own:
        return
    # A multicast or broadcast destination (mDNS, SSDP, a DHCP broadcast, a network's broadcast
    # address: `bcast`) is no host reached and no unanswered connection to one: never scan evidence.
    if ipaddress.ip_address(resp).is_multicast or resp == "255.255.255.255" or resp in bcast:
        return
    t = min(_ts(ev.get("ts")) or now, now)
    if t <= now - SCAN_WINDOW:
        return
    port = ev.get("id.resp_p")
    port = port if isinstance(port, int) and not isinstance(port, bool) and 0 <= port <= 65535 else None
    minute = int(t // 60)
    buckets = scan.setdefault(orig, {})
    b = buckets.setdefault(str(minute), {"c": 0, "f": 0, "sf": 0, "n": 0, "r": {}, "x": False, "v": 3})
    b["c"] += 1
    mem = buckets.setdefault(SEEN, {})
    last = mem.get(resp)
    lost = buckets.get(LOST)
    forgot = isinstance(lost, int) and 0 <= minute - lost <= REACH_MINUTES
    if resp not in own and resp not in b["r"] and not forgot and (last is None or minute - last > REACH_MINUTES):
        b["n"] = b.get("n", 0) + 1          # first reached in an hour
    if last is None or minute > last:
        mem.pop(resp, None)                 # the most recent last, the oldest first: O(1) each
        mem[resp] = minute
        if len(mem) > REACH_KEEP:
            del mem[next(iter(mem))]
    rb = ev.get("resp_bytes")
    if ev.get("conn_state") in FAILED_STATES and not (isinstance(rb, int) and rb > 0):
        b["f"] += 1
        # The newest second of what makes a scan: an unanswered or refused connection to another inside
        # host (never the box's own addresses: a DHCP release or a lookup at the box is not scanning).
        # "Newest connection of any kind" would let a released device's ordinary traffic count as new
        # evidence. The box's own addresses count too, but not on the ports it serves to its networks
        # (DNS, DHCP, NTP, the console, SSH, VPNs, the brain's proxy): a scan of the box is a scan, a
        # lookup is not.
        if resp not in own or port not in ports:
            b["s"] = max(b.get("s", 0), int(t))
            b["fs"] = min(b.get("fs", int(t)), int(t))   # and the first such second of the minute
            # The count per minute the agent sums after a decision is of these only (ten lookups the
            # resolver dropped would re-arm a release); "f" keeps every failed one for the signal's share.
            b["sf"] = b.get("sf", 0) + 1
    r = b["r"].get(resp)
    if r is None:
        if len(b["r"]) >= SCAN_RESPONDERS:
            b["x"] = True
            return
        r = b["r"][resp] = [0, []]
    r[0] += 1
    if port is not None and port not in r[1]:
        if sum(len(v[1]) for v in b["r"].values()) >= SCAN_PAIRS:
            b["x"] = True
        else:
            r[1].append(port)


def box_addresses(root: Path = Path("/")) -> frozenset:
    """The box's own addresses on its networks (`[[network]] address`, as in the running config)."""
    try:
        data = tomllib.loads((root / RUNNING_CONFIG.relative_to("/")).read_text())
    except (OSError, ValueError):
        return frozenset()
    out = set()
    for n in data.get("network") or []:
        a = n.get("address") if isinstance(n, dict) else None
        try:
            out.add(str(ipaddress.ip_interface(a).ip))
        except (TypeError, ValueError):
            pass
    return frozenset(out)


def broadcast_addresses(root: Path = Path("/")) -> frozenset:
    """The broadcast address of each IPv4 `[[network]]` (its `address` with its prefix)."""
    try:
        data = tomllib.loads((root / RUNNING_CONFIG.relative_to("/")).read_text())
    except (OSError, ValueError):
        return frozenset()
    out = set()
    for n in data.get("network") or []:
        try:
            net = ipaddress.ip_interface(n.get("address") if isinstance(n, dict) else None).network
        except (TypeError, ValueError):
            continue
        if net.version == 4 and net.prefixlen < 31:
            out.add(str(net.broadcast_address))
    return frozenset(out)


def known_addresses(root: Path = Path("/")) -> frozenset:
    """The inside addresses of devices the firewall knows: its DHCP leases and `[[host]]` reservations."""
    out = set()
    try:
        data = tomllib.loads((root / RUNNING_CONFIG.relative_to("/")).read_text())
        out |= {_addr(h.get("ip")) for h in data.get("host") or [] if isinstance(h, dict)}
    except (OSError, ValueError):
        pass
    try:
        out |= {_addr(f[2]) for f in (line.split() for line in
                                      (root / "var/lib/swirlgate/dnsmasq.leases").read_text().splitlines()) if len(f) >= 3}
    except OSError:
        pass
    return frozenset(a for a in out if a)


def _scan_trim(scan: dict, now: float, known: frozenset = frozenset()) -> dict:
    """Minutes that ended before the window drop, then origins with nothing left, then all but the
    SCAN_TRACKED busiest."""
    out: dict = {}
    quiet: dict = {}
    hour = now - REACH_MINUTES * 60
    for orig, buckets in scan.items():
        if not isinstance(buckets, dict):
            continue
        keep = {m: b for m, b in buckets.items() if str(m).lstrip("-").isdigit() and isinstance(b, dict)
                and (int(m) + 1) * 60 > now - SCAN_WINDOW}
        mem = buckets.get(SEEN)
        mem = {r: m for r, m in mem.items() if isinstance(m, int) and m * 60 > hour} if isinstance(mem, dict) else {}
        lost = buckets.get(LOST)
        if isinstance(lost, int) and lost * 60 > hour:
            keep[LOST] = lost
        if mem:
            keep[SEEN] = mem                    # kept for its hour, minutes in the window or not
        if any(str(m).lstrip("-").isdigit() for m in keep):
            out[orig] = keep
        elif keep:
            quiet[orig] = keep
    if len(out) > SCAN_TRACKED:
        busy = sorted(out, key=lambda o: -sum(b["c"] for m, b in out[o].items() if str(m).lstrip("-").isdigit()))
        for o in busy[SCAN_TRACKED:]:
            quiet[o] = {k: v for k, v in out.pop(o).items() if k in (SEEN, LOST)}
    # Quiet origins: a known device first, then the most recently active; REACH_ORIGINS keep their
    # memory, the next LOST_KEEP only when it was lost; an unknown origin that reached one host keeps nothing.
    for o in [o for o, b in quiet.items() if o not in known and LOST not in b and len(b.get(SEEN, {})) <= 1]:
        del quiet[o]
    recent = sorted(quiet, key=lambda o: (o not in known,
                                          -max([*quiet[o].get(SEEN, {}).values(), quiet[o].get(LOST, 0)])))
    for i, o in enumerate(recent):
        if i < REACH_ORIGINS:
            out[o] = quiet[o]
        elif i < REACH_ORIGINS + LOST_KEEP:
            if SEEN in quiet[o]:
                print(f"zeek scans: the memory of hosts reached by {o} is lost (more than {REACH_ORIGINS} quiet "
                      "origins this hour): for an hour, nothing it reaches counts as first reached", file=sys.stderr)
            out[o] = {LOST: max([*quiet[o].get(SEEN, {}).values(), quiet[o].get(LOST, 0)])}
    return out


def _addr_key(a: str):
    try:
        ip = ipaddress.ip_address(a)
        return (ip.version, int(ip))
    except ValueError:
        return (9, 0)


def protected_networks(root: Path = Path("/")) -> list:
    """What `[actions] protected` names, as the minute timer can tell it: its addresses and prefixes,
    and the addresses a protected MAC holds by a `[[host]]` reservation or a DHCP lease. Those come first in an origin's
    `responder_list`, before any cut (mcp.py matches the full protected list, the neighbour table's static hosts too)."""
    try:
        data = tomllib.loads((root / RUNNING_CONFIG.relative_to("/")).read_text())
    except (OSError, ValueError):
        return []
    actions = data.get("actions") if isinstance(data.get("actions"), dict) else {}
    nets, macs = [], set()
    for item in actions.get("protected") or []:
        text = str(item).strip().lower()
        if re.fullmatch(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}", text):
            macs.add(text)
            continue
        try:
            nets.append(ipaddress.ip_network(text, strict=False))
        except ValueError:
            pass
    addrs = [h.get("ip") for h in data.get("host") or [] if isinstance(h, dict) and str(h.get("mac", "")).lower() in macs]
    if macs:
        try:
            for line in (root / "var/lib/swirlgate/dnsmasq.leases").read_text().splitlines():
                f = line.split()
                if len(f) >= 3 and f[1].lower() in macs:
                    addrs.append(f[2])
        except OSError:
            pass
    for a in addrs:
        if _addr(a):
            nets.append(ipaddress.ip_network(_addr(a)))
    return nets


def scans(state: dict, now: float, own: frozenset = frozenset(), protected: list | None = None) -> dict:
    """SCANS's content from the zeek state's window. Per local origin: its distinct local `responders`,
    distinct responder `ports` (over all of them) and `max_responder_ports` (the most on any one responder),
    its `conns` and the `failed` ones, `top_responders` (at most SCAN_TOP, most connections first) and
    `capped`, and `last_at` (the second of its newest unanswered connection to another inside host, the
    scan's own evidence; None when it has none). At most SCAN_FILE_ORIGINS origins, the busiest first: the
    most distinct responder/port pairs, then the most connections. Addresses and counts only: no names, no
    payload, no URIs."""
    rows = []
    for orig, buckets in (state.get("scan") or {}).items():
        conns = failed = 0
        capped = False
        per: dict[str, list] = {}
        for m, b in buckets.items():
            if not str(m).lstrip("-").isdigit():
                continue
            conns, failed, capped = conns + b["c"], failed + b["f"], capped or bool(b.get("x"))
            for resp, (n, ports) in b["r"].items():
                e = per.setdefault(resp, [0, set()])
                e[0] += n
                e[1].update(ports)
        if not conns:
            continue
        top = sorted(per, key=lambda r: (-per[r][0], r))[:SCAN_TOP]
        # When the origin's newest connection was, so a reader can tell a scan that goes on from one
        # that only stays in the window. It is that connection's own second (a person's change a few
        # seconds after the scan stopped is after it); the end of its minute only for a minute written
        # by an older version (no "t"), which is the later of the two and so never makes new evidence
        # look old. Of the scan itself: its newest unanswered connection to an inside host, the box's
        # own addresses on ports it does not serve included (bucket key "s", "v": 2); none: no time.
        # A minute written by an older version (no "v") gives no time either: it may hold ordinary
        # traffic, and a time it does not have must not make old evidence look newer than a person's
        # decision (the agent then cannot tell, and the decision stands).
        times = [b["s"] for m, b in buckets.items() if str(m).lstrip("-").isdigit() and b.get("v") in (2, 3)
                 and isinstance(b.get("s"), int) and not isinstance(b.get("s"), bool)]
        last = int(min(max(times), now)) if times else None
        rows.append((sum(len(e[1]) for e in per.values()), {
            "origin": orig, "responders": len(per), "ports": len(set().union(*(e[1] for e in per.values()))),
            "max_responder_ports": max((len(e[1]) for e in per.values()), default=0),
            "conns": conns, "failed": failed, "top_responders": top, "capped": capped,
            "last_at": last,
            # Every responder (the protected match must not depend on the top ten: a host probed once
            # among forty probed twice would be missed), never cut (SCAN_LIST is what the window can
            # hold), so no number of lower addresses pushes a protected host out. And the unanswered
            # connections per minute (start of the minute, count), so a reader can count what a scan
            # did after a given time.
            "responder_list": sorted(per, key=_addr_key)[:SCAN_LIST],
            # [minute start, unanswered connections that are scan evidence (not a lookup or a DHCP
            # message at the box's served ports), the first such second or None, the inside hosts first
            # reached in that minute (a sweep of hosts that answer grows too; the box's own addresses
            # not counted)]. Minutes an older version wrote (no "sf") are left out: their count may hold
            # lookups at the box.
            "failed_minutes": _scan_minutes(buckets, own)}))
    rows.sort(key=lambda r: (-r[0], -r[1]["conns"], r[1]["origin"]))
    origins, budget = [r for _, r in rows[:SCAN_FILE_ORIGINS]], SCAN_LIST_TOTAL
    nets = protected or []
    for o in origins:                           # the file's bound
        if len(o["responder_list"]) > budget:
            # The protected hosts the timer knows are kept whatever the cut; the cut says so (mcp: the
            # brain is told its protected match is incomplete, not that there is none).
            mine = [a for a in o["responder_list"] if any(ipaddress.ip_address(a) in n for n in nets
                                                           if n.version == ipaddress.ip_address(a).version)]
            rest = [a for a in o["responder_list"] if a not in set(mine)]
            o["responder_list"], o["responder_list_cut"] = mine + rest[:max(budget - len(mine), 0)], True
        budget -= len(o["responder_list"])
    return {"updated": int(now), "window_s": SCAN_WINDOW, "origins": origins, "truncated": len(rows) > SCAN_FILE_ORIGINS}


def _scan_minutes(buckets: dict, own: frozenset) -> list:
    """`failed_minutes` rows, oldest first: [start, scan-evidence failed, first second, inside hosts
    first reached in that minute (not reached by the origin in the hour before)]."""
    out = []
    for m in sorted((m for m in buckets if str(m).lstrip("-").isdigit()), key=int):
        b = buckets[m]
        if b.get("v") == 3:
            # Hosts first reached in an hour (`n`, counted when the connection came); a minute an older
            # timer wrote has none (0: never more than the window could prove).
            out.append([int(m) * 60, int(b.get("sf", 0)), b.get("fs"), int(b.get("n", 0))])
    return out


def read_scans(path: Path = SCANS) -> dict:
    """`swirlgate-priv zeek-scans`: SCANS as the timer wrote it, with `available`; no file (no Zeek, or the
    timer has not run yet) or not ours is {"available": False}."""
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError):
        return {"available": False}
    if not isinstance(data, dict) or not isinstance(data.get("origins"), list):
        return {"available": False}
    return {"available": True, **data}


def _chown_group(p: Path) -> None:
    """root:swirlgate when root writes it (the timer); a test, or a box without that group, keeps the owner."""
    if os.geteuid() == 0:
        try:
            shutil.chown(p, user="root", group=SCANS_GROUP)
        except LookupError:
            pass


def _cscli_run(argv: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(argv, capture_output=True, text=True, timeout=CSCLI_TIMEOUT)


def _iso(value) -> float | None:
    """cscli's "YYYY-MM-DDTHH:MM:SSZ" (fractions up to nanoseconds) as an epoch, None when it is not
    one. fromisoformat takes at most six fractional digits, so the rest is cut first."""
    if not isinstance(value, str) or not value.strip():
        return None
    text = re.sub(r"(\.\d{6})\d+", r"\1", value.strip())
    try:
        t = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return t.timestamp() if t.tzinfo else None


def crowdsec_on(root: Path = Path("/")) -> bool:
    """[crowdsec] in the running config and the add-on installed: the only time the timer asks cscli."""
    if not (root / CSCLI_PATH.relative_to("/")).exists():
        return False
    try:
        data = tomllib.loads((root / RUNNING_CONFIG.relative_to("/")).read_text())
    except (OSError, ValueError):
        return False
    return "crowdsec" in data


def crowdsec(run: cs.Run, now: float) -> dict:
    """CrowdSec's figures for the card, counts only (no addresses). The unit first, as in
    crowdsec_status.status(): with crowdsec.service down every cscli call retries the Local API for
    minutes, so a stopped engine answers at once without a cscli call. Then PARTS — the local calls
    only — each parsed by crowdsec_status's own parsers. A failing call costs its own figures and
    leaves one `error` line; the rest still comes back."""
    out: dict = {"running": False, "bouncer": False, "banned": None, "community": None, "console": None,
                 "local": None, "alerts_24h": None, "top_scenario": None, "lists": None, "error": None}
    try:
        bouncer_unit = (run(BOUNCER_ARGV).stdout or "").strip() == "active"
    except (OSError, subprocess.TimeoutExpired):
        bouncer_unit = False
    state = cs.service_state(run)
    if state != "active":
        out["error"] = f"CrowdSec is not running (crowdsec.service is {state})"
        return out
    out["running"] = True
    errors: list[str] = []
    pulled = False
    for name, argv in cs.PARTS:
        kind, value = cs._attempt(run, ALERTS_24H_ARGV if name == "alerts" else argv)
        if kind == "missing":
            errors.append("cscli is not here: CrowdSec is not installed, or its CLI is not on PATH")
            break
        if kind == "error":
            errors.append(f"{name}: {value}")
            continue
        if value.returncode:
            errors.append(f"{name}: {cs._first_line(value.stderr) or f'cscli exited {value.returncode}'}")
            continue
        data = cs._json(value.stdout)
        if data is None:
            if value.stdout.strip():
                errors.append(f"{name}: cscli's answer is not JSON")
            data = []
        if name == "decisions":
            # without -a: this box's own decisions, a Console one among them, counted apart
            rows = [r for r in cs.decisions(data) if not cs.is_community(r)]
            out["console"] = sum(1 for r in rows if cs.is_console(r))
            out["local"] = len(rows) - out["console"]
        elif name == "alerts":
            # one alert counts one (not its events): those created in the last 24 h, and those cscli
            # gave no time for
            recent = [r for r in cs._rows(data) if (_iso(r.get("created_at")) or now) > now - DAY]
            counts = cs.alert_counts([{"scenario": cs._text(r, "scenario", "scenario_hash")} for r in recent])
            out["alerts_24h"] = sum(c["count"] for c in counts)
            out["top_scenario"] = {"name": counts[0]["scenario"], "count": counts[0]["count"]} if counts else None
        elif name == "metrics":
            lists = cs.metric_lists(data)
            out["community"] = sum(entry["count"] or 0 for entry in lists)
            out["lists"] = sum(1 for entry in lists if entry["name"] != "community")
        else:
            pulled = any((_iso(b.get("last_pull")) or 0) > now - BOUNCER_FRESH for b in cs.bouncers(data))
    # enforced = the unit runs AND it has pulled lately (a unit up but stuck enforces nothing new)
    out["bouncer"] = bouncer_unit and pulled
    if None not in (out["community"], out["local"], out["console"]):
        out["banned"] = out["community"] + out["local"] + out["console"]
    out["error"] = errors[0][:200] if errors else None
    return out


def update(now: float | None = None, cursor: Path = CURSOR, summary: Path = SUMMARY,
           eve: Path = EVE, logs: Path = ZEEK_LOGS, root: Path = Path("/"), run: cs.Run | None = None,
           scans_file: Path | None = None) -> dict:
    """`scans_file`: SCANS's name beside `summary` unless given (/var/lib/swirlgate on the box)."""
    now = time.time() if now is None else now
    scans_file = scans_file or summary.with_name(SCANS.name)
    try:
        state = json.loads(cursor.read_text())
    except (OSError, ValueError):
        state = {}
    out: dict = {"at": int(now)}
    if eve.exists():
        out["suricata"] = suricata(state.setdefault("suricata", {}), now, eve, root)
    if (logs / "current").exists():
        out["zeek"] = zeek(state.setdefault("zeek", {}), now, logs, root)
    if crowdsec_on(root):
        try:
            out["crowdsec"] = crowdsec(run or _cscli_run, now)
        except Exception as e:           # never at the cost of the other two sections or of the file
            out["crowdsec"] = {"running": False, "bouncer": False, "error": f"crowdsec: {e}"[:200]}
    for path, data, mode in ((cursor, state, 0o600), (summary, out, 0o644)):
        fsio.atomic_write(path, json.dumps(data), mode=mode)
    if "zeek" in out:
        fsio.atomic_write(scans_file, json.dumps(scans(state["zeek"], now, box_addresses(root),
                                                       protected_networks(root))), mode=0o640,
                          prepare=_chown_group)
    else:                                # no Zeek: no window of an earlier one is left behind
        scans_file.unlink(missing_ok=True)
    return out


def read(summary: Path) -> dict:
    """The page's side: the last summary, or {} when there is none (yet)."""
    try:
        data = json.loads(summary.read_text())
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}
