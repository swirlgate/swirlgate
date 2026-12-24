"""The figures of swirlgate's Prometheus exporter, collected as root and written as numbers.

`python3 -m swirlgate.metrics_snapshot`, run by swirlgate-metrics-snapshot.timer while the exporter runs, reads what
/run/swirlgate/metrics/sources.json names and writes SNAPSHOT (swirlgate/metrics.py), which the exporter serves.

A file and not a question to the root helper: the exporter faces the network, so it gets no way to ask root for
anything, and a scrape costs the same whether it comes once a minute or a thousand times a second. The price is that
the figures are up to one timer period old, which the exporter says in `swirlgate_snapshot_age_seconds`.

Some of what is read names people's devices (the lease file) or is root's alone (the doctor's last levels, the uplink
service's state). Only counts, times and the configuration's own names are taken from it: never an address, a MAC, a
host name or a message. Everything here is quick: files, and one `tc` per shaped device. The doctor is never run; its
results are those of the hourly watch (swirlgate/watch.py), with their age.

Whether an add-on's service runs is read from its control group, so that this job needs no way to talk to systemd.
"""
from __future__ import annotations

import ipaddress
import json
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path

from swirlgate import fsio, metrics, multiwan_status, status
from swirlgate.metrics import Sample
from swirlgate.modules.metrics import SOURCES
from swirlgate.watch import WATCH_PATH

Run = Callable[[list[str]], subprocess.CompletedProcess]
LEVELS = {"ok": 0, "warn": 1, "fail": 2}                # "skip": the check does not apply to this box, no sample
NETFILTER = "proc/sys/net/netfilter"
SLICE = "sys/fs/cgroup/system.slice"


def _system_run(argv: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(argv, capture_output=True, text=True, timeout=5)


def _number(value: object) -> float | None:
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def uplinks(root: Path, rows: list[dict], now: float) -> list[Sample]:
    st = multiwan_status.status(root, now=now)
    if not st["enabled"]:
        # one uplink: nothing probes it, so what is known is whether its device is up
        up = [(r["name"], int(status.device_up(root, r["proto"], r["device"]))) for r in rows]
        return [s for name, on in up for s in (("swirlgate_uplink_up", {"uplink": name}, on),
                                               ("swirlgate_uplink_active", {"uplink": name}, on))]
    if st["stale"]:
        return []                                       # the service that knows does not write: no answer, not an old one
    out: list[Sample] = []
    for u in st["uplinks"]:
        who = {"uplink": u.get("name")}
        if u.get("state") in ("up", "down"):
            out.append(("swirlgate_uplink_up", who, int(u["state"] == "up")))
        share = _number(u.get("share"))
        if share is not None:
            out.append(("swirlgate_uplink_active", who, int(u.get("state") == "up" and share > 0)))
            out.append(("swirlgate_uplink_share_ratio", who, share / 100))
        probe = u.get("probe") if isinstance(u.get("probe"), dict) else {}
        rtt = _number(probe.get("rtt_ms"))
        if probe.get("ok") and rtt is not None:
            out.append(("swirlgate_uplink_probe_duration_seconds", who, round(rtt / 1000, 6)))
        failed = _number(u.get("bad"))
        if failed is not None:
            out.append(("swirlgate_uplink_probe_failed_rounds", who, failed))
    return out


def cake(run: Run, rows: list[dict]) -> list[Sample]:
    out: list[Sample] = []
    for r in rows:
        who = {"network": r["network"], "direction": r["direction"]}
        try:
            answer = run(["tc", "-s", "-j", "qdisc", "show", "dev", r["device"]])
            found = json.loads(answer.stdout) if answer.returncode == 0 else []
        except (OSError, ValueError, subprocess.SubprocessError):
            continue
        q = next((q for q in found if isinstance(q, dict) and q.get("kind") == "cake"), None)
        if q is None:
            continue                                    # the shaper is not there: no figure, not a zero
        for key, name in (("bytes", "sent_bytes_total"), ("drops", "dropped_packets_total"), ("backlog", "backlog_bytes")):
            if _number(q.get(key)) is not None:
                out.append((f"swirlgate_cake_{name}", who, q[key]))
        out.append(("swirlgate_cake_rate_bits_per_second", who, r["mbit"] * 1_000_000))
    return out


def conntrack(root: Path) -> list[Sample]:
    out: list[Sample] = []
    for file, name in (("nf_conntrack_count", "swirlgate_conntrack_entries"),
                       ("nf_conntrack_max", "swirlgate_conntrack_entries_limit")):
        try:
            out.append((name, {}, int((root / NETFILTER / file).read_text())))
        except (OSError, ValueError):
            pass
    return out


def dhcp(root: Path, pools: list[dict], now: float) -> list[Sample]:
    held = []
    try:
        lines = (root / status.LEASE_FILE).read_text(errors="replace").splitlines()
    except OSError:
        lines = []
    for line in lines:
        f = line.split()
        try:                                            # expiry (0: never), MAC, address, name, client id
            if len(f) == 5 and (int(f[0]) == 0 or int(f[0]) > now):
                held.append(ipaddress.IPv4Address(f[2]))
        except ValueError:
            continue
    out: list[Sample] = []
    for p in pools:
        net, who = ipaddress.IPv4Network(p["subnet"]), {"network": p["network"]}
        first = int(net.network_address) + p["start"]
        mine = {a for a in held if a in net}
        out += [("swirlgate_dhcp_leases", who, len(mine)), ("swirlgate_dhcp_pool_addresses", who, p["size"]),
                ("swirlgate_dhcp_pool_used_addresses", who, sum(first <= int(a) < first + p["size"] for a in mine))]
    return out


def running(root: Path, unit: str) -> bool:
    try:
        return "populated 1" in (root / SLICE / unit / "cgroup.events").read_text().splitlines()
    except OSError:                                     # systemd removes the group of a unit that does not run
        return False


def addons(root: Path, names: list[str]) -> list[Sample]:
    from swirlgate.addons import BRAIN_PROXY, REGISTRY
    known = {**REGISTRY, BRAIN_PROXY.name: BRAIN_PROXY}
    return [("swirlgate_addon_unit_up", {"addon": name, "unit": unit}, int(running(root, unit)))
            for name in names if name in known for unit in known[name].units]


def doctor(root: Path, now: float) -> list[Sample]:
    path = root / WATCH_PATH.relative_to("/")
    try:
        levels, at = json.loads(path.read_text()), path.stat().st_mtime
    except (OSError, ValueError):
        return []                                       # the watch has not run yet
    if not isinstance(levels, dict):
        return []
    return [("swirlgate_doctor_check_status", {"check": name}, LEVELS[level]) for name, level in sorted(levels.items())
            if level in LEVELS] + [("swirlgate_doctor_age_seconds", {}, max(0, round(now - at)))]


def collect(root: Path = Path("/"), run: Run = _system_run, now: float | None = None) -> list[Sample]:
    t = time.time() if now is None else now
    src = json.loads((root / SOURCES.relative_to("/")).read_text())
    out: list[Sample] = []
    for part in (lambda: uplinks(root, src["uplinks"], t), lambda: cake(run, src["cake"]), lambda: conntrack(root),
                 lambda: dhcp(root, src["pools"], t), lambda: addons(root, src["addons"]), lambda: doctor(root, t)):
        try:
            out += part()
        except Exception as e:                          # noqa: BLE001 — one odd source costs its own figures only
            print(f"a source could not be read: {type(e).__name__}", file=sys.stderr)
    return out


def write(samples: list[Sample], path: Path) -> None:
    fsio.atomic_write(path, json.dumps({"at": metrics.uptime(), "samples": samples}), mode=0o644)


def main() -> int:
    try:
        write(collect(), metrics.SNAPSHOT)
    except (OSError, ValueError) as e:
        print(f"no snapshot: {type(e).__name__}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
