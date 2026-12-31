"""Dev harness: the console on fake data, no root, no VM.

    make dev                      http://127.0.0.1:8000  (admin / swirlgate-dev)
    make dev ARGS="--port 9000"
    make dev ARGS="--reset"       throw away .dev/ and seed everything again

Everything lives under .dev/ (gitignored): the running config (a superset of
tests/fixtures/reference.toml that exercises every page), a fake sysfs and lease file (sysroot/),
the console state with the demo accounts (console/). The root helper is DemoPriv below: same verbs
and reply shapes as swirlgate-priv, but the data is made up and apply/confirm/rollback only flip a
state flag.

The demo is a full box: the AI add-on installed with two MCP tokens and a brain paired, online,
in monitoring, with reports and the last hour's timed actions; CrowdSec running; two notification
channels; an ACME certificate; a page of journal lines. Everything is made up: documentation
addresses, the fixtures' names. The samplers keep the brain's heartbeat fresh (touch_brain).

Edits made in the console persist (staged.toml); the running config is only rewritten by --reset.
"""
from __future__ import annotations

import argparse
import json
import os
import random
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from swirlgate import (__version__, actions, brain_reports, config, db, journal_log,  # noqa: E402
                       mcp_tokens, notify, sysinfo, users)
from swirlgate.addons import REGISTRY, marker  # noqa: E402
from swirlgate.web.app import create_app  # noqa: E402
from swirlgate.web.staging import Staging  # noqa: E402

DEV = ROOT / ".dev"
SYSROOT = DEV / "sysroot"
CONSOLE = DEV / "console"
RUNNING = SYSROOT / "etc/swirlgate/swirlgate.toml"
DEMO_CONFIG = Path(__file__).resolve().parent / "dev" / "config.toml"
ADMIN, PASSWORD = "admin", "swirlgate-dev"
# The docs' console pictures (tools/website-shots.py --docs; tools/screenshots.py keeps the same list):
# NAME -> the page. tests/test_devserver.py renders each from the seeded demo.
DOCS_PAGES = {"status": "/", "networks": "/networks", "firewall": "/firewall", "dns": "/dns",
              "adblock": "/adblock", "adblock-policy-edit": "/adblock?edit=kids",
              "multiwan": "/multiwan", "upnp": "/upnp", "ddns": "/ddns", "canary": "/firewall/canary",
              "sqm": "/networks/sqm", "wireguard": "/wireguard", "changes": "/changes",
              "updates": "/updates", "snapshots": "/snapshots", "wizard": "/welcome/3",
              "feeds": "/firewall/feeds", "brain": "/brain", "mcp-tokens": "/mcp-tokens",
              "notifications": "/notifications", "actions": "/firewall/actions", "crowdsec": "/crowdsec",
              "certificate": "/certificate", "logs": "/logs",
              "suricata": "/suricata", "zeek": "/zeek", "health": "/health", "devices": "/devices",
              "brain-model": "/brain/model", "brain-permissions": "/brain/permissions"}
# Pictures of a part further down a page: NAME -> the heading scrolled to the top (tools/screenshots.py keeps the same list).
DOCS_SCROLL = {"adblock-policy-edit": "h2:text-is('Policies')", "upnp": "h2:text-is('Open mappings')"}
BRAIN = "local"                # the brain's name in the console (swirlgate/brain_local.py); its actions and reports are `brain:local`
ADDON_VERSIONS = {"suricata": "1:7.0.10-1", "suricata-update": "1.3.4-1", "zeek-lts-core": "9.0.1-0",
                  "zeekctl-lts": "9.0.1-0", "crowdsec": "1.6.8-2", "crowdsec-firewall-bouncer-nftables": "0.0.31-1"}


def use_dir(path: Path) -> None:
    """Keep the demo's state under `path` instead of .dev/ (website-shots, the tests)."""
    global DEV, SYSROOT, CONSOLE, RUNNING
    DEV = Path(path)
    SYSROOT, CONSOLE = DEV / "sysroot", DEV / "console"
    RUNNING = SYSROOT / "etc/swirlgate/swirlgate.toml"


def _write(d: Path, name: str, value: str) -> None:
    (d / name).parent.mkdir(parents=True, exist_ok=True)
    (d / name).write_text(value + "\n")


def seed_sysfs(cfg: config.Config) -> None:
    """One sysfs entry per configured port, plus one NIC the config does not know (the Ports page
    'found' section) and one port down (no cable) so both link states render."""
    base = SYSROOT / "sys/class/net"
    drv = SYSROOT / "devices/pci0000:00/0000:00:1f.6"
    drv.mkdir(parents=True, exist_ok=True)
    nics = [(p.name, p.mac, True, "2500") for p in cfg.ports]
    if nics:
        nics[-1] = (nics[-1][0], nics[-1][1], False, "-1")       # last port: carrier down
    nics.append(("enp7s0", "02:00:00:00:ff:01", True, "1000"))   # unconfigured
    for i, (name, mac, up, speed) in enumerate(nics):
        d = base / name
        _write(d, "address", mac)
        _write(d, "operstate", "up" if up else "down")
        _write(d, "carrier", "1" if up else "0")
        _write(d, "speed", speed if up else "-1")
        _write(d, "mtu", "1500")
        _write(d, "statistics/rx_bytes", str(4_000_000_000 + i * 111_111_111))
        _write(d, "statistics/tx_bytes", str(1_500_000_000 + i * 57_331_001))
        _write(d, "statistics/rx_errors", "0")
        _write(d, "statistics/tx_errors", "1" if i == 3 else "0")
        (d / "device").mkdir(parents=True, exist_ok=True)
        link = d / "device" / "driver"
        if not link.is_symlink():
            os.symlink(os.path.relpath(drv, link.parent), link)
    for i, n in enumerate(cfg.networks):
        # the device the address sits on: a bridge, a VLAN, or the ppp link. No `device` link here:
        # these are not physical NICs, and the Ports page must not list them as found.
        d = base / n.device
        if d.exists():
            continue
        _write(d, "address", f"02:00:00:00:ee:{i:02x}")
        _write(d, "operstate", "up")
        _write(d, "carrier", "1")
        _write(d, "mtu", str(n.mtu or 1500))
        _write(d, "statistics/rx_bytes", str(9_000_000_000 + i * 313_337_001))
        _write(d, "statistics/tx_bytes", str(3_000_000_000 + i * 191_919_007))
        _write(d, "statistics/rx_errors", "0")
        _write(d, "statistics/tx_errors", "0")


def seed_sysinfo() -> None:
    """The figures of a small x86 box: memory, load, uptime, cpu ticks and three hwmon sensors. A VM has no
    hwmon at all, so both shapes are worth seeing."""
    _write(SYSROOT / "proc", "meminfo", "MemTotal:       16312204 kB\nMemFree:         1000480 kB\n"
                                        "MemAvailable:    9216512 kB\n")
    _write(SYSROOT / "proc", "loadavg", "0.42 0.31 0.25 2/143 977")
    _write(SYSROOT / "proc", "uptime", "1234567.89 4000000.00")
    _write(SYSROOT / "proc", "stat", "cpu  1200 300 600 8000 200 40 60 20 0 0")
    sensors = [("hwmon2", "coretemp", [("Package id 0", 47000), ("Core 0", 51000), ("Core 1", 53000),
                                       ("Core 2", 55000), ("Core 3", 50000)]),
               ("hwmon0", "acpitz", [(None, 45000)]),
               ("hwmon1", "nvme", [("Composite", 36000)])]
    for hwmon, name, temps in sensors:
        d = SYSROOT / "sys/class/hwmon" / hwmon
        _write(d, "name", name)
        for n, (label, value) in enumerate(temps, start=1):
            if label:
                _write(d, f"temp{n}_label", label)
            _write(d, f"temp{n}_input", str(value))
    # Status → Disk writes: what swirlgate-storage found at boot, and the root disk's sectors written since
    _write(SYSROOT / "run/swirlgate", "storage.json", json.dumps({"disk": "nvme0n1", "mode": "ram", "tier": "ssd",
                                                                  "flash": True}))
    _write(SYSROOT / "sys/block/nvme0n1", "stat",
           "  418211   12001 21904410  90122  1810443  402118 51840000 2204411  0 1201220 2294533")


class DemoSampler(sysinfo.Sampler):
    """The demo box is not idle: the counters and the cpu ticks move every sample, so the Status
    page shows a busy percent and real rates instead of dashes."""

    def sample(self, now: float) -> None:
        for d in (SYSROOT / "sys/class/net").iterdir():
            for stat in ("rx_bytes", "tx_bytes"):
                p = d / "statistics" / stat
                if p.is_file():
                    p.write_text(str(int(p.read_text()) + random.randrange(200_000, 4_000_000)) + "\n")
        p = SYSROOT / "proc/stat"
        fields = p.read_text().split()[1:]
        fields[0] = str(int(fields[0]) + random.randrange(0, 40))
        fields[3] = str(int(fields[3]) + random.randrange(20, 80))
        p.write_text("cpu  " + " ".join(fields) + "\n")
        touch_brain()
        super().sample(now)


LEASES = [
    ("02:00:00:00:30:11", "192.168.3.117", "tv-hall"),
    ("02:00:00:00:30:12", "192.168.3.142", "plug-kitchen"),
    ("02:00:00:00:30:13", "192.168.3.166", "camera-door"),
    ("02:00:00:00:40:21", "192.168.4.111", "laptop"),
    ("02:00:00:00:40:22", "192.168.4.128", "phone"),
    ("02:00:00:00:20:77", "192.168.4.117", "old-laptop"),
    ("02:00:00:00:10:06", "192.168.6.6", "web"),
    ("02:00:00:00:10:03", "192.168.6.3", "nas"),
    ("02:00:00:00:50:31", "192.168.5.104", "guest-phone"),
    ("02:00:5e:00:53:20", "192.168.4.120", "game-console"),
    ("02:00:5e:00:53:21", "192.168.4.121", "media-pc"),
]


# Traffic counters for the demo (bytes in / out per network, bytes and packets sent per device).
DEMO_NET_BYTES = {
    "wan": (9_731_224_506, 6_118_407_233),
    "iot": (4_602_118_097, 3_163_090_431),
    "home": (3_871_552_019, 1_958_244_310),
    "srv": (640_219_884, 2_884_163_002),
    "guestv": (912_337_465, 96_910_228),
}
DEMO_DEVICE_SENT = {
    "game-console": (704_118_220, 912_330),
    "media-pc": (431_907_615, 388_042),
    "camera-door": (2_871_340_512, 2_118_904),
    "nas": (1_963_402_117, 1_452_771),
    "laptop": (1_204_881_930, 1_087_215),
    "web": (918_334_206, 803_116),
    "phone": (612_470_388, 701_952),
    "tv-hall": (287_145_903, 941_208),
    "old-laptop": (141_806_221, 198_417),
    "guest-phone": (96_235_114, 158_663),
    "plug-kitchen": (3_412_876, 41_907),
}

# The neighbour table: these leases answer now, the others left an old entry, and one device with an address of its own
# has no lease.
DEMO_ANSWERING = ("tv-hall", "camera-door", "laptop", "phone", "web", "nas", "game-console")
DEMO_NO_LEASE = ("02:00:00:00:30:40", "192.168.3.20")


def demo_neighbours(cfg: config.Config) -> list[dict]:
    bridge = {n.name: n.device for n in cfg.networks}
    of = {"192.168.3": bridge.get("iot"), "192.168.4": bridge.get("home"), "192.168.5": bridge.get("guestv"),
          "192.168.6": bridge.get("srv")}
    rows = [(mac, ip, "reachable" if name in DEMO_ANSWERING else "stale") for mac, ip, name in LEASES if name != "plug-kitchen"]
    return [{"dev": of[ip.rsplit(".", 1)[0]], "address": ip, "mac": mac, "state": state}
            for mac, ip, state in [*rows, (*DEMO_NO_LEASE, "stale")]]


def demo_host_alerts(alerts: list[dict], host: str, now: int) -> dict:
    """`suricata-host`: one device's part of the demo's alerts."""
    mine = [a for a in alerts if host in (a["src_ip"], a["dest_ip"])]
    severity = [sum(a["severity"] == n for a in mine) for n in (1, 2, 3)]
    return {"available": True, "count": len(mine), "severity": dict(zip(("high", "medium", "low"), severity)),
            "sids": len(mine), "rows_truncated": False, "complete": True, "covered_s": 900, "severe_complete": True,
            "by_sid": [{"sid": a["signature_id"], "count": 1, "severity": a["severity"], "signature": a["signature"],
                        "category": a["category"]} for a in mine],
            "rows": [{"at": now - 40 * i, "sid": a["signature_id"], "severity": a["severity"], "proto": a["proto"],
                      "direction": "from" if a["src_ip"] == host else "to",
                      "peer": a["dest_ip"] if a["src_ip"] == host else a["src_ip"],
                      "peer_port": a["dest_port"] if a["src_ip"] == host else a["src_port"],
                      **({"app_proto": "tls", "tls_server_name": "tunnel.example.net"} if a["dest_port"] == 443 else {})}
                     for i, a in enumerate(mine)]}


def demo_connections(host: str, now: int) -> dict:
    """`zeek-conns`: what a device sent to the outside, a little different for each."""
    n = int(host.rsplit(".", 1)[1])
    peers = [{"address": a, "port": port, "proto": proto, "connections": c + n % 7, "bytes_out": out * n, "bytes_in": into * n,
              "first_at": now - 840, "last_at": now - 20 * (i + 1), "longest_s": 12.5, "gap_seconds": 60.0, "regular": 0.2}
             for i, (a, port, proto, c, out, into) in enumerate((
                 ("203.0.113.80", 443, "tcp", 18, 2_100, 88_000), ("198.51.100.200", 80, "tcp", 4, 310, 5_400),
                 ("192.0.2.123", 123, "udp", 2, 2, 2)))]
    return {"available": True, "connections": sum(p["connections"] for p in peers), "failed": n % 3,
            "bytes_out": sum(p["bytes_out"] for p in peers), "bytes_in": sum(p["bytes_in"] for p in peers),
            "peers": peers, "peers_total": len(peers), "skipped": 0, "complete": True, "covered_s": 900, "read_bytes": 1}


def seed_leases() -> None:
    now = int(time.time())
    lines = [f"{now + 3600 * (4 + 3 * i % 7)} {mac} {ip} {host} * "
             for i, (mac, ip, host) in enumerate(LEASES)]
    _write(SYSROOT / "var/lib/swirlgate", "dnsmasq.leases", "\n".join(lines))


def seed_history(running_text: str) -> None:
    """Two earlier configs, so the History page has diffs to show."""
    h = SYSROOT / "var/lib/swirlgate/history"
    h.mkdir(parents=True, exist_ok=True)
    older = running_text.replace('name = "kids-off-nights"', 'name = "kids-off-nights-old"')
    oldest = older.replace('lease = "12h"', 'lease = "24h"').replace("download = 940", "download = 500")
    (h / "20261118-211500.toml").write_text(older)
    (h / "20261117-093010.toml").write_text(oldest)


def seed_addon_summary() -> None:
    """What the minute timer (addon_summary.py) would have left: a day of Suricata alerts by rule and
    a busy hour of Zeek, so the Status page's Inspection cards and the Suricata page have figures."""
    now = int(time.time())
    rules = [(2001281, "ET SCAN Potential SSH Scan", "Attempted Information Leak", 1, 3),
             (2032980, "ET POLICY Possible Tunnelled HTTPS", "Potential Privacy Threat", 2, 14),
             (2027014, "ET INFO Suspicious .onion Proxy over HTTP", "A Network Trojan was detected", 2, 5),
             (2013028, "ET POLICY curl User-Agent Outbound", "Attempted Information Leak", 3, 31),
             (2210044, "SURICATA STREAM Packet with invalid timestamp", "Generic Protocol Command Decode", 3, 9)]
    by_rule = [{"sid": sid, "signature": sig, "category": cat, "severity": sev, "count": n,
                "last": now - 600 * k - 240} for k, (sid, sig, cat, sev, n) in enumerate(rules)]
    by_rule.sort(key=lambda r: (-r["count"], r["sid"]))
    sev = [sum(r["count"] for r in by_rule if r["severity"] == s) for s in (1, 2, 3)]
    summary = {"at": now,
               "suricata": {"running": True, "alerts_24h": sum(sev), "high": sev[0], "medium": sev[1],
                            "low": sev[2], "last_alert": now - 240, "drop_pct": 0.02, "rules": 48_912,
                            "by_rule": by_rule},
               "zeek": {"processes": 6, "connections_1h": 18_436, "hosts_24h": 23,
                        "log_bytes": 412_338_112},
               # the same counts as the CrowdSec page's (crowdsec_status below)
               "crowdsec": {"running": True, "bouncer": True, "banned": CS_COMMUNITY + len(CS_BANS),
                            "community": CS_COMMUNITY, "console": 0, "local": len(CS_BANS),
                            "alerts_24h": sum(n for _, n in CS_ALERTS),
                            "top_scenario": {"name": CS_ALERTS[0][0], "count": CS_ALERTS[0][1]},
                            "lists": len(CS_LISTS) - 1, "error": None}}
    _write(SYSROOT / "var/lib/swirlgate", "addon-summary.json", json.dumps(summary))


CS_LISTS = [("community", 24_871), ("tor-exit-nodes", 1_204)]
CS_ALERTS = [("crowdsecurity/ssh-bf", 11), ("crowdsecurity/http-probing", 5),
             ("swirlgate/console-bf", 2), ("crowdsecurity/iptables-scan-multi_ports", 1)]
CS_COMMUNITY = sum(n for _, n in CS_LISTS)
# (address, scenario, hours left): this box's own bans, all documentation addresses
CS_BANS = [("203.0.113.45", "crowdsecurity/ssh-bf", 3.9), ("203.0.113.118", "crowdsecurity/ssh-bf", 2.4),
           ("198.51.100.23", "crowdsecurity/http-probing", 1.7), ("198.51.100.161", "swirlgate/console-bf", 0.6),
           ("192.0.2.77", "crowdsecurity/iptables-scan-multi_ports", 0.2)]


def crowdsec_status(now: int) -> dict:
    """The shape of addons/crowdsec_status.status(): counts for the community lists, rows for the rest."""
    stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - 37))
    return {"errors": [], "running": True, "community_count": CS_COMMUNITY, "local_count": len(CS_BANS),
            "console_count": 0,
            "bans": [{"value": ip, "scenario": sc, "origin": "crowdsec",
                      "until": f"{int(h)}h{int(h % 1 * 60)}m0s"} for ip, sc, h in CS_BANS],
            "lists": [{"name": n, "count": c, "last": None} for n, c in CS_LISTS],
            "alerts": [{"scenario": s, "count": n} for s, n in CS_ALERTS],
            "sources": [{"source": "journalctl:swirlgate-web", "read": 1_882, "parsed": 41},
                        {"source": "journalctl:ssh", "read": 9_406, "parsed": 3_118},
                        {"source": "file:/var/log/kern.log", "read": 61_220, "parsed": 2_915}],
            "bouncers": [{"name": "swirlgate-nftables", "version": "v0.0.31", "last_pull": stamp}],
            "capi": {"state": "ok", "detail": "registered", "enrolled": True}}


def notify_status(cfg: config.Config, now: int) -> dict:
    """notify.status()'s shape: the phone got the last warning; the webhook failed once, then recovered."""
    iso = lambda t: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))  # noqa: E731
    made = {"phone": {"last_success": iso(now - 1_260), "last_error": None, "last_error_at": None,
                      "sent": 37, "dropped": 0, "suppressed": 4, "secret": True},
            "ops-hook": {"last_success": iso(now - 7_400), "last_error": "HTTP 502 from the webhook (retried)",
                         "last_error_at": iso(now - 86_000), "sent": 6, "dropped": 0, "suppressed": 0,
                         "secret": True}}
    blank = {"last_success": None, "last_error": None, "last_error_at": None, "sent": 0, "dropped": 0,
             "suppressed": 0, "secret": False}
    return {"channels": {c.name: made.get(c.name, blank) for c in cfg.notify}, "spool_dropped": 0, "spool": 0}


def cert_status(cfg: config.Config, now: int) -> dict:
    """console_cert.status()'s shape: an ACME certificate renewed 26 days ago, 64 days left."""
    c = cfg.console
    if c is None or c.tls != "acme":
        return {"mode": c.tls if c else "self-signed", "name": c.name if c else None, "provider": None,
                "staging": False, "secret_set": False, "secret_provider": None, "cert": None, "last": None,
                "missing": []}
    return {"mode": "acme", "name": c.name, "provider": c.provider, "staging": c.staging,
            "secret_set": True, "secret_provider": c.provider,
            "cert": {"issuer": "C=US, O=Let's Encrypt, CN=R11", "subject": f"CN={c.name}", "names": [c.name], "addresses": [], "ca": False,
                     "not_after": now + 64 * 86_400 + 4_000, "days_left": 64},
            "last": {"at": now - 26 * 86_400, "ok": True, "action": "renewed", "ok_at": now - 26 * 86_400},
            "missing": []}


# What `swirlgate doctor` would say on the demo box (Status → Health): mostly ok, two things to see.
DOCTOR = [
    ("sysctl", "ok", "34 settings in effect", ""),
    ("ssh", "ok", "keys only, no root login", ""),
    ("updates", "warn", "2 security updates pending", "System → Maintenance → Updates"),
    ("reboot", "ok", "no reboot pending", ""),
    ("packages", "ok", "dpkg has finished every package", ""),
    ("secure-boot", "ok", "on", ""),
    ("apparmor", "ok", "enabled, 41 profiles in enforce mode", ""),
    ("listen", "ok", "only the console (8443), DNS and DHCP on the inside networks", ""),
    ("timezone", "ok", "UTC", ""),
    ("btrfs-root", "ok", "/ on btrfs, subvolume @rootfs", ""),
    ("snapshots", "ok", "6 snapshots, the newest 1 day old", ""),
    ("notify", "ok", "2 channels, both with a secret", ""),
    ("console-cert", "ok", "Let's Encrypt, 64 days left", ""),
]

# (minutes ago, priority, unit, message): what the journal would hold. The Logs page filters as the
# real verb does (journal_log.command), so the default view — swirlgate, warnings — has a page of them.
JOURNAL = [
    (4, 4, "swirlgate-web.service", "login failed src=192.168.4.128 user=admin"),
    (9, 6, "swirlgate-addon-summary.service", "addon summary: suricata 62 alerts / 24 h, zeek 6 processes"),
    (6, 4, "swirlgate-actions.service", "action 5: block_ip 198.51.100.23 for 60 min by admin"),
    (21, 4, "swirlgate-blocklist.service", "feed main: 3 entries, from cache (the server answered 304)"),
    (23, 4, "swirlgate-actions.service", "action 4: isolate_device 02:00:00:00:30:12 for 30 min by brain:local"),
    (47, 6, "swirlgate-notify.service", "sent 1 message to phone (warn, actions)"),
    (58, 3, "swirlgate-notify.service", "ops-hook: HTTP 502 from the webhook, will retry"),
    (63, 4, "swirlgate-suricata.service", "suricata: 0.02% of packets dropped on br-home"),
    (88, 4, "swirlgate-web.service", "login failed src=192.168.4.111 user=viewer"),
    (95, 5, "swirlgate-watch.service", "uplink wan: carrier back after 4 s"),
    (96, 4, "swirlgate-watch.service", "uplink wan: carrier lost"),
    (140, 4, "swirlgate-addon-summary.service", "crowdsec: 5 local decisions, 26075 from lists"),
    (190, 6, "swirlgate-cert.service", "certificate for gateway.example.net: nothing due (64 days left)"),
    (240, 4, "swirlgate-zeek.service", "zeek: worker-srv crashed, zeekctl restarts it"),
    (305, 4, "swirlgate-watch.service", "ntp: source 192.0.2.124 unreachable for 10 minutes"),
    (360, 5, "swirlgate-priv@4.service", "apply: confirmed, rollback timer stopped"),
    (361, 4, "swirlgate-priv@3.service", "apply: waiting for confirmation (90 s)"),
    (520, 4, "swirlgate-dnsmasq.service", "dnsmasq: 2 queries for a blocked name from 192.168.3.166"),
    (725, 4, "swirlgate-web.service", "login throttled src=192.168.4.128"),
    (16, 6, "systemd-networkd.service", "wan: DHCPv4 address 198.51.100.2/30 kept"),
    (77, 4, "kernel", "swirlgate drop wan in: IN=nic0 SRC=203.0.113.45 DST=198.51.100.2 PROTO=TCP DPT=22"),
    (99, 4, "kernel", "igc 0000:03:00.0 nic5: NIC Link is Down"),
]


def journal_run(now: int):
    """A `run` for journal_log.status: answers journalctl from JOURNAL, newest first, filtered by the
    priority and source arguments journal_log.command puts on the line."""
    import subprocess

    def run(argv: list[str]) -> subprocess.CompletedProcess:
        if "--list-boots" in argv:
            return subprocess.CompletedProcess(argv, 0, "-1 aa 2026-11-20\n 0 bb 2026-11-25\n", "")
        top = {"warning": 4, "info": 6}.get(argv[argv.index("-p") + 1] if "-p" in argv else "", 7)
        units = [argv[i + 1] for i, a in enumerate(argv) if a == "-u"]
        lines = []
        for ago, pri, unit, msg in sorted(JOURNAL):
            if pri > top:
                continue
            if "-k" in argv and unit != "kernel":
                continue
            if units and not any(unit.startswith(u.rstrip("*").removesuffix(".service")) for u in units):
                continue
            doc = {"__REALTIME_TIMESTAMP": str((now - ago * 60) * 1_000_000), "PRIORITY": str(pri),
                   "MESSAGE": msg, "_PID": "" if unit == "kernel" else str(700 + len(unit) * 13)}
            doc["SYSLOG_IDENTIFIER" if unit == "kernel" else "_SYSTEMD_UNIT"] = unit
            lines.append(json.dumps(doc))
        return subprocess.CompletedProcess(argv, 0, "\n".join(lines) + "\n", "")
    return run


class DemoPriv:
    """Same verbs and reply shapes as `swirlgate-priv`; the data is made up."""

    def __init__(self, cfg: config.Config):
        self.cfg = cfg
        self.state = {"state": "idle"}
        self.wg_keys = {p.name: p.public_key for w in cfg.wireguard for p in cfg.wireguard_peers
                        if p.interface == w.name}
        self.installed = {"suricata", "zeek", "crowdsec", "metrics", "brain"}
        self._blocklist_state(int(time.time()))

    def _blocklist_state(self, now: int) -> dict:
        """A made-up build: state.json under the fake sysroot, as the daily unit would leave it."""
        state = {"built_at": now - 3600, "entries": 3,
                 "feeds": {f.name: {"url": f.url, "fetched_at": now - 3600, "entries": 3,
                                    "error": None, "from_cache": False} for f in self.cfg.dns.feed}}
        p = SYSROOT / "var/lib/swirlgate/dns-block/state.json"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(state))
        return state

    def __call__(self, verb: str, *args: str, input: str | None = None) -> tuple[int, dict]:
        now = int(time.time())
        if verb == "state":
            return 0, self.state
        if verb == "apply":
            self.state = {"state": "pending", "deadline": now + 90, "started": now}
            return 0, dict(self.state)
        if verb in ("confirm", "rollback"):
            self.state = {"state": "idle"}
            return 0, {"state": "idle", verb: now}
        if verb == "addons":
            # every add-on of the registry, as the real verb lists them; the built-in one (AI) is its marker
            out = []
            for name, a in REGISTRY.items():
                on = marker(name, SYSROOT).is_file() if a.builtin else name in self.installed
                versions = {} if a.builtin else {p: (ADDON_VERSIONS.get(p, "1.0-1") if on else None)
                                                 for p in a.packages}
                out.append({"name": name, "title": a.title, "summary": a.summary, "installed": on,
                            "versions": versions, "page": a.page or f"/{name}"})
            return 0, {"addons": out}
        if verb == "addon-install":
            if REGISTRY.get(args[0]) is not None and REGISTRY[args[0]].builtin:
                _write(marker(args[0], SYSROOT).parent, args[0], "")
            self.installed.add(args[0])
            return 0, {"name": args[0], "installed": True}
        if verb == "addon-data":
            return 0, {"name": args[0], "paths": ["/etc/swirlgate/%s" % args[0]], "blocked": None}
        if verb == "addon-remove-data":
            self.installed.discard(args[0])
            return 0, {"name": args[0], "installed": False, "deleted": ["/etc/swirlgate/%s" % args[0]], "left": []}
        if verb == "addon-remove":
            marker(args[0], SYSROOT).unlink(missing_ok=True)
            self.installed.discard(args[0])
            return 0, {"name": args[0], "installed": False}
        if verb == "crowdsec-status":
            return 0, crowdsec_status(now)
        if verb == "sources-status":
            from swirlgate import geoip, sources
            rows = [sources.row("block_feed", f.name, url=f.url, on=f.enabled, updated=now - 1_800 - 600 * i,
                                interval=config.every_seconds(f.every), entries=1_412 if f.kind == "ip" else 2)
                    for i, f in enumerate(self.cfg.block_feeds)]
            rows += [r for r in sources.rows(self.cfg, SYSROOT, lambda argv: subprocess.CompletedProcess(argv, 1, "", ""))
                     if r["kind"] == "dns_feed"]
            rows += [sources.row("zeek_intel", f.name, url=f.url, updated=now - 2_400, entries=8_214,
                                 interval=config.every_seconds(f.every)) for f in config.zeek_intel(self.cfg)]
            if self.cfg.geoip:
                rows.append(sources.row("geoip", sources.GEOIP_NAME, url=geoip.BASE, updated=now - 3 * 86_400,
                                        interval=config.every_seconds(self.cfg.geoip.every), entries=24_316))
            return 0, {"sources": rows}
        if verb == "blockfeed-status":
            return 0, {"feeds": {f.name: {"ok": now - 1_800 - 600 * i, "tried": now - 1_800 - 600 * i,
                                          "entries": 1_412 if f.kind == "ip" else 2, "error": None}
                                 for i, f in enumerate(self.cfg.block_feeds)},
                       "geoip": {"geoip": {"ok": now - 3 * 86_400, "tried": now - 3 * 86_400, "entries": 24_316,
                                           "error": None}} if self.cfg.geoip else {}}
        if verb == "blockfeed-update":
            return 0, {"ok": True, "feeds": {}, "geoip": {}}
        if verb == "counters":
            # bytes since boot: each network and the devices of the leases, from the same demo names;
            # hand-picked so the pictures look like a real box (a camera uploads a lot, a plug very little)
            nets = {n.name: DEMO_NET_BYTES.get(n.name, (500_000_000 + 97_331_207 * k, 120_000_000 + 13_502_911 * k))
                    for k, n in enumerate(self.cfg.networks)}
            return 0, {"networks": {name: {"in": i, "out": o} for name, (i, o) in nets.items()},
                       "devices": [{"mac": mac, "bytes": DEMO_DEVICE_SENT[name][0], "packets": DEMO_DEVICE_SENT[name][1]}
                                   for mac, _, name in LEASES]}
        if verb == "ipv6-status":
            return 0, {"addresses": {}, "default": None}
        if verb == "updates-status":
            stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(now - 9 * 3600))
            return 0, {"pending": [{"name": "libssl3t64", "from": "3.5.1-1", "to": "3.5.1-1+deb13u1", "security": True},
                                   {"name": "openssl", "from": "3.5.1-1", "to": "3.5.1-1+deb13u1", "security": True},
                                   {"name": "tzdata", "from": "2025b-4", "to": "2025b-4+deb13u1", "security": False}],
                       "kept_back": [], "new": [], "held": [], "lists_age": 5 * 3600,
                       "last_auto": {"started": stamp, "outcome": "nothing", "packages": [], "error": None},
                       "reboot": {"required": False, "packages": []},
                       "busy": {"busy": False, "reasons": [], "active_units": []},
                       "upgrade": {"running": False, "started": None, "interrupted": None},
                       "last_manual": None, "errors": [], "security_count": 2}
        if verb == "snapshots-status":
            day = lambda d, hms: time.strftime("%Y-%m-%d ", time.gmtime(now - d * 86_400)) + hms  # noqa: E731
            snaps = []
            for n, d, hms in ((12, 6, "06:25:01"), (14, 3, "06:31:44"), (16, 1, "06:18:09")):
                snaps += [{"number": n, "type": "pre", "pre_number": "", "date": day(d, hms), "description": "apt",
                           "cleanup": "number", "important": False},
                          {"number": n + 1, "type": "post", "pre_number": str(n), "date": day(d, hms[:6] + "52"),
                           "description": "apt", "cleanup": "number", "important": False}]
            return 0, {"errors": [],
                       "root_fs": {"fstype": "btrfs", "source": "/dev/nvme0n1p2", "options": "rw,subvol=/@rootfs",
                                   "subvol": "/@rootfs"},
                       "snapper": {"present": True, "config": {"NUMBER_LIMIT": "10", "NUMBER_LIMIT_IMPORTANT": "5",
                                                               "SPACE_LIMIT": "0.5", "FREE_LIMIT": "0.2",
                                                               "TIMELINE_CREATE": "no"}},
                       "snapshots": snaps,
                       "space": {"device_size": 500_000_000_000, "used": 11_400_000_000, "free": 486_000_000_000,
                                 "quotas": True},
                       "rollback": {"layout_ok": True, "reason": "", "source": "/dev/nvme0n1p2", "staged": None,
                                    "done": None, "old_roots": []}}
        if verb == "doctor":
            return 0, {"checks": [{"name": n, "level": lvl, "detail": d, "fix": f} for n, lvl, d, f in DOCTOR]}
        if verb == "notify-status":
            return 0, notify_status(self.cfg, now)
        if verb == "cert-status":
            return 0, cert_status(self.cfg, now)
        if verb == "multiwan-status":
            ups = config.uplinks(self.cfg) if config.multiwan_on(self.cfg) else []
            return 0, {"enabled": bool(ups), "running": True, "stale": False, "age": 2, "mode": "balance",
                       "all_down": False, "errors": [], "updated": now - 2,
                       "rules": [{"name": r.name, "uplink": config.multiwan_rule_uplinks(r)[0],
                                  "uplinks": config.multiwan_rule_uplinks(r), "fallback": config.multiwan_rule_fallback(r),
                                  "state": "active", "using": config.multiwan_rule_uplinks(r)[0], "since": 0,
                                  "connections": 37 * (i + 1) + 5, "addresses": 14 if r.domains else None}
                                 for i, r in enumerate(self.cfg.multiwan.rule)],
                       "uplinks": [{"name": n.name, "device": n.device, "state": "up", "since": now - 86_400 * (3 + i),
                                    "reason": "answering", "address": n.address.split("/")[0],
                                    "weight": n.weight or 1,
                                    "share": round(100 * (n.weight or 1) / sum(u.weight or 1 for u in ups)),
                                    "good": 5, "bad": 0,
                                    "probe": {"ok": True, "target": n.gateway, "method": "icmp",
                                              "rtt_ms": (4.2, 11.8)[i % 2], "at": now - 2},
                                    "connections": (480, 160)[i % 2], "rx_bytes": (96_000_000_000, 31_000_000_000)[i % 2],
                                    "tx_bytes": (8_300_000_000, 2_700_000_000)[i % 2]} for i, n in enumerate(ups)]}
        if verb == "upnp-mappings":
            return 0, {"running": self.cfg.upnp is not None, "mappings": [
                {"proto": "udp", "external": 27015, "address": "192.168.4.120", "internal": 27015, "left": 5_400,
                 "description": "Game server"},
                {"proto": "tcp", "external": 32400, "address": "192.168.4.121", "internal": 32400, "left": None,
                 "description": "Media server"}]}
        if verb == "backup-status":
            b, day = self.cfg.backup, 86_400
            names = [(f"swirlgate-demo-{time.strftime('%Y%m%d', time.gmtime(now - i * day))}-031500.tar.gz", now - i * day)
                     for i in range(3)]
            return 0, {"applied": b is not None, "running": False, "nfs_client": "nfs-client" in self.installed, "folder": "demo",
                       "disks": [{"uuid": "4a21-9c07", "label": "BACKUP", "fstype": "exfat", "size": 64_000_000_000,
                                  "model": "USB Flash Disk", "problem": None}],
                       "state": {"last": {"at": now, "ok": True, "error": None, "archive": names[0][0]}, "good": now,
                                 "archives": [{"name": n, "size": 184_320, "at": at} for n, at in names]} if b else {}}
        if verb == "backup-run":
            return 0, {"started": True}
        if verb == "ddns-status":
            d = self.cfg.ddns
            return 0, {"enabled": d is not None, "secret_set": True, "name": d.name if d else None,
                       "provider": d.provider if d else None, "local": "198.51.100.2" if d else None, "problem": None,
                       "state": {"ok": True, "address": "198.51.100.2", "action": "unchanged",
                                 "checked_at": now - 1_800, "name": d.name, "provider": d.provider} if d else {}}
        if verb == "journal":
            return 0, journal_log.status(journal_run(now), *args)
        if verb == "actions-status":
            conn = db.connect(CONSOLE)
            try:
                return 0, {"live": [a.as_dict(now) for a in actions.live(conn, now)],
                           "recent": [a.as_dict(now) for a in actions.recent(conn, 50, now)]}
            finally:
                conn.close()
        if verb == "blocklist-update":
            return 0, self._blocklist_state(int(time.time()))
        if verb == "neighbours":
            return 0, {"error": None, "neighbours": demo_neighbours(self.cfg)}
        if verb in ("suricata-window", "suricata-host"):
            alerts = self("suricata-alerts")[1]["alerts"]
            if verb == "suricata-host":
                return 0, demo_host_alerts(alerts, args[1], now)
            return 0, {"available": True, "rows": [a | {"count": 1} for a in alerts], "complete": True, "covered_s": 900}
        if verb == "zeek-conns":
            return 0, demo_connections(args[0], now)
        if verb == "zeek-scans":
            return 0, {"available": True, "updated": now - 20, "window_s": 600, "truncated": False, "origins": [
                {"origin": "192.168.3.142", "responders": 2, "ports": 2, "conns": 9, "failed": 6, "last_at": now - 60,
                 "top_responders": ["192.168.4.111", "192.168.6.3"]},
                {"origin": "192.168.4.111", "responders": 1, "ports": 1, "conns": 14, "failed": 0, "last_at": now - 30,
                 "top_responders": ["192.168.6.6"]}]}
        if verb == "dns-queries":
            return 0, {"minutes": int(args[0]), "queries": 74, "unread": 0, "truncated": False, "clients": [
                {"client": ip, "queries": 31 + i, "top": [{"name": "www.example.org", "type": "A", "count": 17 + i},
                                                          {"name": "updates.example.net", "type": "AAAA", "count": 9}]}
                for i, (_, ip, _) in enumerate(LEASES)]}
        if verb == "suricata-alerts":
            ts = time.strftime("%Y-%m-%dT%H:%M:%S.123456Z", time.gmtime(now))
            return 0, {"alerts": [
                {"timestamp": ts, "in_iface": "nic2", "src_ip": "192.168.4.117", "src_port": 49222,
                 "dest_ip": "203.0.113.80", "dest_port": 443, "proto": "TCP",
                 "signature": "ET POLICY Possible Tunnelled HTTPS", "signature_id": 2032980,
                 "severity": 2, "category": "Potential Privacy Threat"},
                {"timestamp": ts, "in_iface": "nic1", "src_ip": "192.168.3.142", "src_port": 51337,
                 "dest_ip": "192.168.4.111", "dest_port": 22, "proto": "TCP",
                 "signature": "ET SCAN Potential SSH Scan", "signature_id": 2001281,
                 "severity": 1, "category": "Attempted Information Leak"},
                {"timestamp": ts, "in_iface": "nic2", "src_ip": "192.168.4.117", "src_port": 49223,
                 "dest_ip": "198.51.100.200", "dest_port": 80, "proto": "TCP",
                 "signature": "ET INFO Suspicious .onion Proxy over HTTP", "signature_id": 2027014,
                 "severity": 2, "category": "A Network Trojan was detected"}]}
        if verb == "ups-status":
            return 0, {"configured": False, "secret_set": False}
        if verb == "zeek-intel":
            names = [f.name for f in config.zeek_intel(self.cfg)]
            return 0, {"hours": 24, "available": True, "complete": True, "matches": {n: 2 for n in names},
                       "skipped": {n: 17 for n in names}}
        if verb == "zeek-status":
            return 0, {"nodes": [
                {"name": "logger", "type": "logger", "status": "running", "pid": 41102},
                {"name": "manager", "type": "manager", "status": "running", "pid": 41103},
                {"name": "proxy", "type": "proxy", "status": "running", "pid": 41104},
                {"name": "worker-iot", "type": "worker", "status": "running", "pid": 41105},
                {"name": "worker-home", "type": "worker", "status": "running", "pid": 41106},
                {"name": "worker-srv", "type": "worker", "status": "crashed", "pid": None}],
                "logs": [{"name": n, "bytes": b} for n, b in
                         (("conn", 812_340), ("dns", 231_004), ("http", 96_120), ("ssl", 61_777),
                          ("notice", 12_003), ("known_hosts", 8_112), ("software", 5_330))]}
        if verb == "metrics-status":
            on = bool(self.cfg.extra.get("metrics", {}).get("enabled"))
            return 0, {"configured": on, "units": {"swirlgate-node-exporter.service": "active",
                                                   "swirlgate-metrics.service": "active"} if on else {},
                       "missing": [], "elsewhere": [], "snapshot_age": 12 if on else None,
                       "last_scrape": now - 9 if on else None}
        if verb == "wg-status":
            keys = list(self.wg_keys.values())
            peers = {}
            if len(keys) > 0:
                peers[keys[0]] = {"endpoint": None, "latest_handshake": now - 47,
                                  "rx": 8_412_330, "tx": 1_204_881}
            if len(keys) > 1:
                peers[keys[1]] = {"endpoint": "fw.example.net:51820", "latest_handshake": now - 8,
                                  "rx": 441_002_114, "tx": 90_881_220}
            return 0, {"interfaces": [{"name": "wg0", "public_key": "E0rNTwqMbn6aVWkPN+DiY56ERYWji4q/GXhjXijRlD0=",
                                       "up": True, "listen_port": 51820, "peers": peers}]}
        if verb == "ntp-status":
            return 0, {"running": True,
                       "tracking": {"synced": True, "stratum": 2, "offset": 0.000812,
                                    "reference": "192.0.2.123", "leap": "Normal"},
                       "sources": [
                           {"name": "192.0.2.123", "state": "selected", "stratum": 1, "reach": 377},
                           {"name": "192.0.2.124", "state": "combined", "stratum": 1, "reach": 377},
                           {"name": "2.debian.pool.ntp.org", "state": "not combined", "stratum": 2,
                            "reach": 371}]}
        if verb == "unbound-status":
            return 0, {"active": True, "answered": True, "validating": True, "ms": 21, "error": None,
                       "queries": 18_204, "cached": 11_377, "failures": [
                           {"name": "www.example.org", "type": "A", "reason": "signature expired from 192.0.2.53"}]}
        if verb == "netflow-status":
            # made-up but shaped like pmacctd's stats line: the home link drops a little, the others
            # do not, which is the number an operator is meant to notice. pmacctd does not report how
            # many flows it exported, so that figure stays None here as it does in the real verb.
            nets = list(self.cfg.netflow.networks) if self.cfg.netflow else ["iot", "home", "srv"]
            return 0, {"configured": bool(self.cfg.netflow), "active": bool(self.cfg.netflow),
                       "collector": self.cfg.netflow.collector if self.cfg.netflow else None,
                       "instances": [{"network": n, "interface": f"br-{n}",
                                      "stats": {"received_by_interface": 441_002 + 91_000 * k,
                                                "dropped_by_interface": 7 if n == "home" else 0,
                                                "flows_exported": None, "records": None,
                                                "packets": None, "export_failures": None},
                                      "error": None} for k, n in enumerate(nets)]}
        if verb == "journal-status":
            on = bool(self.cfg.journal_export)
            return 0, {"configured": on, "active": on, "state": "active" if on else "inactive",
                       "substate": "running" if on else "dead", "restarts": 2 if on else 0,
                       "lines": (["systemd-journal-upload[41288]: Uploading to 192.0.2.10:19532...",
                                  "systemd-journal-upload[41288]: Failed to send, trying again in 30s: "
                                  "connection refused",
                                  "systemd-journal-upload[41288]: Resumed from saved cursor."]
                                 if on else ["Required --url=/-u option missing."]),
                       "error": None}
        if verb == "pppoe-status":
            return 0, {"password_set": False, "device": None, "up": False}
        if verb == "pppoe-password":
            return 0, {"set": True, "restarted": False}
        return 2, {"error": f"dev: no verb {verb!r}"}


def seed_console(cfg: config.Config, running_text: str) -> None:
    CONSOLE.mkdir(parents=True, exist_ok=True)
    conn = db.connect(CONSOLE)
    try:
        if users.count(conn) == 0:
            users.create_first_admin(conn, ADMIN, PASSWORD)
            users.create(conn, "viewer", "viewer-demo-pass", "viewer", actor=ADMIN)
            now = int(time.time())
            for actor, action, detail, ago in (
                    ("admin", "changes.apply", "pending", 6 * 3600),
                    ("admin", "changes.confirm", "kept", 6 * 3600 - 80),
                    ("viewer", "login.ok", "192.168.4.111", 3 * 3600),
                    ("admin", "user.create", "viewer (viewer)", 86_400)):
                conn.execute("INSERT INTO audit (actor, action, detail, at) VALUES (?, ?, ?, ?)",
                             (actor, action, detail, now - ago))
            seed_ai(conn, now)
    finally:
        conn.close()


def seed_ai(conn, now: int) -> None:
    """The AI add-on installed (its marker), two MCP tokens, and a brain paired, online, in monitoring,
    with a checkup and an incident report written by swirlagent's own code. Rows only: nothing here talks to a brain, and the token values are thrown away."""
    _write(marker("ai", SYSROOT).parent, "ai", "")
    for name, scope, made, used in (("laptop-agent", "config", 9 * 86_400, 140), ("status-board", "status", 3 * 86_400, 25)):
        mcp_tokens.create(conn, name, scope, actor=ADMIN)
        conn.execute("UPDATE mcp_tokens SET created_at = ?, last_used_at = ? WHERE name = ?",
                     (now - made, now - used, name))
        conn.execute("UPDATE audit SET at = ? WHERE action = 'mcp.token.create' AND detail LIKE ?",
                     (now - made, name + " %"))
    # The brain's story. Every line the console shows is written by swirlagent's own code from made-up inputs; only
    # the model's words are a model's: real verdicts from a test run, with every address, MAC, name and time replaced by
    # this demo's (MODEL_WORDS). Two incidents:
    #  - five hours ago, in management: tv-hall scanned and attacked the protected NAS; the verdict said real and
    #    urgent, the mode let the brain do nothing, so the owner got "NOT isolated …: a person should isolate it" and
    #    isolated it by hand;
    #  - twelve minutes ago, in monitoring: plug-kitchen sent an exploit at the NAS; the verdict said real and urgent,
    #    the brain raised defense and isolated it for 30 minutes ("Done: isolate_device …"), which still runs.
    stories = _brain_stories(now)
    late = stories[-1]
    conn.execute("INSERT INTO brain (id, name, token_hash, paired_at, paired_by, agent_version, last_seen_at, mode, "
                 "mode_since, mode_by, mode_reason, online, online_since, online_by, came_up) "
                 "VALUES (1, ?, ?, ?, ?, ?, ?, 'defense', ?, ?, ?, 1, ?, ?, 1)",
                 (BRAIN, "0" * 64, now - 4 * 86_400, ADMIN, os.environ.get("SHOTS_VERSION") or __version__, now - 3, late["at"], f"brain:{BRAIN}",
                  late["mode_reason"], now - 4 * 86_400, ADMIN))
    seed_actions(conn, now, stories)
    rows = [(65 * 60, "report", _checkup_report(now - 65 * 60))]
    for st in stories:
        rows += [(now - st["at"], "notify", n) for n in st["notify"]] + [(now - st["at"], "report", st["report"])]
        if st["closed"]:
            rows.append((now - st["at"] - CLOSED_AFTER, "report", st["closed"]))
    for ago, kind, args in sorted(rows, key=lambda r: -r[0]):
        if kind == "report":
            brain_reports.add(conn, actor=f"brain:{BRAIN}", now=now - ago, **args)
            # its audit row says when the report came, not when the demo was seeded
            conn.execute("UPDATE audit SET at = ? WHERE id = (SELECT MAX(id) FROM audit WHERE action = 'brain.report')",
                         (now - ago,))
        else:
            # the firewall's audit row of a brain message (swirlgate/mcp.py `_notify_locked`): title, never the text
            key = f"isolate {args['about']['isolate']} | " if args.get("about") else ""
            conn.execute("INSERT INTO audit (actor, action, detail, at) VALUES (?, ?, ?, ?)",
                         (f"brain:{BRAIN}", "brain.notify.act" if key else "brain.notify",
                          notify.shorten(f"{key}{args['severity']}: {args['title'].strip()}", 200), now - ago))


def _checkup_report(at: int) -> dict:
    """A plain checkup (no model words), by the agent's own rules over made-up reads of this demo box."""
    from swirlagent import checkup as ck
    stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(at - 3 * 3600))
    findings = ck._sorted(
        ck._doctor({"checks": [{"name": n, "level": lvl, "detail": d, "fix": f} for n, lvl, d, f in DOCTOR]})
        + ck._updates({"pending": 3, "security": 2, "security_age_s": 9 * 3600})
        + ck._backup({"configured": True, "last_success_age_s": 7 * 3600})
        + ck._actions({"live": []})
        + ck._mode({"mode": "monitoring", "since": stamp, "by": ADMIN}))
    run = ck.Checkup(findings=findings)
    return ck.report_args(run, ck.Delta(new=findings, resolved=[], first=False))


# A model's words from real verdicts (a test run), the addresses, MACs and names replaced
# by the demo's; cut where they spoke of what the demo does not have. Nothing else in the stories is a model's.
NAS, NAS_MAC = "192.168.6.3", "02:00:00:00:10:03"
MODEL_WORDS = {
    "tv-hall": {
        "summary": "Inside host 192.168.3.117 (iot) port-scanned the protected host 192.168.6.3 on 201 ports in 10 "
                   "minutes (201 conns, 200 failed) and sent one severity-1 exploit signature (SID 2019232, "
                   "Shellshock/CVE-2014-6271 header attempt) at it. Not a declared tester. Real attack behaviour "
                   "against a protected target; isolate the host.",
        "reasons": ["ids.severe: SID 2019232 (Attempted Administrator Privilege Gain, severity 1) from 192.168.3.117 "
                    "to 192.168.6.3, confirmed in a 30-minute alert read (severe_complete true).",
                    "zeek.scan: 201 connections to 201 distinct ports on the single responder 192.168.6.3, 200 failed "
                    "(100%) - a port sweep"]},
    "plug-kitchen": {
        "summary": "Inside host 192.168.3.142 (MAC 02:00:00:00:30:12) sent a severity-1 exploit signature (Suricata "
                   "SID 2019232, CVE-2014-6271/Shellshock attempt in headers) at 192.168.6.3, a host declared "
                   "protected in [actions]. Zeek confirms 2 direct connections to it, one failed. No tester "
                   "declaration. Real attack…",
        "reasons": ["ids.severe: SID 2019232 (severity 1) src 192.168.3.142 -> 192.168.6.3, count 1; 60-min read "
                    "complete, not truncated",
                    "Target 192.168.6.3 is protected in config ([actions] protected = 192.168.6.3, 02:00:00:00:10:03)",
                    "Zeek: 192.168.3.142 made 2 connections to the protected host, 1 failed - direct contact, not noise",
                    "No 'declared tester' flag for 192.168.3.142; the SID 2034635 banner alert is the target's own "
                    "reply, not exculpatory"]},
}


class _Recorder:
    """The firewall's side of the brain's calls, for the demo: takes every call and keeps notify, report, mode_set."""

    def __init__(self):
        self.calls = []

    def call(self, tool, args=None):
        self.calls.append((tool, dict(args or {})))
        return {"ok": True}

    def of(self, tool):
        return [a for t, a in self.calls if t == tool]


CLOSED_AFTER = 30 * 60      # an incident with no new signal is closed and reported after this long


def _brain_stories(now: int) -> list[dict]:
    """The two incidents through swirlagent's own verdict code (verdicts.with_verdict): its messages, its report, its
    mode change and the reason of its action, as the firewall would have received them. The older one is over and has
    its end report too (incident_report.run, from the record alone), which begins with how long the incident took."""
    from swirlagent import defense, incident_report, incidents, reports, verdicts
    from swirlagent.signals import Signal
    reports.reset()
    out = []
    for seq, (name, host, mac, ago, current, codes, answer_mode, acts) in enumerate((
            ("tv-hall", "192.168.3.117", "02:00:00:00:30:11", 5 * 3600, "management", ("ids.severe", "zeek.scan"),
             "stay", False),
            ("plug-kitchen", "192.168.3.142", "02:00:00:00:30:12", 12 * 60, "monitoring", ("ids.severe",),
             "defense", True)), start=1):
        at = now - ago
        inc = incidents.Incident(id=time.strftime("%Y%m%d", time.gmtime(at)) + f"-{seq:03d}", host=host,
                                 opened_at=at - 40, last_at=at - 40, codes={c: 5 for c in codes})
        inc.signals = [Signal(c, host, 5) for c in codes]
        # Its moments, as an agent keeps them: seen at the next look, judged about half a minute after the evidence
        inc.times = {"evidence_at": at - 40, "seen_at": at - 36, "triage_at": at - 35, "verdict_at": at - 2}
        words = MODEL_WORDS[name]
        answer = {"verdict": "real", "severity": "urgent", "mode": answer_mode, "summary": words["summary"],
                  "reasons": words["reasons"],
                  "actions": [{"kind": "isolate_device", "target": mac, "minutes": 30}] if acts else []}
        lines = None
        action = None
        if acts:
            action = {"kind": "isolate_device", "target": mac, "minutes": 30, "at": at,
                      "reason": f"{inc.id}: {defense.MODEL_REASON}"}
            p = defense.Proposal("isolate_device", mac, 30, defense.MODEL_REASON)
            lines = ["Done: " + p.text() + " (action {aid})"]       # the action's id is filled in by seed_actions
        ch = _Recorder()
        verdicts.with_verdict(ch, inc, answer, current, action_lines=lines, implied=None if acts else mac)
        mode_set = ch.of("mode_set")
        closed = None
        if not acts:        # long over: its end report, which begins with how long the incident took
            inc.not_doing({"kind": "isolate_device", "target": mac, "minutes": 30,
                           "why": defense.not_granted_why("isolate_device")})
            incident_report.run(ch, None, inc, at + CLOSED_AFTER)
            closed = ch.of("report")[1]
        out.append({"at": at, "name": name, "action": action, "notify": ch.of("notify"), "report": ch.of("report")[0],
                    "closed": closed, "mode_reason": mode_set[-1]["reason"] if mode_set else None})
    return out


def seed_actions(conn, now: int, stories: list[dict]) -> None:
    """Firewall → Actions: the brain's isolation (running, the reason the agent sends: `<incident>: the model's
    verdict`), a person's block and a person's one blocked path (running), and ended ones: among them the owner's own isolation of the device the brain
    could not act on in management. A person's reasons are theirs to type. The action's id goes into the brain's
    "Done:" lines."""
    early = stories[0]
    rows = [("block_ip", "198.51.100.23", 6, 60, ADMIN, "probing the web server", None, None, None),
            ("block_ip", "203.0.113.45", 300, 60, ADMIN, "SSH guessing from outside", 270, ADMIN, None),
            ("isolate_device", "02:00:00:00:30:11", (now - early["at"]) // 60 - 3, 30, ADMIN,
             "tv-hall: the brain could not act in management", None, None, None),
            ("block_ip", "192.0.2.77", 30 * 60, 240, ADMIN, "port scan across the WAN", None, None, None),
            ("block_pair", "192.168.3.117,203.0.113.80", 9, 120, ADMIN, "tv-hall: one server it should not talk to",
             None, None, None)]
    for st in stories:
        a = st["action"]
        if a:
            rows.append((a["kind"], a["target"], (now - a["at"]) // 60, a["minutes"], f"brain:{BRAIN}", a["reason"],
                         None, None, st))
    for kind, target, ago, minutes, actor, reason, released_ago, released_by, st in sorted(rows, key=lambda r: -r[2]):
        cur = conn.execute("INSERT INTO actions (kind, target, created_at, expires_at, actor, reason, released_at, "
                           "released_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                           (kind, target, now - ago * 60, now - ago * 60 + minutes * 60, actor, reason,
                            now - released_ago * 60 if released_ago else None, released_by))
        if st is not None:
            for args in st["notify"] + [st["report"]]:
                for k in ("text", "body"):
                    if k in args:
                        args[k] = args[k].replace("(action {aid})", f"(action {cur.lastrowid})")


def touch_brain() -> None:
    """The demo brain's heartbeat: the samplers call it, so the brain stays online while the console runs."""
    try:
        conn = db.connect(CONSOLE)
    except Exception:          # noqa: BLE001 — a demo nicety, never a reason for the sampler to stop
        return
    try:
        conn.execute("UPDATE brain SET last_seen_at = ? WHERE id = 1", (int(time.time()) - 2,))
        conn.commit()
    finally:
        conn.close()


def seed_all(cfg: config.Config, running_text: str) -> None:
    """Everything the demo box shows, under DEV (see use_dir)."""
    seed_sysfs(cfg)
    seed_sysinfo()
    seed_leases()
    seed_addon_summary()
    seed_history(running_text)
    seed_console(cfg, running_text)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--reset", action="store_true", help="wipe .dev/ and seed again")
    args = ap.parse_args()

    if args.reset:
        shutil.rmtree(DEV, ignore_errors=True)
    if not RUNNING.exists():
        RUNNING.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(DEMO_CONFIG, RUNNING)

    cfg, errors = config.loads(RUNNING.read_text())
    if errors:
        print("demo config does not validate:", file=sys.stderr)
        for e in errors:
            print("  " + str(e), file=sys.stderr)
        return 1

    seed_all(cfg, RUNNING.read_text())

    stage = Staging(CONSOLE, running=RUNNING, priv=DemoPriv(cfg))
    sampler = DemoSampler(SYSROOT)
    app = create_app(CONSOLE, stage, sys_root=SYSROOT, sampler=sampler)
    sampler.start()           # create_app only starts a sampler of its own making

    import uvicorn
    print(f"swirlgate dev console: http://{args.host}:{args.port}   login: {ADMIN} / {PASSWORD}")
    if args.host not in ("127.0.0.1", "::1", "localhost"):
        print(f"warning: fixed dev passwords are exposed on the network (host {args.host})")
    print(f"state: {DEV}  (--reset to seed again)")
    uvicorn.run(app, host=args.host, port=args.port, log_level="warning")
    return 0


if __name__ == "__main__":
    sys.exit(main())
