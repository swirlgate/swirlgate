"""The box's neighbour table, for the brain (via `swirlgate-priv neighbours`): the IPv4 ARP and IPv6 NDP
entries the kernel holds (`ip -j neigh show`), reduced to fixed fields: the interface, the address, the MAC and
the state. A device with a static address has no DHCP lease, but the firewall still knows its MAC from here.

Every field is checked the netparse way: the address must be plain text and is rebuilt from its
number, the MAC must be six lower-case hex pairs (and neither all zeros nor a group address), the interface name
is a closed set of characters, the state one of the kernel's names. An entry without a MAC (FAILED, INCOMPLETE)
says nothing about a device and is dropped. Which interfaces are inside networks is the MCP tool's business: this
reads them all. Nothing here is device-chosen text.

The console itself cannot ask: its sandbox has no AF_NETLINK (swirlgate-web.service)."""
from __future__ import annotations

import json
import re
import subprocess
from collections.abc import Callable

from swirlgate import netparse

MAX_ENTRIES = 4096
IFNAME = re.compile(r"[A-Za-z0-9._-]{1,15}")
STATES = ("reachable", "stale", "delay", "probe", "permanent", "noarp")


def _mac(value) -> str | None:
    if not isinstance(value, str):
        return None
    mac = value.strip().lower()
    if netparse.MAC_ELEMENT.fullmatch(mac) is None or mac == "00:00:00:00:00:00" or int(mac[:2], 16) & 1:
        return None
    return mac


def _state(value) -> str | None:
    names = value if isinstance(value, list) else [value]
    for n in names:
        if isinstance(n, str) and n.lower() in STATES:
            return n.lower()
    return None


def parse(text: str) -> list[dict]:
    """`ip -j neigh show` → [{dev, address, mac, state}], anything malformed dropped."""
    try:
        rows = json.loads(text or "[]")
    except ValueError:
        return []
    out: list[dict] = []
    for r in rows if isinstance(rows, list) else []:
        if not isinstance(r, dict) or not isinstance(r.get("dev"), str) or IFNAME.fullmatch(r["dev"]) is None:
            continue
        try:
            address = str(netparse.parse_addr(r.get("dst")))
        except (ValueError, TypeError):
            continue
        mac, state = _mac(r.get("lladdr")), _state(r.get("state"))
        if mac is None or state is None:
            continue
        out.append({"dev": r["dev"], "address": address, "mac": mac, "state": state})
        if len(out) >= MAX_ENTRIES:
            break
    return out


def status(run: Callable[[list[str]], subprocess.CompletedProcess]) -> dict:
    try:
        r = run(["ip", "-j", "neigh", "show"])
    except (OSError, subprocess.SubprocessError):
        return {"error": "ip neigh did not answer", "neighbours": []}
    if r.returncode != 0 or not isinstance(r.stdout, str):
        return {"error": "ip neigh did not answer", "neighbours": []}
    return {"error": None, "neighbours": parse(r.stdout)}


# One bounded probe for an address the table does not hold.

PROBE_WAIT_S = 1.5          # how long the probe waits for the kernel's ARP/NDP answer
PROBE_STEP_S = 0.1
PROBE_PORT = 9              # discard: the datagram only makes the kernel resolve the address; nothing answers it


def _send(address: str) -> None:
    """One UDP datagram to the address: the kernel resolves its link-layer address first (one ARP request, or an IPv6
    neighbour solicitation) on the interface its route names. Nothing listens; nothing is expected back."""
    import socket
    fam = socket.AF_INET6 if ":" in address else socket.AF_INET
    with socket.socket(fam, socket.SOCK_DGRAM) as s:
        s.setblocking(False)
        try:
            s.sendto(b"", (address, PROBE_PORT))
        except OSError:
            pass


def probe(address: str, run: Callable[[list[str]], subprocess.CompletedProcess], *, nets: list | None = None,
          devices: set[str] | None = None, send: Callable[[str], None] | None = None,
          sleep: Callable[[float], None] | None = None, wait_s: float = PROBE_WAIT_S) -> dict:
    """A static-address device that talks only to other inside hosts never makes the box resolve it, and an
    isolate flushes its entry, so the table has no MAC for it and nothing can isolate it. Here: only for an
    address in one of the inside networks (`nets`) whose route is direct, on one of their devices (`devices`),
    and not the box's own (`ip route get`: no gateway, not local), one datagram makes the kernel ask for it,
    then the table is read again for up to `wait_s`. Returns
    {"error", "probed", "dev", "neighbours"} (the entries of that address with a MAC); never raises."""
    import ipaddress
    import time
    sleep = sleep or time.sleep
    send = send or _send
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return {"error": "not an address", "probed": False, "neighbours": []}
    if ip.is_multicast or ip.is_loopback or ip.is_unspecified or ip.is_link_local or \
            (ip.version == 4 and ip == ipaddress.IPv4Address("255.255.255.255")):
        return {"error": "not a device address", "probed": False, "neighbours": []}
    addr = str(ip)
    if nets is not None and not any(ip.version == n.version and ip in n for n in nets):
        return {"error": None, "probed": False, "why": "not in an inside network", "neighbours": []}
    try:
        r = run(["ip", "-j", "route", "get", addr])
        routes = json.loads(r.stdout or "[]") if r.returncode == 0 else []
    except (OSError, subprocess.SubprocessError, ValueError):
        routes = []
    route = routes[0] if isinstance(routes, list) and routes and isinstance(routes[0], dict) else None
    dev = route.get("dev") if route else None
    if not isinstance(dev, str) or IFNAME.fullmatch(dev) is None or route.get("gateway") or \
            route.get("type") in ("local", "broadcast", "multicast", "unreachable", "blackhole", "prohibit") or \
            (devices is not None and dev not in devices):
        return {"error": None, "probed": False, "why": "not on a network the box is directly on", "neighbours": []}

    def mine() -> list[dict]:
        st = status(run)
        return [e for e in st["neighbours"] if e["address"] == addr and e["dev"] == dev]
    found = mine()
    if found:
        return {"error": None, "probed": False, "dev": dev, "neighbours": found}
    send(addr)
    waited = 0.0
    while waited < wait_s:
        sleep(PROBE_STEP_S)
        waited += PROBE_STEP_S
        found = mine()
        if found:
            break
    return {"error": None, "probed": True, "dev": dev, "neighbours": found}
