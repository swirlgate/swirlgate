"""Canary: a decoy address and decoy ports, seen through nftables log rules only.

Nothing listens. The ruleset logs what touches an address or a port that no device has a reason to use, the
box's own policy answers it exactly as it did before, and `look` (run every minute by swirlgate-canary.timer)
turns the log lines into hits: one audit row (`canary.hit`) and one notice per source per window.

What is seen, and where:

  arp      `table arp swirlgate` (its own file, FILE): a who-has for the decoy address. Every device that wants
           to talk to an address on its own network asks for it first, whatever it sends afterwards (ping, a
           connect scan, an ARP sweep, a worm), and an address nobody holds is never answered, so the packet
           itself is never sent. The inet family does not see ARP, which is why this is a table of its own.
           The file exists only while there is a decoy address; `load` (the firewall's reload and boot) puts
           it in the kernel, or removes the table when the file is gone, so taking the section out also takes
           the rules out at the next apply.
  address  `forward`: a packet routed towards the decoy address from another network (ARP is not involved
           when the sender is not on the decoy's own network).
  port     `input_<zone>`: a new connection or datagram to a decoy port on the box's own address, received on
           one of the listed networks.

  wan      `input_<zone>` of every uplink: a TCP SYN to one of `wan_tcp_ports` on the box's own address. Only a
           bare SYN, never UDP: with CrowdSec on, this line bans its source (packaging/crowdsec/), and a source
           address on the internet costs nothing to forge. Sources the box must never ban are in
           `never_ban` and in the whitelist parser shipped with the scenario.

None of the rules has a verdict, so the policy that answered before still answers: a closed port is
refused (or dropped) as the zone says, an address nobody holds stays silent. The log line carries the source
address and, from the packet's own link header, its MAC.

A flood is bounded twice: one entry per source in a dynamic set (6 lines a minute, 10 at once, the set holds
4096 sources and forgets one after 10 minutes), and 20 lines a second for all sources together. When the set is
full a new source is not logged until an old one expires: the journal never grows with the attacker's effort.

The internet side has a set of its own, so that its scanners cannot fill the one the inside rules use, and a much
lower limit for all sources together (one line a second, 20 at once): with CrowdSec each line is a ban, and a sender
that forges its sources is a new source with every packet, which no limit per source holds. Its
touches are never notified: the internet tries common ports all day, and nobody can act on that. They are summed
into one audit row per WAN_WINDOW for all sources (the first touch is written at once); STATE holds what waits for
the next row, and the console reads it.

Reading: `journalctl -k` for the prefixes since the last line read (STATE keeps the time), IPv4 only. A
source is one hit per WINDOW seconds, whatever it touched (the first read of a source counts what that read
saw: how many touches and which of the decoys). The hit goes in the console's audit log, with the device's name
when the DHCP leases know the address, and out as one `system` notice. The audit row is also what the brain's
`events` call hands over; a rule of its own on the brain's side is not part of this module.

Every field in a log line is parsed and rebuilt (an address from its number, a MAC from six hex pairs, a port
from digits): nothing a device chose is copied into the audit log or the notice, except its DHCP host name, which
is cut to printable characters first."""
from __future__ import annotations

import ipaddress
import json
import re
import shutil
import subprocess
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from swirlgate import config
from swirlgate.config import Config, Network

FILE = Path("/run/swirlgate/nftables-canary.nft")
STATE = Path("/var/lib/swirlgate/canary.json")
ARP_TABLE = "arp swirlgate"
SET = "canary_src"
PREFIX_ADDRESS = "swirlgate-canary-address "
PREFIX_ARP = "swirlgate-canary-arp "
PREFIX_PORT = "swirlgate-canary-port "
PREFIX_WAN = "swirlgate-canary-wan "
WAN_SET = "canary_wan_src"
WAN_SET_SIZE = 65535
STEM = "swirlgate-canary-"

PER_SOURCE = "6/minute"
PER_SOURCE_BURST = 10
ALL_SOURCES = "20/second"
ALL_SOURCES_BURST = 50
WAN_ALL_SOURCES = "1/second"      # each line of the internet side is a ban, and its source can be forged: this is the ban rate
WAN_ALL_SOURCES_BURST = 20
SET_SIZE = 4096
SET_TIMEOUT = "10m"

WINDOW = 600               # seconds: a source is one hit per window
LOOKBACK = 600             # seconds read back the first time
MAX_LINES = 20000          # kernel lines of one read
MAX_SOURCES = 50           # sources of one read
MAX_WHAT = 5               # distinct things named in one hit
WAN_WINDOW = 86400         # seconds: the internet side writes one row in this time at most
MAX_WAN_SOURCES = 5000     # distinct internet sources counted for one row
MAX_WAN_NAMED = 5          # addresses named in the internet side's one report

AUDIT_ACTION = "canary.hit"
AUDIT_ACTOR = "canary"
AUDIT_ACTOR_WAN = "canary-wan"     # the internet side's rows, so the console can list them apart
SOURCE = "swirlgate-canary"
CONSOLE_GROUP = "swirlgate"

_LOG = ('log prefix "{prefix}" level info{flags} comment "canary"')


def _spec_ranges(spec) -> list[tuple[int, int]]:
    """"23,5000-5010" → [(23, 23), (5000, 5010)]; [] for anything that is not a port list."""
    if not isinstance(spec, str) or not config.PORTSPEC_RE.match(spec):
        return []
    out = []
    for part in spec.split(","):
        lo, _, hi = part.partition("-")
        out.append((int(lo), int(hi or lo)))
    return out


def _inside(n: Network) -> bool:
    """A network with devices behind it: a static address and no way out of the box."""
    return n.proto == "static" and n.address is not None and not n.gateway and not n.v6_uplink


def inside_networks(cfg: Config) -> list[Network]:
    """The networks a decoy can live in: the ones with devices behind them (the choice the console offers)."""
    return [n for n in cfg.networks if _inside(n) and _iface(n) is not None]


def _iface(n: Network):
    try:
        return n.interface
    except ValueError:
        return None


def decoy_address(cfg: Config) -> ipaddress.IPv4Address | None:
    c = cfg.canary
    if c is None or not c.address:
        return None
    try:
        a = ipaddress.ip_address(c.address)
    except ValueError:
        return None
    return a if a.version == 4 else None


def decoy_network(cfg: Config) -> Network | None:
    """The network the decoy address lies in."""
    a = decoy_address(cfg)
    if a is None:
        return None
    for n in cfg.networks:
        i = _iface(n)
        if _inside(n) and i is not None and a in i.network:
            return n
    return None


def port_networks(cfg: Config) -> list[Network]:
    """The networks whose own address carries the decoy ports, in the config's order."""
    c = cfg.canary
    if c is None or not (_spec_ranges(c.tcp_ports) or _spec_ranges(c.udp_ports)) or not isinstance(c.networks, list):
        return []
    return [n for n in cfg.networks if n.name in c.networks]


# --- the internet side ------------------------------------------------------------------------------

def wan_ports(cfg: Config) -> list[tuple[int, int]]:
    """The TCP decoy ports of the internet side; [] when there are none."""
    return [] if cfg.canary is None else _spec_ranges(cfg.canary.wan_tcp_ports)


def wan_networks(cfg: Config) -> list[Network]:
    """The uplinks whose own address carries the internet side's decoy ports."""
    return config.uplinks(cfg) if wan_ports(cfg) else []


def never_ban(cfg: Config) -> list[str]:
    """What the configuration names that a touch on the internet side must never ban: the box's own static
    uplink addresses, the static gateways, the DNS servers given by address and those of [[dns.doh]], the
    addresses [multiwan] probes, and the WireGuard and IPsec peers given by address. What an uplink learns by
    itself is read from the system (`learnt_addresses`)."""
    values = []
    for n in config.uplinks(cfg):
        i = _iface(n)
        values += [str(i.ip)] if i is not None else []
        values += [n.gateway] if n.gateway else []
    for server in cfg.dns.upstream if isinstance(cfg.dns.upstream, list) else []:
        values.append(str(server).split("#")[0])          # dnsmasq's form: address, or address#port
    values += [d.ip for d in cfg.dns.doh]
    values += cfg.multiwan.probe_targets if cfg.multiwan is not None else []
    values += [str(p.endpoint).rpartition(":")[0] for p in cfg.wireguard_peers if p.endpoint]    # host:port
    values += [t.remote for t in cfg.ipsec]               # a host name is no address and is left out below
    out = []
    for v in values:
        try:
            out.append(str(ipaddress.ip_network(v)))
        except (ValueError, TypeError):
            continue
    return sorted(set(out))


def learnt_addresses(run: "Run", resolv: Path | None = None) -> list[str]:
    """The box's addresses, the peers of its point-to-point links, the gateways of its default routes and the
    DNS servers its uplinks learnt, as they are now. What cannot be read is left out."""
    from swirlgate import uplink_dns
    values: list[str] = []
    for argv, pick in ((["ip", "-j", "-4", "route", "show", "table", "all", "default"],
                        lambda e: [e.get("gateway")] + [h.get("gateway") for h in e.get("nexthops", [])]),
                       (["ip", "-j", "-4", "addr", "show", "scope", "global"],
                        lambda e: [x for a in e.get("addr_info", []) for x in (a.get("local"), a.get("address"))])):
        try:
            r = run(argv)
            entries = json.loads(r.stdout or "[]") if r.returncode == 0 else []
            values += [v for e in entries for v in pick(e)]
        except (OSError, subprocess.SubprocessError, ValueError, AttributeError, TypeError):
            continue
    try:
        text = (uplink_dns.OUT if resolv is None else resolv).read_text()
        values += [f[1] for f in (line.split() for line in text.splitlines()) if len(f) > 1 and f[0] == "nameserver"]
    except (OSError, UnicodeDecodeError):
        pass
    out = set()
    for v in values:
        try:
            a = ipaddress.ip_address(v)
        except (ValueError, TypeError):
            continue
        if not (a.is_loopback or a.is_unspecified or a.is_link_local):
            out.add(str(ipaddress.ip_network(a)))
    return sorted(out)


def _wan_served(cfg: Config, zone: str) -> list[tuple[str, int, int, str]]:
    """What the box answers, or may, to a source on the internet through an uplink in `zone`."""
    from swirlgate.modules import upnp
    out = _served(cfg, zone)
    if cfg.upnp is not None:
        out.append(("tcp", upnp.HTTP_PORT, upnp.HTTP_PORT, "UPnP"))
    for r in cfg.rules:
        if (r.src == zone and r.dest is None and r.target == "accept" and not r.src_ip and not r.dest_port
                and r.proto in ("any", "tcp")):
            out.append(("tcp", 1, 65535, f"the rule {r.name}, which accepts every port from '{zone}'"))
    return out


def _wan_problems(cfg: Config) -> list[tuple[str, str]]:
    spec, key = cfg.canary.wan_tcp_ports, "canary.wan_tcp_ports"
    if not spec:
        return []
    if config.zero_led_port(spec):
        return [(key, config.ZERO_LED_PORT)]
    if not config.PORTSPEC_RE.match(spec) or any(not 1 <= int(x) <= 65535 for x in re.split(r"[,-]", spec)):
        return [(key, "ports 1-65535 like \"23\", \"23,3389\" or \"5000-5010\"")]
    if not config._ranges_ascend(spec):
        return [(key, "a range goes up: \"80-90\", not \"90-80\"")]
    nets = config.uplinks(cfg)
    if not nets:
        return [(key, "there is no uplink: these ports are on the box's address towards the internet")]
    out = []
    crowdsec = cfg.extra.get("crowdsec")
    if isinstance(crowdsec, dict) and crowdsec.get("outbound") is True:
        out.append((key, "cannot be used while crowdsec.outbound is true: one packet with a forged source bans that "
                         "address, and the box and its networks could then not reach it; turn outbound off or take "
                         "these ports out"))
    for n in nets:
        for lo, hi in _spec_ranges(spec):
            for proto, slo, shi, what in _wan_served(cfg, n.zone):
                if proto == "tcp" and lo <= shi and slo <= hi:
                    out.append((key, f"tcp/{max(lo, slo)} is used by {what} on network '{n.name}'"))
                    break
    return out


# --- what the box really serves ----------------------------------------------------------------------

def _served(cfg: Config, zone: str) -> list[tuple[str, int, int, str]]:
    """(proto, first port, last port, what) the box answers on its inside side, or may, for a network in `zone`.
    Conservative on purpose: a port in this list is never a decoy, whether or not the zone's policy lets it
    through today."""
    from swirlgate.modules import dhcp, metrics, openvpn
    out = [("tcp", config.CONSOLE_PORT, config.CONSOLE_PORT, "the console"), ("tcp", 22, 22, "SSH"),
           ("tcp", 53, 53, "DNS"), ("udp", 53, 53, "DNS"), ("udp", 67, 68, "DHCP"), ("udp", 123, 123, "NTP"),
           ("udp", 5353, 5353, "mDNS"), ("tcp", 8080, 8080, "the CrowdSec local API"),
           ("tcp", config.BRAIN_PROXY_PORT, config.BRAIN_PROXY_PORT, "the brain's update proxy"),
           ("udp", 500, 500, "IPsec"), ("udp", 4500, 4500, "IPsec")]
    for i, _ in enumerate(cfg.dns.policy):
        port = dhcp.policy_port(i)
        out += [("tcp", port, port, "a DNS policy"), ("udp", port, port, "a DNS policy")]
    for w in cfg.wireguard:
        if isinstance(w.listen_port, int) and not isinstance(w.listen_port, bool):
            out.append(("udp", w.listen_port, w.listen_port, f"WireGuard {w.name}"))
    ovpn = openvpn.settings(cfg)
    if ovpn is not None and isinstance(ovpn.port, int) and not isinstance(ovpn.port, bool):
        out.append((str(ovpn.proto), ovpn.port, ovpn.port, "the OpenVPN server"))
    if any(n.zone == zone for n in metrics.listed(cfg)):
        out += [("tcp", port, port, "the metrics exporters") for port in metrics.PORTS]
    for r in cfg.redirects:
        if r.src == zone and r.proto in ("tcp", "udp"):
            for lo, hi in _spec_ranges(r.src_dport):
                out.append((r.proto, lo, hi, f"the port forwarding {r.name}"))
    for r in cfg.rules:
        if r.src == zone and r.dest is None and r.target == "accept" and r.proto in ("tcp", "udp") and r.dest_port:
            for lo, hi in _spec_ranges(r.dest_port):
                out.append((r.proto, lo, hi, f"the rule {r.name}"))
    return out


def problems(cfg: Config) -> list[tuple[str, str]]:
    """(key, message) for `cfg.canary`, as config.validate reports them. Judges what the section says against
    the rest of the file, never the system."""
    from swirlgate.config import _ip
    c = cfg.canary
    out: list[tuple[str, str]] = []
    if c is None:
        return out
    for key in ("address", "tcp_ports", "udp_ports", "wan_tcp_ports"):
        v = getattr(c, key)
        if v is not None and not isinstance(v, str):
            out.append((f"canary.{key}", "text (a quoted string)"))
            return out
    if not isinstance(c.networks, list) or any(not isinstance(x, str) for x in c.networks):
        return [("canary.networks", "a list of network names")]
    ports = {"tcp": c.tcp_ports, "udp": c.udp_ports}
    have_ports = any(v for v in ports.values())
    out += _wan_problems(cfg)
    if not c.address and not have_ports and not c.wan_tcp_ports:
        return [("canary", "needs an address, ports, or both (address = \"192.168.10.250\", tcp_ports = \"23,3389\")")]

    if c.address:
        a = _ip(c.address)
        if a is None:
            out.append(("canary.address", "an IPv4 address"))
        else:
            net = next((n for n in cfg.networks if _inside(n) and _iface(n) is not None and a in _iface(n).network), None)
            if net is None:
                out.append(("canary.address", "is not inside any network of this box that has devices behind it "
                                              "(a static network that is not an uplink)"))
            else:
                p = _iface(net).network
                if a == p.network_address or a == p.broadcast_address:
                    out.append(("canary.address", f"is the network or broadcast address of {p}"))
                for n in cfg.networks:
                    i = _iface(n)
                    if i is not None and i.ip == a:
                        out.append(("canary.address", f"is the box's own address on network '{n.name}'"))
                for w in cfg.wireguard:
                    if w.address and _ip(w.address.split("/")[0]) == a:
                        out.append(("canary.address", f"is the address of WireGuard interface '{w.name}'"))
                if cfg.brain is not None and cfg.brain.address and _ip(cfg.brain.address) == a:
                    out.append(("canary.address", "is the brain's address"))
                for h in cfg.hosts:
                    if _ip(h.ip) == a:
                        out.append(("canary.address", f"is the static lease of '{h.name}'"))
                d = cfg.dhcp.get(net.name)
                if d is not None and isinstance(d.start, int) and isinstance(d.limit, int):
                    base = int(p.network_address)
                    if base + d.start <= int(a) <= base + d.start + d.limit - 1:
                        out.append(("canary.address", f"lies in the DHCP pool of network '{net.name}': a device will "
                                                      "be given it"))
                for r in cfg.redirects:
                    if _ip(r.dest_ip) == a:
                        out.append(("canary.address", f"is the target of the port forwarding '{r.name}'"))
                for rec in cfg.dns_records:
                    if _ip(rec.ip) == a:
                        out.append(("canary.address", f"is the address of the DNS record '{rec.name}'"))

    for proto, spec in ports.items():
        if spec is None or spec == "":
            continue
        if config.zero_led_port(spec):
            out.append((f"canary.{proto}_ports", config.ZERO_LED_PORT))
        elif not config.PORTSPEC_RE.match(spec) or any(not 1 <= int(x) <= 65535 for x in re.split(r"[,-]", spec)):
            out.append((f"canary.{proto}_ports", "ports 1-65535 like \"23\", \"23,3389\" or \"5000-5010\""))
        elif not config._ranges_ascend(spec):
            out.append((f"canary.{proto}_ports", "a range goes up: \"80-90\", not \"90-80\""))
    if have_ports and not c.networks:
        out.append(("canary.networks", "the networks whose own address carries the decoy ports (needed with ports)"))
    if c.networks and not have_ports:
        out.append(("canary.networks", "is for the decoy ports: set tcp_ports or udp_ports, or drop it"))
    if len(set(c.networks)) != len(c.networks):
        out.append(("canary.networks", "a network is listed twice"))
    bad_ports = any(f"canary.{p}_ports" in {k for k, _ in out} for p in ports)
    for name in c.networks:
        n = cfg.network(name)
        if n is None:
            out.append(("canary.networks", f"no network named '{name}'"))
        elif not _inside(n):
            out.append(("canary.networks", f"network '{name}' is an uplink or has no static address: the decoy "
                                           "ports are for the networks with devices behind them"))
        elif cfg.brain is not None and cfg.brain.link == "direct" and cfg.brain.network == name:
            out.append(("canary.networks", f"network '{name}' is the brain's own link"))
        elif not bad_ports:
            for proto, spec in ports.items():
                for lo, hi in _spec_ranges(spec):
                    for sproto, slo, shi, what in _served(cfg, n.zone):
                        if sproto == proto and lo <= shi and slo <= hi:
                            out.append((f"canary.{proto}_ports", f"{proto}/{max(lo, slo)} is used by {what} on "
                                                                 f"network '{name}'"))
                            break
    return out


# --- the rules ---------------------------------------------------------------------------------------

def _meter(key: str) -> str:
    return f"add @{SET} {{ {key} limit rate {PER_SOURCE} burst {PER_SOURCE_BURST} packets }}"


def _all_sources(rate: str = ALL_SOURCES, burst: int = ALL_SOURCES_BURST) -> str:
    return f"limit rate {rate} burst {burst} packets"


def needs_inet(cfg: Config) -> bool:
    return decoy_address(cfg) is not None or bool(port_networks(cfg)) or bool(wan_networks(cfg))


def set_lines(cfg: Config) -> list[str]:
    """The per-source sets of the inet table: dynamic, so the rules add to them."""
    sets = []
    if decoy_address(cfg) is not None or port_networks(cfg):
        sets.append((SET, SET_SIZE))
    if wan_networks(cfg):
        sets.append((WAN_SET, WAN_SET_SIZE))
    return [line for name, size in sets
            for line in (f"\tset {name} {{", "\t\ttype ipv4_addr", f"\t\tsize {size}",
                         "\t\tflags dynamic, timeout", f"\t\ttimeout {SET_TIMEOUT}", "\t}", "")]


def forward_rules(cfg: Config) -> list[str]:
    """In `forward`, after the counters and before `established`: a new flow routed to the decoy address."""
    a = decoy_address(cfg)
    if a is None:
        return []
    return [f"ip daddr {a} ct state new {_meter('ip saddr')} {_all_sources()} "
            + _LOG.format(prefix=PREFIX_ADDRESS, flags=" flags ether")]


def input_rules(cfg: Config, zone: str) -> list[str]:
    """First in `input_<zone>`: a new flow to a decoy port on the box's own address, from the zone's listed networks
    and, on an uplink, a SYN to a decoy port of the internet side."""
    c = cfg.canary
    if c is None:
        return []
    out = []
    nets = [n for n in port_networks(cfg) if n.zone == zone]
    if nets:
        for proto, spec in (("tcp", c.tcp_ports), ("udp", c.udp_ports)):
            if _spec_ranges(spec):
                out.append(f"iifname {_devices(nets)} ct state new {proto} dport {_port_set(spec)} "
                           f"{_meter('ip saddr')} {_all_sources()} "
                           + _LOG.format(prefix=PREFIX_PORT, flags=" flags ether"))
    wan = [n for n in wan_networks(cfg) if n.zone == zone]
    if wan:
        # A SYN and nothing else: connection tracking also calls a late reply or backscatter new. No link header
        # in the line: on an uplink its MAC is the next router's, or there is none.
        out.append(f"iifname {_devices(wan)} ct state new tcp dport {_port_set(c.wan_tcp_ports)} "
                   f"tcp flags & (fin | syn | rst | ack) == syn fib saddr type != local "
                   f"add @{WAN_SET} {{ ip saddr limit rate {PER_SOURCE} burst {PER_SOURCE_BURST} packets }} "
                   f"{_all_sources(WAN_ALL_SOURCES, WAN_ALL_SOURCES_BURST)} " + _LOG.format(prefix=PREFIX_WAN, flags=""))
    return out


def _devices(nets: list[Network]) -> str:
    devs = [n.device for n in nets]
    return f'"{devs[0]}"' if len(devs) == 1 else "{ " + ", ".join(f'"{d}"' for d in devs) + " }"


def _port_set(spec: str) -> str:
    return spec if "," not in spec else "{ " + ", ".join(spec.split(",")) + " }"


def render_file(cfg: Config) -> str | None:
    """`nftables-canary.nft`: the ARP table of the decoy address, None without one."""
    a, net = decoy_address(cfg), decoy_network(cfg)
    if a is not None and net is not None:
        L = [config_header(), "", f"table {ARP_TABLE}", f"delete table {ARP_TABLE}"]
        L += ["", f"table {ARP_TABLE} {{", f"\tset {SET} {{", "\t\ttype ether_addr", f"\t\tsize {SET_SIZE}",
              "\t\tflags dynamic, timeout", f"\t\ttimeout {SET_TIMEOUT}", "\t}", "",
              "\tchain input {", "\t\ttype filter hook input priority filter; policy accept;",
              # A device that already holds the address announces itself (its own address as sender): that is
              # a live device, which doctor says, not a touch.
              f'\t\tiifname "{net.device}" arp operation request arp daddr ip {a} arp saddr ip != {a} '
              f"{_meter('ether saddr')} {_all_sources()} " + _LOG.format(prefix=PREFIX_ARP, flags=""),
              "\t}", "}"]
        return "\n".join(L) + "\n"
    return None


def load(run: Run | None = None, path: Path | None = None) -> int:
    """Put the ARP table in the kernel, or take it out when its file is gone. 0 when nft took it."""
    from swirlgate.modules.firewall import NFT
    run = run or _run
    path = FILE if path is None else path
    argv = [NFT, "-f", str(path)] if path.exists() else [NFT, "destroy", "table", *ARP_TABLE.split()]
    try:
        r = run(argv)
    except (OSError, subprocess.SubprocessError) as e:
        print(f"swirlgate canary: nft did not run: {e}", file=sys.stderr)
        return 1
    if r.returncode:
        print(f"swirlgate canary: nft refused: {(r.stderr or '').strip()[:300]}", file=sys.stderr)
    return r.returncode


def config_header() -> str:
    from swirlgate.modules.firewall import HEADER
    return HEADER


# --- reading the log ---------------------------------------------------------------------------------

_MAC = re.compile(r"^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$")
_LINE = re.compile(r"^(?P<ts>\d{9,11}(?:\.\d+)?)\s+\S+\s+kernel:\s+(?:\[[^\]]*\]\s+)?"
                   r"(?P<prefix>swirlgate-canary-(?:address|arp|port|wan)) (?P<rest>.*)$")


@dataclass(frozen=True)
class Touch:
    at: float
    kind: str                 # address | arp | port | wan
    source: str | None        # IPv4 address; None for an ARP probe (sender 0.0.0.0)
    mac: str | None
    what: str                 # "decoy address 192.0.2.250", "tcp/23"


def _fields(rest: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for tok in rest.split():
        k, eq, v = tok.partition("=")
        if eq and k not in out:
            out[k] = v
    return out


def _addr(value) -> str | None:
    try:
        a = ipaddress.ip_address(value)
    except (ValueError, TypeError):
        return None
    return str(a) if a.version == 4 else None


def _mac(value) -> str | None:
    v = (value or "").lower()
    if _MAC.match(v) and v != "00:00:00:00:00:00" and not int(v[:2], 16) & 1:
        return v
    return None


def parse_line(line: str) -> Touch | None:
    """One `journalctl -o short-unix` line of the kernel → what was touched, or None for any other line."""
    m = _LINE.match(line.rstrip())           # not the start: journalctl indents the later lines of one message
    if m is None:
        return None
    f = _fields(m["rest"])
    kind = m["prefix"].rsplit("-", 1)[1]
    at = float(m["ts"])
    if kind == "arp":
        if f.get("OPCODE") not in (None, "1"):
            return None
        src, dst, mac = _addr(f.get("IPSRC")), _addr(f.get("IPDST")), _mac(f.get("MACSRC"))
        if dst is None:
            return None
        src = None if src in (None, "0.0.0.0") else src
        return Touch(at, kind, src, mac, f"decoy address {dst}")
    src, dst = _addr(f.get("SRC")), _addr(f.get("DST"))
    if src is None or dst is None:
        return None
    if kind == "wan":
        port = f.get("DPT", "")
        if f.get("PROTO") != "TCP" or not port.isdigit() or not 1 <= int(port) <= 65535:
            return None
        return Touch(at, kind, src, None, f"tcp/{int(port)}")
    raw = f.get("MAC", "")
    mac = _mac(raw[18:35]) if len(raw) >= 41 else None        # destination, source, type: 6 + 6 + 2 bytes
    if kind == "address":
        return Touch(at, kind, src, mac, f"decoy address {dst}")
    proto = (f.get("PROTO") or "").lower()
    port = f.get("DPT", "")
    if proto not in ("tcp", "udp") or not port.isdigit() or not 1 <= int(port) <= 65535:
        return None
    return Touch(at, kind, src, mac, f"{proto}/{int(port)}")


@dataclass
class Hit:
    source: str | None
    mac: str | None
    touches: int
    what: list[str]
    at: float


def fold(touches: list[Touch], seen: dict[str, float], window: int = WINDOW) -> tuple[list[Hit], dict[str, float]]:
    """Touches in time order → one Hit per source that has not had one in `window` seconds. `seen` maps a source
    (its address, or its MAC for a probe from 0.0.0.0) to the time of its last hit; the new map drops the
    entries older than the window."""
    seen = dict(seen)
    hits: dict[str, Hit] = {}
    for t in sorted(touches, key=lambda x: x.at):
        key = t.source or t.mac
        if key is None:
            continue
        if key in hits:
            h = hits[key]
            h.touches += 1
            if t.what not in h.what and len(h.what) < MAX_WHAT:
                h.what.append(t.what)
            h.mac = h.mac or t.mac
            continue
        if key in seen and t.at - seen[key] < window:
            continue
        if len(hits) < MAX_SOURCES:
            hits[key] = Hit(t.source, t.mac, 1, [t.what], t.at)
            seen[key] = t.at
    newest = max((t.at for t in touches), default=0.0)
    return list(hits.values()), {k: v for k, v in seen.items() if newest - v < window}


# --- the reader, the record and the notice -------------------------------------------------------------

Run = Callable[..., subprocess.CompletedProcess]


def _run(argv: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(argv, capture_output=True, text=True, timeout=30)


def read(run: Run, since: float) -> tuple[list[Touch], bool] | None:
    """The canary lines the kernel logged after `since` (seconds since the epoch), and whether the read was cut.
    None when journalctl did not run."""
    cmd = ["journalctl", "-k", "--no-pager", "-q", "-o", "short-unix", "-g", re.escape(STEM),
           "--since", f"@{int(since)}"]
    try:
        r = run(cmd)
    except (OSError, subprocess.SubprocessError):
        return None
    # grep finds nothing: journalctl says so with 1 and no output
    if r.returncode not in (0, 1):
        return None
    lines = (r.stdout or "").splitlines()
    cut = len(lines) > MAX_LINES
    out = [t for t in (parse_line(line) for line in lines[:MAX_LINES]) if t is not None and t.at > since]
    return out, cut


def load_state(path: Path = STATE) -> dict:
    try:
        d = json.loads(path.read_text())
    except (OSError, ValueError):
        return {"until": 0.0, "seen": {}}
    if not isinstance(d, dict) or not isinstance(d.get("until"), (int, float)) or not isinstance(d.get("seen"), dict):
        return {"until": 0.0, "seen": {}}
    seen = {k: float(v) for k, v in d["seen"].items() if isinstance(k, str) and isinstance(v, (int, float))
            and not isinstance(v, bool)}
    return {"until": float(d["until"]), "seen": seen, "wan": _pending(d.get("wan"))}


def _pending(d) -> dict:
    """The internet side's waiting row as `report_wan` takes it; {} for anything else."""
    if not isinstance(d, dict):
        return {}
    last, attempts = d.get("last"), d.get("attempts")
    if not isinstance(last, (int, float)) or not isinstance(attempts, int):
        return {}
    return {"last": float(last), "attempts": attempts, "over": d.get("over") is True,
            **{k: [x for x in d[k] if isinstance(x, str)] if isinstance(d.get(k), list) else []
               for k in ("sources", "ports")}}


def wan_waiting(path: Path = STATE) -> dict | None:
    """What the internet side has tried since its last row: {"attempts", "sources", "over"}, None when nothing or
    the state cannot be read."""
    p = load_state(path).get("wan") or {}
    if not p.get("attempts"):
        return None
    return {"attempts": p["attempts"], "sources": len(p["sources"]), "over": p["over"]}


def _readable_by_console(tmp: Path) -> None:
    """The console shows what waits for the internet side's next row, and runs as its own user."""
    try:
        shutil.chown(tmp, group=CONSOLE_GROUP)
    except (OSError, LookupError):
        pass                               # not root, or no such group: the console then shows the rows alone


def save_state(state: dict, path: Path = STATE) -> None:
    from swirlgate import fsio
    fsio.atomic_write(path, json.dumps(state, sort_keys=True), mode=0o640, prepare=_readable_by_console)


def device_name(cfg: Config, root: Path, address: str | None, mac: str | None) -> str | None:
    """The DHCP host name of the device, by address and then by MAC; cut to printable characters."""
    from swirlgate import status, textclean
    try:
        leases = status.leases(root, cfg)
    except Exception:                      # noqa: BLE001 — a name is a nicety
        return None
    for lease in leases:
        if lease.hostname and ((address and lease.ip == address) or (mac and lease.mac == mac)):
            return textclean.clean(lease.hostname, 40) or None
    return None


def describe(h: Hit, name: str | None = None) -> str:
    who = h.source or "a device without an address"
    if h.mac:
        who += f" ({h.mac})"
    if name:
        who = f"{name}, {who}"
    n = f" ×{h.touches}" if h.touches > 1 else ""
    return f"{who} touched {', '.join(h.what)}{n}"


def record(hits: list[Hit], cfg: Config, root: Path = Path("/"),
           audit: Callable[[str, str, str], bool] | None = None, emit: Callable | None = None) -> int:
    """One audit row and one notice per hit. Returns the hits recorded."""
    from swirlgate import notify, priv
    audit = audit or (lambda action, detail, actor: priv._audit(action, detail, actor, limit=200))
    emit = emit or notify.emit
    for h in hits:
        what = describe(h, device_name(cfg, root, h.source, h.mac))
        audit(AUDIT_ACTION, what, AUDIT_ACTOR)
        emit("system", "warn", f"Canary: {h.source or h.mac} touched a decoy",
             f"{what}. Nothing on this network has a reason to use that address or port. "
             f"Further touches by the same device are not reported for {WINDOW // 60} minutes.",
             source=SOURCE)
    return len(hits)


def report_wan(touches: list[Touch], pending: dict, now: float,
               audit: Callable[[str, str, str], bool] | None = None) -> tuple[int, dict]:
    """The internet side's touches → at most one audit row per WAN_WINDOW, and never a notice. `pending` holds
    what waits for the next row ({"last", "attempts", "sources", "ports", "over"}); "over" says that more
    sources tried than are counted. Returns (rows written, new pending)."""
    from swirlgate import priv
    sources = list(pending.get("sources", []))
    ports = list(pending.get("ports", []))
    p = {"last": pending.get("last", 0.0), "attempts": pending.get("attempts", 0) + len(touches),
         "sources": sources, "ports": ports, "over": pending.get("over", False)}
    known = set(sources)
    for t in sorted(touches, key=lambda x: x.at):
        if t.source not in known:
            if len(sources) < MAX_WAN_SOURCES:
                sources.append(t.source)
                known.add(t.source)
            else:
                p["over"] = True
        if t.what not in ports and len(ports) < MAX_WHAT:
            ports.append(t.what)
    if not p["attempts"] or 0 <= now - p["last"] < WAN_WINDOW:
        return 0, p
    audit = audit or (lambda action, detail, actor: priv._audit(action, detail, actor, limit=300))
    n, attempts = len(sources), p["attempts"]
    count = f"over {n}" if p["over"] else str(n)
    named = ", ".join(sources[:MAX_WAN_NAMED])
    if n > MAX_WAN_NAMED:
        named += f" and {n - MAX_WAN_NAMED} more"
    audit(AUDIT_ACTION, f"{count} source{'' if n == 1 else 's'} on the internet tried {', '.join(ports)} "
                        f"({attempts} attempt{'' if attempts == 1 else 's'}): {named}", AUDIT_ACTOR_WAN)
    return 1, {"last": now, "attempts": 0, "sources": [], "ports": [], "over": False}


def look(cfg: Config | None, *, root: Path = Path("/"), run: Run = _run, now: float | None = None,
         state_path: Path = STATE, audit=None, emit=None) -> int:
    """One read: the hits it found, recorded. 0 with no [canary]. Never raises on a journal that cannot be read:
    the next look starts from the same time."""
    if cfg is None or cfg.canary is None:
        return 0
    t = time.time() if now is None else now
    state = load_state(state_path)
    since = state["until"] if state["until"] and state["until"] <= t else t - LOOKBACK
    got = read(run, since)
    if got is None:
        return 0
    touches, cut = got
    # the two sides apart: a busy uplink takes no place from the inside sources of a read
    hits, seen = fold([x for x in touches if x.kind != "wan"], state["seen"])
    n = record(hits, cfg, root, audit, emit)
    # without the key nothing waits: setting it again reports its first touch at once
    pending = {}
    if wan_ports(cfg):
        written, pending = report_wan([x for x in touches if x.kind == "wan"], state.get("wan", {}), t, audit)
        n += written
    newest = max((x.at for x in touches), default=since)
    # a cut read goes on from its newest line; a whole read from now, so a quiet journal is not read twice
    save_state({"until": newest if cut else max(newest, t - 1), "seen": seen, "wan": pending}, state_path)
    return n


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv == ["load"]:
        return load()
    if argv != ["look"]:
        print("usage: python3 -m swirlgate.canary look|load", file=sys.stderr)
        return 2
    from swirlgate import notify
    cfg, _ = notify.sender_config()
    look(cfg)
    return 0


if __name__ == "__main__":
    sys.exit(main())
