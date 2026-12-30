"""The flows their owner expects (`[[actions.expected]]`), matched against Suricata's alerts for the brain.

An entry names who opens a connection (an address, a prefix, a MAC, or an inside network or WireGuard interface by
name) and, optionally, the address or prefix it goes to and the port there. The root helper matches, because only it
sees all of a flow: the brain is given counted rows without ports or pairs, and often no MAC.

Only an alert of a policy or informational class is ever marked (`weak`). An alert of any other class in the same flow,
an unknown class included, is reported as if the entry were not there.

`Seen` collects, while the log is read, which rules of an address had all their alerts in expected flows. One alert of
the rule outside such a flow, at either end of which the address stands, and the rule counts for it as always.
"""
from __future__ import annotations

import ipaddress
from collections.abc import Callable, Iterable
from dataclasses import dataclass

from swirlgate import netparse

# Addresses that are inside whatever the configuration says: a routed network has no entry of its own there
PRIVATE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")]
MAX = 64                                # entries
NOTE_MAX = 200

# The classes that call a rule informational or about policy, and the words of an attack class. The agent has the same
# lists (swirlagent/signals.py) and checks a mark against its own: the packages share no code.
INFO_CATEGORIES = frozenset({
    "potential corporate privacy violation", "not suspicious traffic", "unknown traffic", "misc activity",
    "generic protocol command decode", "generic icmp event", "detection of a non-standard protocol or event",
    "device retrieving external ip address detected"})
INFO_PREFIXES = ("ET INFO ", "ET POLICY ")
ATTACK_WORDS = ("trojan", "exploit", "attack", "privilege", "denial of service", "shellcode", "executable code", "malware",
                "command and control", "scan", "successful")


def weak(category, signature) -> bool:
    """Is a rule with this class description and name of an informational or policy class?"""
    cat = " ".join(str(category or "").split()).casefold()
    if cat in INFO_CATEGORIES:
        return True
    if any(w in cat for w in ATTACK_WORDS):
        return False
    return str(signature or "").lstrip().startswith(INFO_PREFIXES) and cat in ("", "potentially bad traffic")


def _net(value):
    try:
        return ipaddress.ip_network(value, strict=True) if netparse.is_plain(value) else None
    except (ValueError, TypeError):
        return None


def _networks(item) -> tuple:
    out = []
    for addr in (item.address, item.address6):
        try:
            out.append(ipaddress.ip_interface(addr).network) if addr else None
        except ValueError:
            pass
    return tuple(out)


def names(cfg) -> dict[str, tuple]:
    """What a source may name: the inside networks and the WireGuard interfaces, each with its prefixes."""
    out = {n.name: _networks(n) for n in cfg.networks if not (n.proto in ("dhcp", "pppoe") or n.gateway)}
    return {**{w.name: _networks(w) for w in cfg.wireguard}, **out}


@dataclass(frozen=True)
class Flow:
    """One entry, resolved. `mac` for a source that is one, else `nets`; no `to` is every destination."""
    nets: tuple
    mac: str | None
    to: object | None
    port: int | None

    def covers(self, other: "Flow") -> bool:
        """Does this entry hold every flow of the other one?"""
        if self.mac is not None or other.mac is not None:
            source = self.mac == other.mac
        else:
            source = bool(other.nets) and all(any(within(n, m) for m in self.nets) for n in other.nets)
        return (source and (self.to is None or other.to is not None and within(other.to, self.to))
                and self.port in (None, other.port))

    @property
    def broad(self) -> bool:
        """More than one device, to anywhere: the entry that hides the most."""
        return (self.mac is None and any(n.num_addresses > 1 for n in self.nets)
                and (self.to is None or self.to.prefixlen == 0))


def within(inner, outer) -> bool:
    return inner.version == outer.version and inner.subnet_of(outer)


def flow(entry, cfg) -> Flow | None:
    """The entry with its source resolved, None when the source or the destination is not readable."""
    source = entry.source.strip().lower() if isinstance(entry.source, str) else ""
    mac = source if netparse.MAC_ELEMENT.fullmatch(source) else None
    net = _net(entry.source) if mac is None else None
    nets = (net,) if net is not None else () if mac else names(cfg).get(entry.source)
    to = _net(entry.destination) if entry.destination is not None else None
    if nets is None or (to is None and entry.destination is not None):
        return None
    return Flow(nets, mac, to, entry.port)


def flows(cfg) -> list[Flow]:
    """The running configuration's entries; one that cannot be read expects nothing."""
    listed = cfg.actions.expected if getattr(cfg, "actions", None) is not None else []
    return [f for f in (flow(e, cfg) for e in listed) if f is not None]


class Seen:
    """What one read of the log found. `holders(macs)` gives the addresses of MACs now ({address: MAC}); it is asked
    only when an entry names a MAC."""

    ADDRESSES, SIDS = 64, 64            # listed in an answer; what is past them counts as always

    def __init__(self, cfg, holders: Callable[[set[str]], dict[str, str]] | None = None) -> None:
        self.flows = flows(cfg)
        macs = {f.mac for f in self.flows if f.mac is not None}
        self._holders = holders(macs) if macs and holders is not None else {}
        self._own = [n for nets in names(cfg).values() for n in nets] + PRIVATE
        self._matched: dict[tuple, bool] = {}
        self._inside: dict[str, bool] = {}
        self._hit: set[tuple[str, int]] = set()
        self._miss: set[tuple[str, int]] = set()
        self._severe: set[int] = set()  # rules seen at severity 1
        self._other: dict[str, float] = {}

    def __bool__(self) -> bool:
        return bool(self.flows)

    def _expects(self, client: str, server: str, port) -> bool:
        key = (client, server, port)
        if key not in self._matched:
            c, s, mac = ipaddress.ip_address(client), ipaddress.ip_address(server), self._holders.get(client)
            self._matched[key] = any(
                (mac == f.mac if f.mac is not None else any(c.version == n.version and c in n for n in f.nets))
                and (f.to is None or s.version == f.to.version and s in f.to) and f.port in (None, port)
                for f in self.flows)
        return self._matched[key]

    def _is_inside(self, address: str) -> bool:
        if address not in self._inside:
            a = ipaddress.ip_address(address)
            self._inside[address] = any(a.version == n.version and a in n for n in self._own)
        return self._inside[address]

    def see(self, at: float, sid: int, severity: int, src: str | None, dst: str | None, sport, dport,
            way: str | None, rule: dict) -> bool:
        """Take in one alert; True when it is of an expected flow and of a weak class. `src` and `dst` are the packet's,
        `way` its direction in the flow: on an answer the client is the destination, and the port that counts the source's."""
        client, server, port = (dst, src, sport) if way == "to_client" else (src, dst, dport)
        port = port if type(port) is int else None              # a line of the log may hold anything
        mark = bool(client and server and weak(rule.get("category"), rule.get("signature"))
                    and self._expects(client, server, port))
        if severity == 1:
            self._severe.add(sid)
        for a in {src, dst} - {None}:
            if not self._is_inside(a):
                continue
            (self._hit if mark else self._miss).add((a, sid))
            if not mark:
                self._other[a] = max(self._other.get(a, 0.0), at)
        return mark

    def rules(self, whole: bool) -> dict[str, set[int]]:
        """Per inside address the rules all of whose alerts with it were expected. `whole`: the read saw the whole window.
        When it did not, the index of severe alerts may know of ones it missed, so no rule of severity 1 is among them."""
        out: dict[str, set[int]] = {}
        for a, sid in self._hit - self._miss:
            if whole or sid not in self._severe:
                out.setdefault(a, set()).add(sid)
        return out

    def answer(self, whole: bool, only: str | None = None) -> list[dict]:
        """Per inside address its expected rules, and the time of its newest alert that is not one of those
        (`other_last_at`, absent when there is none or not all is known). `only`: the address the read was about; it did
        not see all alerts of any other."""
        out = []
        for a, sids in sorted(((a, sorted(s)) for a, s in self.rules(whole).items() if only in (None, a)),
                              key=lambda x: (-len(x[1]), x[0]))[:self.ADDRESSES]:
            row = {"address": a, "sids": sids[:self.SIDS]}
            if whole and len(sids) <= self.SIDS and a in self._other:
                row["other_last_at"] = int(self._other[a])
            out.append(row)
        return out


def holders(leases: Iterable, hosts: Iterable, neighbours: Iterable[dict], macs: set[str], now: float) -> dict[str, str]:
    """The addresses tied right now to one of `macs` ({address: MAC}): an unexpired DHCP lease (the newest one per
    address), a `[[host]]` reservation, and the neighbour table's rows (a device with a static address and no lease)."""
    owner: dict[str, tuple[float, str]] = {}               # address -> (expiry, MAC) of its newest lease
    for lease in leases:
        if lease.expires is not None and lease.expires < now:
            continue
        exp = float(lease.expires) if lease.expires is not None else float("inf")
        if lease.ip not in owner or exp >= owner[lease.ip][0]:
            owner[lease.ip] = (exp, lease.mac.lower())
    out = {ip: mac for ip, (_, mac) in owner.items() if mac in macs}
    out |= {str(h.ip): str(h.mac).lower() for h in hosts if h.ip and h.mac and str(h.mac).lower() in macs}
    leased = {mac for _, mac in owner.values()}
    for r in neighbours:
        addr, mac = r.get("address"), str(r.get("mac", "")).lower()
        # A lease names the address's owner first, and a listed MAC with a lease is where its lease
        # says: a stale neighbour entry of its old address is not it.
        if mac in macs and addr not in owner and mac not in leased:
            out[addr] = mac
    return out
