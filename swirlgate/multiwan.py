"""Several uplinks used together: the runtime half of [multiwan] (the files come from modules/multiwan.py).

`python3 -m swirlgate.multiwan run` is swirlgate-multiwan.service. It owns everything that depends on which uplinks
are alive, and none of it is part of an apply or a rollback: it is rebuilt from the settings file, the kernel and the
probes whenever the service starts, so an apply, a rollback, a boot, a redial or a firewall reload leave nothing to
restore.

  * the routing policy: a band of `ip rule` priorities (100-399) that sends a connection by its mark to its uplink's
    table, keeps connected, VPN and static routes out of the marks' way, and answers with "unreachable" when an
    uplink's table is empty;
  * the PPPoE tables (a session's device and address come and go; a DHCP uplink's table is networkd's, a static
    one's too) and the main table's defaults, one per uplink that is present, `proto 250`, the best healthy one first;
  * the nft table `ip swirlgate_multiwan`: which uplink a new connection gets (by weight, or the best one in
    failover), the mark saved in the connection, restored on every packet, and replies of connections that came in on
    an uplink sent back out of it;
  * the probes and the state machine: an uplink is down after `down_after` failed rounds, up after `up_after` good
    ones; a missing device, address or route is down at once;
  * flushing the connections of an uplink that went down, so clients reconnect instead of waiting;
  * /run/swirlgate/multiwan.json, what the console, the CLI and the doctor read, and a notice per change.

When every uplink is down nothing is rewritten: the last tables and the last map stay, and the state says so.
The design, with the packet walks, is in dev/multiwan.md.
"""
from __future__ import annotations

import ipaddress
import json
import math
import os
import socket
import struct
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, TimeoutError, as_completed
from dataclasses import dataclass, field
from pathlib import Path

SETTINGS = Path("/run/swirlgate/multiwan-settings.json")
STATE = Path("/run/swirlgate/multiwan.json")
UNIT = "swirlgate-multiwan.service"
SERVERS_FILE = Path("/run/swirlgate/uplink-servers.conf")      # swirlgate/uplink_dns.py
TABLE = "swirlgate_multiwan"
NFT = "/usr/sbin/nft"
PROTO = "250"                      # `ip route ... proto 250`: the main-table defaults this service wrote
RULE_BAND = (100, 399)             # the `ip rule` priorities that are this service's
LOOPBACK_LABEL = "lo:uplink"       # a PPP uplink's address a second time, on the loopback device (Service._own_addresses)
MASK = 0x00FF0000
PROBE_PORT = 443
PROBE_TIMEOUT = 1.5                # seconds per attempt
RETURN_ROUNDS = 2                  # good rounds in a row before an uplink that has just come back takes its share
DOMAIN_TIMEOUT = "1h"                # how long an address a name resolved to stays in its set without being looked up again
DOMAIN_TIMEOUT_S = 3600
ROUND_DEADLINE = 1.5               # seconds for a whole round of one uplink, every target at once
# The mark's rule comes before the source address's: a packet the box sends from one uplink's address that the
# connection's mark sends out of another (a lookup of a provider's resolver, whose address the table of that uplink
# owns) must follow the mark, and masquerade then gives it the address of the line it leaves by. Only a packet with
# no mark is sent by its source address. A mark whose uplink has no route just now (its session is gone) is answered
# unreachable before the source address is looked at: a connection of the box's own that a rule gave to that uplink
# carries the other uplink's address as its source, and the source's rule would let it out by the other line.
SUPPRESS_PRIO, BLOCK_PRIO, OIF_PRIO, MARK_PRIO, UNREACH_PRIO, FROM_PRIO = 100, 110, 160, 200, 230, 250
METRIC_BASE, METRIC_STEP, METRIC_SICK = 100, 100, 900
METRIC_RESTRICTED = 950          # a restricted uplink's default in main: behind every other, and nothing unmarked may use it
PREFIX_METRIC = 1000              # a connected prefix this service adds to main: behind the kernel's own, if it has one

Run = Callable[..., "tuple[int, str]"]    # run(argv, stdin=None) -> (exit status, output)


# ---- settings (the file modules/multiwan.py renders) --------------------------------------------------------------

@dataclass
class Uplink:
    name: str
    device: str
    table: int
    mark: int
    weight: int
    priority: int            # rank among the uplinks, 0 = first
    link: str = ""           # the layer-2 device under the address: for a PPPoE uplink the port (or bridge, VLAN)
    kind: str = "dhcp"       # pppoe | dhcp | static: a pppoe uplink's table is written here, the others' by networkd
    restricted: bool = False   # carries only what a rule or a pin names: no weights, no failover order, nothing of the box's own


@dataclass
class Pin:
    network: str
    device: str
    uplink: str
    fallback: str


@dataclass
class Rule:
    """A policy rule as the service reads it (config.MultiwanRule, settled): which uplink a new connection takes by its
    source, destination or service. `fallback` is "any" or "block", never unset."""
    name: str
    uplinks: list[str]       # in order of preference: the first that is up
    fallback: str
    src_dev: str | None = None
    src_mac: str | None = None
    src_ip: str | None = None
    dest: str | None = None
    domains: list[str] = field(default_factory=list)
    proto: str | None = None
    dest_port: str | None = None
    own: bool = False        # only the box's own connections (a tunnel it dials): nothing it forwards is matched
    label: str | None = None   # what the rule is called where a person reads it, when `name` is not theirs

    @property
    def shown(self) -> str:
        return self.label or self.name

    @property
    def has_source(self) -> bool:
        return bool(self.src_dev or self.src_mac or self.src_ip)


@dataclass
class Settings:
    mode: str
    sticky: bool
    targets: list[str]
    interval: int
    down_after: int
    up_after: int
    uplinks: list[Uplink]
    pins: list[Pin] = field(default_factory=list)
    rules: list[Rule] = field(default_factory=list)
    mask: int = MASK
    block_mark: int = 0xFF << 16
    restricted_interval: int = 30

    def uplink(self, name: str) -> Uplink | None:
        return next((u for u in self.uplinks if u.name == name), None)


SETTINGS_FORMAT = 2        # the settings file's shape: raised when a key changes meaning, so an older or newer file is said so


class SettingsError(ValueError):
    """The settings file cannot be used by this version: what it says is the log line."""


def parse_settings(text: str) -> Settings:
    """The settings the file holds; SettingsError, never another exception, when it cannot be read: not JSON, written by
    another version (its `format`), a key this version does not know or lacks."""
    try:
        d = json.loads(text)
    except ValueError as e:
        raise SettingsError(f"the settings file is not valid JSON ({e})") from None
    if not isinstance(d, dict) or d.get("format") != SETTINGS_FORMAT:
        raise SettingsError(f"the settings file was written by another version (format {d.get('format') if isinstance(d, dict) else '?'}"
                            f", this one reads format {SETTINGS_FORMAT})")
    try:
        return _settings(d)
    except (KeyError, TypeError, ValueError, AttributeError) as e:
        raise SettingsError(f"the settings file has a key this version cannot read ({type(e).__name__}: {e})") from None


def _settings(d: dict) -> Settings:
    return Settings(mode=d["mode"], sticky=bool(d["sticky"]), targets=list(d["probe"]["targets"]),
                    interval=int(d["probe"]["interval"]), down_after=int(d["probe"]["down_after"]),
                    up_after=int(d["probe"]["up_after"]),
                    uplinks=[Uplink(u["name"], u["device"], int(u["table"]), int(u["mark"]), int(u["weight"]),
                                    int(u["priority"]), u.get("link", u["device"]), u.get("kind", "dhcp"), bool(u.get("restricted", False)))
                              for u in d["uplinks"]],
                    pins=[Pin(p["network"], p["device"], p["uplink"], p["fallback"]) for p in d.get("pins", [])],
                    rules=[Rule(**r) for r in d.get("rules", [])],
                    restricted_interval=int(d["probe"].get("restricted_interval", 30)),
                    mask=int(d.get("mask", MASK)), block_mark=int(d.get("block_mark", 0xFF << 16)))


# ---- the decision: which uplinks take new connections, in what proportion ----------------------------------------

def by_priority(s: Settings, names) -> list[Uplink]:
    return sorted((u for u in s.uplinks if u.name in names), key=lambda u: u.priority)


def carrying(s: Settings, up: set[str]) -> list[tuple[Uplink, int]]:
    """The uplinks that take new connections, each with its share (whole numbers with no common factor).
    balance: the uplinks that are up and have a weight; with none of those, the best standby (weight 0) one.
    failover: the best uplink that is up. Nothing up: an empty list (the caller keeps what it had)."""
    live = [u for u in by_priority(s, up) if not u.restricted]       # a restricted uplink is never in the weights or the order
    if not live:
        return []
    if s.mode == "failover":
        return [(live[0], 1)]
    weighted = [u for u in live if u.weight > 0]
    if not weighted:
        return [(live[0], 1)]
    g = math.gcd(*[u.weight for u in weighted])
    return [(u, u.weight // g) for u in weighted]


def main_metrics(s: Settings, present: set[str], up: set[str]) -> dict[str, int]:
    """The metric of each present uplink's default route in the main table, every one its own (two defaults of one
    metric in a table are one route to the kernel: the second `replace` removes the first):
      * the healthy ones in order from METRIC_BASE, in steps of METRIC_STEP. In balance mode an uplink with no weight
        (a standby) comes behind every healthy one that has a weight: the box's own traffic follows the main table and
        leaves by a standby only when no uplink that carries a share is up;
      * METRIC_SICK and up, in order, for one that has a route but is not answering (the kernel then still has a way
        out if the healthy ones go, and prefers a healthy one while any exists);
      * METRIC_RESTRICTED and up for a restricted one."""
    healthy = [u for u in by_priority(s, present & up) if not u.restricted]
    if s.mode != "failover" and any(u.weight > 0 for u in healthy):
        healthy.sort(key=lambda u: u.weight == 0)          # stable: priority order inside each group
    out: dict[str, int] = {}
    for rank, u in enumerate(healthy):
        out[u.name] = METRIC_BASE + rank * METRIC_STEP
    for rank, u in enumerate(x for x in by_priority(s, present - up) if not x.restricted):
        out[u.name] = METRIC_SICK + rank
    for rank, u in enumerate(x for x in by_priority(s, present) if x.restricted):
        out[u.name] = METRIC_RESTRICTED + rank
    return out


def claim_order(s: Settings, up: set[str]) -> list[Uplink]:
    """The uplinks in the order that settles who owns what two of them share: those that are up first, each group in
    the order of the networks."""
    return sorted(s.uplinks, key=lambda u: (u.name not in up, u.priority))


def own_map(s: Settings, up: set[str], nets: dict[str, str] | None, servers: dict[str, list[str]] | None
            ) -> tuple[list[tuple[str, str]], list[tuple[str, str, str]]]:
    """What is reached by one uplink only, as (key, uplink) entries of the `own_subnet` map, and the claims that were
    left out as (key, uplink left out, owner). The map is an interval map: the same key twice or two keys that overlap
    is refused by nft, so each key has one owner, the first of `claim_order` to name it; a later uplink's overlapping
    prefix or resolver is left out. Prefixes first (the hosts on an uplink's own subnet), then the resolvers an uplink
    that is up learnt (a provider's resolver answers only queries from its own address; a resolver of an uplink that is
    down follows the ordinary choice, a dead line is not given it). A resolver inside a listed prefix is covered by it."""
    kept: list[tuple[ipaddress.IPv4Network, str, str]] = []
    left: list[tuple[str, str, str]] = []

    def claim(text: str, name: str) -> None:
        try:
            net = ipaddress.ip_network(text, strict=False)
        except ValueError:
            return
        if net.version != 4:
            return
        for other, _, owner in kept:
            if net.overlaps(other):
                if owner != name:
                    left.append((text, name, owner))
                return
        kept.append((net, text, name))

    order = claim_order(s, up)
    for u in order:
        if u.name in (nets or {}):
            claim(nets[u.name], u.name)
    for u in order:
        if u.name in up:
            for a in (servers or {}).get(u.name, []):
                claim(a, u.name)
    return [(text, name) for _, text, name in kept], left


def shared_addresses(s: Settings, addresses: dict[str, str]) -> list[tuple[str, str, str]]:
    """(uplink, first uplink with the same address, address) for every uplink whose address another uplink earlier in
    the order has too: the `from <address>` rule is the first one's."""
    owner: dict[str, str] = {}
    out = []
    for u in s.uplinks:
        a = addresses.get(u.name)
        if a is None:
            continue
        if a in owner:
            out.append((u.name, owner[a], a))
        else:
            owner[a] = u.name
    return out


def _mark_set(mark: int) -> str:
    return f"ct mark set ct mark & {0xFFFFFFFF & ~MASK:#010x} | {mark:#x}"


def _ports_match(proto: str, spec: str | None) -> str:
    if not spec:
        return f"meta l4proto {proto}"
    parts = [p.strip() for p in spec.split(",")]
    return f"{proto} dport {parts[0]}" if len(parts) == 1 else f"{proto} dport {{ {', '.join(parts)} }}"


def rule_matchers(r: Rule, forward: bool = True) -> list[str]:
    """The nft matches of a rule: who starts the connection (only for what the box forwards: a source means nothing for
    the box's own), where it goes, and the service."""
    m: list[str] = []
    if forward:
        if r.src_dev:
            m.append(f'iifname "{r.src_dev}"')
        if r.src_mac:
            m.append(f"ether saddr {r.src_mac}")
        if r.src_ip:
            m.append(f"ip saddr {r.src_ip}")
    if r.dest:
        parts = [x.strip() for x in r.dest.split(",")]             # validated at load: plain addresses and networks
        m.append(f"ip daddr {parts[0]}" if len(parts) == 1 else "ip daddr { " + ", ".join(parts) + " }")
    if r.domains:
        m.append(f"ip daddr @dom_{r.name}")
    if r.proto:
        m.append(_ports_match(r.proto, r.dest_port))
    return m


def ruleset(s: Settings, up: set[str], nets: dict[str, str] | None = None,
            servers: dict[str, list[str]] | None = None, kept: dict[str, list[tuple[str, int]]] | None = None) -> str:
    """The nft text that replaces `table ip swirlgate_multiwan`. The chains, in order of what they do:

    prerouting (after connection tracking, before the firewall's strict reverse-path check, which looks routes up
    with the mark this chain restores):
      1. a new connection that arrived on an uplink is that uplink's: its replies must leave the same way;
      2. a pinned network's new connections go to its uplink while it is up (or are blocked, or fall through);
      2b. a connection to an address inside an uplink's own subnet (`nets`: uplink name → prefix) is that uplink's,
         whatever the weights say: the hosts on that subnet are reached on that line only;
      3. any other new connection that will leave by an uplink and has none yet gets one by weight (a counter that
         cycles, so a transfer of 8 connections gets 4 and 4, a second one for DNS lookups; a hash of client and
         destination with `sticky`);
      4. every packet of a connection that has an uplink carries its mark.
    output (type route: the kernel looks the route up again when the mark changes):
      1. a new connection the box starts is tagged with the uplink it leaves by, so its replies pass the
         reverse-path check and a socket bound to one uplink's address or device stays on it;
      2. every packet of a connection with an uplink carries its mark (replies of a service reached on an uplink)."""
    mask = f"{MASK:#010x}"
    pre = [f'ct state new iifname "{u.device}" {_mark_set(u.mark)} comment "arrived on {u.name}"' for u in s.uplinks]
    out_new = [f'ct state new ct mark & {mask} == 0 oifname "{u.device}" {_mark_set(u.mark)} comment "left by {u.name}"'
               for u in s.uplinks]
    # Only a connection the box is about to send out of an uplink is given one: the route the destination has with
    # no mark (the main table's default for an internet address, a connected or tunnel route otherwise). Traffic to
    # the box itself, between inside networks and into a VPN is left alone, and does not move the counter that
    # shares connections out (a DNS query every other packet would otherwise put every transfer on one line).
    out_devs = ", ".join(f'"{u.device}"' for u in s.uplinks)
    unmarked = f"ct state new ct mark & {mask} == 0 fib daddr oifname {{ {out_devs} }}"
    for p in s.pins:
        target = s.uplink(p.uplink)
        if target is None:
            continue
        if p.uplink in up:
            pre.append(f'{unmarked} iifname "{p.device}" {_mark_set(target.mark)} comment "{p.network} is pinned to {p.uplink}"')
        elif p.fallback == "block":
            pre.append(f'{unmarked} iifname "{p.device}" {_mark_set(s.block_mark)} comment "{p.network}: {p.uplink} is down"')
    pins_end = len(pre)
    counters_extra: list[str] = []
    share = carrying(s, up)
    picks: list[str] = []                 # one chain per uplink that can be picked, each only sets the mark
    entries_own, _ = own_map(s, up, {n: p for n, p in (nets or {}).items() if s.uplink(n) is not None},
                             {n: a for n, a in (servers or {}).items() if s.uplink(n) is not None})
    sets: list[str] = []
    if entries_own:
        elems = ", ".join(f"{p} : jump pick_{n}" for p, n in entries_own)
        sets = ["\tmap own_subnet {", "\t\ttype ipv4_addr : verdict", "\t\tflags interval", f"\t\telements = {{ {elems} }}",
               "\t}", ""]
        # before the pins and the pick: it is where the destination is, not who asks
        pre.insert(len(s.uplinks), f'ct state new ct mark & {mask} == 0 ip daddr vmap @own_subnet '
                                   'comment "a host on an uplink\'s own subnet, or its resolver, is reached by that uplink"')
        # a packet that carries an uplink's mark of its own (a probe bound to that uplink) keeps it
        out_new.insert(0, f'ct state new ct mark & {mask} == 0 meta mark & {mask} == 0 ip daddr vmap @own_subnet '
                          'comment "the box too"')
        picks += [f'\tchain pick_{u.name} {{\n\t\t{_mark_set(u.mark)}\n\t}}\n' for u in s.uplinks
                  if u.name in {n for _, n in entries_own}]
    # The policy rules, in file order, after the pins and before the weights: the first that matches a new connection
    # decides. A rule whose uplink is up gives the connection that uplink; down with fallback "block" it gives it the
    # block mark (the routing policy answers unreachable at once); down with "any" it is left out, so the next
    # rule or the weights decide. A source means nothing for the box's own connections, so such a rule is not in
    # the output chain; the rest of the rules are.
    rule_pre: list[str] = []
    rule_out: list[str] = []
    for r in s.rules:
        chosen = next((n for n in r.uplinks if n in up and s.uplink(n) is not None), None)
        if chosen is not None:
            target = s.uplink(chosen)
            action = f'counter name "rule_{r.name}" jump pick_{chosen}'
            if f"chain pick_{chosen} " not in "".join(picks):
                picks.append(f'\tchain pick_{chosen} {{\n\t\t{_mark_set(target.mark)}\n\t}}\n')
        elif r.fallback == "block":
            action = f'counter name "rule_{r.name}" {_mark_set(s.block_mark)}'
        else:
            continue
        why = f'comment "rule {r.name}"'
        if not r.own:
            rule_pre.append(" ".join([unmarked, *rule_matchers(r), action, why]))
        if not r.has_source:
            # only a connection that has no uplink mark of its own and whose route leaves by an uplink: one a tunnel's
            # AllowedIPs or a static route carries is not this rule's
            rule_out.append(" ".join([f"ct state new ct mark & {mask} == 0 meta mark & {mask} == 0",
                                      f"oifname {{ {out_devs} }}", *rule_matchers(r, False), action, why]))
    pre[pins_end + (1 if entries_own else 0):pins_end + (1 if entries_own else 0)] = rule_pre
    out_new[(1 if entries_own else 0):(1 if entries_own else 0)] = rule_out
    for r in s.rules:
        counters_extra.append(f"counter rule_{r.name} {{}}")
        if r.domains:
            held = (kept or {}).get(r.name, [])
            body = [f"\tset dom_{r.name} {{", "\t\ttype ipv4_addr", "\t\tflags timeout", f"\t\ttimeout {DOMAIN_TIMEOUT}"]
            if held:
                body.append("\t\telements = { " + ", ".join(f"{a} timeout {DOMAIN_TIMEOUT_S}s expires {int(t)}s" for a, t in held) + " }")
            sets += [*body, "\t}", ""]
    if len(share) == 1:
        pre.append(f'{unmarked} {_mark_set(share[0][0].mark)} comment "{share[0][0].name} takes new connections"')
    elif share:
        total = sum(w for _, w in share)
        entries, lo = [], 0
        for u, w in share:
            span = f"{lo}" if w == 1 else f"{lo}-{lo + w - 1}"
            entries.append(f"{span} : jump pick_{u.name}")
            if f'chain pick_{u.name} ' not in "".join(picks):
                picks.append(f'\tchain pick_{u.name} {{\n\t\t{_mark_set(u.mark)}\n\t}}\n')
            lo += w
        picker = f"jhash ip saddr . ip daddr mod {total}" if s.sticky else f"numgen inc mod {total}"
        # a verdict map, not an assignment from a map: the key of the map is the counter alone, and the mark's other
        # bits are never part of an expression with it
        # A broadcast or a multicast on a LAN has the default route's device here too and is new every time (it is never
        # answered), so without the type the devices that announce themselves every few seconds would take turns.
        shared = f"{unmarked} fib daddr type unicast"
        vmap = f'{picker} vmap {{ {", ".join(entries)} }}'
        if not s.sticky:
            # Lookups take their turns from a counter of their own (each rule has one). A client asks for a name and then
            # connects, again and again: with one counter for both, two equal uplinks would get all the lookups on one
            # line and all the transfers on the other. A lookup that force_dns turns to the box counts here too, as
            # this chain runs before the redirect.
            pre.append(f'{shared} meta l4proto {{ tcp, udp }} th dport 53 {vmap} comment "lookups by weight"')
        pre.append(f'{shared} {vmap} comment "new connections by weight"')
    # The packet's mark becomes the connection's uplink bits and nothing else. Keeping the packet mark's other bits
    # would need a bitwise operation on two registers (mark & ~mask | ct mark & mask), which Debian 13's kernel
    # (6.12) refuses when the table is loaded ("Operation not supported"), although `nft -c` accepts the text;
    # nothing else in swirlgate sets a packet mark.
    # A restricted uplink carries only what a rule or a pin gave its mark. A new connection that is still unmarked here
    # and would leave by one (the main table's route to it is a restricted uplink's: no other uplink is up) is refused
    # at once, as is a connection the box starts out of one; the probes carry their uplink's mark and the resolvers
    # the uplink learnt are in the own-subnet map, so neither is caught.
    restricted_devs = ", ".join(f'"{u.device}"' for u in s.uplinks if u.restricted)
    if restricted_devs:
        pre.append(f'ct state new ct mark & {mask} == 0 fib daddr oifname {{ {restricted_devs} }} {_mark_set(s.block_mark)} '
                   'comment "a restricted uplink: nothing names this connection"')
        out_new.insert(len(out_new) - len(s.uplinks), f'ct state new ct mark & {mask} == 0 meta mark & {mask} == 0 '
                       f'oifname {{ {restricted_devs} }} {_mark_set(s.block_mark)} comment "a restricted uplink: nothing names this"')
    restore = f'ct mark & {mask} != 0 meta mark set ct mark & {mask}'
    pre.append(restore)
    # The refusal, said by the box: with the block mark on the packet the routing policy would answer "unreachable" itself,
    # but that is an ICMP error the kernel sends at a limited rate per destination (`icmp_ratelimit`, `icmp_ratemask`: types
    # 3, 4, 11, 12), so a client that opens several connections is answered for the first few and left to its own timeout
    # for the rest. A TCP reset is not limited, so a new TCP connection that carries the block mark is reset here; the others
    # get the ICMP error from here (still limited, the one case a reset cannot cover). Rule 110 stays as the backstop. The
    # output chain does the same for the box's own connections, ahead of the re-route that the mark would cause.
    blocks = f"ct state new meta mark & {mask} == {s.block_mark:#x}"
    refuse = [f"{blocks} meta l4proto tcp reject with tcp reset comment \"refused: no uplink may carry it\"",
              f"{blocks} reject with icmp type net-unreachable comment \"refused: no uplink may carry it\""]
    if any(f"{s.block_mark:#x}" in ln or "0xff0000" in ln for ln in pre):
        pre.extend(refuse)
    # What each uplink carries: connections it was given and the bytes in both directions, kept in the table
    # (counted after the mark is restored, so replies are in the same figure).
    names = [u.name for u in s.uplinks]
    counters = []
    for n in names:
        counters += [f"counter new_{n} {{}}", f"counter rx_{n} {{}}", f"counter tx_{n} {{}}"]
    for u in s.uplinks:
        pre.append(f'ct state new meta mark & {mask} == {u.mark:#x} counter name "new_{u.name}"')
        pre.append(f'iifname "{u.device}" meta mark & {mask} == {u.mark:#x} counter name "rx_{u.name}"')
        pre.append(f'iifname != "{u.device}" meta mark & {mask} == {u.mark:#x} counter name "tx_{u.name}"')
    lines = ["# Generated by swirlgate (swirlgate/multiwan.py), replaced whenever an uplink changes state.",
             f"table ip {TABLE}", f"delete table ip {TABLE}", "", f"table ip {TABLE} {{"]
    lines += [f"\t{c}" for c in counters + counters_extra]
    lines += ["", *sets]
    lines += [*[p for p in picks], "\tchain prerouting {", "\t\ttype filter hook prerouting priority -160; policy accept;"]
    lines += [f"\t\t{r}" for r in pre]
    lines += ["\t}", "", "\tchain output {", "\t\ttype route hook output priority -160; policy accept;"]
    out_tail = [restore]
    if any("0xff0000" in ln for ln in out_new):
        out_tail += refuse
    lines += [f"\t\t{r}" for r in [*out_new, *out_tail]]
    lines += ["\t}", "}", ""]
    return "\n".join(lines)


# ---- the routing policy ------------------------------------------------------------------------------------------

def desired_rules(s: Settings, addresses: dict[str, str]) -> dict[int, list[str]]:
    """Priority → the `ip rule add` words after `priority N`. One rule per priority, so a priority is a key."""
    m = f"{MASK:#x}"
    out: dict[int, list[str]] = {SUPPRESS_PRIO: ["from", "all", "lookup", "main", "suppress_prefixlength", "0"],
                                 BLOCK_PRIO: ["from", "all", "fwmark", f"{s.block_mark:#x}/{m}", "unreachable"]}
    shared = {u for u, _, _ in shared_addresses(s, addresses)}
    for i, u in enumerate(s.uplinks):
        out[OIF_PRIO + i] = ["from", "all", "oif", u.device, "lookup", str(u.table)]
        if u.name in addresses and u.name not in shared:
            out[FROM_PRIO + i] = ["from", f"{addresses[u.name]}/32", "lookup", str(u.table)]
        out[MARK_PRIO + i] = ["from", "all", "fwmark", f"{u.mark:#x}/{m}", "lookup", str(u.table)]
        out[UNREACH_PRIO + i] = ["from", "all", "fwmark", f"{u.mark:#x}/{m}", "unreachable"]
    return out


def _norm(words: list[str]) -> list[str]:
    """A rule's words as `ip rule show` prints them: a host source is `from 10.0.0.5`, not `from 10.0.0.5/32`."""
    out = list(words)
    for i, w in enumerate(out[:-1]):
        if w == "from" and out[i + 1].endswith("/32"):
            out[i + 1] = out[i + 1][:-3]
    return out


# ---- health ------------------------------------------------------------------------------------------------------

@dataclass
class Health:
    """One uplink's state, moved by `step`. `up` is None until the first observation."""
    up: bool | None = None
    since: float = 0.0
    reason: str = "not seen yet"
    good: int = 0
    bad: int = 0
    last_probe: dict | None = None
    probed: bool = False       # a probe round has been seen since the uplink was last unusable
    returning: bool = False    # it was probed and answering before, then unusable: it has just come back
    reason_changed: bool = False   # set by the step that changed the reason without changing the state
    history: list = field(default_factory=list)       # [(time, "up" | "down", reason)], the last few changes

    def step(self, usable: str | None, probe: dict | None, now: float, down_after: int, up_after: int,
             alone: bool = True) -> bool:
        """`usable`: why the uplink cannot carry anything (no device, no address, no route), or None. `probe`: this
        round's result ({"ok": bool, ...}) or None when no probe was run. `alone`: no other uplink was up before this
        round. True when `up` changed.

        Four cases, by why the uplink was down:
        * the first probe of an uplink the box never probed decides at once while no other uplink is up (the boot): the
          box needs a way out;
        * the same first probe while another uplink carries the traffic (a line added to a running box) is the first of
          `up_after` good rounds: some providers answer once right after the login and then carry nothing for half a
          minute, and the new line would take its share of the connections for those seconds and lose them;
        * down for a reason the box can see and now back (`returning`): the first probe is a fresh one sent after the
          routes are written, and the uplink takes its share after RETURN_ROUNDS good rounds in a row, so a line that
          answers once while it is still coming up does not carry half of the new connections for a few seconds;
        * down because its probes failed, or up: `down_after` failed rounds in a row take it down, `up_after` good ones
          bring it up, and a round of the other kind starts the count again (an uplink that alternates never changes)."""
        before = self.up
        self.reason_changed = False
        if usable is not None:
            self.good = self.bad = 0
            self.returning = self.returning or self.probed or self.up is True
            self.probed = False
            self.last_probe = None                       # what answered before the line went is not shown as current
            self._set(False, usable, now)
        elif probe is not None and not self.probed:
            self.probed = True
            self.last_probe = {**probe, "at": now}
            if probe["ok"]:
                self.good, self.bad = 1, 0
                if self.returning and RETURN_ROUNDS > 1:
                    self.reason = f"answering again: first probe after the return, {evidence(probe)} (1 of {RETURN_ROUNDS} rounds)"
                    self._set(False, self.reason, now)
                elif not alone and up_after > 1:
                    self.reason = f"answering: first probe of a new uplink, {evidence(probe)} (1 of {up_after} rounds)"
                    self._set(False, self.reason, now)
                else:
                    self._set(True, f"answering: {evidence(probe)}", now)
                    self.returning = False
            else:
                self.good, self.bad, self.returning = 0, 1, False
                self._set(False, f"no answer from the probe targets: {evidence(probe)}", now, note=True)
        elif probe is not None:
            self.last_probe = {**probe, "at": now}
            need = RETURN_ROUNDS if self.returning else up_after
            if probe["ok"]:
                self.good, self.bad = self.good + 1, 0
                if self.up is None or (not self.up and self.good >= need):
                    self._set(True, f"answering after {self.good} good rounds: {evidence(probe)}", now)
                    self.returning = False
                elif not self.up:
                    self.reason = f"answering again ({self.good} of {need} rounds): {evidence(probe)}"
            else:
                answered, returning = self.good, self.returning
                self.bad, self.good = self.bad + 1, 0
                self.returning = False                   # it answered and then did not: the probes' own counts apply
                if self.up is None or (self.up and self.bad >= down_after):
                    self._set(False, f"no answer from the probe targets in {self.bad} rounds: {evidence(probe)}", now)
                elif self.up:
                    self.reason = f"not answering ({self.bad} of {down_after} rounds): {evidence(probe)}"
                elif answered:
                    # a line that is down and had begun to answer (the first probe after a return, or some good rounds) and
                    # now does not: a change of cause, one history entry and one journal line, with what each target did
                    first = "answered once after the return" if returning and answered == 1 else (
                        f"answered {answered} rounds in a row" + (" after the return" if returning else ""))
                    self._set(False, f"{first}, then stopped: {evidence(probe)}", now, note=True)
                else:
                    self.reason = f"no answer from the probe targets in {self.bad} rounds: {evidence(probe)}"
        return self.up != before

    def _set(self, up: bool, reason: str, now: float, note: bool = False) -> None:
        """`note`: the state stays but the reason changed in kind (down for a reason the box could see, now down because
        the probes fail): kept in the history and said once in the journal (`reason_changed`)."""
        if self.up != up:
            self.since = now
        if self.up != up or note:
            self.history = [*self.history[-4:], (round(now, 1), "up" if up else "down", reason)]
            self.reason_changed = note and self.up == up
        self.up, self.reason = up, reason


def evidence(probe: dict) -> str:
    """What each target did in a round, for the reason and the log: `1.1.1.1 icmp 4.2 ms`, or per target what failed."""
    if probe.get("ok"):
        return f"{probe.get('target')} {probe.get('method')} {probe.get('rtt_ms')} ms"
    seen = probe.get("targets") or {}
    out = "; ".join(f"{t}: {why}" for t, why in seen.items()) or "no reply"
    return out + (f" [route: {probe['route']}]" if probe.get("route") else "")


# ---- the probes --------------------------------------------------------------------------------------------------

def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return ~total & 0xFFFF


def echo_packet(ident: int, seq: int) -> bytes:
    body = struct.pack("!BBHHH", 8, 0, 0, ident, seq) + b"swirlgate"
    return struct.pack("!BBHHH", 8, 0, _checksum(body), ident, seq) + b"swirlgate"


def is_reply(packet: bytes, target: str, ident: int, seq: int) -> bool:
    """A raw ICMP socket hands over the IP header too: an echo reply from `target` with our id and sequence."""
    if len(packet) < 28:
        return False
    ihl = (packet[0] & 0x0F) * 4
    if socket.inet_ntoa(packet[12:16]) != target or len(packet) < ihl + 8:
        return False
    kind, _, _, got_id, got_seq = struct.unpack("!BBHHH", packet[ihl:ihl + 8])
    return kind == 0 and got_id == ident and got_seq == seq


def _why(e: BaseException) -> str:
    return "no reply" if isinstance(e, (TimeoutError, socket.timeout)) else (
        f"errno {e.errno} {e.strerror}" if isinstance(e, OSError) and e.errno else f"{type(e).__name__}")


def icmp_echo(device: str, target: str, timeout: float = PROBE_TIMEOUT, *, sock=socket.socket,
              clock=time.monotonic, why: list | None = None, mark: int | None = None) -> float | None:
    """One echo request to `target` out of `device` only (SO_BINDTODEVICE: the lookup is restricted to that
    interface, so the answer can only be that uplink's). The round trip in seconds, or None."""
    ident, seq = os.getpid() & 0xFFFF, int(clock() * 1000) & 0xFFFF
    try:
        s = sock(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    except OSError as e:
        if why is not None:
            why.append(f"icmp socket: {_why(e)}")
        return None
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, device.encode())
        if mark:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, mark)      # the uplink's own mark: a restricted uplink lets it pass
        s.settimeout(timeout)
        start = clock()
        s.sendto(echo_packet(ident, seq), (target, 0))
        while True:
            left = timeout - (clock() - start)
            if left <= 0:
                if why is not None:
                    why.append("icmp: no reply")
                return None
            s.settimeout(left)
            data = s.recv(1500)
            if is_reply(data, target, ident, seq):
                return clock() - start
    except OSError as e:
        if why is not None:
            why.append(f"icmp: {_why(e)}")
        return None
    finally:
        s.close()


def tcp_connect(device: str, target: str, port: int = PROBE_PORT, timeout: float = PROBE_TIMEOUT, *,
                sock=socket.socket, clock=time.monotonic, why: list | None = None, mark: int | None = None) -> float | None:
    """A TCP handshake with `target` out of `device` only. The round trip in seconds, or None."""
    try:
        s = sock(socket.AF_INET, socket.SOCK_STREAM)
    except OSError as e:
        if why is not None:
            why.append(f"tcp socket: {_why(e)}")
        return None
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, device.encode())
        if mark:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, mark)
        s.settimeout(timeout)
        start = clock()
        s.connect((target, port))
        return clock() - start
    except OSError as e:
        if why is not None:
            why.append(f"tcp {port}: {_why(e)}")
        return None
    finally:
        s.close()


def probe_uplink(device: str, targets: list[str], rotate: int = 0, *, echo=icmp_echo, connect=tcp_connect,
                 clock=time.monotonic, mark: int | None = None) -> dict:
    """One round for one uplink: every target at once, each by an echo and, when that is silent, by a TCP handshake
    (a provider may filter ICMP), all inside one deadline (ROUND_DEADLINE seconds), so a dead line costs the round
    the same as a live one and a state change takes `down_after` rounds of the cadence, not of the slowest probe.
    The first answer is a good round; the rest are not waited for. `rotate` is kept for callers and does not matter:
    every target is asked every time."""
    deadline = clock() + ROUND_DEADLINE

    failed: dict[str, str] = {}          # target -> what each way of asking it did (errno, or no reply)

    def attempt(t: str) -> dict | None:
        why: list[str] = []
        extra = {"mark": mark} if mark else {}
        rtt = echo(device, t, ROUND_DEADLINE * 0.55, why=why, **extra)
        if rtt is not None:
            return {"ok": True, "target": t, "method": "icmp", "rtt_ms": round(rtt * 1000, 1)}
        left = deadline - clock()
        if left > 0.1:
            rtt = connect(device, t, PROBE_PORT, left, why=why, **extra)
            if rtt is not None:
                return {"ok": True, "target": t, "method": "tcp", "rtt_ms": round(rtt * 1000, 1)}
        else:
            why.append("tcp: no time left in the round")
        failed[t] = ", ".join(why) or "no reply"
        return None

    pool = ThreadPoolExecutor(max_workers=len(targets))
    try:
        for f in as_completed([pool.submit(attempt, t) for t in targets], timeout=ROUND_DEADLINE + 0.5):
            r = f.result()
            if r is not None:
                return r
    except TimeoutError:
        pass
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    return {"ok": False, "target": None, "method": None, "rtt_ms": None, "tried": len(targets), "targets": dict(failed)}


# ---- the system ---------------------------------------------------------------------------------------------------

def system_run(argv: list[str], stdin: str | None = None) -> tuple[int, str]:
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=20, check=False, input=stdin)
    except (OSError, subprocess.SubprocessError) as e:
        return 127, str(e)
    return r.returncode, r.stdout if r.returncode == 0 else (r.stderr or r.stdout)


def _json(run: Run, argv: list[str]):
    rc, out = run(argv)
    if rc != 0:
        return None
    try:
        return json.loads(out or "[]")
    except ValueError:
        return None


@dataclass
class Seen:
    """What the kernel shows of one uplink."""
    present: bool = False
    carrier: bool = False
    address: str | None = None
    gateway: str | None = None
    has_route: bool = False
    prefix: str | None = None        # the connected network of the address (a DHCP or static uplink)

    def unusable(self) -> str | None:
        if not self.present:
            return "the device is not there"
        if not self.carrier:
            return "no carrier"
        if self.address is None:
            return "no IPv4 address"
        if not self.has_route:
            return "no default route in its table"
        return None


RESOLVER_UNIT = "swirlgate-multiwan-resolver.service"
CHRONY_UNIT = "swirlgate-chrony-onoffline.service"
UNBOUND_UNIT = "swirlgate-unbound.service"
RESOLV = Path("/etc/resolv.conf")
RESOLV_KEEP = Path("/var/lib/swirlgate/multiwan/resolv.conf.orig")
DNSMASQ_CONF = Path("/run/swirlgate/dnsmasq.conf")
RESOLV_MARK = "# swirlgate: with several uplinks this box asks its own resolver (swirlgate-multiwan.service)"


def own_resolv(orig: str) -> str:
    """The file the box's own lookups read with several uplinks: its own resolver, which asks each provider's server
    through that provider's uplink. What the old file had besides nameservers (search, options) stays."""
    keep = [ln for ln in orig.splitlines()
            if not ln.startswith(("nameserver", "# PPP:", RESOLV_MARK)) and ln.strip()]
    return "\n".join([RESOLV_MARK, "nameserver 127.0.0.1", *keep]) + "\n"


class Resolver:
    """/etc/resolv.conf under several uplinks. With one uplink a PPPoE provider's two servers stand in it
    (swirlgate/ppp_state.py); the box's own lookups (glibc: apt, certificates, dynamic DNS, list downloads) would then ask that
    provider by the main default route, which may be the other uplink, whose provider does not answer. So the box
    asks its own dnsmasq, which asks each server through its own uplink, and this service puts the file back after
    something has written it. Only a regular file is touched, and only while a dnsmasq is configured to answer. The old
    content is kept (RESOLV_KEEP) and comes back when the section goes. Without `[multiwan]` nothing here runs."""

    def __init__(self, path: Path = RESOLV, keep: Path = RESOLV_KEEP, dnsmasq: Path = DNSMASQ_CONF):
        self.path, self.keep, self.dnsmasq = path, keep, dnsmasq
        self.state = "not checked"

    def check(self) -> bool:
        """Is the file as it should be? Reads only: /etc is read-only to the unit. The writing is `ensure`, run outside its sandbox by
        the unit's start and after a change of a PPPoE session, and kicked from here."""
        if not self.dnsmasq.exists():
            self.state = "not managed: no DHCP network, so no resolver of the box's own"
            return True
        if self.path.is_symlink() or not self.path.is_file():
            self.state = "not managed: /etc/resolv.conf is not a regular file"
            return True
        try:
            ours = self.path.read_text().startswith(RESOLV_MARK)
        except OSError as e:
            self.state = f"not managed: {e}"
            return True
        self.state = "the box asks its own resolver" if ours else "the file was rewritten; putting it back"
        return ours

    def ensure(self) -> str:
        """Write the file (outside the unit's sandbox: `swirlgate.multiwan resolver`, and ppp_state after a change of a PPPoE session)."""
        if not self.dnsmasq.exists():
            self.state = "not managed: no DHCP network, so no resolver of the box's own"
        elif self.path.is_symlink() or not self.path.is_file():
            self.state = "not managed: /etc/resolv.conf is not a regular file"
        else:
            try:
                cur = self.path.read_text()
                if not cur.startswith(RESOLV_MARK):
                    if not self.keep.exists():
                        self.keep.parent.mkdir(parents=True, exist_ok=True)
                        self.keep.write_text(cur)
                    self.path.write_text(own_resolv(cur))
                self.state = "the box asks its own resolver"
            except OSError as e:
                self.state = f"not managed: {e}"
        return self.state

    def restore(self) -> None:
        """The section is gone: the old content back, if the file is still ours (a hook's newer content stays)."""
        try:
            if self.keep.exists() and self.path.is_file() and self.path.read_text().startswith(RESOLV_MARK):
                self.path.write_text(self.keep.read_text())
            self.keep.unlink(missing_ok=True)
        except OSError:
            pass


def _dst(dst) -> str:
    """A route's destination as `ip -j route show` prints it, in the form the service writes: `192.0.2.7` is `192.0.2.7/32`."""
    d = str(dst)
    return d if d == "default" or "/" in d else f"{d}/32"


def journal(line: str) -> None:
    """One line to stderr: systemd puts it in the journal under swirlgate-multiwan.service."""
    sys.stderr.write(line + "\n")
    sys.stderr.flush()


class Service:
    """The loop's state and its steps; `run`, `now` and `probe` are injected so a test drives it without a kernel."""

    def __init__(self, s: Settings, run: Run = system_run, now: Callable[[], float] = time.time,
                 probe: Callable[..., dict] = probe_uplink, notify: Callable[..., object] | None = None,
                 state_path: Path = STATE, servers_path: Path = SERVERS_FILE, resolver: "Resolver | None" = None,
                 log: Callable[[str], object] | None = None):
        if probe is probe_uplink:
            marks = {u.device: u.mark for u in s.uplinks}
            probe = lambda dev, targets, rot: probe_uplink(dev, targets, rot, mark=marks.get(dev))      # noqa: E731
        self.s, self.run, self.now, self.probe = s, run, now, probe
        self.notify = notify
        self.state_path = state_path
        self.servers_path = servers_path
        self.resolver = resolver
        self.log = log or (lambda line: None)
        self.events: list[str] = []            # what changed in this pass and why: written once, only when there is any
        self.health = {u.name: Health() for u in s.uplinks}
        self.seen: dict[str, Seen] = {}
        self.rules: dict[int, list[str]] | None = None      # None: not read from the kernel yet
        self.ruleset_text = ""
        self.main: dict[str, tuple[str | None, str, int]] = {}
        self.rounds = 0
        self.all_down = False
        self.since_all_down = 0.0
        self.acc = {u.name: {"new": 0, "rx": 0, "tx": 0} for u in s.uplinks}    # counted before the last reload
        self.errors: list[str] = []
        self.last_addr: dict[str, str] = {}      # the address an uplink last had: its connections are found by it
        self.claimed: dict[str, str] = {}
        self.last_up: set[str] = set()
        self.was_usable: dict[str, bool] = {}
        self.resolver_kick = -1e9
        self.best_line: str | None = None       # the uplink the box's own connections left by at the last pass
        self.acc_rules: dict[str, int] = {}
        self.last_probed: dict[str, float] = {}
        self.restricted_only = False
        self.rule_state: dict[str, tuple[str, float]] = {}      # name -> (state, since)
        self.said_addr: set[tuple[str, str, str]] = set()       # what two uplinks share and was said: said again only when it changes
        self.said_own: set[tuple[str, str, str]] = set()
        self.swept = False                                      # the routes of an earlier layout have been looked for

    # what the kernel shows
    def observe(self, u: Uplink) -> Seen:
        seen = Seen()
        link = _json(self.run, ["ip", "-j", "link", "show", "dev", u.device])
        if link:
            seen.present = True
            seen.carrier = "LOWER_UP" in (link[0].get("flags") or [])
        if seen.present and u.kind == "pppoe" and u.link and u.link != u.device:
            # The session's device does not follow the port under it: pulling the cable leaves ppp-* up until the
            # session times out. The port's carrier is what says the line is gone, at once.
            port = _json(self.run, ["ip", "-j", "link", "show", "dev", u.link])
            if not port:
                seen.present = False
            elif "LOWER_UP" not in (port[0].get("flags") or []):
                seen.carrier = False
        if seen.present:
            for entry in _json(self.run, ["ip", "-j", "-4", "addr", "show", "dev", u.device]) or []:
                for a in entry.get("addr_info", []):
                    if a.get("family") == "inet" and a.get("scope") == "global" and seen.address is None:
                        seen.address = a.get("local")
                        if u.kind != "pppoe" and a.get("prefixlen") is not None:
                            try:
                                seen.prefix = str(ipaddress.ip_interface(f"{a['local']}/{a['prefixlen']}").network)
                            except ValueError:
                                pass
        if seen.present and seen.address:
            table = str(u.table)
            have = [r for r in _json(self.run, ["ip", "-j", "-4", "route", "show", "table", table]) or []
                    if r.get("dev") == u.device]
            routes = [r for r in have if r.get("dst") == "default"]
            if not routes and u.kind == "pppoe":
                # a session's route is by device: its peer address changes at every redial and needs no gateway
                self.run(["ip", "route", "replace", "default", "dev", u.device, "table", table, "proto", PROTO])
                routes = [{"dev": u.device}]
                self.events.append(f"{u.name}: table {table} written: default dev {u.device} (the session has an address)")
            if seen.prefix and not any(_dst(r.get("dst")) == seen.prefix for r in have):
                # the table's default needs its gateway to be reachable, and the hosts on the uplink's own subnet are
                # reached through it: whether networkd put the connected route here is its business, this makes sure
                self.run(["ip", "route", "replace", seen.prefix, "dev", u.device, "scope", "link", "table", table, "proto", PROTO])
            if routes:
                seen.has_route, seen.gateway = True, routes[0].get("gateway")
        if seen.address:
            if self.last_addr.get(u.name) not in (None, seen.address):
                self.events.append(f"{u.name}: the address changed {self.last_addr[u.name]} -> {seen.address}")
            self.last_addr[u.name] = seen.address
        return seen

    def _read_main(self) -> tuple[dict[str, tuple[str | None, str, int]], set[tuple[str, str]]]:
        """What this service has in the main table now, from the kernel: the defaults by uplink, and the connected
        prefixes (prefix, device). Read at every pass: the kernel drops a ppp device's routes when it goes, whatever
        this service remembers."""
        mine = {u.device: u for u in self.s.uplinks}
        defaults: dict[str, tuple[str | None, str, int]] = {}
        prefixes: set[tuple[str, str]] = set()
        for r in _json(self.run, ["ip", "-j", "-4", "route", "show", "table", "main", "proto", PROTO]) or []:
            u = mine.get(r.get("dev"))
            if u is None:
                continue
            if r.get("dst") == "default":
                defaults[u.name] = (r.get("gateway"), u.device, int(r.get("metric", 0)))
            else:
                prefixes.add((_dst(r.get("dst")), u.device))
        return defaults, prefixes

    def _adopt(self) -> None:
        """The rules in the kernel's band, read at every pass like the routes. After a start they are what an earlier
        run left, so they are changed and not doubled. Later they show a rule another program took away: networkd
        removes every rule it did not make when a reload reconfigures a link."""
        rc, text = self.run(["ip", "-4", "rule", "show"])
        if rc != 0:
            self.rules = self.rules or {}             # not readable this pass: what was written last stands
            return
        self.rules = {}
        for line in text.splitlines() if rc == 0 else []:
            # a rule whose device is not there is printed with `[detached]` after it: the same rule
            words = [w for w in line.replace(":", " ", 1).split() if w != "[detached]"]
            if words and words[0].isdigit() and RULE_BAND[0] <= int(words[0]) <= RULE_BAND[1]:
                # whatever stands in our band is ours; unknown words make it differ from the wanted rule, so it is replaced
                self.rules[int(words[0])] = _norm(words[1:])

    # one pass
    def _sweep(self) -> None:
        """The `proto 250` routes of a layout an earlier run left: a default in main for a device that is no longer an
        uplink, a route in one of the uplinks' tables (101-108) that is not its own uplink's device. Only routes with this
        service's protocol; networkd's are never read as stale. Once per run, when the kernel could be read."""
        devices = {u.device for u in self.s.uplinks}
        by_table = {u.table: u.device for u in self.s.uplinks}
        stale: list[list[str]] = []
        readable = True
        where: list[tuple[str, str | None]] = [("main", None)] + [(str(n), by_table.get(n)) for n in range(101, 109)]
        for table, device in where:
            routes = _json(self.run, ["ip", "-j", "-4", "route", "show", "table", table, "proto", PROTO])
            if routes is None:
                readable = False
                continue
            for r in routes:
                dev = r.get("dev")
                keep = dev in devices if table == "main" else dev == device
                if dev is None or keep:
                    continue
                stale.append(["ip", "route", "del", _dst(r.get("dst")), "dev", dev,
                              *(["metric", str(r["metric"])] if "metric" in r else []),
                              *(["table", table] if table != "main" else []), "proto", PROTO])
        for argv in stale:
            self.run(argv)
            self.events.append(f"route of an earlier layout removed: {' '.join(argv[3:])}")
        self.swept = readable

    def reconcile(self, probe_round: bool) -> None:
        s = self.s
        if not self.swept:
            self._sweep()
        if self.resolver is not None and not self.resolver.check():
            # a rewrite the hooks did not catch: ask the unit that is allowed to write (not more than every 30 s)
            if self.now() - self.resolver_kick >= 30:
                self.resolver_kick = self.now()
                self.run(["systemctl", "start", "--no-block", RESOLVER_UNIT])
        usable: dict[str, str | None] = {}
        for u in s.uplinks:
            self.seen[u.name] = self.observe(u)
            usable[u.name] = self.seen[u.name].unusable()
        present = {u.name for u in s.uplinks if self.seen[u.name].has_route}
        # Before anything is probed: the rules that give a probe its route and its reply its way back, and, on the
        # first pass, a provisional table and main defaults for every uplink that has a route, so that an uplink
        # which is there is never without a way out while the first round runs.
        self._rules()
        self._own_addresses()
        if not self.ruleset_text and present:
            have, _ = self._read_main()                  # a restart keeps the order a run before it had found
            self._apply(present, present, {n for n, (_, _, m) in have.items() if m < METRIC_SICK}, [])
        results: dict[str, dict | None] = {u.name: None for u in s.uplinks}
        # an uplink that has just become usable is probed now, not at the next round of the cadence
        back = {u.name for u in s.uplinks if usable[u.name] is None and self.was_usable.get(u.name) is False}
        self.was_usable = {n: r is None for n, r in usable.items()}
        if probe_round or back:
            self.rounds += 1
            todo = [u for u in s.uplinks if usable[u.name] is None and (probe_round or u.name in back)
                    and self._probe_due(u, u.name in back)]
            if todo:
                with ThreadPoolExecutor(max_workers=len(todo)) as pool:
                    for u, r in zip(todo, pool.map(lambda u: self.probe(u.device, s.targets, self.rounds), todo)):
                        results[u.name] = r
                        if not r.get("ok"):
                            # where the kernel sends a probe to the first target through this uplink right now
                            rc, out = self.run(["ip", "-4", "route", "get", s.targets[0], "oif", u.device])
                            r["route"] = (out.strip().splitlines() or ["?"])[0][:120] if rc == 0 else f"no route ({out.strip()[:60]})"
        t = self.now()
        went_down: list[str] = []
        changes: list[tuple[Uplink, bool | None]] = []
        were_up = {u.name for u in s.uplinks if self.health[u.name].up}
        for u in s.uplinks:
            h, was = self.health[u.name], self.health[u.name].up
            if h.step(usable[u.name], results[u.name], t, s.down_after, s.up_after, alone=not (were_up - {u.name})):
                changes.append((u, was))
                if was is not None:
                    self._announce(u, h)
                if h.up is False and was:
                    went_down.append(u.name)
            elif h.reason_changed:
                self.events.append(f"uplink {u.name}: still down, the cause changed: {h.reason}")
        up = {n for n, h in self.health.items() if h.up}
        self.errors = []
        if not up and all(h.up is not None for h in self.health.values()):
            if not self.all_down:
                self.all_down, self.since_all_down = True, t
                self._notice("urgent", "Every uplink is down",
                             "No uplink answers. The last routing and balancing stay in place until one does.")
            self.errors.append("every uplink is down; nothing is changed until one answers")
            self._sync_main(present, self.last_up & present)   # a route the kernel dropped comes back as it was
        elif up:
            self.last_up = set(up)
            if self.all_down:
                self.all_down = False
                self._notice("info", "An uplink is back", "At least one uplink answers again.")
            self._apply(up, present, up, went_down)
        if up or any(h.up is False for h in self.health.values()):
            t0 = self.now()
            for name, st in self.rule_states(up).items():
                old = self.rule_state.get(name)
                if old is None or old[0] != st:
                    self.rule_state[name] = (st, t0)
                    if old is not None:
                        r = next(x for x in s.rules if x.name == name)
                        self.events.append(f"rule {r.shown}: {old[0]} -> {st} ({' then '.join(r.uplinks)}: {', '.join(n + (' up' if n in up else ' down') for n in r.uplinks)}"
                                           + (", its connections are refused at once" if st == "blocking" else
                                              ", the next rule or the weights decide" if st == "fallback" else "") + ")")
        only = bool(up) and all(s.uplink(n).restricted for n in up)
        if only != self.restricted_only:
            self.restricted_only = only
            if only:
                n_rules = self.restricted_rule_count(up)
                self._notice("warn", "On the restricted uplink",
                             f"Every ordinary uplink is down. Only the traffic of {n_rules} rule(s) passes over "
                             f"{', '.join(sorted(up))}; everything else is refused at once. This is not an outage of the firewall.")
                self.events.append(f"on the restricted uplink {', '.join(sorted(up))}: only {n_rules} rule(s)' traffic passes, "
                                   "everything else is refused at once")
            elif up:
                self._notice("info", "Off the restricted uplink", "An ordinary uplink carries again.")
                self.events.append("an ordinary uplink carries again: the restricted one is back to its rules")
        self._write_state(up)
        share = {u.name: w for u, w in carrying(s, up)}
        total = sum(share.values()) or 1
        words = {True: "up", False: "down", None: "unknown"}
        for u, was in changes:
            h = self.health[u.name]
            self.events.insert(0, f"uplink {u.name}: {words[was]} -> {words[h.up]}: {h.reason}; "
                                  f"share now {round(100 * share.get(u.name, 0) / total)}% "
                                  f"({', '.join(f'{n} {round(100 * w / total)}%' for n, w in share.items()) or 'none'})")
        for line in self.events:
            self.log(f"swirlgate-multiwan: {line}")
        self.events = []

    def restricted_rule_count(self, up: set[str]) -> int:
        """How many rules (and pins) can send a connection over a restricted uplink that is up now."""
        names = {u.name for u in self.s.uplinks if u.restricted and u.name in up}
        return (sum(1 for r in self.s.rules if names & set(r.uplinks))
                + sum(1 for p in self.s.pins if p.uplink in names))

    def _probe_due(self, u: Uplink, forced: bool) -> bool:
        """A restricted uplink that is not carrying is probed every `restricted_interval` seconds, not every round: each
        probe is data on a metered line. While no other uplink is up it is the one in use and is probed every round."""
        t = self.now()
        free_up = any(self.health[x.name].up for x in self.s.uplinks if not x.restricted)
        due = (not u.restricted or forced or not free_up or self.health[u.name].up is None
               or t - self.last_probed.get(u.name, -1e9) >= self.s.restricted_interval)
        if due:
            self.last_probed[u.name] = t
        return due

    def _subnets(self) -> dict[str, str]:
        return {u.name: self.seen[u.name].prefix for u in self.s.uplinks if self.seen[u.name].prefix}

    def _servers(self) -> dict[str, list[str]]:
        """The resolvers each uplink learnt, from the file swirlgate/uplink_dns.py keeps (`server=ADDR@DEVICE`)."""
        by_dev = {u.device: u.name for u in self.s.uplinks}
        out: dict[str, list[str]] = {}
        try:
            text = self.servers_path.read_text()
        except OSError:
            return out
        for line in text.splitlines():
            if line.startswith("server=") and "@" in line:
                addr, _, dev = line[len("server="):].partition("@")
                if dev in by_dev and addr not in out.setdefault(by_dev[dev], []):
                    out[by_dev[dev]].append(addr)
        return out

    def _say_shared(self, said: set[tuple[str, str, str]], found: list[tuple[str, str, str]]) -> None:
        """(uplink left out, what, owner): one journal line when something two uplinks share is first seen, said again
        only after it has stopped being shared and come back. `said` is the memory of one kind of sharing."""
        now = set(found)
        for loser, what, owner in sorted(now - said):
            self.events.append(f"{loser} shares {what} with {owner}: it is {owner}'s (the first in order that is up), "
                               f"{loser} is left out of it")
        said &= now
        said |= now

    def _apply(self, table_up: set[str], present: set[str], metric_up: set[str], went_down: list[str]) -> None:
        """`table_up`: the uplinks the nft table lets take new connections; `metric_up`: the ones main prefers (the
        provisional pass has the first and not the second: every route is there, none is trusted yet)."""
        s = self.s
        nets, servers = self._subnets(), self._servers()
        text = ruleset(s, table_up, nets, servers)                 # what decides whether the table is replaced
        _, left = own_map(s, table_up, nets, servers)
        self._say_shared(self.said_own, [(name, f"{key} (a subnet or a resolver it learnt)", owner) for key, name, owner in left])
        if text != self.ruleset_text:
            self._bank_counters()
            # the addresses the domain sets hold are kept across the replacement (with the time they have left): the
            # clients do not look the names up again for it
            full = ruleset(s, table_up, nets, servers, self._kept_sets()) if any(r.domains for r in s.rules) else text
            rc, out = self.run([NFT, "-f", "-"], stdin=full)
            if rc == 0:
                self.ruleset_text = text
                self.events.append("nft table rewritten: new connections go to " + (", ".join(n for n in sorted(table_up)) or "nobody"))
                self._claim_existing()
                self._move_tunnels(table_up)
            else:
                self.errors.append(f"nft refused the table: {out.strip()[:200]}")
        for name in went_down:
            # Its connections cannot go on from another address: those routed out through it (the NAT'd or box-made
            # ones, whose reply address is the uplink's own) are ended, so the client's next packet is a new
            # connection or is answered with a reset instead of a wait for a timeout. Connections that arrived on
            # it from its own side keep their entries: the network behind the uplink is not what failed.
            addr = self.last_addr.get(name)
            if addr:
                self.run(["conntrack", "-D", "--reply-dst", addr, "--mark", f"{s.uplink(name).mark:#x}/{MASK:#x}"])
                self.events.append(f"{name}: connections routed out through {addr} ended")
        self._sync_main(present, metric_up)

    def _sync_main(self, present: set[str], up: set[str]) -> None:
        s = self.s
        have, have_prefixes = self._read_main()
        metrics = main_metrics(s, present, up)
        want = {u.name: (self.seen[u.name].gateway, u.device, metrics[u.name]) for u in s.uplinks if u.name in metrics}
        moved = False                                   # an uplink's default came or went
        for name, (gw, dev, metric) in want.items():
            if have.get(name) != (gw, dev, metric):
                rc, _ = self.run(["ip", "route", "replace", "default", *(["via", gw] if gw else []), "dev", dev,
                                  *(["onlink"] if gw else []), "metric", str(metric), "proto", PROTO])
                moved = moved or (rc == 0 and name not in have)
        for name, (gw, dev, metric) in have.items():
            if name not in want or want[name][2] != metric:
                rc, _ = self.run(["ip", "route", "del", "default", "dev", dev, "metric", str(metric), "proto", PROTO])
                moved = moved or (rc == 0 and name not in want)
        if moved:
            # chrony marks a source offline when no route leads to it and does not look again by itself. The ppp hook's
            # note has it look when the session comes up, which is before this route is there.
            self.run(["systemctl", "restart", "--no-block", CHRONY_UNIT])
        # The box's own connections leave by the default route with the lowest metric, Unbound's queries among them. While
        # that line was failing, Unbound noted each name server that did not answer and waits longer for it every time;
        # none of that is true of the line it uses now, so it starts afresh. Not at this service's own first pass: there
        # was no line before it. try-restart: nothing happens where Unbound does not run.
        best = min(want, key=lambda n: want[n][2], default=None)
        if best is not None and best != self.best_line:
            if self.best_line is not None:
                self.run(["systemctl", "try-restart", "--no-block", UNBOUND_UNIT])
            self.best_line = best
        # Each DHCP or static uplink's connected prefix, in main, whatever networkd did with it: rule 100 sends
        # everything with a prefix to main first, so a host on an uplink's own subnet is reached on that uplink
        # one owner per prefix: two uplinks with the same prefix would replace each other's route at every pass
        owned, _ = own_map(s, up, {u.name: self.seen[u.name].prefix for u in s.uplinks
                                   if u.name in present and self.seen[u.name].prefix}, None)
        wanted = {(p, s.uplink(n).device) for p, n in owned}
        for prefix, dev in sorted(wanted - have_prefixes):
            self.run(["ip", "route", "replace", prefix, "dev", dev, "scope", "link", "metric", str(PREFIX_METRIC),
                      "proto", PROTO])
        for prefix, dev in sorted(have_prefixes - wanted):
            self.run(["ip", "route", "del", prefix, "dev", dev, "metric", str(PREFIX_METRIC), "proto", PROTO])
        self.main = want

    def _own_addresses(self) -> None:
        """A PPP uplink's address has a peer address, and the kernel's WireGuard does not take such an address for one of
        the box's own: it forgets the source it learnt from the peer's packet and answers from the best default's
        address, by the wrong uplink, so a peer that dials a PPPoE uplink which is not the best one never gets its
        handshake. The same address on the loopback device, host scope, is one it accepts; nothing is routed by it and
        no connection takes it as its source. Read from the kernel at every pass, written only where it differs."""
        want = {self.seen[u.name].address for u in self.s.uplinks if u.kind == "pppoe" and self.seen[u.name].address}
        rc, text = self.run(["ip", "-j", "-4", "addr", "show", "dev", "lo", "label", LOOPBACK_LABEL])
        try:
            listed = json.loads(text or "[]") if rc == 0 else None
        except ValueError:
            listed = None
        if listed is None:
            return
        have = {a.get("local") for d in listed for a in d.get("addr_info", []) if a.get("label") == LOOPBACK_LABEL}
        for addr in sorted(have - want):
            self.run(["ip", "addr", "del", f"{addr}/32", "dev", "lo", "label", LOOPBACK_LABEL])
        for addr in sorted(want - have):
            self.run(["ip", "addr", "add", f"{addr}/32", "dev", "lo", "scope", "host", "label", LOOPBACK_LABEL])

    def _move_tunnels(self, up: set[str]) -> None:
        """A tunnel the box dials is one connection that never ends (its keepalives hold the entry), so it would stay
        on the uplink it had when the table changed. Its entries on any other uplink than the one its rule now gives
        it are deleted: the tunnel's next packet is a new connection, and the rule decides it. A name's addresses are
        the ones its set holds."""
        s = self.s
        own = [r for r in s.rules if r.own and r.proto]
        if not own:
            return
        held = self._kept_sets() if any(r.domains for r in own) else {}
        for r in own:
            chosen = next((n for n in r.uplinks if n in up and s.uplink(n) is not None), None)
            keep = s.uplink(chosen).mark if chosen is not None else None
            addrs = [x.strip() for x in r.dest.split(",")] if r.dest else [a for a, _ in held.get(r.name, [])]
            for addr in addrs:
                for mark in [0, *[u.mark for u in s.uplinks]]:
                    if mark != keep:
                        self.run(["conntrack", "-D", "-p", r.proto, "--orig-dst", addr.partition("/")[0],
                                  *(["--dport", r.dest_port] if r.dest_port else []), "--mark", f"{mark:#x}/{MASK:#x}"])

    def _claim_existing(self) -> None:
        """Connections that existed before the table did (a session open across an apply, one from the boot window)
        have no uplink mark, so their replies would follow the main table's best default. Those that arrived on an
        uplink's own address are given that uplink's mark. Best effort: `conntrack -U -d ADDRESS -m MARK` (verify on the
        box); a refusal never fails a pass."""
        for u in self.s.uplinks:
            addr = self.seen[u.name].address
            if addr and self.claimed.get(u.name) != addr:
                self.claimed[u.name] = addr
                self.run(["conntrack", "-U", "-d", addr, "-m", f"{u.mark:#x}"])
                self.events.append(f"{u.name}: connections to {addr} given its mark")

    def _rules(self) -> None:
        addresses = {u.name: self.seen[u.name].address for u in self.s.uplinks if self.seen[u.name].address}
        want = {p: _norm(w) for p, w in desired_rules(self.s, addresses).items()}
        self._say_shared(self.said_addr, [(a, f"the address {addr}", b) for a, b, addr in shared_addresses(self.s, addresses)])
        first, wrote = self.rules is None, self.rules or {}
        self._adopt()
        have = self.rules or {}
        gone = sorted(p for p in have if p not in want or have[p] != want[p])
        new = sorted(p for p in want if have.get(p) != want[p])
        for prio in gone:
            self.run(["ip", "rule", "del", "priority", str(prio)])
        for prio in new:
            self.run(["ip", "rule", "add", "priority", str(prio), *want[prio]])
        # a rule this run wrote, still wanted as written, and not in the kernel: something else removed it
        lost = sorted(p for p in new if p not in have and wrote.get(p) == want[p])
        changed = sorted((set(gone) | set(new)) - set(lost))
        if lost:
            self.events.append("rules put back, another program had removed them: " + ", ".join(str(p) for p in lost))
        if changed and not first and (have or wrote):  # the first pass of a run writes them all: not news
            self.events.append("rules rewritten: " + ", ".join(str(p) for p in changed))
        self.rules = want

    def _live_counters(self) -> dict[str, dict[str, int]]:
        out = {u.name: {"new": 0, "rx": 0, "tx": 0} for u in self.s.uplinks}
        listed = _json(self.run, [NFT, "-j", "list", "counters", "table", "ip", TABLE])
        if listed is None and self.ruleset_text:
            # the table this service wrote is not in the kernel (something removed it): the text it holds is not what is
            # loaded, so the next pass writes it again
            self.ruleset_text = ""
            self.events.append(f"nft table {TABLE} is not in the kernel; writing it again")
        for item in (listed or {}).get("nftables", []):
            c = item.get("counter")
            if c:
                kind, _, name = c["name"].partition("_")
                if name in out and kind in out[name]:
                    out[name][kind] = c["packets"] if kind == "new" else c["bytes"]
        return out

    def _kept_sets(self, only: str | None = None) -> dict[str, list[tuple[str, int]]]:
        """(address, seconds left) in each domain rule's set now, so a replaced table starts with them."""
        out: dict[str, list[tuple[str, int]]] = {}
        for r in self.s.rules:
            if not r.domains or (only is not None and r.name != only):
                continue
            held = []
            for item in (_json(self.run, [NFT, "-j", "list", "set", "ip", TABLE, f"dom_{r.name}"]) or {}).get("nftables", []):
                for e in (item.get("set") or {}).get("elem", []) or []:
                    if isinstance(e, dict) and "elem" in e:
                        e = e["elem"]
                    val = e.get("val") if isinstance(e, dict) else e
                    left = (e.get("expires") if isinstance(e, dict) else None) or 0
                    if isinstance(val, str) and left > 0:
                        held.append((val, left))
            out[r.name] = held
        return out

    def rule_states(self, up: set[str]) -> dict[str, str]:
        """Each rule now: active (its first uplink is up), backup (a later one carries it), fallback (none is up: the next
        rule or the weights decide) or blocking."""
        out = {}
        for r in self.s.rules:
            first = next((i for i, n in enumerate(r.uplinks) if n in up), None)
            out[r.name] = ("blocking" if r.fallback == "block" else "fallback") if first is None else (
                "active" if first == 0 else "backup")
        return out

    def _live_rules(self) -> dict[str, int]:
        """Connections each rule decided since the table was loaded."""
        out: dict[str, int] = {}
        for item in (_json(self.run, [NFT, "-j", "list", "counters", "table", "ip", TABLE]) or {}).get("nftables", []):
            c = item.get("counter")
            if c and c["name"].startswith("rule_"):
                out[c["name"][len("rule_"):]] = c["packets"]
        return out

    def _bank_counters(self) -> None:
        """A new table starts its counters at zero: what the old one counted is kept here."""
        for name, c in self._live_counters().items():
            for k, v in c.items():
                self.acc[name][k] += v
        for name, v in self._live_rules().items():
            self.acc_rules[name] = self.acc_rules.get(name, 0) + v

    def _announce(self, u: Uplink, h: Health) -> None:
        if h.up:
            self._notice("info", f"Uplink {u.name} is up", f"{u.name} answers again.")
        else:
            self._notice("warn", f"Uplink {u.name} is down",
                         f"{u.name}: {h.reason}. New connections use the other uplinks.")

    def _notice(self, severity: str, title: str, text: str) -> None:
        if self.notify is not None:
            self.notify("system", severity, title, text, source="multiwan")

    def document(self, up: set[str]) -> dict:
        share = {u.name: w for u, w in carrying(self.s, up)}
        total = sum(share.values()) or 1
        live = self._live_counters() if self.ruleset_text else {u.name: {"new": 0, "rx": 0, "tx": 0} for u in self.s.uplinks}
        rows = []
        for u in self.s.uplinks:
            h = self.health[u.name]
            rows.append({"name": u.name, "device": u.device,
                         "state": {True: "up", False: "down", None: "unknown"}[h.up], "since": h.since,
                         "reason": h.reason, "address": self.seen.get(u.name, Seen()).address,
                         "weight": u.weight, "share": round(100 * share.get(u.name, 0) / total),
                         "probe": h.last_probe, "good": h.good, "bad": h.bad,
                         "history": [{"at": a, "state": st, "reason": why} for a, st, why in h.history],
                         "connections": self.acc[u.name]["new"] + live[u.name]["new"],
                         "rx_bytes": self.acc[u.name]["rx"] + live[u.name]["rx"],
                         "tx_bytes": self.acc[u.name]["tx"] + live[u.name]["tx"]})
        live_rules = self._live_rules() if self.ruleset_text and self.s.rules else {}
        sizes = {}
        for r in self.s.rules:
            if r.domains and self.ruleset_text:
                sizes[r.name] = len(self._kept_sets(r.name).get(r.name, []))
        rules = []
        for r in self.s.rules:
            st, since = self.rule_state.get(r.name, ("active", 0.0))
            up_now = {u.name for u in self.s.uplinks if self.health[u.name].up}
            rules.append({"name": r.shown, "uplink": r.uplinks[0], "uplinks": r.uplinks, "fallback": r.fallback, "state": st,
                          "using": next((n for n in r.uplinks if n in up_now), None), "since": since,
                          "connections": self.acc_rules.get(r.name, 0) + live_rules.get(r.name, 0),
                          "addresses": sizes.get(r.name) if r.domains else None, **({"own": True} if r.own else {})})
        return {"mode": self.s.mode, "updated": round(self.now(), 1), "all_down": self.all_down, "rules": rules,
                "errors": self.errors, "restricted_only": self.restricted_only,
                "restricted_rules": self.restricted_rule_count(up), "resolver": self.resolver.state if self.resolver else None, "uplinks": rows}

    def _write_state(self, up: set[str]) -> None:
        tmp = self.state_path.with_name(f".{self.state_path.name}.tmp")
        try:
            tmp.write_text(json.dumps(self.document(up), indent=1) + "\n")
            os.replace(tmp, self.state_path)
        except OSError as e:
            self.errors.append(f"state not written: {e}")


# ---- the loop ----------------------------------------------------------------------------------------------------

def cleanup(run: Run = system_run, settings: Path = SETTINGS, resolver: Resolver | None = None) -> None:
    """After the service stops. With the settings file still there it is a restart (an apply): the kernel keeps the
    marks and routes until the new run has rewritten them, so no connection is routed wrongly in between. Without it
    the section is gone: the table, the rule band and the main defaults this service wrote are removed."""
    if settings.exists():
        return
    (resolver or Resolver()).restore()
    run([NFT, "delete", "table", "ip", TABLE])
    rc, text = run(["ip", "-4", "rule", "show"])
    for line in text.splitlines() if rc == 0 else []:
        head = line.split(":", 1)[0].strip()
        if head.isdigit() and RULE_BAND[0] <= int(head) <= RULE_BAND[1]:
            run(["ip", "rule", "del", "priority", head])
    run(["ip", "-4", "addr", "flush", "dev", "lo", "label", LOOPBACK_LABEL])
    run(["ip", "route", "flush", "table", "main", "proto", PROTO])
    for table in range(101, 101 + 8):             # the service's own routes in the uplinks' tables (networkd's carry its own protocol)
        run(["ip", "route", "flush", "table", str(table), "proto", PROTO])
    STATE.unlink(missing_ok=True)


def read_settings(path: Path = SETTINGS, log: Callable[[str], object] = journal, sleep: Callable[[float], object] = time.sleep,
                  tries: int | None = None) -> Settings:
    """The settings, waiting for a file this version can read. A file that cannot be read (half written, another version's
    shape, a key it does not know) is said once in one line, the kernel's rules, tables and marks are left as they are, and
    the file is looked at again every few seconds: the render that follows rewrites it, and the service goes on from there.
    `tries`: how many looks before giving up (None: for ever; a test passes a number)."""
    said = None
    n = 0
    while tries is None or n < tries:
        n += 1
        try:
            return parse_settings(path.read_text())
        except (OSError, SettingsError) as e:
            if str(e) != said:
                log(f"swirlgate-multiwan: {e}; nothing is changed until it can be read, looking again every 5 s")
                said = str(e)
        sleep(5)
    raise SettingsError("no readable settings file")


def serve(settings: Path = SETTINGS) -> int:
    from swirlgate import notify
    svc = Service(read_settings(settings), notify=notify.emit, resolver=Resolver(), log=journal)
    wake = threading.Event()
    monitor = subprocess.Popen(["ip", "-4", "monitor", "link", "address", "route", "rule"], stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, text=True)

    def watch() -> None:
        for _ in monitor.stdout:
            wake.set()
    threading.Thread(target=watch, daemon=True).start()
    next_probe = 0.0
    while True:
        started = time.monotonic()
        due = started >= next_probe
        try:
            svc.reconcile(due)
        except Exception as e:      # noqa: BLE001 — a bug in one pass must not end the routing; it is logged and tried again
            sys.stderr.write(f"swirlgate-multiwan: {type(e).__name__}: {e}\n")
        if svc.errors:
            sys.stderr.write("swirlgate-multiwan: " + "; ".join(svc.errors) + "\n")
        if due:
            next_probe = started + svc.s.interval
        wake.wait(max(1.0, next_probe - time.monotonic()))
        wake.clear()
        time.sleep(0.3)             # one pass for a burst of netlink events


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv == ["run"]:
        return serve()
    if argv == ["resolver"]:
        # run by the unit's start and by RESOLVER_UNIT, outside the service's sandbox, only while [multiwan] is in effect
        if SETTINGS.exists():
            Resolver().ensure()
        return 0
    if argv == ["cleanup"]:
        cleanup()
        return 0
    sys.stderr.write("usage: python3 -m swirlgate.multiwan run | cleanup | resolver\n")
    return 2


if __name__ == "__main__":
    sys.exit(main())
