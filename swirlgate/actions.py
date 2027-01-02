"""Timed actions: block an address, close one path or isolate a device for a while, with no apply.

An action goes straight into an nft set with a timeout (`act_block_v4`, `act_block_v6`, `act_pair_v4`, `act_pair_v6`,
`act_isolate` of `table inet swirlgate`, declared by modules/firewall.py while zones exist), so the kernel removes it
when the time is up even if every swirlgate process is dead. The config is never touched.

  block_ip         an IPv4/IPv6 address or prefix, dropped both ways in forward and as a source in input
                   (the same places as a [[block_feed]]'s set)
  block_pair       one inside address and one outside address or prefix, written "<inside>,<outside>": what goes
                   between the two is dropped both ways in forward, everything else of the device goes on. Tied to
                   the inside address: a device that takes another one is no longer covered
  isolate_device   a MAC, treated like a [[quarantine]]: DHCP only

The ledger (table `actions` of the console database) is the record, the set is the effect. The ledger is
what puts the elements back after a ruleset reload (`python3 -m swirlgate.actions load`: apply runs it
after `nft -f`, the unit swirlgate-actions.service at boot), with the time they have left.

Lifetime 1 minute to 24 hours, default 30; no permanent action exists (that is a [[quarantine]] or a
[[block_feed]], through the config). What may never be a target is in `add`: the box's own addresses and
ports, loopback and the like, a prefix wider than /16 (v4) or /32 (v6), and `[actions] protected`, for everyone and with `force` too.

An isolated MAC must also be cut off from the box's other bridged LAN ports, and bridged traffic never
reaches the inet table. So every add, release and load of an `isolate_device` writes, in the same
`nft -f -` as the inet set, the `act_isolate` of every other table the rendered ruleset has:
`table bridge swirlgate` (a bridge of two or more ports) and `table netdev swirlgate` (the egress chains of
single-port networks), both from modules/firewall.py. Without those tables only the inet set is touched.

The root helper (priv.py: actions-status, action-add, action-extend, action-release) calls these functions; it trusts
nothing it is handed and validates again here. `load` also re-parses every row it reads: the database is
the console user's, and nothing from it reaches nft text without passing through the address parsers."""
from __future__ import annotations

import contextlib
import ipaddress
import json
import math
import sqlite3
import subprocess
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path

from swirlgate import bootclock, config, netparse
from swirlgate.blockfeed import ZERO8

BLOCK, ISOLATE, PAIR = "block_ip", "isolate_device", "block_pair"
KINDS = (BLOCK, ISOLATE, PAIR)
_KIND_WORDS = "block_ip, isolate_device or block_pair"
MIN_MINUTES, MAX_MINUTES, DEFAULT_MINUTES = 1, 24 * 60, 30
MAX_LIVE = 500
MIN_LEFT = 5                    # seconds: an element about to expire is not worth putting back
MAX_REASON = 200
# The words that tell a protection apart that only the change on trial has: brain_act reads them in the refusal.
ON_TRIAL_NOTE = "in the change on trial, which protects it from the apply"
MIN_PREFIX_V4, MIN_PREFIX_V6 = 16, 32        # the widest prefix a timed block takes: /16 (v4), /32 (v6)
RENDERED = Path("/run/swirlgate/nftables.nft")
NFT_TABLE = "inet swirlgate"
BRIDGE_TABLE = "bridge swirlgate"                # only while the ruleset has it (bridge_table())
NETDEV_TABLE = "netdev swirlgate"                # only while the ruleset has it (netdev_table())
PAIR_SETS = ("act_pair_v4", "act_pair_v6")       # only while the ruleset has them (pair_sets())
SETS = ("act_block_v4", "act_block_v6", "act_isolate", *PAIR_SETS)

# Run = what apply.system_run is, plus `input` for `nft -f -`
Run = Callable[..., subprocess.CompletedProcess]


class ActionError(Exception):
    """A request refused; the message is a sentence a person can read."""


def nft_run(argv: list[str], input: str | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(argv, input=input, capture_output=True, text=True, timeout=30)


@dataclass
class Action:
    id: int
    kind: str
    target: str
    created_at: int
    expires_at: int
    actor: str
    reason: str
    released_at: int | None = None
    released_by: str | None = None
    extended_at: int | None = None      # the last lengthening (`extend`): when, and by whom
    extended_by: str | None = None
    left: int | None = None             # seconds left by `remaining` (set by `live`); None: counted by the wall clock
    ceiling: bool = False               # set by `live`: no look names it yet, so `left` is its whole length, not a count
    end_before: int | None = None       # set by `extend`: `expires_at` as it was before the lengthening

    @property
    def minutes(self) -> int:
        return round((self.expires_at - self.created_at) / 60)

    def seconds_left(self, now: float) -> int:
        if self.released_at is not None:
            return 0
        return max(0, self.left) if self.left is not None else max(0, int(self.expires_at - now))

    def as_dict(self, now: float) -> dict:
        out = {"id": self.id, "kind": self.kind, "target": self.target, "created_at": self.created_at,
               "expires_at": self.expires_at, "seconds_left": self.seconds_left(now), "actor": self.actor,
               "reason": self.reason, "released_at": self.released_at, "released_by": self.released_by,
               "extended_at": self.extended_at, "extended_by": self.extended_by}
        if self.ceiling:
            out["time_is_a_ceiling"] = True       # `seconds_left` is the most it can have left, not what it has
        if self.kind == PAIR:
            out["inside"], _, out["outside"] = self.target.partition(",")
        return out


# The rows of `actions` with their last lengthening, for every reader that makes an Action (`_row`).
ROWS = ("(SELECT a.*, e.extended_at, e.extended_by FROM actions a LEFT JOIN actions_extended e "
        "ON e.action_id = a.id AND e.created_at = a.created_at)")


def _row(row: sqlite3.Row) -> Action:
    return Action(**{k: row[k] for k in row.keys() if k != "left"})


def _for(minutes: int) -> str:
    return f"{minutes // 60} h" if minutes >= 60 and minutes % 60 == 0 else f"{minutes} min"


def by_brain(a: Action) -> bool:
    return a.actor.startswith("brain:")


def severity(event: str, a: Action) -> str:
    """The notification's severity: an action the brain started is urgent, one a person started a warning; an action
    the brain lengthened is a warning, one a person lengthened info; a release info."""
    if event == "action.extend":
        return "warn" if by_brain(a) else "info"        # only whoever started an action lengthens it
    if event != "action.add":
        return "info"
    return "urgent" if by_brain(a) else "warn"


def announcement(event: str, a: Action, peer: str | None = None, reason: str | None = None) -> tuple[str, str]:
    """(title, text) of the notification for `action.add` / `action.extend` / `action.release`: what was done to
    what, for how long, by whom and why. One place, so the console, the CLI and the brain produce the same message.
    `reason`: why it was lengthened (the row keeps the reason it was started for).
    `peer`: the other half of the device's identity, the address of an isolated MAC or the MAC of a blocked
    address or of a pair's inside address, from the leases and the static hosts (peer_of), so the owner knows which
    device."""
    verb = "Isolated" if a.kind == ISOLATE else "Blocked"
    why = a.reason or "no reason given"
    shown = shown_target(a.kind, a.target, peer)
    if event == "action.add" and by_brain(a):
        # The one message the owner always gets about an action the brain took; its own notifications
        # have an hourly cap, this one is bounded by [brain] actions_per_hour. The decisive words come
        # first (what, which device, how long), the brain's reason (which says the model or the rule) after.
        # No clock time: the end is counted on the monotonic clock, and a box that has not set its wall clock yet
        # (no battery-backed clock, before NTP) would print a time that is wrong while the action still ends on time.
        return (f"{verb} {shown} for {_for(a.minutes)} (the brain)",
                f"The brain ({a.actor}) {verb.lower()} {shown} for {_for(a.minutes)}; it ends by itself after that. "
                f"Its reason: {why}. Release it on the Actions page.")
    if event == "action.add":
        return f"{verb} {shown} for {_for(a.minutes)}", f"Started by {a.actor}. Reason: {why}."
    if event == "action.extend":
        # From now, not until when: as above, the wall clock may be wrong while the action still ends on time.
        runs, why = f"{_for(round((a.left or 0) / 60))} from now", reason or "no reason given"
        if by_brain(a):
            return (f"{verb} {shown} for {runs} (the brain)",
                    f"The brain ({a.extended_by}) lengthened action {a.id}: {shown} stays {verb.lower()} for {runs}; "
                    f"it ends by itself after that. Its reason: {why}. Release it on the Actions page.")
        return (f"{verb} {shown} for {runs}",
                f"Action {a.id} was lengthened by {a.extended_by}: it runs for {runs}. Reason: {why}.")
    return (f"Released {shown}",
            f"Released by {a.released_by or 'root'}; {verb.lower()} by {a.actor} for {_for(a.minutes)}. "
            f"Reason: {why}.")


def shown_target(kind: str, target: str, peer: str | None = None) -> str:
    """A target in a message's sentence, with the other half of the device's identity (`peer_of`) when it is known."""
    first, _, outside = target.partition(",") if kind == PAIR else (target, "", "")
    first = f"{first} ({peer})" if peer else first
    return f"traffic between {first} and {outside}" if kind == PAIR else first


def peer_of(kind: str, target: str, cfg: config.Config, root: Path) -> str | None:
    """The address(es) of an isolated MAC, or the MAC of a blocked single address or of a pair's inside address, from
    the DHCP leases and `[[host]]`; None when neither knows it. Never raises."""
    try:
        if kind == PAIR:
            target = target.partition(",")[0]
        from swirlgate import status
        pairs = [(lease.ip, lease.mac) for lease in status.leases(root, cfg)]
        pairs += [(h.ip, str(h.mac).lower()) for h in cfg.hosts if h.ip and h.mac]
        if kind == ISOLATE:
            found = sorted({ip for ip, mac in pairs if mac == str(target).lower()})
            return ("address " + ", ".join(found[:3])) if found else None
        found = sorted({mac for ip, mac in pairs if ip == target})
        return ("MAC " + found[0]) if len(found) == 1 else None
    except Exception:                      # noqa: BLE001 — a message's detail never stops the action's message
        return None



def _text(net) -> str:
    """The form kept in the ledger and written to nft: a lone address bare, a prefix with its length."""
    return netparse.net_text(net)


def own_addresses(cfg: config.Config, run: Run) -> set:
    """The box's own addresses: the ones the config gives it, and the ones the kernel has now."""
    own = set()
    for n in cfg.networks:
        for i in (n.interface, n.interface6):
            if i is not None:
                own.add(i.ip)
    for w in cfg.wireguard:
        for a in (w.address, w.address6):
            if a:
                try:
                    own.add(ipaddress.ip_interface(a).ip)
                except ValueError:
                    pass
    try:
        r = run(["ip", "-j", "addr", "show"])
        links = json.loads(r.stdout or "[]") if r.returncode == 0 else []
    except (OSError, subprocess.SubprocessError, ValueError):
        links = []
    for link in links if isinstance(links, list) else []:
        for a in link.get("addr_info", []) if isinstance(link, dict) else []:
            try:
                own.add(ipaddress.ip_address(a["local"].split("%")[0]))
            except (KeyError, ValueError, AttributeError, TypeError):
                pass
    return own


def own_macs(cfg: config.Config, root: Path) -> set[str]:
    """The MACs of the box's own ports: the config's, and the kernel's current ones."""
    macs = {m.lower() for p in cfg.ports for m in (p.mac, p.clone_mac) if isinstance(m, str)}
    try:
        for f in (root / "sys/class/net").glob("*/address"):
            try:
                macs.add(f.read_text().strip().lower())
            except OSError:
                pass
    except OSError:
        pass
    return macs


def _protected(cfg: config.Config) -> tuple[list, set[str]]:
    nets, macs = [], set()
    for item in (cfg.actions.protected if cfg.actions is not None else []):
        item = str(item).strip()
        if config.MAC_RE.match(item.lower()):
            macs.add(item.lower())
            continue
        try:
            nets.append(netparse.parse_net(item, unmap=True))
        except ValueError:
            pass
    return nets, macs


def _parse_ip(target) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    # Plain digits, colons, dots and a slash only (no IPv6 scope id: `2001:db8::1%x` would carry text into nft),
    # rebuilt from the numbers, an IPv4-mapped IPv6 address unwrapped so it meets the IPv4 checks.
    try:
        return netparse.parse_net(target, unmap=True)
    except ValueError:
        raise ActionError(f"{_shown(target)} is not an IP address or prefix (digits, colons, dots and one slash "
                          "only, no zone id)") from None


def _shown(target) -> str:
    """What a refusal may repeat of a target: printable ASCII, cut short, quoted (never raw text from outside)."""
    return "'" + "".join(c if c.isascii() and c.isprintable() else "?" for c in str(target)[:64]) + "'"


def _parse_mac(target) -> str:
    mac = str(target).strip().lower()
    if not netparse.MAC_ELEMENT.fullmatch(mac):
        raise ActionError(f"{_shown(target)} is not a MAC address (aa:bb:cc:dd:ee:ff)")
    return mac


def parse_pair(target) -> tuple:
    """(inside, outside) of a pair's written form, the one place that reads it: `<inside>,<outside>`, the inside end one
    address, the outside end an address or a prefix, both IPv4 or both IPv6. Which end is where on the network is
    `_refuse_pair`'s."""
    ends = str(target).split(",")
    if len(ends) != 2:
        raise ActionError(f"{_shown(target)} is not a pair: one inside address and one outside address or prefix, "
                          "with a comma between them")
    inside, outside = (_parse_ip(end.strip()) for end in ends)
    if inside.prefixlen != inside.max_prefixlen:
        raise ActionError(f"{_text(inside)} is a prefix: the inside end of a pair is one address")
    if inside.version != outside.version:
        raise ActionError(f"{_text(inside)} and {_text(outside)} are not of one family: a pair is IPv4 on both ends or "
                          "IPv6 on both")
    return inside, outside


def pair_text(inside, outside) -> str:
    """The written form of two ends as they were given (`parse_pair` reads it). A comma inside an end is refused there."""
    return f"{str(inside).strip()},{str(outside).strip()}"


def normalise(kind: str, target) -> str:
    if kind == BLOCK:
        return _text(_parse_ip(target))
    if kind == ISOLATE:
        return _parse_mac(target)
    if kind == PAIR:
        return pair_text(*(_text(end) for end in parse_pair(target)))
    raise ActionError(f"unknown kind {_shown(kind)} ({_KIND_WORDS})")


def _refuse_block(net, cfg: config.Config, run: Run) -> None:
    a = net.network_address
    what = ("loopback" if a.is_loopback else "link-local" if a.is_link_local else
            "multicast" if a.is_multicast else "the unspecified address" if a.is_unspecified else
            "in 0.0.0.0/8" if net.version == 4 and net.subnet_of(ZERO8) else None)
    if what:
        raise ActionError(f"{_text(net)} is {what}: it is never a block target")
    widest = MIN_PREFIX_V4 if net.version == 4 else MIN_PREFIX_V6
    if net.prefixlen < widest:
        raise ActionError(f"{_text(net)} is wider than /{widest}: "
                          "a timed block is for one address or a small network")
    for own in own_addresses(cfg, run):
        if own.version == net.version and own in net:
            raise ActionError(f"{_text(net)} is, or contains, {own}, an address of this box: "
                              "blocking it would cut the box off")


def inside_nets(cfg: config.Config, run: Run) -> list:
    """The prefixes with this box's devices behind them: the networks that are not an uplink, by the config's addresses
    and by the ones their devices hold now (a prefix delegated by the provider is in no config)."""
    from swirlgate.addons import suricata_alerts
    nets = suricata_alerts.inside_networks(cfg)
    devices = {n.device for n in cfg.networks if n.proto not in ("dhcp", "pppoe") and not n.gateway and not n.v6_uplink}
    try:
        r = run(["ip", "-j", "addr", "show"])
        links = json.loads(r.stdout or "[]") if r.returncode == 0 else []
    except (OSError, subprocess.SubprocessError, ValueError):
        links = []
    for link in links if isinstance(links, list) else []:
        for a in link.get("addr_info", []) if isinstance(link, dict) and link.get("ifname") in devices else []:
            try:
                net = netparse.parse_net(f"{a['local']}/{a['prefixlen']}")
            except (KeyError, ValueError, TypeError):
                continue
            if not net.is_link_local:
                nets.append(net)
    return nets


def _refuse_pair(inside, outside, cfg: config.Config, run: Run) -> None:
    for end in (inside, outside):
        _refuse_block(end, cfg, run)
    nets = inside_nets(cfg, run)

    def is_inside(net) -> bool:
        return any(n.version == net.version and n.overlaps(net) for n in nets)
    if not is_inside(inside):
        if is_inside(outside):
            raise ActionError(f"the two ends are the wrong way round: {_text(inside)}, given as the inside address, is "
                              f"outside, and {_text(outside)}, given as the outside address, is inside")
        raise ActionError(f"{_text(inside)}, given as the inside address, is in none of the networks behind this box "
                          f"(the outside address given is {_text(outside)})")
    if is_inside(outside):
        raise ActionError(f"{_text(outside)}, given as the outside address, is, or contains, a part of a network behind "
                          f"this box, as {_text(inside)} is: a pair closes the path to an address outside")


def _refuse_isolate(mac: str, cfg: config.Config, root: Path, conn: sqlite3.Connection, run: Run) -> None:
    if int(mac[:2], 16) & 1:
        raise ActionError(f"{mac} is not a unicast address: it is no device")
    if mac == "00:00:00:00:00:00":
        raise ActionError(f"{mac} is no device")
    if mac in own_macs(cfg, root):
        raise ActionError(f"{mac} is one of this box's own ports: isolating it would cut the box off")


def device_addresses(mac: str, cfg: config.Config, root: Path, run: Run) -> set[str]:
    """Every address the firewall's own tables give a MAC: the DHCP leases, the `[[host]]` entries and the
    neighbour table (a device with a static address has no lease). Empty when none knows the MAC, or none can
    be read. Never raises."""
    out: set[str] = set()
    try:
        from swirlgate import status
        out |= {str(lease.ip) for lease in status.leases(root, cfg) if str(lease.mac).lower() == mac}
    except Exception:                      # noqa: BLE001 — a table that cannot be read adds nothing
        pass
    out |= {str(h.ip) for h in cfg.hosts if h.ip and h.mac and str(h.mac).lower() == mac}
    try:
        from swirlgate import neighbours
        out |= {e["address"] for e in neighbours.status(run)["neighbours"] if e["mac"] == mac}
    except Exception:                      # noqa: BLE001
        pass
    return out


def _in_protected(addr: str, nets: list) -> bool:
    try:
        a = netparse.parse_net(addr, unmap=True)
    except ValueError:
        return False
    return any(p.version == a.version and a.overlaps(p) for p in nets)


def _refuse_protected(kind: str, target: str, cfg: config.Config, root: Path | None = None,
                      run: Run | None = None, known_only: bool = False) -> None:
    """A host in `[actions] protected` is spared by its address and by its MAC, whichever way the request names
    it: an isolation of a MAC is refused when the MAC is listed or when any address the firewall knows for it
    (device_addresses) lies in a protected address or prefix; a block of an address is refused when it overlaps a
    protected prefix or an address of a protected MAC. With address entries in the list, a MAC no table knows an
    address for cannot be shown to be outside them: it is refused too (fail closed), and the message says how
    to go on. `known_only` (the re-check of an action already running) refuses only what is shown to be protected:
    a device whose address is not known right now stays isolated. A pair is judged by each of its ends, as a block of
    that end is."""
    if kind == PAIR:
        for end in parse_pair(target):
            _refuse_protected(BLOCK, _text(end), cfg, root, run, known_only)
        return
    nets, macs = _protected(cfg)
    root = Path("/") if root is None else root
    run = nft_run if run is None else run
    if kind == ISOLATE:
        if target in macs:
            raise ActionError(f"{target} is in [actions] protected")
        if not nets:
            return
        addrs = device_addresses(target, cfg, root, run)
        for addr in sorted(addrs):
            if _in_protected(addr, nets):
                raise ActionError(f"{target} holds {addr}, which is, or lies in, an address of [actions] protected")
        if not addrs and not known_only:
            raise ActionError(f"{target}: no address of this device is known (no DHCP lease, no [[host]] entry, not in "
                              "the neighbour table), so whether it is one of the hosts in [actions] protected cannot "
                              "be checked: nothing was started. Isolate it once the box has seen it on the network")
        return
    net = ipaddress.ip_network(target)
    for p in nets:
        if p.version == net.version and net.overlaps(p):
            raise ActionError(f"{target} is, or overlaps, {p} from [actions] protected")
    if macs:
        pairs: list[tuple[str, str]] = []
        try:
            from swirlgate import status
            pairs = [(str(lease.ip), str(lease.mac).lower()) for lease in status.leases(root, cfg)]
        except Exception:                  # noqa: BLE001
            pass
        pairs += [(str(h.ip), str(h.mac).lower()) for h in cfg.hosts if h.ip and h.mac]
        try:
            from swirlgate import neighbours
            pairs += [(e["address"], e["mac"]) for e in neighbours.status(run)["neighbours"]]
        except Exception:                  # noqa: BLE001
            pass
        for addr, mac in pairs:
            if mac in macs and _overlaps_target(addr, net):
                raise ActionError(f"{target} holds {addr}, the address of {mac}, which is in [actions] protected")


def _overlaps_target(addr: str, net) -> bool:
    try:
        a = netparse.parse_net(addr, unmap=True)
    except ValueError:
        return False
    return a.version == net.version and a.overlaps(net)


def live(conn: sqlite3.Connection, now: float, mono: float | None = None, boot: str | None = None) -> list[Action]:
    """The actions that are running, by the one notion of "running" every reader shares (`remaining`): each carries
    the seconds it has left. Never the wall clock's reading of `expires_at`: a box that boots with its clock in the
    past would list an action that has ended as running for years."""
    with _snapshot(conn):
        left_of = remaining(conn, now, mono, boot)
        out = live_rows(conn, left_of)
        tick = _tick(conn)
        named = set(tick.get("left", {})) | set(tick.get("ended", ()))
        for a in out:
            a.left = left_of[a.id]
            a.ceiling = f"{a.id}:{a.created_at}" not in named
            if a.ceiling:
                # No look counts it, so its whole length is all the ledger can promise; its own end on the wall clock
                # is a closer upper bound whenever that clock puts the end inside the length (never above the length,
                # and a clock that says it is over leaves the length: only a look or the kernel ends an action).
                by_dates = int(a.expires_at - now)
                if 0 < by_dates < a.left:
                    a.left = by_dates
    return out


def recent(conn: sqlite3.Connection, limit: int = 50, now: float | None = None, mono: float | None = None,
           boot: str | None = None) -> list[Action]:
    """The newest actions that are over: released, or ended (not running by `remaining`)."""
    now = time.time() if now is None else now
    out: list[Action] = []
    with _snapshot(conn):          # one reading: an action added meanwhile is not "over" for lack of a time left
        left_of = remaining(conn, now, mono, boot)
        for r in conn.execute(f"SELECT * FROM {ROWS} ORDER BY id DESC"):
            if len(out) >= max(0, int(limit)):
                break
            if r["released_at"] is not None or r["id"] not in left_of:
                out.append(_row(r))
    return out


def is_running(conn: sqlite3.Connection, action_id: int, now: float) -> bool:
    """Is this action running now, by the same rule as `live`?"""
    return action_id in remaining(conn, now)


def _set_of(kind: str, target: str) -> str:
    if kind == ISOLATE:
        return "act_isolate"
    if kind == PAIR:
        return PAIR_SETS[0] if parse_pair(target)[0].version == 4 else PAIR_SETS[1]
    return "act_block_v4" if ipaddress.ip_network(target).version == 4 else "act_block_v6"


def _element(kind: str, target) -> tuple[str, str]:
    """(set, element) from a ledger row, re-parsed so that nothing but a valid address or MAC can reach
    nft text, whatever the database held."""
    t = normalise(kind, target)
    # the last gate before nft text, whatever came before it
    if kind == PAIR:
        try:
            return _set_of(kind, t), " . ".join(netparse.element(end) for end in t.split(","))
        except ValueError:
            raise ActionError("not a safe nft element") from None
    safe = netparse.ELEMENT.fullmatch(t) if kind == BLOCK else netparse.MAC_ELEMENT.fullmatch(t)
    if safe is None:
        raise ActionError("not a safe nft element")
    return _set_of(kind, t), t


def _nft(run: Run, script: str) -> None:
    r = run(["nft", "-f", "-"], input=script)
    if r.returncode != 0:
        raise ActionError("nft refused it: " + ((r.stderr or r.stdout or "").strip()[-300:] or "no reason given"))


def _has_table(table: str, rendered: Path | None) -> bool:
    try:
        text = (RENDERED if rendered is None else rendered).read_text()
    except OSError:
        return False
    return f"\ntable {table} {{\n" in text


def bridge_table(rendered: Path | None = None) -> bool:
    """Whether the loaded ruleset has `table bridge swirlgate` (read from the rendered file, which apply
    writes before `nft -f` and this module's `load`)."""
    return _has_table(BRIDGE_TABLE, rendered)


def netdev_table(rendered: Path | None = None) -> bool:
    """Whether the loaded ruleset has `table netdev swirlgate` (a single-port network's egress chains)."""
    return _has_table(NETDEV_TABLE, rendered)


def pair_sets(rendered: Path | None = None) -> bool:
    """Whether the loaded ruleset has the sets of the pairs. One rendered by an older version has not, and a script that
    names a set the ruleset lacks fails as a whole: the blocks and isolations in it would not be put back either."""
    try:
        return f"\n\tset {PAIR_SETS[0]} {{\n" in (RENDERED if rendered is None else rendered).read_text()
    except OSError:
        return False


def mac_tables(bridged: bool, netdev: bool = False) -> list[str]:
    return [NFT_TABLE] + ([BRIDGE_TABLE] if bridged else []) + ([NETDEV_TABLE] if netdev else [])


def _tables(set_name: str, bridged: bool, netdev: bool = False) -> list[str]:
    """The tables an element of `set_name` goes into: the bridge and netdev tables have only `act_isolate`."""
    return mac_tables(bridged, netdev) if set_name == "act_isolate" else [NFT_TABLE]


def _bridged(bridged: bool | None) -> bool:
    return bridge_table() if bridged is None else bridged


def _netdev(netdev: bool | None) -> bool:
    return netdev_table() if netdev is None else netdev


def _pairs(pairs: bool | None) -> bool:
    return pair_sets() if pairs is None else pairs


def _covered_by(kind: str, target: str, a: Action, macs: set[str], flushed) -> str | None:
    """Why the running action `a` stands in the way of a new one of `target`, as the refusal's sentence, or None. An
    action of the same kind on the same target; a block that overlaps a running one; a pair that lies in a running
    pair or overlaps it, or that a running block or isolation does already: `macs` are the MACs of the pair's inside
    address, `flushed(a)` whether the start of `a` took that address out of the neighbour table."""
    if a.kind == kind and a.target == target:
        return (f"action {a.id} already covers {target} (until "
                f"{time.strftime('%H:%M', time.localtime(a.expires_at))})")
    try:
        if kind == BLOCK and a.kind == BLOCK:
            x, y = netparse.parse_net(a.target), ipaddress.ip_network(target)
            if x.version == y.version and x.overlaps(y):
                return f"{target} overlaps {a.target}, which action {a.id} already covers"
        if kind != PAIR:
            return None
        inside, outside = parse_pair(target)
        if a.kind == ISOLATE:
            # Lease and neighbour table that name two devices do not say which one is on the address: not covered.
            # The refusal names no MAC: a brain in a mode without `devices` must not learn whose address it is.
            if macs == {a.target} or (not macs and flushed(a)):
                return f"action {a.id} already covers {target}: it isolates the device that has {_text(inside)}"
            return None
        if a.kind == BLOCK:
            net = netparse.parse_net(a.target)
            for end in (inside, outside):
                if net.version == end.version and end.subnet_of(net):
                    return f"action {a.id} already covers {target}: it blocks {a.target}"
            return None
        other = parse_pair(a.target)
        if other[0] == inside and other[1].overlaps(outside):
            if outside.subnet_of(other[1]):
                return f"action {a.id} already covers {target}: it blocks traffic between {_text(inside)} and {_text(other[1])}"
            return f"{target} overlaps {a.target}, which action {a.id} already covers"
    except (ActionError, ValueError):
        return None                         # a ledger row that is no address: it cannot overlap anything
    return None


def _macs_of(address: str, cfg: config.Config, root: Path, run: Run) -> set[str]:
    """The MACs the leases, the `[[host]]` entries and the neighbour table give an address. Never raises."""
    macs = {n for n in device_names(address, cfg, root) if _mac_like(n)}
    try:
        from swirlgate import neighbours
        macs |= {str(e["mac"]).lower() for e in neighbours.status(run)["neighbours"] if e["address"] == address}
    except Exception:                      # noqa: BLE001 — a table that cannot be read adds nothing
        pass
    return macs



def add(conn: sqlite3.Connection, cfg: config.Config, kind: str, target, minutes, *, actor: str, reason: str,
        run: Run = nft_run, force: bool = False, now: float | None = None, root: Path = Path("/"),
        bridged: bool | None = None, netdev: bool | None = None, mono: float | None = None,
        boot: str | None = None, on_trial: config.Config | None = None, pairs: bool | None = None) -> Action:
    """Validate, record, put the element in its set with a timeout (an isolate: in the bridge table's set too,
    same transaction). nft failing takes the row back. `bridged`, `netdev`, `pairs` None: read from the rendered ruleset. `mono` and
    `boot`: the monotonic clock and boot id the running actions are counted by (`remaining`), the box's own by default.
    `on_trial`: the config of a change that is applied and not yet confirmed. `[actions] protected` is read from it
    as well as from `cfg`: what it adds protects at once, and what it removes still protects until the confirm."""
    now = time.time() if now is None else now
    mono = _mono() if mono is None else mono
    boot = _boot_id() if boot is None else boot
    if kind not in KINDS:
        raise ActionError(f"unknown kind '{str(kind)[:32]}' ({_KIND_WORDS})")
    if isinstance(minutes, bool) or not isinstance(minutes, int) or not MIN_MINUTES <= minutes <= MAX_MINUTES:
        raise ActionError(f"minutes: {MIN_MINUTES} to {MAX_MINUTES} (24 hours); a permanent block is a "
                          "[[quarantine]] or a [[block_feed]] in the config")
    if not isinstance(reason, str) or len(reason) > MAX_REASON or not reason.isprintable():
        raise ActionError(f"the reason: at most {MAX_REASON} characters, no line breaks or control characters")
    if not isinstance(actor, str) or not 1 <= len(actor) <= 64 or not actor.isprintable():
        raise ActionError("the actor: 1 to 64 printable characters")
    target = normalise(kind, target)
    macs: set[str] = set()
    if kind == BLOCK:
        _refuse_block(ipaddress.ip_network(target), cfg, run)
    elif kind == PAIR:
        _refuse_pair(*parse_pair(target), cfg, run)
        if not _pairs(pairs):
            raise ActionError("the loaded ruleset has no set for a pair (an older version rendered it): apply the "
                              "configuration once, then start it again. Nothing was started")
        macs = _macs_of(target.partition(",")[0], cfg, root, run)
    else:
        _refuse_isolate(target, cfg, root, conn, run)
    if not force:
        _refuse_protected(kind, target, cfg, root, run)
        if on_trial is not None:
            try:
                _refuse_protected(kind, target, on_trial, root, run)
            except ActionError as e:
                raise ActionError(f"{e} ({ON_TRIAL_NOTE})") from None
    conn.execute("BEGIN IMMEDIATE")
    try:
        # What is running is what the reload path puts back: counted by the box's own clock, so a wall clock far ahead
        # does not hide an action from the limit, the duplicate or the overlap check.
        current = live_rows(conn, remaining(conn, now, mono, boot))
        if len(current) >= MAX_LIVE:
            raise ActionError(f"{MAX_LIVE} actions are running: release one first")
        for a in current:
            why = _covered_by(kind, target, a, macs, lambda a: target.partition(",")[0] in _flushed_by(conn, a.id))
            if why is not None:
                raise ActionError(why)
        cur = conn.execute("INSERT INTO actions (kind, target, created_at, expires_at, actor, reason) "
                           "VALUES (?, ?, ?, ?, ?, ?)", (kind, target, int(now), int(now) + minutes * 60,
                                                         actor[:64], reason))
        action_id = cur.lastrowid
        # the start on the ledger's own clock, in the transaction of the row: no committed row is without it. A record
        # that cannot be written never stops the action: the row is then counted from the first time it is seen.
        try:
            stamp_started(conn, mono, boot, {_key({"id": action_id, "created_at": int(now)}): mono})
        except sqlite3.Error:
            pass
        conn.execute("COMMIT")
        note_clock(conn, now, mono, boot)
    except BaseException:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
    try:
        set_name, elem = _element(kind, target)
        _nft(run, "".join(f"add element {t} {set_name} {{ {elem} timeout {minutes * 60}s }}\n"
                          for t in _tables(set_name, _bridged(bridged), _netdev(netdev))))
    except BaseException:
        conn.execute("DELETE FROM actions WHERE id = ?", (action_id,))
        note_clock(conn, now, mono, boot)    # the row is gone: so is what the look wrote about it
        try:
            stamp_started(conn, mono, boot, drop=(_key({"id": action_id, "created_at": int(now)}),))
        except sqlite3.Error:
            pass                             # a start no row has is never read against another's: the key has its time
        raise
    if kind == ISOLATE:
        gone = forget_neighbours(target, run)
        if gone:        # the addresses the MAC had when the isolate flushed them, for `held_flushed`
            # Best effort: the isolation is in force; a failed note never makes it an error.
            try:
                from swirlgate import db
                running = {f"isolate_addrs:{a.id}" for a in live(conn, now, mono, boot)}
                for r in conn.execute("SELECT key FROM settings WHERE key LIKE 'isolate_addrs:%'").fetchall():
                    if r["key"] not in running:         # the note of an isolation that ended says nothing any more
                        conn.execute("DELETE FROM settings WHERE key = ?", (r["key"],))
                db.set_setting(conn, f"isolate_addrs:{action_id}",
                               json.dumps(sorted({g.split(' on ')[0] for g in gone})))
            except Exception as e:         # noqa: BLE001 — "database is locked", say: no note
                print(f"swirlgate: action {action_id}: the flushed addresses were not noted ({type(e).__name__})",
                      file=sys.stderr)
    return _row(conn.execute(f"SELECT * FROM {ROWS} WHERE id = ?", (action_id,)).fetchone())


def forget_neighbours(mac: str, run: Run = nft_run) -> list[str]:
    """Once a MAC is isolated, the box forgets every neighbour entry that points at it (not a permanent
    one), so it asks again for those addresses at their next use. A device that answered ARP for another
    device's address (an impersonator) would otherwise keep the box
    sending that address's traffic to the isolated MAC, where it is dropped. On a
    bridge of the box's ports its ARP to the box is dropped from now on (`table bridge swirlgate`, chain input), so
    the next answer is the real device's. Returns the entries removed ("<address> on <dev>"); never raises: the
    action stands either way."""
    from swirlgate import neighbours
    gone: list[str] = []
    try:
        for e in neighbours.status(run)["neighbours"]:
            if e["mac"] == mac and e["state"] != "permanent":
                if run(["ip", "neigh", "del", e["address"], "dev", e["dev"]]).returncode == 0:
                    gone.append(f"{e['address']} on {e['dev']}")
    except Exception:                      # noqa: BLE001 — an extra, never a reason to fail the action
        pass
    return gone


def _gone(r: subprocess.CompletedProcess) -> bool:
    return "No such file or directory" in (r.stderr or "")


def device_names(target: str, cfg: config.Config, root: Path) -> set[str]:
    """The device `target` (normalised) under every name the firewall's own tables give it: a MAC
    and the addresses its leases and `[[host]]` hold, an address and the MAC that holds it. Never raises."""
    out = {target}
    try:
        from swirlgate import status
        pairs = [(str(lease.ip), str(lease.mac).lower()) for lease in status.leases(root, cfg)]
        pairs += [(str(h.ip), str(h.mac).lower()) for h in cfg.hosts if h.ip and h.mac]
        low = str(target).lower()
        out |= {ip for ip, mac in pairs if mac == low} | {mac for ip, mac in pairs if ip == target}
    except Exception:                      # noqa: BLE001 — the dedupe's helper never stops a message
        pass
    return out


def last_change(conn: sqlite3.Connection, targets, now: float) -> int:
    """The last time the device was FREED by an action on one of its names (`targets`, a normalised
    target or several: device_names): the action's release or, never released, its expiry once passed (a released
    action has one end). An action's start is no change here: a device a person has just isolated is not news, it
    is held (held_now). 0 when it never was. A "NOT isolated" message about the device older than this is about
    an earlier state: a new one is news. An end dated after `now` (made while the clock was ahead, or the clock was
    set back since) says nothing of when the device was freed: it is no change, so a message already sent for the
    device stays its message of the hour."""
    names = [targets] if isinstance(targets, str) else sorted(set(targets))
    if not names:
        return 0
    left_of = remaining(conn, now)
    best = 0
    for r in conn.execute(f"SELECT id, released_at, expires_at FROM actions WHERE target IN ({', '.join('?' * len(names))})",
                          tuple(names)):
        if r["released_at"] is not None:
            if r["released_at"] <= now + SLACK:
                best = max(best, int(r["released_at"]))
        elif r["id"] not in left_of and r["expires_at"] <= now + SLACK:
            best = max(best, min(int(r["expires_at"]), int(now)))      # ended by itself: no later than now
    return best


def _flushed_by(conn: sqlite3.Connection, action_id: int) -> list:
    """The addresses whose neighbour entries the start of an isolation took out (`add` notes them)."""
    from swirlgate import db
    try:
        noted = json.loads(db.get_setting(conn, f"isolate_addrs:{action_id}") or "[]")
    except ValueError:                     # a damaged note: as no note
        noted = []
    return noted if isinstance(noted, list) else []


def held_flushed(conn: sqlite3.Connection, address: str, now: float, newest: bool = False) -> Action | None:
    """A running isolation whose start flushed `address`'s neighbour entry (the device had it then): the
    address is held while it runs. Only for an address nothing else ties to a MAC (the caller's rule).
    `newest`: of several such isolations, the one that started last (else the first by id)."""
    found = []
    for a in live(conn, now):
        if a.kind == ISOLATE and address in _flushed_by(conn, a.id):
            if not newest:
                return a
            found.append(a)
    return max(found, key=lambda a: (a.created_at, a.id)) if found else None


def held_target(conn: sqlite3.Connection, target: str, names, seen, now: float) -> Action | None:
    """THE rule "is this device held now", for the brain's NOT-isolated message (mcp._about) and the
    firewall's own NOT-done notice (brain_act) alike. `target` is normalised; `names` the device's
    other names (device_names: its lease's / `[[host]]`'s MAC for an address); `seen` the MACs the neighbour table
    holds for the address now. A MAC is held by a running isolation of itself; an address by an isolation of the ONE
    MAC its lease and neighbour table give (they must agree); an address nothing ties to a MAC by the isolation whose
    start flushed it (`held_flushed`)."""
    if _mac_like(target):
        return held_now(conn, {target}, now)
    macs = {n for n in names if _mac_like(n)} | {str(m).lower() for m in seen or ()}
    if len(macs) == 1:
        return held_now(conn, macs, now)
    return held_flushed(conn, target, now) if not macs else None


def _mac_like(value: str) -> bool:
    try:
        return normalise(ISOLATE, value) == value
    except ActionError:
        return False


def held_now(conn: sqlite3.Connection, macs, now: float) -> Action | None:
    """A running ISOLATION (whoever started it) of the device's MAC (`macs`: the one MAC behind its address
    now; the caller decides that). A block never holds a device: a bridged device still reaches every host on
    its network. None when it runs free."""
    return _running(conn, ISOLATE, macs, now)


def blocked_now(conn: sqlite3.Connection, addresses, now: float) -> Action | None:
    """A running block of one of the device's addresses (said in its message; it does not hold the device)."""
    return _running(conn, BLOCK, addresses, now)


def _running(conn: sqlite3.Connection, kind: str, targets, now: float) -> Action | None:
    names = [targets] if isinstance(targets, str) else sorted(set(targets))
    if not names:
        return None
    left_of = remaining(conn, now)
    rows = conn.execute(f"SELECT * FROM {ROWS} WHERE kind = ? AND released_at IS NULL AND target IN "
                        f"({', '.join('?' * len(names))}) ORDER BY expires_at DESC", (kind, *names)).fetchall()
    for r in rows:
        if r["id"] in left_of:
            a = _row(r)
            a.left = left_of[a.id]
            return a
    return None


def _held(run: Run, set_name: str, elem: str) -> bool:
    """Does the kernel's `set_name` hold `elem` now (False when the sets cannot be listed)?"""
    found = kernel_elements(run)
    return found is not None and elem in found.get(set_name, {})


def release(conn: sqlite3.Connection, action_id, *, actor: str, run: Run = nft_run,
            now: float | None = None, bridged: bool | None = None, netdev: bool | None = None,
            mono: float | None = None, boot: str | None = None) -> Action:
    """End an action now. What the kernel's set still holds is released, whatever the ledger's own count says about
    its time: the set is what is in force, and a person must always be able to lift it."""
    now = time.time() if now is None else now
    if isinstance(action_id, bool) or not isinstance(action_id, int):
        raise ActionError("an action id is a number")
    row = conn.execute(f"SELECT * FROM {ROWS} WHERE id = ?", (action_id,)).fetchone()
    if row is None:
        raise ActionError(f"there is no action {action_id}")
    a = _row(row)
    if a.released_at is not None:
        raise ActionError(f"action {a.id} was already released")
    set_name, elem = _element(a.kind, a.target)
    # The ownership check, the nft delete and the ledger update are one step: an add of the same target waits for the
    # lock, so it cannot put in its element between the check and the delete and then lose it.
    with _write_lock(conn):
        live_ids = remaining(conn, now, mono, boot)
        if a.id not in live_ids:
            # A running action of the same target owns the element: this row is over, and releasing it must not lift that one.
            owned = any(r["id"] in live_ids for r in conn.execute(
                "SELECT id FROM actions WHERE kind = ? AND target = ? AND released_at IS NULL", (a.kind, a.target)))
            if owned or not _held(run, set_name, elem):
                raise ActionError(f"action {a.id} already ended by itself")
        lines = [f"delete element {t} {set_name} {{ {elem} }}\n"
                 for t in _tables(set_name, _bridged(bridged), _netdev(netdev))]
        r = run(["nft", "-f", "-"], input="".join(lines))
        # An element that is not in the set any more (the set was flushed, the table replaced) is released all the same.
        # With two or three lines one missing element fails the whole transaction: then each line alone, so the others go.
        if r.returncode != 0 and _gone(r) and len(lines) > 1:
            for line in lines:
                r = run(["nft", "-f", "-"], input=line)
                if r.returncode != 0 and not _gone(r):
                    break
        if r.returncode != 0 and not _gone(r):
            raise ActionError("nft refused it: " + ((r.stderr or r.stdout or "").strip()[-300:] or "no reason given"))
        # Only the release that finds the row still running writes: two releases of the same action at once leave the
        # first one's time and actor in the ledger.
        done = conn.execute("UPDATE actions SET released_at = ?, released_by = ? WHERE id = ? AND released_at IS NULL",
                            (int(now), str(actor)[:64] or "root", a.id))
        if done.rowcount == 0:
            raise ActionError(f"action {a.id} was already released")
        note_clock(conn, now, mono, boot)
        return _row(conn.execute(f"SELECT * FROM {ROWS} WHERE id = ?", (a.id,)).fetchone())


def _retime(run: Run, tables: list[str], set_name: str, elem: str, seconds: int, changed: list[str]) -> None:
    """Give an element of the action sets a new timeout: taken out and put in again in one transaction, so it is never
    absent. Not a plain `add` over the element that is there: some kernels then keep the old timeout and report
    success. `changed` gets the tables whose set holds the new time, also when this raises half-way."""
    def lines(t: str) -> tuple[str, str]:
        return (f"delete element {t} {set_name} {{ {elem} }}\n",
                f"add element {t} {set_name} {{ {elem} timeout {seconds}s }}\n")
    try:
        r = run(["nft", "-f", "-"], input="".join(x for t in tables for x in lines(t)))
    except (OSError, subprocess.SubprocessError):
        changed.extend(tables)              # no answer: it may have been done
        raise
    if r.returncode == 0:
        changed.extend(tables)
        return
    if _gone(r):
        # A set without the element (flushed by a reload in between) fails the whole script: each table alone, and
        # only an `add` where there is nothing to take out.
        for t in tables:
            try:
                r = run(["nft", "-f", "-"], input="".join(lines(t)))
                if r.returncode != 0 and _gone(r):
                    r = run(["nft", "-f", "-"], input=lines(t)[1])
            except (OSError, subprocess.SubprocessError):
                changed.append(t)
                raise
            if r.returncode != 0:
                break
            changed.append(t)
    if r.returncode != 0:
        raise ActionError("nft refused it: " + ((r.stderr or r.stdout or "").strip()[-300:] or "no reason given"))


def extend(conn: sqlite3.Connection, action_id, minutes, *, actor: str, reason: str,
           max_total_minutes: int | None = None, run: Run = nft_run, now: float | None = None,
           bridged: bool | None = None, netdev: bool | None = None, mono: float | None = None,
           boot: str | None = None) -> Action:
    """Let a running action run for `minutes` from now, longer than it would have. Only whoever started it may, and it
    never shortens one (that is `release`). `max_total_minutes`: what the action's whole length may come to, so that
    lengthening it again and again does not outlive a ceiling.

    Every figure is the ledger's own count (`_left_exact`), none the wall clock's. `created_at` stays: the records are
    filed under it (`_key`). `expires_at` moves so that the difference of the two dates is the whole length as counted,
    which is all any reader takes from them, and both dates stay in the frame of the clock that wrote the first.

    nft first, then the row and the look. When nft refuses, nothing was written; when the ledger cannot be written, the
    sets get the old time back."""
    if isinstance(action_id, bool) or not isinstance(action_id, int):
        raise ActionError("an action id is a number")
    if isinstance(minutes, bool) or not isinstance(minutes, int) or not MIN_MINUTES <= minutes <= MAX_MINUTES:
        raise ActionError(f"minutes: {MIN_MINUTES} to {MAX_MINUTES} (24 hours), counted from now")
    if not isinstance(reason, str) or len(reason) > MAX_REASON or not reason.isprintable():
        raise ActionError(f"the reason: at most {MAX_REASON} characters, no line breaks or control characters")
    if not isinstance(actor, str) or not 1 <= len(actor) <= 64 or not actor.isprintable():
        raise ActionError("the actor: 1 to 64 printable characters")
    new_left = minutes * 60
    changed: list[str] = []
    set_name, elem, old_left = "", "", 0

    def put_back() -> str:
        """The old time into the sets again; what to add to the error."""
        tables, changed[:] = list(changed), []
        if not tables:
            return ""
        try:
            # Only where the element still is: one that somebody released meanwhile must not come back.
            _nft(run, "".join(f"delete element {t} {set_name} {{ {elem} }}\n"
                              f"add element {t} {set_name} {{ {elem} timeout {old_left}s }}\n" for t in tables))
        except (ActionError, OSError, subprocess.SubprocessError) as e:
            return f"; the old time could not be put back into the nft sets ({str(e)[-160:]}), so they may hold it longer"
        return ""

    try:
        with _write_lock(conn):
            now = time.time() if now is None else now
            mono = _mono() if mono is None else mono        # read under the lock: waiting for it takes time too
            boot = _boot_id() if boot is None else boot
            row = conn.execute(f"SELECT * FROM {ROWS} WHERE id = ?", (action_id,)).fetchone()
            if row is None:
                raise ActionError(f"there is no action {action_id}")
            a, key = _row(row), _key(row)
            if a.actor != actor:
                raise ActionError(f"action {a.id} was not started by {actor}: only its own actions can be lengthened")
            if a.released_at is not None:
                raise ActionError(f"action {a.id} was already released")

            def named() -> bool:
                tick = _tick(conn)
                return key in tick.get("left", {}) or key in tick.get("ended", ())
            if not named():
                settle_unnamed(conn, run, now, mono, boot)
                if not named():
                    raise ActionError(f"action {a.id}: its time is not known yet; try again in a moment")
            left = _left_exact(conn, mono, boot).get(a.id)
            if left is None:
                raise ActionError(f"action {a.id} already ended by itself")
            if left < MIN_LEFT:
                raise ActionError(f"action {a.id} is about to end by itself: it cannot be lengthened any more")
            if not new_left > left:
                raise ActionError(f"action {a.id} runs for {math.ceil(left / 60)} min more: {minutes} min from now is not "
                                  "longer. To end it early, release it")
            used = max(0.0, (a.expires_at - a.created_at) - left)
            if max_total_minutes is not None and used + new_left > max_total_minutes * 60:
                raise ActionError(f"action {a.id} has run for {math.ceil(used / 60)} min: with {minutes} min from now its "
                                  f"whole length would be above the ceiling of {max_total_minutes} min")
            set_name, elem = _element(a.kind, a.target)
            old_left = int(left + 0.999)
            try:
                _retime(run, _tables(set_name, _bridged(bridged), _netdev(netdev)), set_name, elem, new_left, changed)
                conn.execute("UPDATE actions SET expires_at = ? WHERE id = ?", (a.created_at + round(used + new_left), a.id))
                conn.execute("INSERT OR REPLACE INTO actions_extended (action_id, created_at, extended_at, extended_by) "
                             "VALUES (?, ?, ?, ?)", (a.id, a.created_at, int(now), actor))
                if not _note(conn, now, mono, boot, False, {key: float(new_left)}, uncarried=key):
                    raise sqlite3.OperationalError("the look was not written")
            except ActionError as e:
                raise ActionError(f"{e}{put_back()}") from None
            except (sqlite3.Error, OSError, subprocess.SubprocessError) as e:
                raise ActionError(f"action {a.id} was not lengthened ({str(e)[-160:]}){put_back()}") from None
            out = _row(conn.execute(f"SELECT * FROM {ROWS} WHERE id = ?", (a.id,)).fetchone())
    except sqlite3.Error as e:              # the lock was not free, or the commit failed
        raise ActionError(f"action {action_id} was not lengthened ({str(e)[-160:]}){put_back()}") from None
    out.left, out.end_before = new_left, a.expires_at
    return out


CLOCK_KEY = "actions_clock"


def _mono() -> float:
    """The clock the ledger counts on, in one place so that a test can drive it: CLOCK_MONOTONIC, which stops while
    the box is suspended exactly as the kernel's set-element timeouts (jiffies) do, so the ledger's count of an
    action and the kernel's cannot drift apart over a suspend."""
    return bootclock.monotonic()


def _boot_id() -> str:
    return bootclock.boot_id()


def _synced() -> bool:
    """Is the wall clock set by a time source now (`bootclock.synchronised`)? In one place so that a test can drive it."""
    return bootclock.synchronised()


STARTED_KEY = "actions_started"
STARTED_KEEP_S = 2 * 3600       # how long a start stays on the record: the brain's limit looks back an hour
STARTED_REFRESH_S = 30          # the look writes the record's last sight again once it is this old


def _started_record(conn: sqlite3.Connection) -> dict | None:
    """The record of starts as written: {"boot", "seen", "at"}, all on `_mono`'s clock of that boot (`seen`: the
    reading when it was last written, so that `seen - at[key]` is a start's age then). None when it is absent,
    unreadable or lacks any of the three."""
    try:
        from swirlgate import db
        data = json.loads(db.get_setting(conn, STARTED_KEY) or "")
        return {"boot": str(data["boot"]), "seen": float(data["seen"]),
                "at": {str(k): float(v) for k, v in data["at"].items()}}
    except (ValueError, KeyError, TypeError, AttributeError, sqlite3.Error):
        return None


def started_this_boot(conn: sqlite3.Connection, boot: str | None = None) -> dict[str, float]:
    """When each recent action was started, on this boot's `_mono` clock (by `_key`), for a reader that must tell
    "within the last hour" while the wall clock may have been stepped: a difference of two readings of that clock is
    never changed by a step. The starts of an earlier boot are carried over by the age they had when the record was
    last written, which is a start on this boot's clock before its beginning (a negative number): a row is that much
    older than this boot's own elapsed time, at the least. Empty when the record is absent or unreadable."""
    boot = _boot_id() if boot is None else boot
    rec = _started_record(conn)
    if rec is None or not boot:
        return {}
    if rec["boot"] == boot:
        return rec["at"]
    return {k: -max(0.0, rec["seen"] - v) for k, v in rec["at"].items()}


def stamp_started(conn: sqlite3.Connection, mono: float | None = None, boot: str | None = None,
                  add: dict[str, float] | None = None, drop: tuple[str, ...] = ()) -> None:
    """Write the record of starts: the ones still within STARTED_KEEP_S (an earlier boot's carried over to this
    one's clock), `add`ed starts (by `_key`, on `_mono`'s clock), less `drop`; its last sight is now. Inside a
    transaction the caller opened it is part of it. May raise sqlite3.Error."""
    from swirlgate import db
    mono = _mono() if mono is None else mono
    boot = _boot_id() if boot is None else boot
    if not boot:
        return
    with _write_lock(conn):
        at = {k: v for k, v in started_this_boot(conn, boot).items()
              if mono - v < STARTED_KEEP_S and k not in drop}
        at.update(add or {})
        db.set_setting(conn, STARTED_KEY, json.dumps({"boot": boot, "seen": mono, "at": at}))


def _refresh_started(conn: sqlite3.Connection, mono: float | None, boot: str | None) -> None:
    """The look keeps the record's last sight young (and a new boot's first look carries it onto that boot's clock),
    so that a reboot finds each start's age as of a minute ago, not as of its first write. Never raises."""
    try:
        mono = _mono() if mono is None else mono
        boot = _boot_id() if boot is None else boot
        rec = _started_record(conn)
        if rec is not None and rec["at"] and (rec["boot"] != boot or mono - rec["seen"] >= STARTED_REFRESH_S):
            stamp_started(conn, mono, boot)
    except sqlite3.Error:
        pass


def _key(row) -> str:
    """What the look's records are filed under: the id and the start time. Ids are not unique over the life of a
    database (a row taken back after a failed nft call, a database made again start them from 1): a record made for
    an earlier action 1 must never be read as this one's."""
    return f"{row['id']}:{row['created_at']}"


def _tick(conn: sqlite3.Connection) -> dict:
    """What the last look at the ledger recorded: the boot it was in, the monotonic clock then, the seconds each
    running action had left and the actions whose end was seen (both by `_key`). Also, when the look wrote them, the
    wall clock then (`wall`), whether that clock was set by a time source (`sync`), whether that wall clock may be
    believed across a reboot (`trust`, `poison`: see `_believed`), and the downtime still to be settled in this
    boot (`carry`, see `_carry_of`); a record without them says nothing of the clock (`wall` None, `sync` False,
    `trust` False, `carry` None). A number that is not finite makes the clock part, or the whole record, unreadable.
    Empty when there is none or it is not ours."""
    try:
        from swirlgate import db
        data = json.loads(db.get_setting(conn, CLOCK_KEY) or "")
        left = {str(k): float(v) for k, v in data["left"].items()}
        out = {"boot": str(data["boot"]), "mono": float(data["mono"]), "left": left,
               "ended": {str(i) for i in data.get("ended", [])}, "wall": None, "sync": False, "carry": None,
               "trust": False, "poison": False}
        if not (math.isfinite(out["mono"]) and all(math.isfinite(v) for v in left.values())):
            return {}
    except (ValueError, KeyError, TypeError, AttributeError, sqlite3.Error):
        return {}
    try:
        out["wall"] = float(data["wall"])
        out["sync"] = data.get("sync") is True
        if not math.isfinite(out["wall"]):
            raise ValueError("not finite")
        out["trust"] = out["sync"] and data.get("trust") is True
        out["poison"] = data.get("poison") is True
    except (KeyError, TypeError, ValueError, OverflowError):
        out["wall"], out["sync"], out["trust"], out["poison"] = None, False, False, False
    out["carry"] = _carry_of(data.get("carry"))
    return out


STEP_SLACK = 5     # seconds: two looks of one boot whose wall clock and monotonic clock differ by more were
                                # not in step (the wall clock was set in between)


def _believed(tick: dict, boot: str, now: float, mono: float, sync: bool) -> dict:
    """Whether the wall clock of this look may be carried over a reboot: `trust`. It may when a time source had set
    the clock at this look and at the look before it in the same boot, and the wall clock moved like the monotonic
    one between them (`STEP_SLACK`). Two looks that both saw the clock set by a time source and disagree mean the
    clock was changed while the kernel still called it synchronised (a clock set by hand, a hypervisor's jump): it
    is wrong from then on and agrees with itself, so the boot is `poison`ed and none of its looks is carried. There
    is no way back inside the boot: a flag that goes and comes again cannot be told from one set by hand. A pair
    whose earlier look was not synchronised is the time source setting a wrong clock after boot, and poisons
    nothing. The first look of a boot has none to compare with and is not trusted."""
    prev = tick if tick and tick.get("boot") == boot and tick.get("wall") is not None else None
    if prev is None:
        return {"trust": False, "poison": False}
    ok = abs((now - prev["wall"]) - (mono - prev["mono"])) <= STEP_SLACK
    poison = prev["poison"] or (not ok and prev["sync"] and sync)
    return {"trust": bool(sync and prev["sync"] and ok and not poison), "poison": poison}


def _carry_of(raw) -> dict | None:
    """The record of a boot's downtime that is still to be settled, as written: {"boot", "mono", "wall", "keys"}: the
    boot, the monotonic clock of that boot's first look, the wall clock of the last look of the boot before (which
    saw the clock set by a time source), and the actions (by `_key`) that look named. None when it is absent or
    unreadable."""
    try:
        out = {"boot": str(raw["boot"]), "mono": float(raw["mono"]), "wall": float(raw["wall"]),
               "keys": sorted({str(k) for k in raw["keys"]})}
    except (KeyError, TypeError, ValueError):
        return None
    return out if math.isfinite(out["mono"]) and math.isfinite(out["wall"]) else None


def remaining(conn: sqlite3.Connection, now: float, mono: float | None = None, boot: str | None = None) -> dict[int, int]:
    """The whole seconds (rounded up, for display and for the sets) each running action has left, by a clock that
    cannot jump; `_left_exact` has the unrounded values, which are what a look must write down. `now`, the caller's
    wall clock, is not read: no value of it changes the answer.

    An action's time is counted in what the box measures itself: at every look (an add, a release, the short
    watch, the shutdown) the seconds each one had left are written down with the boot id and the monotonic clock,
    and later the time since is taken from the monotonic clock of the same boot. A wall clock far in the future or the
    past, a time step that is corrected later, changes nothing here.

    After a reboot the monotonic clock starts again, and the time the box was off is not known here: an action comes
    back with the time it had left at the last look. That errs on the side of the protection: counting the wall clock
    at boot would let a clock that boots in the past bring back what ended, and one that boots in the future drop
    what still runs. The time off is taken off later, once, by `settle_downtime`, when the wall clock can be believed.
    An action whose end a look saw is over whatever the clock says. Records that name an id with another start time
    are for another action and are ignored.

    An action the record does not name (the record is absent, unreadable, cut off or another's) has no time this
    clock can count, and no other clock is believed about it: neither the wall clock nor the date of another row (a
    row dated far ahead says nothing about it). It shows its whole length, never more, and what the kernel's set
    holds settles it (`settle_unnamed`). A look never marks it over, so a doubt does not end an action. `drift` does not
    take such an action for one that has only just started.

    A record is read against the clock now: the one an earlier version wrote on the clock that also counts the time
    the box was suspended is never behind this one, so the time since it can only be read too short, never too long."""
    return {i: min(int(left + 0.999), MAX_MINUTES * 60) for i, left in _left_exact(conn, mono, boot).items()}


def _left_exact(conn: sqlite3.Connection, mono: float | None, boot: str | None) -> dict[int, float]:
    """`remaining` without the rounding: a look that wrote the rounded figure back as the next baseline would add up
    to a second at every look, and the ledger would run ahead of the kernel's timeout."""
    mono = _mono() if mono is None else mono
    boot = _boot_id() if boot is None else boot
    tick = _tick(conn)
    elapsed = max(0.0, mono - tick["mono"]) if tick and boot and tick["boot"] == boot else 0.0
    out: dict[int, float] = {}
    for r in conn.execute("SELECT id, created_at, expires_at FROM actions WHERE released_at IS NULL ORDER BY id"):
        key = _key(r)
        if key in tick.get("ended", ()):
            continue
        if key in tick.get("left", {}):
            left = tick["left"][key] - elapsed
        else:
            left = r["expires_at"] - r["created_at"]
        if left > 0:
            out[r["id"]] = left
    return out


@contextlib.contextmanager
def _write_lock(conn: sqlite3.Connection):
    """One write transaction around a read-then-write: another process (the helper's `add`, the look, a release) cannot
    commit between the reads and the write, so what is decided from the reads is decided about one state of the
    ledger. Inside a transaction the caller opened, it changes nothing."""
    if conn.in_transaction:
        yield
        return
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield
        conn.execute("COMMIT")
    except BaseException:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise


@contextlib.contextmanager
def _snapshot(conn: sqlite3.Connection):
    """Reads that must agree with each other (the seconds each action has left, and the rows they belong to) see one
    committed state of the ledger; nothing is written."""
    if conn.in_transaction:
        yield
        return
    conn.execute("BEGIN")
    try:
        yield
    finally:
        if conn.in_transaction:
            conn.execute("ROLLBACK")


def _note(conn: sqlite3.Connection, now: float, mono: float | None, boot: str | None, only_news: bool,
          adopt: dict[str, float] | None = None, end: set[str] | None = None, synced: bool | None = None,
          settled: bool = False, uncarried: str | None = None) -> bool:
    """Read the ledger once, under the write lock, and write down what each running action has left and which are
    over. An action is marked over only when the same reading shows it unreleased and without time left: a row
    another process commits meanwhile is not in the reading at all. An action no earlier look named is named when it
    starts (the wall clock reads its start within SLACK) and otherwise only by `settle_unnamed` (`adopt`: the time the
    kernel gives it, `end`: it is over), and is never marked over on a reading of its own. `only_news`: write nothing
    while no action runs and there is nothing new to say about the ended ones.

    The record also carries the wall clock and whether it was set by a time source (`synced`, read now when None).
    The first look of a boot whose boot before it ended with a look that saw a synchronised clock opens the downtime
    to be settled (`settle_downtime`) with that look's wall clock and the actions it named; every later look of the
    boot copies it on, and `settled` drops it. `uncarried` (a `_key`): an action whose time was set in this boot, so the
    downtime before it is not its to lose; it is not among the actions the record settles later. Never raises: a locked database only means the last look stays the
    newest."""
    try:
        from swirlgate import db
        mono = _mono() if mono is None else mono
        boot = _boot_id() if boot is None else boot
        with _write_lock(conn):
            left_of = _left_exact(conn, mono, boot)
            tick = _tick(conn)
            named = set(tick.get("left", {})) | set(tick.get("ended", ()))
            rows = conn.execute("SELECT id, created_at, released_at FROM actions").fetchall()
            keys = {r["id"]: _key(r) for r in rows}
            unreleased = {r["id"] for r in rows if r["released_at"] is None}
            starting = {r["id"] for r in rows if 0 <= now - r["created_at"] <= SLACK}
            left = {keys[i]: min(s, MAX_MINUTES * 60) for i, s in left_of.items()
                    if i in keys and (keys[i] in named or i in starting)}
            left.update({k: v for k, v in (adopt or {}).items() if k in keys.values()})
            over = {keys[i] for i in unreleased - set(left_of) if keys[i] in named} | ((end or set()) & set(keys.values()))
            for k in over:
                left.pop(k, None)
            carry = None if settled else tick.get("carry")
            if carry is not None and carry["boot"] != boot:
                carry = None
            if tick and tick["boot"] != boot and tick["sync"] and tick["trust"] and tick["wall"] is not None and not settled:
                carry = {"boot": boot, "mono": mono, "wall": tick["wall"], "keys": sorted(k for k in tick["left"] if k in left)}
            if carry is not None and uncarried is not None:
                carry = {**carry, "keys": [k for k in carry["keys"] if k != uncarried]}
            if only_news and not left and not (over - tick.get("ended", set())) and not tick.get("left"):
                return False
            ended = (set(tick.get("ended", ())) | over) & set(keys.values())   # a mark with no row of that start time is nobody's
            sync = _synced() if synced is None else bool(synced)
            record = {"boot": boot, "mono": mono, "left": left, "ended": sorted(ended), "wall": now, "sync": sync}
            record.update(_believed(tick, boot, now, mono, sync))
            if carry is not None:
                record["carry"] = carry
            db.set_setting(conn, CLOCK_KEY, json.dumps(record))
            return True
    except sqlite3.Error:
        return False


def settle_unnamed(conn: sqlite3.Connection, run: Run = nft_run, now: float | None = None, mono: float | None = None,
                   boot: str | None = None) -> None:
    """Let the kernel say what an action no look names has left: the element its set holds, with the time the kernel
    gives it, and none (the set does not hold it, or a newer action of the same target owns the element) means it is
    over. The kernel's set is what is in force, so this is the one place an unnamed action is ended. An action that
    started within SLACK is left alone (its element may not be there yet). Does nothing when the sets cannot be
    listed. Never raises."""
    try:
        found = kernel_elements(run)
        if found is None:
            return
        now = time.time() if now is None else now
        with _write_lock(conn):
            tick = _tick(conn)
            named = set(tick.get("left", {})) | set(tick.get("ended", ()))
            rows = [r for r in conn.execute("SELECT * FROM actions WHERE released_at IS NULL ORDER BY id")
                    if _key(r) not in tick.get("ended", ())]
            owner = {(r["kind"], r["target"]): r["id"] for r in rows}
            adopt: dict[str, int] = {}
            end: set[str] = set()
            for r in rows:
                key = _key(r)
                if key in named or 0 <= now - r["created_at"] < SLACK:
                    continue
                try:
                    set_name, elem = _element(r["kind"], r["target"])
                except ActionError:
                    continue
                kernel_left = found[set_name].get(elem) if owner[(r["kind"], r["target"])] == r["id"] else 0
                if elem in found[set_name] and kernel_left is None:
                    continue                     # an element with no timeout is not this ledger's to time
                if kernel_left and kernel_left > 0:
                    adopt[key] = min(int(kernel_left), MAX_MINUTES * 60)
                else:
                    end.add(key)
            if adopt or end:
                _note(conn, now, mono, boot, False, adopt, end)
    except sqlite3.Error:
        pass


def settle_downtime(conn: sqlite3.Connection, run: Run, now: float, mono: float | None = None,
                    boot: str | None = None, synced: bool | None = None) -> bool:
    """The time the box was off, taken off the actions that were running when it stopped; once in a boot, at the
    first look at which the wall clock is set by a time source. True when the boot's downtime was settled (whether or
    not anything was taken off).

    At boot the actions are put back with the time they had left at the last look, and the wall clock is not
    believed: a hardware clock that is ahead would end an isolation early, one that fell back to its build date
    would give a negative time off. The first look that can be believed measures: the wall clock has moved
    `now - carry.wall` since the last look of the boot before (which saw it set by a time source too, or there is
    nothing to settle), and `mono - carry.mono` of that is time the ledger has counted in this boot already, so the
    rest is time nothing counted. Each action the last look named, and still running, has that much less left; one
    with nothing left is over and leaves the kernel's set. The boot's downtime is then done with, whatever it came to:
    a figure of no more than SLACK seconds or below zero takes nothing off, and a second synchronised look, a reload
    or a reconcile of the boot never takes it off again. Actions started in this boot are not in the record and are
    never touched. A boot whose clock is never set by a time source takes nothing off, and the next boot settles only
    the time between its own start and the last look of this one.

    The kernel's sets are refilled from the ledger in the same transaction (`load`); when nft refuses, the ledger
    keeps its record and the next look tries again. Never raises."""
    try:
        if not (_synced() if synced is None else synced):
            return False
        mono = _mono() if mono is None else mono
        boot = _boot_id() if boot is None else boot
        with _write_lock(conn):
            tick = _tick(conn)
            carry = tick.get("carry")
            if not carry or not boot or carry["boot"] != boot or tick["boot"] != boot:
                return False
            down = (now - carry["wall"]) - (mono - carry["mono"])
            adopt: dict[str, float] = {}
            end: set[str] = set()
            if down > SLACK:
                left_of = _left_exact(conn, mono, boot)
                ids = {_key(r): r["id"] for r in conn.execute("SELECT id, created_at FROM actions WHERE released_at IS NULL")}
                for key in carry["keys"]:
                    if ids.get(key) in left_of:
                        left = left_of[ids[key]] - down
                        (adopt.__setitem__(key, left) if left > 0 else end.add(key))
            if not _note(conn, now, mono, boot, False, adopt, end, synced=True, settled=True):
                raise sqlite3.OperationalError("the look was not written")
            if adopt or end:
                load(conn, run, now, mono=mono, boot=boot)
            return True
    except (sqlite3.Error, ActionError, OSError, subprocess.SubprocessError):
        return False


def note_clock(conn: sqlite3.Connection, now: float, mono: float | None = None, boot: str | None = None) -> None:
    """A look at the ledger: write down what each running action has left and which ones are over. Never raises:
    a locked database only means the last look stays the newest."""
    _note(conn, now, mono, boot, only_news=False)


def _has_unnamed(conn: sqlite3.Connection, now: float) -> bool:
    """Is a running action named by no look, and old enough for the kernel's set to hold it (`settle_unnamed` leaves
    one that started within SLACK alone)? False when the ledger cannot be read."""
    try:
        tick = _tick(conn)
        named = set(tick.get("left", {})) | set(tick.get("ended", ()))
        return any(_key(r) not in named and not 0 <= now - r["created_at"] < SLACK for r in conn.execute(
            "SELECT id, created_at FROM actions WHERE released_at IS NULL"))
    except sqlite3.Error:
        return False


def look(conn: sqlite3.Connection, now: float | None = None, mono: float | None = None,
         boot: str | None = None, run: Run | None = None, synced: bool | None = None) -> bool:
    """The short look: what each running action has left, and which have ended, written down now. Run every minute
    by `swirlgate-actions-look.timer` and once more when the box stops, so that a reboot, whose clock is not to be
    believed, brings back at most what the last look saw running. Nothing is written while no action runs and
    there is nothing new to say about the ended ones. True when a record was written.

    `run`, when given, lets the look take the kernel's time for a running action no look names (a row written by a
    version that kept no record, or whose record was lost) instead of leaving it showing its whole length until the
    hourly check: the sets are read only then, so the normal minute costs no nft call. The same `run` lets the first
    look of a boot at which the wall clock is set by a time source take the time the box was off from the actions
    (`settle_downtime`); `synced` is that reading, taken now when None."""
    now = time.time() if now is None else now
    synced = _synced() if synced is None else synced
    wrote = _note(conn, now, mono, boot, only_news=True, synced=synced)
    _refresh_started(conn, mono, boot)
    if run is not None and _has_unnamed(conn, now):
        settle_unnamed(conn, run, now, mono, boot)
    if run is not None and synced:
        settle_downtime(conn, run, now, mono, boot, synced)
    return wrote


def look_after_load(conn: sqlite3.Connection, now: float | None = None, mono: float | None = None,
                    boot: str | None = None) -> bool:
    """The first look of a boot, made as soon as the sets are filled: until a look in this boot has been written, the
    time each action has left is read as it was when the box stopped, so `action list` would show it frozen. Only when
    every running action is named by the last look: a row no look names is judged by the kernel's set, which the hourly
    check asks (`settle_unnamed`), and the timer's look does not name it either. True when a record was written."""
    try:
        tick = _tick(conn)
        named = set(tick.get("left", {})) | set(tick.get("ended", ()))
        if any(_key(r) not in named for r in conn.execute(
                "SELECT created_at, id FROM actions WHERE released_at IS NULL")):
            return False
    except sqlite3.Error:
        return False
    return look(conn, now, mono, boot)


def look_after_refill() -> bool:
    """`look_after_load` for a caller that has just put the ledger into the sets by another road (the ruleset's
    reload): opens the console database itself and never raises, as the ledger may be absent or busy. True when a
    record was written."""
    from swirlgate import db
    if not (db.state_dir() / "swirlgate.db").exists():
        return False
    try:
        conn = db.connect(timeout=LOOK_WAIT_S)
        try:
            return look_after_load(conn)
        finally:
            conn.close()
    except sqlite3.Error:
        return False


def _flushes(pairs: bool, bridged: bool, netdev: bool) -> list[str]:
    """The first lines of a refill: every action set the ruleset has, emptied."""
    return ([f"flush set {NFT_TABLE} {s}" for s in SETS if pairs or s not in PAIR_SETS]
            + [f"flush set {t} act_isolate" for t in mac_tables(bridged, netdev)[1:]])


def load_script(conn: sqlite3.Connection, now: float, bridged: bool = False, netdev: bool = False, *,
                mono: float | None = None, boot: str | None = None, pairs: bool | None = None) -> tuple[str, int]:
    """The transaction that refills the action sets (and, `bridged`/`netdev`, the bridge and netdev tables'
    act_isolate; `pairs`, the sets of the pairs) from the ledger, and how many actions it carries. How long each has
    left comes from `remaining`, not from the wall clock."""
    pairs = _pairs(pairs)
    lines = _flushes(pairs, bridged, netdev)
    count = 0
    left_of = remaining(conn, now, mono, boot)
    tick = _tick(conn)
    named = set(tick.get("left", {})) | set(tick.get("ended", ()))
    for a in live_rows(conn, left_of):
        left = left_of[a.id]
        if f"{a.id}:{a.created_at}" not in named:
            # No look names it, so its whole length is only a ceiling and the kernel's set (empty after a boot) cannot
            # say better. Its own dates give a lower figure: what its end leaves on the wall clock, never more than
            # its length (a date ahead of the clock) and nothing when the clock says it is over. An over-long
            # isolation of a person's device is a harm too; the next look takes the kernel's time from there.
            left = min(left, max(0, int(a.expires_at - now)))
        if left < MIN_LEFT:
            continue
        try:
            set_name, elem = _element(a.kind, a.target)
        except ActionError:
            print(f"swirlgate actions: ledger row {a.id} is not an address or a MAC: not put back", file=sys.stderr)
            continue                        # a row that is not an address or a MAC is not put into nft
        if a.kind == PAIR and not pairs:
            print(f"swirlgate actions: the loaded ruleset has no set for a pair: action {a.id} is not put back until the "
                  "configuration is applied", file=sys.stderr)
            continue
        lines += [f"add element {t} {set_name} {{ {elem} timeout {left}s }}" for t in _tables(set_name, bridged, netdev)]
        count += 1
    return "\n".join(lines) + "\n", count


def live_rows(conn: sqlite3.Connection, left_of: dict[int, int]) -> list[Action]:
    return [_row(r) for r in conn.execute(f"SELECT * FROM {ROWS} WHERE released_at IS NULL ORDER BY id")
            if r["id"] in left_of]


PROTECTED_NOTE = "[actions] protected"      # the ledger's "released by" for an action ended because its target is protected now


def release_protected(conn: sqlite3.Connection, cfg: config.Config, run: Run = nft_run, now: float | None = None,
                      root: Path = Path("/")) -> list[Action]:
    """An action that is running although its target is in `[actions] protected` now (the entry was added after the
    action started) is released, with a note in the ledger, before the ledger is put back into the sets: a device
    the owner has since protected must not stay cut off until the time is up. Only what is shown to be protected goes
    (a device whose address is not known right now stays isolated). Returns what was released."""
    now = time.time() if now is None else now
    out = []
    for a in live_rows(conn, remaining(conn, now)):
        try:
            _refuse_protected(a.kind, a.target, cfg, root, run, known_only=True)
        except (ActionError, ValueError):
            try:
                out.append(release(conn, a.id, actor=PROTECTED_NOTE, run=run, now=now))
            except ActionError:
                continue                    # nft refused: the row stays, the next look tries again
    return out


def load(conn: sqlite3.Connection, run: Run = nft_run, now: float | None = None,
         bridged: bool | None = None, netdev: bool | None = None, *, mono: float | None = None,
         boot: str | None = None, pairs: bool | None = None) -> int:
    """Put every live action back with its remaining time (one transaction, sets flushed first; an isolate
    into every table the ruleset has: inet, bridge, netdev)."""
    # The write lock is held from the reading to the end of the nft call: an add that commits a row meanwhile waits,
    # so the flush in the script cannot take out the element of an action the script was not made from.
    with _write_lock(conn):
        script, count = load_script(conn, time.time() if now is None else now, _bridged(bridged), _netdev(netdev),
                                    mono=mono, boot=boot, pairs=pairs)
        _nft(run, script)
    return count


LEDGER_TRIES = 3                # a ledger that cannot be read is tried again, bounded
LEDGER_WAIT_S = 4               # sqlite's busy wait per try (3 tries + 2 pauses: about 14 s at most)
LOOK_WAIT_S = 5                 # sqlite's busy wait for the short look and the one at shutdown
SLACK = 5                       # seconds: an action that starts or ends this close to a look is not "out of step"


class LedgerUnreadable(Exception):
    """The console database cannot be read (held exclusively, damaged): the ledger is not known."""


def _busy(e: Exception) -> bool:
    text = str(e).lower()
    return "locked" in text or "busy" in text


def current_script(now: float | None = None, *, tries: int = LEDGER_TRIES, pause: float = 1.0) -> str:
    """The ledger's refill transaction for the rendered ruleset ("" with no ruleset or no console database yet).
    egress.reload puts it in the ruleset's own transaction, so a reload never leaves a moment with the
    isolated MACs out of the sets. A database that is locked is tried again (`tries`, a pause between); one
    that still cannot be read raises LedgerUnreadable, and the reload keeps the kernel's elements (carry_over)
    instead of loading empty sets."""
    from swirlgate import db
    if not RENDERED.exists() or not (db.state_dir() / "swirlgate.db").exists():
        return ""
    last: Exception | None = None
    for i in range(max(1, tries)):
        try:
            conn = db.connect(timeout=LEDGER_WAIT_S)
            try:
                return load_script(conn, time.time() if now is None else now, _bridged(None), _netdev(None))[0]
            finally:
                conn.close()
        except sqlite3.Error as e:
            last = e
            if not _busy(e):
                break                       # damaged, not busy: waiting does not help
            if i + 1 < tries:
                time.sleep(pause)
    raise LedgerUnreadable(str(last)[-200:])


def _elem_text(set_name: str, val) -> str | None:
    """A set element as `nft -j` lists it, in the ledger's form (re-parsed: nothing else reaches nft text)."""
    try:
        if set_name in PAIR_SETS:
            ends = [f"{e['prefix']['addr']}/{e['prefix']['len']}" if isinstance(e, dict) else e for e in val["concat"]]
            return _element(PAIR, pair_text(*ends))[1]
        if isinstance(val, dict) and isinstance(val.get("prefix"), dict):
            val = f"{val['prefix']['addr']}/{val['prefix']['len']}"
        if not isinstance(val, str):
            return None
        return _element(ISOLATE if set_name == "act_isolate" else BLOCK, val)[1]
    except (ActionError, KeyError, TypeError, ValueError):
        return None


def kernel_elements(run: Run = nft_run) -> dict[str, dict[str, int | None]] | None:
    """The elements of the action sets of `table inet swirlgate` in the kernel now: set -> element -> the
    seconds it has left (None: no timeout). None when nft could not list a set (no ruleset loaded). The pairs' sets
    hold nothing where the loaded ruleset does not have them (`pair_sets`)."""
    out: dict[str, dict[str, int | None]] = {}
    for name in SETS:
        r = run(["nft", "-j", "list", "set", *NFT_TABLE.split(), name])
        if r.returncode != 0:
            if name in PAIR_SETS and _gone(r):
                out[name] = {}
                continue
            return None
        try:
            items = json.loads(r.stdout)["nftables"]
            found = next(i["set"] for i in items if isinstance(i, dict) and "set" in i)
        except (ValueError, KeyError, TypeError, StopIteration):
            return None
        elems: dict[str, int | None] = {}
        for e in found.get("elem", []) if isinstance(found, dict) else []:
            inner = e.get("elem") if isinstance(e, dict) and isinstance(e.get("elem"), dict) else None
            val = inner.get("val") if inner is not None else e
            left = inner.get("expires") if inner is not None else None
            text = _elem_text(name, val)
            if text is not None:
                elems[text] = left if isinstance(left, int) and not isinstance(left, bool) else None
        out[name] = elems
    return out


def carry_over(error: Exception, run: Run | None = None, bridged: bool | None = None,
               netdev: bool | None = None, pairs: bool | None = None) -> tuple[str, str]:
    """The refill for a reload whose ledger cannot be read: the elements the kernel's sets hold now,
    each with the time it has left, into the new ruleset's sets (inet, and bridge/netdev for an isolate) in the
    same transaction. Never an empty set while the old one held something. Returns (script, the problem's words);
    raises when the kernel's sets cannot be listed either."""
    found = kernel_elements(nft_run if run is None else run)
    if found is None:
        raise ActionError("the kernel's action sets could not be listed")
    b, n, p = _bridged(bridged), _netdev(netdev), _pairs(pairs)
    lines = _flushes(p, b, n)
    count = 0
    for set_name in (s for s in SETS if p or s not in PAIR_SETS):
        for elem, left in sorted(found[set_name].items()):
            if left is not None and left < MIN_LEFT:
                continue
            tail = "" if left is None else f" timeout {min(left, MAX_MINUTES * 60)}s"
            lines += [f"add element {t} {set_name} {{ {elem}{tail} }}" for t in _tables(set_name, b, n)]
            count += 1
    return ("\n".join(lines) + "\n",
            f"its sets were not refilled: the ledger could not be read ({str(error)[-160:]}); they keep the {count} "
            "element(s) the kernel had, with the time each had left, and nothing the ledger changed meanwhile "
            "(`sudo python3 -m swirlgate.actions load` once the database can be read; the hourly watch does it)")


def drift(conn: sqlite3.Connection, run: Run = nft_run, now: float | None = None) -> list[str] | None:
    """How the kernel's action sets differ from the ledger ([] = in step), or None when the sets cannot
    be listed. An action that starts, ends or is released within SLACK seconds of the look does not count."""
    now = time.time() if now is None else now
    found = kernel_elements(run)
    if found is None:
        return None
    want: dict[tuple[str, str], Action] = {}
    allowed: set[tuple[str, str]] = set()
    left_of = remaining(conn, now)
    seen = _tick(conn).get("left", {})
    for a in live_rows(conn, left_of):
        try:
            key = _element(a.kind, a.target)
        except ActionError:
            continue
        allowed.add(key)
        # A young action may not be in the kernel's set yet. Its age is what it has used of its time (its length
        # less what it has left), not the wall clock's reading of its start: that clock may be anywhere. That age
        # is only known for an action a look has recorded; for one the record does not name (it was lost, cut off
        # or is another's) the "left" is the whole length whatever its age, so the action counts as young only
        # when the wall clock itself says it started a moment ago.
        if f"{a.id}:{a.created_at}" in seen:
            young = (a.expires_at - a.created_at) - left_of[a.id] < SLACK
        else:
            young = 0 <= now - a.created_at < SLACK
        if left_of[a.id] > MIN_LEFT + SLACK and not young:
            want[key] = a
    for r in conn.execute("SELECT * FROM actions WHERE (released_at IS NOT NULL AND released_at >= ?) "
                          "OR (expires_at <= ? AND expires_at >= ?)", (int(now - 30), int(now), int(now - 30))):
        try:
            allowed.add(_element(r["kind"], r["target"]))
        except ActionError:
            pass
    out = [f"{a.target} (action {a.id}) is not in {s}: it is not {'isolated' if s == 'act_isolate' else 'blocked'}"
           for (s, e), a in sorted(want.items()) if e not in found[s]]
    out += [f"{e} in {s} has no running action in the ledger"
            for s in SETS for e, left in sorted(found[s].items())
            if (s, e) not in allowed and (left is None or left > SLACK)]
    return out


def _release_protected_now(conn: sqlite3.Connection, run: Run, now: float | None) -> None:
    """`release_protected` against the confirmed config, when it can be read; never raises."""
    try:
        from swirlgate import apply
        cfg = apply._running_config(apply.Paths())
        release_protected(conn, cfg, run, now)
    except Exception:                       # noqa: BLE001 — no config to judge by: nothing is released
        pass


def _added_to_protected(cfg: config.Config, was: config.Config | None) -> list[str]:
    """The entries of `cfg`'s protected list that `was` does not have, compared by what they mean, not by how they are
    written. `was` None (not known): all of them."""
    if cfg.actions is None:
        return []

    def meaning(item) -> tuple[frozenset, frozenset]:
        nets, macs = _protected(replace(cfg, actions=replace(cfg.actions, protected=[item])))
        return frozenset(nets), frozenset(macs)
    had = {meaning(i) for i in was.actions.protected} if was is not None and was.actions is not None else set()
    return [i for i in cfg.actions.protected if meaning(i) not in had]


def release_newly_protected(cfg: config.Config, was: config.Config | None, run: Run = nft_run,
                            root: Path = Path("/")) -> None:
    """For a confirm (root): `cfg` has just become the confirmed config in place of `was`, and the actions running
    against what it adds to `[actions] protected` are released now instead of at the hourly look. Judged by the added
    entries alone: an action root started with `--force` past an entry that was there before is not ended by a confirm
    that has nothing to do with it. Never raises: the confirm is done, and a row that stays is the next look's."""
    try:
        from swirlgate import db
        added = _added_to_protected(cfg, was)
        if not added or not (db.state_dir() / "swirlgate.db").exists():
            return
        conn = db.connect(timeout=LEDGER_WAIT_S)
        try:
            release_protected(conn, replace(cfg, actions=replace(cfg.actions, protected=added)), run, root=root)
        finally:
            conn.close()
    except Exception:                       # noqa: BLE001 — a ledger or a set that cannot be reached: the next look
        pass


def reconcile(run: Run = nft_run, now: float | None = None) -> list[str]:
    """For the hourly watch (root): when the ledger can be read and the sets differ from it, load the
    ledger into them (one transaction). Returns what differed ([] when nothing was done). Never raises: what it
    cannot do, doctor `actions-sync` reports."""
    from swirlgate import db
    if not RENDERED.exists() or not (db.state_dir() / "swirlgate.db").exists():
        return []
    try:
        conn = db.connect(timeout=LEDGER_WAIT_S)
    except sqlite3.Error:
        return []
    try:
        note_clock(conn, time.time() if now is None else now)       # the hourly watch's look at the ledger
        if "set act_isolate {" not in RENDERED.read_text():
            return []
        _release_protected_now(conn, run, now)
        settle_unnamed(conn, run, now)          # what no look named is judged by the kernel before the two are compared
        odd = drift(conn, run, now)
        if not odd:
            return []
        load(conn, run, now)
        return odd
    except (ActionError, sqlite3.Error, OSError, subprocess.SubprocessError):
        return []
    finally:
        conn.close()


def main(argv: list[str] | None = None, run: Run = nft_run) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv not in (["load"], ["look"]):
        print("usage: python3 -m swirlgate.actions load | look", file=sys.stderr)
        return 2
    from swirlgate import db
    if argv == ["look"]:
        # Never fails and never waits long: it runs while the box stops.
        if not (db.state_dir() / "swirlgate.db").exists():
            return 0
        try:
            conn = db.connect(timeout=LOOK_WAIT_S)
            try:
                look(conn, run=run)
            finally:
                conn.close()
        except sqlite3.Error as e:
            print(f"swirlgate actions: the look at the ledger was not made ({str(e)[-160:]})", file=sys.stderr)
        return 0
    if not RENDERED.exists() or not (db.state_dir() / "swirlgate.db").exists():
        return 0                            # no ruleset, or no console database yet: nothing to put back
    conn = db.connect()
    try:
        _release_protected_now(conn, run, None)
        load(conn, run)
        look_after_load(conn)
    except (ActionError, sqlite3.Error, OSError, subprocess.SubprocessError) as e:
        print(str(e)[-400:], file=sys.stderr)
        return 1
    finally:
        conn.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
