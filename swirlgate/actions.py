"""Timed actions: block an address or isolate a device for a while, with no apply.

An action goes straight into an nft set with a timeout (`act_block_v4`, `act_block_v6`, `act_isolate` of
`table inet swirlgate`, declared by modules/firewall.py while zones exist), so the kernel removes it when
the time is up even if every swirlgate process is dead. The config is never touched.

  block_ip         an IPv4/IPv6 address or prefix, dropped both ways in forward and as a source in input
                   (the same places as a [[block_feed]]'s set)
  isolate_device   a MAC, treated like a [[quarantine]]: DHCP only

The ledger (table `actions` of the console database) is the record, the set is the effect. The ledger is
what puts the elements back after a ruleset reload (`python3 -m swirlgate.actions load`: apply runs it
after `nft -f`, the unit swirlgate-actions.service at boot), with the time they have left.

Lifetime 1 minute to 24 hours, default 30; no permanent action exists (that is a [[quarantine]] or a
[[block_feed]], through the config). What may never be a target is in `add`: the box's own addresses and
ports, loopback and the like, a prefix wider than /16 (v4) or /32 (v6), `[actions] protected`, and the
paired brain's own host (its address, and the MACs brain_host.macs names), for everyone and with `force` too.

An isolated MAC must also be cut off from the box's other bridged LAN ports, and bridged traffic never
reaches the inet table. So every add, release and load of an `isolate_device` writes, in the same
`nft -f -` as the inet set, the `act_isolate` of every other table the rendered ruleset has:
`table bridge swirlgate` (a bridge of two or more ports) and `table netdev swirlgate` (the egress chains of
single-port networks), both from modules/firewall.py. Without those tables only the inet set is touched.

The root helper (priv.py: actions-status, action-add, action-release) calls these functions; it trusts
nothing it is handed and validates again here. `load` also re-parses every row it reads: the database is
the console user's, and nothing from it reaches nft text without passing through the address parsers."""
from __future__ import annotations

import ipaddress
import json
import sqlite3
import subprocess
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from swirlgate import config, netparse
from swirlgate.blockfeed import ZERO8

BLOCK, ISOLATE = "block_ip", "isolate_device"
KINDS = (BLOCK, ISOLATE)
MIN_MINUTES, MAX_MINUTES, DEFAULT_MINUTES = 1, 24 * 60, 30
MAX_LIVE = 500
MIN_LEFT = 5                    # seconds: an element about to expire is not worth putting back
MAX_REASON = 200
RENDERED = Path("/run/swirlgate/nftables.nft")
NFT_TABLE = "inet swirlgate"
BRIDGE_TABLE = "bridge swirlgate"                # only while the ruleset has it (bridge_table())
NETDEV_TABLE = "netdev swirlgate"                # only while the ruleset has it (netdev_table())
SETS = ("act_block_v4", "act_block_v6", "act_isolate")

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

    @property
    def minutes(self) -> int:
        return round((self.expires_at - self.created_at) / 60)

    def seconds_left(self, now: float) -> int:
        return 0 if self.released_at is not None else max(0, int(self.expires_at - now))

    def as_dict(self, now: float) -> dict:
        return {"id": self.id, "kind": self.kind, "target": self.target, "created_at": self.created_at,
                "expires_at": self.expires_at, "seconds_left": self.seconds_left(now), "actor": self.actor,
                "reason": self.reason, "released_at": self.released_at, "released_by": self.released_by}


def _row(row: sqlite3.Row) -> Action:
    return Action(**{k: row[k] for k in row.keys()})


def _for(minutes: int) -> str:
    return f"{minutes // 60} h" if minutes >= 60 and minutes % 60 == 0 else f"{minutes} min"


def by_brain(a: Action) -> bool:
    return a.actor.startswith("brain:")


def severity(event: str, a: Action) -> str:
    """The notification's severity: an action the brain started is urgent, one a person started a warning,
    a release info."""
    if event != "action.add":
        return "info"
    return "urgent" if by_brain(a) else "warn"


def announcement(event: str, a: Action, peer: str | None = None) -> tuple[str, str]:
    """(title, text) of the notification for `action.add` / `action.release`: what was done to what, for
    how long, by whom and why. One place, so the console, the CLI and the brain produce the same message.
    `peer`: the other half of the device's identity, the address of an isolated MAC or the MAC of a blocked
    address, from the leases and the static hosts (peer_of), so the owner knows which device."""
    verb = "Blocked" if a.kind == BLOCK else "Isolated"
    why = a.reason or "no reason given"
    shown = f"{a.target} ({peer})" if peer else a.target
    if event == "action.add" and by_brain(a):
        # The one message the owner always gets about an action the brain took; its own notifications
        # have an hourly cap, this one is bounded by [brain] actions_per_hour. The decisive words come
        # first (what, which device, how long), the brain's reason (which says the model or the rule) after.
        until = time.strftime("%H:%M", time.localtime(a.expires_at))
        return (f"{verb} {shown} for {_for(a.minutes)} (the brain)",
                f"The brain ({a.actor}) {verb.lower()} {shown} for {_for(a.minutes)}, until {until}. "
                f"Its reason: {why}. Release it on the Actions page.")
    if event == "action.add":
        return f"{verb} {shown} for {_for(a.minutes)}", f"Started by {a.actor}. Reason: {why}."
    return (f"Released {shown}",
            f"Released by {a.released_by or 'root'}; {verb.lower()} by {a.actor} for {_for(a.minutes)}. "
            f"Reason: {why}.")


def peer_of(kind: str, target: str, cfg: config.Config, root: Path) -> str | None:
    """The address(es) of an isolated MAC, or the MAC of a blocked single address, from the DHCP leases and
    `[[host]]`; None when neither knows it. Never raises."""
    try:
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


def reserved_addresses(cfg: config.Config) -> list:
    """Addresses (networks) that no action may touch beyond the box's own: `[brain] address`, so the
    brain can never be cut off by a timed action."""
    brain = cfg.brain
    if brain is None:
        return []
    try:
        return [ipaddress.ip_network(brain.address)]
    except ValueError:
        return []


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


def normalise(kind: str, target) -> str:
    if kind == BLOCK:
        return _text(_parse_ip(target))
    if kind == ISOLATE:
        return _parse_mac(target)
    raise ActionError(f"unknown kind {_shown(kind)} (block_ip or isolate_device)")


def _refuse_block(net, cfg: config.Config, run: Run) -> None:
    a = net.network_address
    what = ("loopback" if a.is_loopback else "link-local" if a.is_link_local else
            "multicast" if a.is_multicast else "the unspecified address" if a.is_unspecified else
            "in 0.0.0.0/8" if net.version == 4 and net.subnet_of(ZERO8) else None)
    if what:
        raise ActionError(f"{_text(net)} is {what}: it is never a block target")
    if net.prefixlen < (16 if net.version == 4 else 32):
        raise ActionError(f"{_text(net)} is wider than /{16 if net.version == 4 else 32}: "
                          "a timed block is for one address or a small network")
    for own in own_addresses(cfg, run):
        if own.version == net.version and own in net:
            raise ActionError(f"{_text(net)} is, or contains, {own}, an address of this box: "
                              "blocking it would cut the box off")
    for res in reserved_addresses(cfg):
        if res.version == net.version and net.overlaps(res):
            raise ActionError(f"{_text(net)} overlaps {res}, which swirlgate reserves for its own links: it is the "
                              f"paired brain's address, and blocking it would cut the brain off. {BRAIN_INSTEAD}")


BRAIN_INSTEAD = "To take the brain out, switch it offline or unpair it on Add-ons \u2192 Brain."


def _refuse_isolate(mac: str, cfg: config.Config, root: Path, conn: sqlite3.Connection, run: Run) -> None:
    if int(mac[:2], 16) & 1:
        raise ActionError(f"{mac} is not a unicast address: it is no device")
    if mac == "00:00:00:00:00:00":
        raise ActionError(f"{mac} is no device")
    if mac in own_macs(cfg, root):
        raise ActionError(f"{mac} is one of this box's own ports: isolating it would cut the box off")
    _refuse_brain_host(mac, cfg, conn, run)


def _refuse_brain_host(mac: str, cfg: config.Config, conn: sqlite3.Connection, run: Run) -> None:
    """The brain's own host, like the box's own ports, whoever asks and with `force` too: an isolated MAC
    loses the box's traffic towards it, so this would silence the brain both ways. Which MACs are the
    brain's is brain_host.macs: the one it paired from, `[brain] wake_mac`, and on a direct link anything on that
    wire, never merely the MAC that answers for the brain's address now (on a `lan` link that may be an attacker).
    Two fail-closed cases: on a direct link a neighbour table that cannot be read refuses (the wire is
    not known); on a `lan` link with no brain MAC known (paired before it was recorded, not learnt), the MAC
    behind the brain's address is refused too, attacker or not, until the brain pairs again (doctor brain-host
    warns meanwhile)."""
    if cfg.brain is None:
        return
    from swirlgate import brain_host, neighbours
    paired = brain_host.paired_mac(conn)
    unknown = cfg.brain.link != "direct" and not brain_host.macs(cfg, paired)
    entries: list[dict] = []
    if cfg.brain.link == "direct" or unknown:
        table = neighbours.status(run)
        if table["error"] and cfg.brain.link == "direct":
            raise ActionError(f"{mac}: the neighbour table could not be read, so whether it is the brain's own host on "
                              "its direct link is not known: nothing was started (protected until it can be checked)")
        entries = table["neighbours"]
    if mac in brain_host.macs(cfg, paired, entries):
        raise ActionError(f"{mac} is protected as the paired brain's own host: isolating it would cut the brain off "
                          f"in both directions. {BRAIN_INSTEAD}")
    if unknown and mac == brain_host.behind_address(cfg, entries):
        raise ActionError(f"{mac} is protected as the paired brain's own host: it answers for the brain's address, and "
                          "the MAC the brain paired from is not recorded (pair it again, or set [brain] wake_mac). "
                          f"{BRAIN_INSTEAD}")


def _refuse_protected(kind: str, target: str, cfg: config.Config) -> None:
    nets, macs = _protected(cfg)
    if kind == ISOLATE:
        if target in macs:
            raise ActionError(f"{target} is in [actions] protected")
        return
    net = ipaddress.ip_network(target)
    for p in nets:
        if p.version == net.version and net.overlaps(p):
            raise ActionError(f"{target} is, or overlaps, {p} from [actions] protected")



def live(conn: sqlite3.Connection, now: float) -> list[Action]:
    rows = conn.execute("SELECT * FROM actions WHERE released_at IS NULL AND expires_at > ? ORDER BY id",
                        (int(now),)).fetchall()
    return [_row(r) for r in rows]


def recent(conn: sqlite3.Connection, limit: int = 50, now: float | None = None) -> list[Action]:
    """The newest actions that are over: released, or past their time."""
    now = time.time() if now is None else now
    rows = conn.execute("SELECT * FROM actions WHERE released_at IS NOT NULL OR expires_at <= ? "
                        "ORDER BY id DESC LIMIT ?", (int(now), max(0, int(limit)))).fetchall()
    return [_row(r) for r in rows]


def _set_of(kind: str, target: str) -> str:
    if kind == ISOLATE:
        return "act_isolate"
    return "act_block_v4" if ipaddress.ip_network(target).version == 4 else "act_block_v6"


def _element(kind: str, target) -> tuple[str, str]:
    """(set, element) from a ledger row, re-parsed so that nothing but a valid address or MAC can reach
    nft text, whatever the database held."""
    t = normalise(kind, target)
    # the last gate before nft text, whatever came before it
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


def mac_tables(bridged: bool, netdev: bool = False) -> list[str]:
    return [NFT_TABLE] + ([BRIDGE_TABLE] if bridged else []) + ([NETDEV_TABLE] if netdev else [])


def _tables(set_name: str, bridged: bool, netdev: bool = False) -> list[str]:
    """The tables an element of `set_name` goes into: the bridge and netdev tables have only `act_isolate`."""
    return mac_tables(bridged, netdev) if set_name == "act_isolate" else [NFT_TABLE]


def _bridged(bridged: bool | None) -> bool:
    return bridge_table() if bridged is None else bridged


def _netdev(netdev: bool | None) -> bool:
    return netdev_table() if netdev is None else netdev



def add(conn: sqlite3.Connection, cfg: config.Config, kind: str, target, minutes, *, actor: str, reason: str,
        run: Run = nft_run, force: bool = False, now: float | None = None, root: Path = Path("/"),
        bridged: bool | None = None, netdev: bool | None = None) -> Action:
    """Validate, record, put the element in its set with a timeout (an isolate: in the bridge table's set too,
    same transaction). nft failing takes the row back. `bridged` None: read from the rendered ruleset."""
    now = time.time() if now is None else now
    if kind not in KINDS:
        raise ActionError(f"unknown kind '{str(kind)[:32]}' (block_ip or isolate_device)")
    if isinstance(minutes, bool) or not isinstance(minutes, int) or not MIN_MINUTES <= minutes <= MAX_MINUTES:
        raise ActionError(f"minutes: {MIN_MINUTES} to {MAX_MINUTES} (24 hours); a permanent block is a "
                          "[[quarantine]] or a [[block_feed]] in the config")
    if not isinstance(reason, str) or len(reason) > MAX_REASON or not reason.isprintable():
        raise ActionError(f"the reason: at most {MAX_REASON} characters, no line breaks or control characters")
    if not isinstance(actor, str) or not 1 <= len(actor) <= 64 or not actor.isprintable():
        raise ActionError("the actor: 1 to 64 printable characters")
    target = normalise(kind, target)
    if kind == BLOCK:
        _refuse_block(ipaddress.ip_network(target), cfg, run)
    else:
        _refuse_isolate(target, cfg, root, conn, run)
    if not force:
        _refuse_protected(kind, target, cfg)
    conn.execute("BEGIN IMMEDIATE")
    try:
        current = live(conn, now)
        if len(current) >= MAX_LIVE:
            raise ActionError(f"{MAX_LIVE} actions are running: release one first")
        for a in current:
            if a.kind != kind:
                continue
            if a.target == target:
                raise ActionError(f"action {a.id} already covers {target} (until "
                                  f"{time.strftime('%H:%M', time.localtime(a.expires_at))})")
            if kind == BLOCK:
                try:
                    x, y = netparse.parse_net(a.target), ipaddress.ip_network(target)
                except ValueError:
                    continue                # a ledger row that is no address: it cannot overlap anything
                if x.version == y.version and x.overlaps(y):
                    raise ActionError(f"{target} overlaps {a.target}, which action {a.id} already covers")
        cur = conn.execute("INSERT INTO actions (kind, target, created_at, expires_at, actor, reason) "
                           "VALUES (?, ?, ?, ?, ?, ?)", (kind, target, int(now), int(now) + minutes * 60,
                                                         actor[:64], reason))
        action_id = cur.lastrowid
        conn.execute("COMMIT")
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
        raise
    if kind == ISOLATE:
        gone = forget_neighbours(target, run)
        if gone:        # the addresses the MAC had when the isolate flushed them, for `held_flushed`
            # Best effort: the isolation is in force; a failed note never makes it an error.
            try:
                from swirlgate import db
                db.set_setting(conn, f"isolate_addrs:{action_id}",
                               json.dumps(sorted({g.split(' on ')[0] for g in gone})))
            except Exception as e:         # noqa: BLE001 — "database is locked", say: no note
                print(f"swirlgate: action {action_id}: the flushed addresses were not noted ({type(e).__name__})",
                      file=sys.stderr)
    return _row(conn.execute("SELECT * FROM actions WHERE id = ?", (action_id,)).fetchone())


def forget_neighbours(mac: str, run: Run = nft_run) -> list[str]:
    """Once a MAC is isolated, the box forgets every neighbour entry that points at it (not a permanent
    one), so it asks again for those addresses at their next use. A device that answered ARP for another
    device's address (an impersonator; on a `lan` brain link, for the brain's address) would otherwise keep the box
    sending that address's traffic to the isolated MAC, where it is dropped: the brain would go silent for minutes. On a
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
    an earlier state: a new one is news."""
    names = [targets] if isinstance(targets, str) else sorted(set(targets))
    if not names:
        return 0
    row = conn.execute(
        "SELECT MAX(CASE WHEN released_at IS NOT NULL THEN released_at WHEN expires_at <= ? THEN expires_at ELSE 0 END) "
        f"FROM actions WHERE target IN ({', '.join('?' * len(names))})", (int(now), *names)).fetchone()
    return int(row[0] or 0) if row else 0


def held_flushed(conn: sqlite3.Connection, address: str, now: float, newest: bool = False) -> Action | None:
    """A running isolation whose start flushed `address`'s neighbour entry (the device had it then): the
    address is held while it runs. Only for an address nothing else ties to a MAC (the caller's rule).
    `newest`: of several such isolations, the one that started last (else the first by id)."""
    from swirlgate import db
    found = []
    for a in live(conn, now):
        try:
            noted = json.loads(db.get_setting(conn, f"isolate_addrs:{a.id}") or "[]")
        except ValueError:                 # a damaged note: as no note
            noted = []
        if a.kind == ISOLATE and isinstance(noted, list) and address in noted:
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
    row = conn.execute(f"SELECT * FROM actions WHERE kind = ? AND released_at IS NULL AND expires_at > ? AND target IN "
                       f"({', '.join('?' * len(names))}) ORDER BY expires_at DESC LIMIT 1",
                       (kind, int(now), *names)).fetchone()
    return _row(row) if row else None


def release(conn: sqlite3.Connection, action_id, *, actor: str, run: Run = nft_run,
            now: float | None = None, bridged: bool | None = None, netdev: bool | None = None) -> Action:
    now = time.time() if now is None else now
    if isinstance(action_id, bool) or not isinstance(action_id, int):
        raise ActionError("an action id is a number")
    row = conn.execute("SELECT * FROM actions WHERE id = ?", (action_id,)).fetchone()
    if row is None:
        raise ActionError(f"there is no action {action_id}")
    a = _row(row)
    if a.released_at is not None:
        raise ActionError(f"action {a.id} was already released")
    if a.expires_at <= now:
        raise ActionError(f"action {a.id} already ended by itself")
    set_name, elem = _element(a.kind, a.target)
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
    conn.execute("UPDATE actions SET released_at = ?, released_by = ? WHERE id = ?",
                 (int(now), str(actor)[:64] or "root", a.id))
    return _row(conn.execute("SELECT * FROM actions WHERE id = ?", (a.id,)).fetchone())


def load_script(conn: sqlite3.Connection, now: float, bridged: bool = False, netdev: bool = False) -> tuple[str, int]:
    """The transaction that refills the three sets (and, `bridged`/`netdev`, the bridge and netdev tables'
    act_isolate) from the ledger, and how many actions it carries."""
    lines = [f"flush set {NFT_TABLE} {s}" for s in SETS]
    lines += [f"flush set {t} act_isolate" for t in mac_tables(bridged, netdev)[1:]]
    count = 0
    for a in live(conn, now):
        left = min(int(a.expires_at - now), MAX_MINUTES * 60)
        if left < MIN_LEFT:
            continue
        try:
            set_name, elem = _element(a.kind, a.target)
        except ActionError:
            print(f"swirlgate actions: ledger row {a.id} is not an address or a MAC: not put back", file=sys.stderr)
            continue                        # a row that is not an address or a MAC is not put into nft
        lines += [f"add element {t} {set_name} {{ {elem} timeout {left}s }}" for t in _tables(set_name, bridged, netdev)]
        count += 1
    return "\n".join(lines) + "\n", count


def load(conn: sqlite3.Connection, run: Run = nft_run, now: float | None = None,
         bridged: bool | None = None, netdev: bool | None = None) -> int:
    """Put every live action back with its remaining time (one transaction, sets flushed first; an isolate
    into every table the ruleset has: inet, bridge, netdev)."""
    script, count = load_script(conn, time.time() if now is None else now, _bridged(bridged), _netdev(netdev))
    _nft(run, script)
    return count


LEDGER_TRIES = 3                # a ledger that cannot be read is tried again, bounded
LEDGER_WAIT_S = 4               # sqlite's busy wait per try (3 tries + 2 pauses: about 14 s at most)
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
        if isinstance(val, dict) and isinstance(val.get("prefix"), dict):
            val = f"{val['prefix']['addr']}/{val['prefix']['len']}"
        if not isinstance(val, str):
            return None
        return _element(ISOLATE if set_name == "act_isolate" else BLOCK, val)[1]
    except (ActionError, KeyError, TypeError, ValueError):
        return None


def kernel_elements(run: Run = nft_run) -> dict[str, dict[str, int | None]] | None:
    """The elements of the three action sets of `table inet swirlgate` in the kernel now: set -> element -> the
    seconds it has left (None: no timeout). None when nft could not list a set (no ruleset loaded)."""
    out: dict[str, dict[str, int | None]] = {}
    for name in SETS:
        r = run(["nft", "-j", "list", "set", *NFT_TABLE.split(), name])
        if r.returncode != 0:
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
               netdev: bool | None = None) -> tuple[str, str]:
    """The refill for a reload whose ledger cannot be read: the elements the kernel's sets hold now,
    each with the time it has left, into the new ruleset's sets (inet, and bridge/netdev for an isolate) in the
    same transaction. Never an empty set while the old one held something. Returns (script, the problem's words);
    raises when the kernel's sets cannot be listed either."""
    found = kernel_elements(nft_run if run is None else run)
    if found is None:
        raise ActionError("the kernel's action sets could not be listed")
    b, n = _bridged(bridged), _netdev(netdev)
    lines = [f"flush set {NFT_TABLE} {s}" for s in SETS]
    lines += [f"flush set {t} act_isolate" for t in mac_tables(b, n)[1:]]
    count = 0
    for set_name in SETS:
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
    for a in live(conn, now):
        try:
            key = _element(a.kind, a.target)
        except ActionError:
            continue
        allowed.add(key)
        if a.expires_at - now > MIN_LEFT + SLACK and a.created_at <= now - SLACK:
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
        if "set act_isolate {" not in RENDERED.read_text():
            return []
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
    if argv != ["load"]:
        print("usage: python3 -m swirlgate.actions load", file=sys.stderr)
        return 2
    from swirlgate import db
    if not RENDERED.exists() or not (db.state_dir() / "swirlgate.db").exists():
        return 0                            # no ruleset, or no console database yet: nothing to put back
    conn = db.connect()
    try:
        load(conn, run)
    except (ActionError, sqlite3.Error, OSError, subprocess.SubprocessError) as e:
        print(str(e)[-400:], file=sys.stderr)
        return 1
    finally:
        conn.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
