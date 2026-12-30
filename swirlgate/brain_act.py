"""What the paired brain may DO, and the limits it has while doing it.

Six tools change something: `block_ip`, `block_pair`, `isolate_device`, `action_extend`, `action_release`, `maintain`.
None of them is a new power. Each asks the root helper for exactly what the console's own buttons ask for (the verbs
`action-add`, `action-extend`, `action-release`, `blocklist-update`, `blockfeed-update`, `updates-refresh`), so the engine
(swirlgate/actions.py) checks the request as it checks a person's. On top of that the brain has, checked
HERE and always BEFORE the engine:

  group      the tool's group must be in the brain's current mode (mcp.handle checks it too)
  arguments  shapes and sizes, a reason of 1-200 printable characters
  lifetime   `minutes` above `[brain] max_action_minutes` is refused, never shortened
  protected  the always-protected addresses (gateways, DNS, …), before the rest
  tester     a target in `[actions] testers` (or tied to one by its lease), refused like a protected one
             (of a pair: either end, for both rules)
  limit      at most `[brain] actions_per_hour` block_ip + block_pair + isolate_device in any rolling hour, counted from
             the ledger rows (table `actions`) whose actor is `brain:<name>`, so a restart forgets nothing.
             The first refusal in an hour sends one urgent notification.
  cooldown   `maintain`: each task at most once every 10 minutes (the time of the last try is kept in
             `settings`)

There is no `force`: the argument does not exist in a schema, and the request this module builds never
carries it, so a protected target is refused by the engine and stays refused. `action_release` ends, and
`action_extend` lengthens, only an action whose actor is this brain's. A lengthening is no new action: the hourly limit
does not count it, and the action's whole length stays within `max_action_minutes`.

Every refusal is audited as `brain.refused`, detail `<tool>: <rule> — <what the model was told>`. Reasons
are model-written text: stored as text, shown escaped. Nothing from the brain reaches a command line: the
helper takes one JSON object on stdin and validates it again."""
from __future__ import annotations

import json
import math
import re
import sqlite3
import threading
import time
from collections.abc import Callable
from pathlib import Path

from swirlgate import actions, audit, brain_reports, config, db, netparse, notify
from swirlgate.mcp_tokens import Client

BLOCK_IP, ISOLATE_DEVICE, ACTION_RELEASE, MAINTAIN = "block_ip", "isolate_device", "action_release", "maintain"
ACTION_EXTEND = "action_extend"
BLOCK_PAIR = "block_pair"
EXTEND_MIN = 5                                  # minutes: the shortest a lengthened action may run from now
GROUP_OF = {BLOCK_IP: "block", BLOCK_PAIR: "block", ISOLATE_DEVICE: "isolate"}          # the group of an action's kind
KIND_OF = {BLOCK_IP: actions.BLOCK, BLOCK_PAIR: actions.PAIR, ISOLATE_DEVICE: actions.ISOLATE}
GROUP_OF_KIND = {KIND_OF[tool]: group for tool, group in GROUP_OF.items()}

# The first agent that keeps `block_pair`, `action_extend` and `wait` from its model. An agent keeps the tools it knows
# from the model by name and hands it the rest of the list, so an older one would let the model itself close a path or
# lengthen an action, past the agent's own checks, or sit out the seconds of a `wait`.
AGENT_KNOWS = (0, 0, 67)
_AGENT_VERSION_RE = re.compile(r"([0-9]+(?:\.[0-9]+)*)(?:[~+-].*)?")

HOUR = 3600
COOLDOWN = 600                                  # seconds between two runs of one maintenance task
REASON_MAX = actions.MAX_REASON
REFUSALS_TITLE = "The brain keeps asking for what is refused \u2014 a person should look"
LIMIT_TITLE = "the brain reached its action limit — a person should isolate it"      # after "NOT isolated <device>: "
LIMIT_TITLE_BLOCK = "the brain reached its action limit — a person should block it"   # after "NOT blocked <address>: "
NOTIFIED_KEY = "brain_limit_notified_at"        # `settings`: when the limit notification last went out
COOLDOWN_KEY = "brain_maintain_"                # + task: when the task last started
# task -> the root helper's verb: the ones the console's buttons use.
TASKS = {"refresh_dns_blocklists": "blocklist-update", "refresh_block_feeds": "blockfeed-update",
         "refresh_update_lists": "updates-refresh"}
TASK_NAMES = tuple(TASKS)

# Serialises "count, then ask the engine" so two requests at once cannot both take the last place.
# `maintain` holds it only for the cooldown check: a blocklist refresh can run for minutes.
_LOCK = threading.Lock()
_PENDING: dict[str, int] = {}       # actor -> block/isolate requests the root helper is working on right now
_ENGINE_REFUSED: dict[str, dict] = {}     # actor -> {times, seen: {(tool, target): when}} of the turn-downs
ENGINE_REFUSALS = 30                # this many turn-downs in ENGINE_WINDOW seconds and the brain is refused cheaply
ENGINE_WINDOW = 600
REFUSALS_KEY = "brain_refusals_notified_at"

Priv = Callable[..., tuple[int, dict]]


def agent_knows(version: str) -> bool:
    """Is the agent of this version (its last heartbeat's) one that keeps the newer act tools from its model? The numbers
    decide. A pre-release (`~` and what follows) counts as its release: it is built from the same tree, and a pair of candidates
    must behave as the release will. No version, one that does not parse and a checkout's `0.0.0+dev` do not count: an
    agent that cannot be shown to know a tool would hand it to the model."""
    m = _AGENT_VERSION_RE.fullmatch(version or "")
    return m is not None and tuple(int(n) for n in m.group(1).split(".")) >= AGENT_KNOWS


class Refused(Exception):
    """A call turned down. It has been audited already; the message is what the model is told."""


def actor_of(client: Client) -> str:
    return f"brain:{client.name}"


# One audit row per (actor, tool, rule) per minute; the refusals that follow inside the minute are counted and
# written as one "×N more" row when the minute is over (or at shutdown). A model that is refused in a loop
# must not be able to fill the audit table. In memory on purpose: it is only a throttle. `_mono` is the
# clock of the window (tests replace it).
REFUSED_WINDOW = 60
_mono = time.monotonic
_REFUSED: dict[tuple[str, str, str], dict] = {}
_RLOCK = threading.Lock()


def reset() -> None:
    with _RLOCK:
        _REFUSED.clear()
    with _LOCK:
        _PENDING.clear()
        _ENGINE_REFUSED.clear()
        _UNSEEN_AT.clear()


def flush_refused(conn: sqlite3.Connection, force: bool = False) -> None:
    """Write the "×N more" rows of the windows that are over (all of them with `force`)."""
    now = _mono()
    with _RLOCK:
        for key, e in list(_REFUSED.items()):
            if force or now - e["start"] >= REFUSED_WINDOW:
                del _REFUSED[key]
                if e["count"]:
                    action = e.get("action", "brain.refused")
                    audit.record(conn, key[0], action, (f"{key[1]}: {key[2]} \u2014 " if action == "brain.refused"
                                                        else "") + f"\u00d7{e['count']} more in that minute")


def refuse(conn: sqlite3.Connection | None, actor: str, tool: str, rule: str, message: str) -> Refused:
    """Audit a refusal as `brain.refused` (throttled, see above) and return the exception to raise."""
    if conn is not None:
        counted(conn, actor, tool, rule, "brain.refused", notify.shorten(f"{tool}: {rule} \u2014 {message}", 200))
    return Refused(message)


def counted(conn: sqlite3.Connection, actor: str, tool: str, rule: str, action: str, detail: str) -> None:
    """One refusal under the throttle above: the first of the minute is a row with `detail` at once, the rest are
    counted into its "×N more in that minute" row. The brain's refused calls of a tool outside its mode
    (`mcp.refused.<tool>`, pages_mcp) are counted the same way: otherwise three calls of one forbidden tool
    would be one row, and the brain.refused signal (3 in 10 minutes) would never see them."""
    flush_refused(conn)
    with _RLOCK:
        e = _REFUSED.get((actor, tool, rule))
        if e is not None:
            e["count"] += 1
        else:
            _REFUSED[(actor, tool, rule)] = {"start": _mono(), "count": 0, "action": action}
            audit.record(conn, actor, action, detail)


def gate(conn: sqlite3.Connection | None, client: Client | None, tool: str, groups: tuple[str, ...]) -> str:
    """The actor's name, or a refusal: only the paired brain, and only with one of `groups` in its mode."""
    if conn is None or client is None or client.kind != "brain":
        raise refuse(conn, f"mcp:{client.name}" if client is not None else "unknown", tool, "group",
                     "no brain is paired: this tool is only for the paired brain")
    if not any(client.allows(g) for g in groups):
        raise refuse(conn, actor_of(client), tool, "group",
                     f"the {client.mode} mode does not grant {' or '.join(groups)}, which {tool} needs")
    return actor_of(client)


def _brain_cfg(conn, actor, tool, cfg: config.Config) -> config.Brain:
    if cfg.brain is None:
        raise refuse(conn, actor, tool, "group", "[brain] is not in the running configuration")
    return cfg.brain



def _reason(conn, actor, tool, value) -> str:
    if not isinstance(value, str) or not 1 <= len(value.strip()) <= REASON_MAX or not value.strip().isprintable():
        raise refuse(conn, actor, tool, "arguments",
                     f"reason: 1-{REASON_MAX} characters on one line, saying why; it is kept and shown to the owner")
    return value.strip()


def _minutes(conn, actor, tool, value, ceiling: int) -> int:
    if value is None:
        value = actions.DEFAULT_MINUTES
    if isinstance(value, bool) or not isinstance(value, int) or not actions.MIN_MINUTES <= value:
        raise refuse(conn, actor, tool, "arguments", f"minutes: a whole number from {actions.MIN_MINUTES} up")
    if value > ceiling:
        raise refuse(conn, actor, tool, "lifetime",
                     f"minutes: the ceiling for the brain is {ceiling} ([brain] max_action_minutes); you asked for "
                     f"{value}. Nothing was started: ask for {ceiling} or less")
    return value


def _text(conn, actor, tool, name, value) -> str:
    if not isinstance(value, str) or not 1 <= len(value.strip()) <= 64:
        raise refuse(conn, actor, tool, "arguments", f"{name}: one value, at most 64 characters")
    return value.strip()



def used_this_hour(conn: sqlite3.Connection, actor: str, now: float, record: bool = False,
                   mono: float | None = None, boot: str | None = None, dated_later: list | None = None) -> list[int]:
    """When this brain's actions count from in the last rolling hour, oldest first. A row exists only for an
    action that was started: the engine takes the row back when nft refuses it.

    A row is in the window while less than an hour has passed on the ledger's own clock (`actions._mono`), whatever the
    wall clock was set to meanwhile. The starts are on the record `actions.started_this_boot` reads, which carries a
    row's age over a reboot (the new boot's elapsed time adds to the age the row had at the last look). A row the
    record does not name (it is unreadable, or the row was made by an older version) counts for an hour from the first
    time it is seen: from its date's age when that is in the last hour, from now when its date is after `now` (the
    clock was set back since); a date older than an hour with no record is all there is to go on, and it is out.
    `record`: write the moments of first sight down (the caller that decides on a refusal; a reader of the count only
    looks). `dated_later`: given a list, the ids of the counted rows dated after `now` are added to it (a row whose
    own date says nothing of when it started)."""
    mono = actions._mono() if mono is None else mono
    boot = actions._boot_id() if boot is None else boot
    started = actions.started_this_boot(conn, boot)
    ids = sorted({int(k.split(":")[0]) for k in started if k.split(":")[0].isdigit()})
    rows = conn.execute(f"SELECT id, created_at FROM actions WHERE actor = ? AND kind IN ({', '.join('?' * len(KIND_OF))}) AND "
                        f"(created_at > ? OR id IN ({', '.join('?' * len(ids))})) ORDER BY created_at, id",
                        (actor, *KIND_OF.values(), int(now) - HOUR, *ids)).fetchall()
    out, first_seen = [], {}
    for r in rows:
        key = f"{r[0]}:{r[1]}"
        begun = started.get(key)
        if begun is not None and begun > mono:      # a start after now on this clock cannot be: the record is no use
            begun = None
        if begun is None:
            begun = first_seen[key] = mono - max(0.0, now - r[1])
        age = max(0.0, mono - begun)
        if age < HOUR:
            out.append(int(now - age))
            if dated_later is not None and r[1] > now + actions.SLACK:
                dated_later.append(r[0])
    if record:
        try:
            actions.stamp_started(conn, mono, boot, first_seen)
        except sqlite3.Error:
            pass
    return sorted(out)


def count_last_hour(conn: sqlite3.Connection, actor: str, now: float) -> int:
    return len(used_this_hour(conn, actor, now))


NOT_DONE_PER_HOUR = 20      # the firewall's own "NOT isolated <device>" messages an hour (one per device)


def _is_mac(value: str) -> bool:
    try:
        return actions.normalise(actions.ISOLATE, value) == value
    except actions.ActionError:
        return False


def _seen_on(priv, address: str) -> set[str]:
    """The MACs the neighbour table holds for `address` now (only on the hourly-limit refusal while an isolation
    runs, for the notice's "held" rule; a read, never an action); nothing when the helper cannot say."""
    try:
        code, out = priv("neighbours")
    except Exception:                      # noqa: BLE001 — the notice goes either way
        return set()
    rows = out.get("neighbours") if not code and isinstance(out, dict) else None
    return {str(r.get("mac")).lower() for r in rows or [] if isinstance(r, dict) and r.get("address") == address
            and r.get("state") in ("reachable", "stale", "delay", "probe", "permanent", "noarp")}


def _not_done_notice(conn, actor: str, tool: str, target: str, device, why: str, names=None, seen=None) -> None:
    """The firewall names every device it refused at the limit, once an hour per device and at most
    NOT_DONE_PER_HOUR an hour, in the box's own room (it knows the refusal itself: a brain's budget cannot swallow
    it). Its audit row `brain.notify.notdone` (`isolate <target> | …`, or `block <target> | …` for a block_ip) is
    also the dedupe of the brain's own `about: {"isolate": …}` message for that device (mcp._about reads both),
    which then goes as an ordinary one. A pair's notice is keyed by the pair: it says nothing of the device as a
    whole, so it never stands in for a message about it."""
    key = f"{'isolate' if tool == ISOLATE_DEVICE else 'block'} {target} |"
    # Once an hour per device, counted since the device was last held or freed (actions.last_change), under
    # every name of the device (an action on its MAC counts for its address and back).
    all_names = names() if names else {target}
    device_target, _, outside = target.partition(",") if tool == BLOCK_PAIR else (target, "", "")
    if tool != ISOLATE_DEVICE and actions.blocked_now(conn, {outside or target}, time.time()) is not None:
        return          # the very address is blocked already (an outside one: fully held)
    # The same rule as the brain's message (mcp._about): lease and neighbour table
    isolating = any(a.kind == actions.ISOLATE for a in actions.live(conn, time.time()))   # else nothing is held
    if isolating and actions.held_target(conn, device_target, all_names, seen() if seen else (), time.time()) is not None:
        # An isolation of this MAC runs now (a person's, say): no "NOT isolated" (a block of an address never
        # holds a device).
        return
    if tool == BLOCK_PAIR:
        all_names = {target}
    since = max(int(time.time()) - HOUR, actions.last_change(conn, all_names, time.time()))
    # A notice in the same second as an action's end counts as after it.
    # A notice dated after now is of a clock set back since: it is no notice of this hour (here and in the box's count).
    ahead = int(time.time()) + actions.SLACK
    rows = conn.execute("SELECT detail FROM audit WHERE action = 'brain.notify.notdone' AND at >= ? AND at <= ?",
                        (since + (1 if since == int(time.time()) - HOUR else 0), ahead)).fetchall()
    keys = tuple(f"{verb} {n} |" for n in all_names for verb in ("isolate", "block"))   # any name of the device
    # Two counts: the device's (since its last end) and the box's (the last hour, strict).
    box = conn.execute("SELECT COUNT(*) FROM audit WHERE action = 'brain.notify.notdone' AND at > ? AND at <= ?",
                       (int(time.time()) - HOUR, ahead)).fetchone()[0]
    if any(str(r[0]).startswith(keys) for r in rows) or box >= NOT_DONE_PER_HOUR:
        return
    shown = device()
    verb = "isolated" if tool == ISOLATE_DEVICE else "blocked"
    # The advice for an address the brain wanted blocked is to block it.
    advice, title = ("isolate it", LIMIT_TITLE) if tool == ISOLATE_DEVICE else ("block it", LIMIT_TITLE_BLOCK)
    audit.record(conn, "swirlgate", "brain.notify.notdone", notify.shorten(f"{key} {why}", 200))
    notify.emit("brain", "urgent", notify.shorten(f"NOT {verb} {shown}: {title}", notify.TITLE_MAX),
                f"NOT {verb}: {shown}. {actor} asked for {tool} and the firewall refused it (rule limit): {why}. If "
                f"that device is attacking, a person should {advice} on Firewall → Actions. Look at Brain → Status.",
                source="swirlgate", also=("actions",))


def _limit(conn, actor, tool, limit: int, now: float, pending: int = 0, device=lambda: "", target: str = "",
           names=None, tell: Callable[[], bool] = lambda: True, seen=None, later: list | None = None) -> None:
    undated: list = []
    rows = used_this_hour(conn, actor, now, record=True, dated_later=undated)
    if len(rows) + pending < limit:
        return
    if len(rows) < limit:                 # the places are taken by requests still with the root helper
        raise refuse(conn, actor, tool, "limit", "other requests of the brain are still being handled and take the "
                                                 f"last of the {limit} places an hour: try again in a moment")
    free_at = rows[len(rows) - limit] + HOUR                 # the (n-limit+1)th oldest leaves the window
    wait = min(HOUR, max(1, math.ceil(free_at - now)))     # never longer than the window itself
    when = f"{math.ceil(wait / 60)} min" if wait > 60 else f"{wait} s"
    # A row dated after now is counted from when the box first recorded it, not by its date (and an old one that the
    # clock now dates ahead did not start in the last hour): "has started N" would not be true of them.
    started = (f"has started {len(rows)}" if not undated else
               f"counts {len(rows)} ({len(undated)} of them dated after the box's own clock, counted from when the "
               "box first recorded them)")
    msg = (f"the brain may start {limit} actions an hour ([brain] actions_per_hour) and {started}: "
           f"the next is possible in {when}")
    err = refuse(conn, actor, tool, "limit", msg)
    if tell():                            # never "a person should isolate" an owner-protected target
        def notice(seen_now=None):
            _not_done_notice(conn, actor, tool, target, device,
                             (f"{len(rows)} of {limit} actions in the last hour" if not undated else
                              f"{len(rows)} of {limit} actions counted ({len(undated)} dated after the clock)")
                             + f"; the next is possible in {when}", names,
                             seen if seen_now is None else (lambda: seen_now))
        # With `later`, the caller reads the neighbour table (the root helper) outside its lock, then decides,
        # counts and sends the notice under the lock again (the dedupe and the box cap stay serialised).
        later.append(notice) if later is not None else notice()
    raise err


def _first_notice(conn: sqlite3.Connection, now: float, key: str = NOTIFIED_KEY) -> bool:
    """True once per hour: the first refusal in a rolling hour is the one that notifies."""
    last = db.get_setting(conn, key)
    if last is not None and last.isdigit() and -actions.SLACK <= now - int(last) < HOUR:   # a mark ahead of now is none
        return False
    db.set_setting(conn, key, str(int(now)))
    return True



PROTECTED_MESSAGE = ("that target is protected: the firewall never lets the brain block or isolate it, and nothing "
                     "was started")
# The same text for a target that only the change on trial protects: it starts with PROTECTED_MESSAGE, so an agent
# that does not know the difference reads it as the plain refusal. The list itself is still never repeated.
PROTECTED_ON_TRIAL_MESSAGE = PROTECTED_MESSAGE + " (the protection is in a change that is still on trial)"


def always_protected(cfg: config.Config) -> list:
    """The addresses a brain's block must never reach, because blocking them would cut the box off from what it
    needs to be reached or to work: the configured default gateways and static routes' next hops, the DNS
    upstreams and the DoH servers' addresses, the NTP servers, the dialled WireGuard peers' and IPsec peers'
    fixed addresses. They are in the config, so the owner does not list them again. What the config cannot know
    (a gateway learnt by DHCP, the owner's own admin machine) is the owner's `[actions] protected`."""
    found = []

    def add(value) -> None:
        try:
            found.append(netparse.parse_net(value, unmap=True))
        except ValueError:
            pass
    for n in cfg.networks:
        add(n.gateway)
        add(n.gateway6)
    for r in cfg.routes:
        add(r.via)
    for u in cfg.dns.upstream:
        add(u)
    for d in cfg.dns.doh:
        add(d.ip)
    if cfg.ntp is not None:
        for srv in cfg.ntp.servers:
            add(srv)
    for peer in cfg.wireguard_peers:
        if isinstance(peer.endpoint, str):
            add(peer.endpoint.rsplit(":", 1)[0])
    for t in cfg.ipsec:
        add(t.remote)
    return found


def _ends(tool: str, target: str) -> list:
    """The addresses a target names, as networks: a block's one, a pair's two, none for a MAC (nor for what is no
    address: the engine says what is wrong with it)."""
    nets = []
    for part in target.split(",") if tool == BLOCK_PAIR else [target]:
        try:
            nets.append(netparse.parse_net(part, unmap=True))
        except ValueError:
            pass
    return nets


def _refuse_if_always_protected(conn, actor, tool, cfg, target: str, now: float) -> None:
    ends = _ends(tool, target)
    for p in always_protected(cfg):
        if any(p.version == net.version and net.overlaps(p) for net in ends):
            _turned_down(actor, now, tool, target)
            raise refuse(conn, actor, tool, "protected", PROTECTED_MESSAGE)


def _owner_protected(cfg, tool: str, target: str, root: Path | None) -> bool:
    """A target the engine would refuse anyway as the owner's (`[actions] protected`) or the box's own port: at the
    limit the firewall says nothing about it to the owner (the brain is still told "limit"). Read only when a
    notice would go out."""
    nets, macs = actions._protected(cfg)
    if tool != ISOLATE_DEVICE:
        return any(p.version == net.version and net.overlaps(p) for net in _ends(tool, target) for p in nets)
    if target in macs:
        return True
    try:
        return target in actions.own_macs(cfg, root or Path("/"))
    except OSError:
        return False


TESTER_MESSAGE = ("that target is a declared tester ([actions] testers): the firewall never lets the brain block or "
                  "isolate it, and nothing was started")


def _refuse_if_tester(conn, actor, tool, cfg, target: str, now: float, root: Path | None) -> None:
    """A declared tester is the firewall's to spare, not only the agent's: the agent re-reads brain_config about
    every ten minutes, and a tester declared by apply and attacked at once could be isolated before the agent
    knew. Matched as the agent matches it: an address inside a tester entry, a tester MAC, and through the DHCP
    leases and `[[host]]` the other half of the device (a tester MAC's address, a tester address's MAC). Audited
    as `brain.refused` rule `tester` and counted like a protected target."""
    entries = list(cfg.actions.testers) if cfg.actions is not None else []
    if not entries:
        return
    macs = {str(e).strip().lower() for e in entries if config.MAC_RE.match(str(e).strip().lower())}
    nets = []
    for e in entries:
        try:
            nets.append(netparse.parse_net(str(e), unmap=True))
        except ValueError:
            pass
    pairs: list[tuple[str, str]] = []
    if root is not None:
        try:
            from swirlgate import status
            pairs = [(lease.ip, lease.mac) for lease in status.leases(root, cfg)]
        except OSError:
            pairs = []
    pairs += [(h.ip, str(h.mac).lower()) for h in cfg.hosts if h.ip and h.mac]

    def in_nets(addr: str) -> bool:
        try:
            net = netparse.parse_net(addr, unmap=True)
        except ValueError:
            return False
        return any(n.version == net.version and net.overlaps(n) for n in nets)
    if tool == ISOLATE_DEVICE:
        hit = target in macs or any(mac == target and in_nets(ip) for ip, mac in pairs)
    else:
        ends = _ends(tool, target)

        def inside(ip: str) -> bool:
            try:
                a = netparse.parse_net(ip, unmap=True)
            except ValueError:
                return False
            return any(a.version == net.version and a.overlaps(net) for net in ends)
        hit = any(in_nets(str(net)) for net in ends) or any(mac in macs and inside(ip) for ip, mac in pairs)
    if hit:
        _turned_down(actor, now, tool, target)
        raise refuse(conn, actor, tool, "tester", TESTER_MESSAGE)



def _protected_message(text: str) -> bool:
    return any(w in text for w in ("protected", "of this box", "own ports", "reserves for its own links"))


SEEN_MAX = 512                      # the turned-down targets kept per brain (the oldest give way)
TIMES_MAX = 1000                    # turn-down times kept per brain (the count saturates; the threshold is 30)
FLOOD = 200                         # this many in the window and a target the engine never saw is refused cheaply too
UNSEEN_EVERY = 2.0                  # past the cut-off, at most one unseen target every 2 s reaches the root helper
_UNSEEN_AT: dict[str, float] = {}


def _turned_down(actor: str, now: float, tool: str = "", target: str = "") -> None:
    with _LOCK:
        e = _ENGINE_REFUSED.setdefault(actor, {"times": [], "seen": {}})
        e["times"] = (e["times"] + [now])[-TIMES_MAX:]
        e["seen"].pop((tool, target), None)
        e["seen"][(tool, target)] = now
        while len(e["seen"]) > SEEN_MAX:
            e["seen"].pop(next(iter(e["seen"])))


def _too_many_turn_downs(conn, actor, tool, now: float, target: str = "") -> None:
    """The engine says no to the same brain over and over (a loop guessing at targets): past ENGINE_REFUSALS in
    ENGINE_WINDOW seconds the owner is told once an hour, and a tool and target that were turned down in the window
    are refused here, without asking the root helper.

    Only those: refusing every act call for the rest of the window would let a steered model drawing refusals
    (protected targets, duplicates) switch the rules' isolation of another device off for ten minutes. A target
    the engine has not turned down still goes to it, but at most one every UNSEEN_EVERY seconds, and none past
    FLOOD turn-downs in the window: a loop over the addresses of a protected /16 cannot keep the root helper
    busy. A rule refused that way is tried again by the agent."""
    with _LOCK:
        e = _ENGINE_REFUSED.setdefault(actor, {"times": [], "seen": {}})
        # A turn-down dated after now (the clock was set back since) is a brake on actions, so it still counts, but
        # from now: it leaves the window ENGINE_WINDOW after it was first seen to be ahead, not when the date comes.
        e["times"] = [min(t, now) for t in e["times"] if not now - t >= ENGINE_WINDOW]
        e["seen"] = {k: min(t, now) for k, t in e["seen"].items() if not now - t >= ENGINE_WINDOW}
        n = len(e["times"])
        seen = (tool, target) in e["seen"]
        unseen_ok = False
        if not seen and n >= ENGINE_REFUSALS and n < FLOOD and now - min(_UNSEEN_AT.get(actor, -1e18), now) >= UNSEEN_EVERY:
            _UNSEEN_AT[actor] = now
            unseen_ok = True
    if n < ENGINE_REFUSALS:
        return
    first = _first_notice(conn, now, REFUSALS_KEY)
    if first:
        notify.emit("brain", "urgent", REFUSALS_TITLE,
                    f"{actor} was turned down {n} times in {ENGINE_WINDOW // 60} minutes (protected or invalid "
                    "targets, duplicates); the same requests are now refused without asking. Look at Firewall > "
                    "Actions and the audit trail.", source="swirlgate", also=("actions",))
    if unseen_ok:
        return
    raise refuse(conn, actor, tool, "refusals", f"the firewall turned down {n} of the brain's requests in the last "
                                                f"{ENGINE_WINDOW // 60} minutes"
                 + (", this one among them: it is not tried again for a while" if seen else
                    ": a new target waits a moment; ask again shortly"))


def _engine(conn, actor, tool, out, now: float | None = None, target: str = "") -> str:
    """The helper's refusal as a sentence for the model, and the audit row. What the owner keeps in
    `[actions] protected` is never repeated to the brain."""
    text = str(out.get("error")) if isinstance(out, dict) and out.get("error") else None
    if text is not None and COVERS_RE.search(text):
        # An action already covers the target (a person's isolation, say): not steering and not a person's
        # job: its own rule word, outside the turn-down count (the agent reads it as "already covered").
        raise refuse(conn, actor, tool, "covered", text[:300])
    if now is not None:
        _turned_down(actor, now, tool, target)
    if text is None:
        raise refuse(conn, actor, tool, "helper", "the root helper did not answer: nothing was started")
    if _protected_message(text):
        raise refuse(conn, actor, tool, "protected",
                     PROTECTED_ON_TRIAL_MESSAGE if actions.ON_TRIAL_NOTE in text else PROTECTED_MESSAGE)
    raise refuse(conn, actor, tool, "engine", text[:300])


COVERS_RE = re.compile(r"^action \d+ already covers ")


INCIDENT_HEAD = re.compile(r"^\s*(\d{8}-\d{1,6}):")


def _note_incident(conn, reason) -> None:
    """The incident id an act request's reason starts with (the agent's "<id>: …"), whatever comes of the
    request: its report may use the report cap's reserve (brain_reports.note_act)."""
    m = INCIDENT_HEAD.match(reason) if isinstance(reason, str) else None
    if m:
        brain_reports.note_act(conn, m.group(1))
        brain_reports.note_seq(conn, m.group(1))


def device_text(kind: str, target: str, cfg: config.Config, root: Path | None) -> str:
    """The target as the owner finds the device: the MAC with its address, or the address with its MAC (of a pair: the
    inside address)."""
    try:
        target = actions.normalise(kind, target)
    except actions.ActionError:
        return actions._shown(target)                 # never raw text from the brain in the box's own message
    peer = actions.peer_of(kind, target, cfg, root) if root is not None else None
    return actions.shown_target(kind, target, peer)


def _pair(conn, actor, args: dict) -> str:
    """The two arguments of a pair as its one written form. A comma in one of them is refused here: it would make the
    other argument a third part."""
    ends = [_text(conn, actor, BLOCK_PAIR, name, args.get(name)) for name in ("inside", "outside")]
    for name, end in zip(("inside", "outside"), ends, strict=True):
        if "," in end:
            raise refuse(conn, actor, BLOCK_PAIR, "arguments", f"{name}: one value, at most 64 characters")
    return actions.pair_text(*ends)


def start(conn: sqlite3.Connection, client: Client | None, cfg: config.Config, priv: Priv, tool: str, args: dict,
          now: float, root: Path | None = None) -> dict:
    """block_ip / block_pair / isolate_device: check, count, ask the engine. `now` is the caller's clock; `root` the
    filesystem root the leases are read from, to name the device in a notification."""
    actor = gate(conn, client, tool, (GROUP_OF[tool],))
    brain = _brain_cfg(conn, actor, tool, cfg)
    _note_incident(conn, args.get("reason"))
    if tool == BLOCK_PAIR:
        target = _pair(conn, actor, args)
    else:
        target_key = "address" if tool == BLOCK_IP else "mac"
        target = _text(conn, actor, tool, target_key, args.get(target_key))
    minutes = _minutes(conn, actor, tool, args.get("minutes"), brain.max_action_minutes)
    reason = _reason(conn, actor, tool, args.get("reason"))
    try:                                    # the engine's own shape checks, without the root helper
        target = actions.normalise(KIND_OF[tool], target)
    except actions.ActionError as e:
        _turned_down(actor, now, tool, target)
        raise refuse(conn, actor, tool, "engine", str(e)[:300]) from None
    _too_many_turn_downs(conn, actor, tool, now, target)
    if tool != ISOLATE_DEVICE:
        _refuse_if_always_protected(conn, actor, tool, cfg, target, now)
    _refuse_if_tester(conn, actor, tool, cfg, target, now, root)
    device = target.partition(",")[0]       # of a pair: the inside end
    # The lock covers the decision only, never the root helper: a slow or hung helper must not hold every other
    # thread of the console. A request in flight is counted as a place taken (`_PENDING`) until its row exists.
    later: list = []                        # the NOT-done notice reads the neighbour table: after the lock
    try:
        with _LOCK:
            _limit(conn, actor, tool, brain.actions_per_hour, now, _PENDING.get(actor, 0),
                   device=lambda: device_text(KIND_OF[tool], target, cfg, root), target=target,
                   names=lambda: actions.device_names(device, cfg, root),
                   tell=lambda: not _owner_protected(cfg, tool, target, root),
                   seen=lambda: _seen_on(priv, device), later=later)
            _PENDING[actor] = _PENDING.get(actor, 0) + 1
    finally:
        for notice in later:
            isolating = any(a.kind == actions.ISOLATE for a in actions.live(conn, time.time()))
            seen_now = _seen_on(priv, device) if isolating else set()          # no lock: it asks the root helper
            with _LOCK:
                notice(seen_now)
    try:
        # no `force`: the key is not in this dict, so the helper's default (False) applies
        req = {"kind": KIND_OF[tool], "target": target, "minutes": minutes, "reason": reason, "actor": actor}
        code, out = priv("action-add", input=json.dumps(req))
    finally:
        with _LOCK:
            _PENDING[actor] = max(0, _PENDING.get(actor, 1) - 1)
    if code or not isinstance(out, dict) or not isinstance(out.get("action"), dict):
        _engine(conn, actor, tool, out, now, target)
    a = out["action"]
    return {"id": a.get("id"), "kind": a.get("kind"), "target": a.get("target"), "minutes": minutes,
            "expires_at": a.get("expires_at"), "actor": actor,
            "limit": {"per_hour": brain.actions_per_hour, "used": count_last_hour(conn, actor, now)}}


def _own_action(conn, client: Client, actor: str, tool: str, action_id, done: str) -> int:
    """The id of an action this brain started and holds the group of, or the refusal. `done`: what the tool does with
    one ("released", "lengthened")."""
    if isinstance(action_id, bool) or not isinstance(action_id, int) or not 1 <= action_id < 2**63:
        raise refuse(conn, actor, tool, "arguments", "id: the number of an action")
    row = conn.execute("SELECT kind, actor, released_at, expires_at FROM actions WHERE id = ?",
                       (action_id,)).fetchone()
    if row is None:
        raise refuse(conn, actor, tool, "unknown", f"there is no action {action_id}")
    if row["actor"] != actor:
        raise refuse(conn, actor, tool, "not_own",
                     f"action {action_id} was not started by this brain: only its own actions can be {done} here")
    group = GROUP_OF_KIND.get(row["kind"])
    if group is None or not client.allows(group):
        raise refuse(conn, actor, tool, "group",
                     f"the {client.mode} mode does not grant {group}, the group of action {action_id}")
    return action_id


def extend(conn: sqlite3.Connection, client: Client | None, cfg: config.Config, priv: Priv, args: dict,
           now: float) -> dict:
    """action_extend: an action this brain started runs for `minutes` from now. The engine (actions.extend) has the
    rules: it still runs, its new end is later, and its whole length stays within the brain's ceiling."""
    tool = ACTION_EXTEND
    actor = gate(conn, client, tool, ("block", "isolate"))
    brain = _brain_cfg(conn, actor, tool, cfg)
    _note_incident(conn, args.get("reason"))
    reason, minutes, ceiling = _reason(conn, actor, tool, args.get("reason")), args.get("minutes"), brain.max_action_minutes
    if isinstance(minutes, bool) or not isinstance(minutes, int) or minutes < EXTEND_MIN:
        raise refuse(conn, actor, tool, "arguments", f"minutes: a whole number from {EXTEND_MIN} up")
    if minutes > ceiling:
        raise refuse(conn, actor, tool, "lifetime",
                     f"minutes: the ceiling for the brain is {ceiling} ([brain] max_action_minutes); you asked for "
                     f"{minutes}. Nothing was changed")
    action_id = _own_action(conn, client, actor, tool, args.get("id"), "lengthened")
    code, out = priv("action-extend", input=json.dumps({"id": action_id, "minutes": minutes, "reason": reason,
                                                        "actor": actor, "max_total_minutes": ceiling}))
    if code or not isinstance(out, dict) or not isinstance(out.get("action"), dict):
        _engine(conn, actor, tool, out)
    a = out["action"]
    return {"extended": True, "id": action_id, "kind": a.get("kind"), "target": a.get("target"), "minutes": minutes,
            "expires_at": a.get("expires_at"), "actor": actor}


def release(conn: sqlite3.Connection, client: Client | None, cfg: config.Config, priv: Priv, args: dict,
            now: float) -> dict:
    """action_release: only an action this brain started, and only if the brain holds the group of its kind."""
    tool = ACTION_RELEASE
    actor = gate(conn, client, tool, ("block", "isolate"))
    reason = _reason(conn, actor, tool, args.get("reason"))
    action_id = _own_action(conn, client, actor, tool, args.get("id"), "released")
    code, out = priv("action-release", str(action_id), input=actor + "\n")
    if code or not isinstance(out, dict) or not isinstance(out.get("action"), dict):
        _engine(conn, actor, tool, out)
    audit.record(conn, actor, "brain.release", notify.shorten(f"{action_id}: {reason}", 200))
    return {"released": True, "id": action_id}


def maintain(conn: sqlite3.Connection, client: Client | None, cfg: config.Config, priv: Priv, args: dict,
             now: float) -> dict:
    """maintain: one of the console's refresh buttons, through the same verb, at most once in 10 minutes each."""
    tool = MAINTAIN
    actor = gate(conn, client, tool, (MAINTAIN,))
    task = args.get("task")
    if not isinstance(task, str) or task not in TASK_NAMES:
        raise refuse(conn, actor, tool, "arguments", f"task: one of {', '.join(TASK_NAMES)}")
    with _LOCK:
        last = db.get_setting(conn, COOLDOWN_KEY + task)
        if last is not None and last.isdigit() and int(last) > now + actions.SLACK:
            # Dated after now: the clock was set back since. The cooldown stays (a brake on actions) but from now on,
            # not until the date comes.
            last = str(int(now))
            db.set_setting(conn, COOLDOWN_KEY + task, last)
        if last is not None and last.isdigit() and now - int(last) < COOLDOWN:       # a clock set back stays inside
            wait = min(COOLDOWN, math.ceil(COOLDOWN - (now - int(last))))
            raise refuse(conn, actor, tool, "cooldown",
                         f"{task} ran {max(0, int(now - int(last)))} s ago: at most once every {COOLDOWN // 60} minutes, "
                         f"try again in {math.ceil(wait / 60)} min")
        db.set_setting(conn, COOLDOWN_KEY + task, str(int(now)))        # stamped before the run: a failure waits too
    code, out = priv(TASKS[task])
    ok = not code and isinstance(out, dict) and out.get("ok", True) is not False
    audit.record(conn, actor, "brain.maintain", f"{task}: {'done' if ok else 'did not finish'}")
    if not ok:
        why = ""
        if isinstance(out, dict):
            why = str(out.get("refused") or out.get("error") or "")
        raise Refused(f"{task} did not finish" + (f": {why[:200]}" if why else "") + " (it counts as a run)")
    return {"task": task, "done": True}
