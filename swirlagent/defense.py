"""Defense: acting on a verdict, staying no longer than needed.

The firewall is the control: it lists `block_ip`, `block_pair` and `isolate_device` only in a mode that grants them, and refuses
a protected target, a lifetime above the ceiling and one action too many an hour. What this module checks first
only mirrors that, so a hopeless call costs no refusal and no audit row; it is not the control.

The gate. A verdict's proposed actions are carried out only when all of these hold: the mode the incident was
triaged in is defense; the verdict is `real`; the severity is `urgent`; the action's kind is in what the firewall
lists for the brain right now (`channel.tools()`). Then, per action:
- at most ACTIONS_PER_VERDICT, and `minutes` within MIN_MINUTES-MAX_MINUTES (none: DEFAULT_MINUTES);
- a target that a running action already covers is skipped;
- an `isolate_device` target must be a MAC the incident saw (its host, its signals' facts, or its host's lease row)
  or one the firewall's neighbour table maps to the incident's host address (a static-address device has no lease);
- a `block_ip` target must be an address from the incident (its host or its signals' facts). When the incident's host is
  one of the owner's protected hosts, it may also be an outside address the evidence shows as that host's peer: the host
  itself is never a target, so the address it calls is what can be closed. That one needs the level a path needs;
- a `block_pair` (one path of a device; only a verdict proposes one, the rules isolate) must have the incident's host as
  its inside end and, as its outside end, an address the evidence shows as that host's peer. One device gets one action: a
  running isolation of the device, or one the same verdict takes, covers it, and a running path keeps no isolation back.
Over all of it stands the model's level (powers.py): at `explains` a verdict starts nothing, and only at `full` is a path closed.
The model cannot name a target the incident never mentioned. A declared tester or a protected host (brain_config's
`actions`) is never a target. Whatever does not pass is "suggested, not done", with the reason.

Execution (`Defense.act_on_verdict`). Each action that passes is a tool call with a `reason` starting with the
incident id. The urgent message about it is the firewall's own: a copy from the brain would fall under its hourly
notification cap. A refusal from the firewall is not retried: it goes into the incident's record and its report,
and a `limit` refusal stops every further action for an hour (LIMIT_STOP_S). The incident keeps what it started
(`Incident.acted`), so a later verdict does not start it again while it runs.

Entering, staying, leaving (`Pipeline._defense_round` and `Defense.hold`, once per poll round, after its triage):
- on entering defense (the mode was below it in the last round, or this round's verdict raised it), every open
  incident at score >= DEFENSE_SCORE is triaged once more, under the defense tool set;
- while an incident at score >= DEFENSE_SCORE had a new signal in the last QUIET_S seconds, defense is renewed
  (`mode_set` defense, "incident <id> still active") every RENEW_S seconds, after `mode_get` says the firewall still
  holds defense (a person who lowered it since the round's poll is not overruled); QUIET_S with none: `mode_set`
  monitoring, "quiet for 20 minutes". The firewall's own clock ends defense anyway if renewals stop;
- leaving defense releases nothing: actions run out on their own time. One is released early only when a later
  triage of the same incident says `false_alarm`, and only one the model started (a rule's action stays for a
  person, but for its five-minute hold: ruleshold.py): `action_release`, then a warn notification "released: it was a false alarm".

The fallback (`Defense.fallback`): when the model gives no verdict (none set, down, a failed task) for an incident
that holds `ids.severe` and one of `ids.spread`, `zeek.scan`, `ids.sustained` or `ids.crossing` for the same inside host
(it reaches for many others, it keeps attacking one, or it attacked a host in another network of this firewall), or
that holds `zeek.scan` alone for it, the one case a rule acts. With `act` (the
default):
- below defense, `mode_set` defense with `fallback_reason` (a refusal, `may_enter` below defense, ends it there);
- then, if `isolate_device` is listed and the host's MAC is known (the host is a MAC, its lease row has one, or the
  neighbour table has one for it), isolate it for FALLBACK_MINUTES with the same reason;
- one urgent notification says what the rule did and that no model looked.
With `notify`: only an urgent "a person should isolate <host> (MAC …)". The rule acts at most once per incident. A
model that answers later neither repeats the action (it is covered) nor undoes it (a false alarm releases only the
model's own actions and a rule's five-minute hold, and a verdict for that incident does not lower the mode). A client
of the firewall's own VPN has no MAC here: both rules block its address instead (`contain_kind`, `Defense.block_client`),
and a verdict's isolation of it becomes that block (`as_contained`). A declared tester never takes the
rule: its incident is reported, nothing more. The notification says what happened to the model (`cause`), its
title names the rule, and the incident counts as a defense incident only once defense was entered or an action ran.

Where the firewall can lengthen a running action, both rules hold first: they isolate for HOLD_MINUTES before the model
is asked, and the verdict decides how that ends (ruleshold.py).

The clock constants can be shortened for tests through SWIRLAGENT_TEST_<NAME> (seconds), honoured only when
SWIRLAGENT_TEST=1; otherwise they are refused with a log line, and the defaults hold.
"""
from __future__ import annotations

import ipaddress
import os
import re
from collections.abc import Iterable
from dataclasses import dataclass, replace
from typing import NamedTuple

from . import calibration, incidents, log, notices, powers, signals, timing, triage, verdicts
from . import device as ties
from . import incidents as incidents_mod
from .device import (NO_MAC_WHY, address_mac, host_tie, listed_to_act, names_of, neighbour_macs, norm_addr, norm_as, norm_mac,
                     norm_target, pair_ends, shown)
from .evidence import (EVIDENCE_MARGIN_S, OTHER_DEVICE_WHY, VERDICT_CODES, other_device, other_entry, other_record,
                       other_why, split_record)
from .hold import (held_isolate, isolating, lease_mac_usable, note_hold, released_by_person, running_targets, still_running,
                   untell_if_held)
# The tie, evidence and hold readers live in `device`, `evidence` and `hold`; this module keeps their names for its
# callers. These are the ones it does not use itself.
from .device import NO_MAC_THEN, NOTED_FRESH_S, UNANSWERED_S, sees_now  # noqa: F401  (kept for the callers)
from .evidence import claim_of, evidence_of  # noqa: F401  (kept for the callers)
from .hold import HELD_TAIL, REFUSED_HELD, forget_held_no_mac, held_line  # noqa: F401  (kept for the callers)
from .loop import shorten, when_text
from .channel import ChannelDown, ToolRefused

ACT_KINDS = ("block_ip", "isolate_device", "block_pair")
ARG_OF = {"block_ip": ("address",), "isolate_device": ("mac",), "block_pair": ("inside", "outside")}
VERB = {"block_ip": "blocked", "isolate_device": "isolated", "block_pair": "blocked"}     # before device.shown(target)
ACTIONS_PER_VERDICT = 3
MIN_MINUTES, MAX_MINUTES, DEFAULT_MINUTES = 5, 240, 30
REASON_MAX = 200
TITLE_MAX, NOTIFY_TEXT_MAX = 112, 1000      # 112: the firewall puts "[brain] " (8) in front
LIMIT_STOP_S = 3600
MODEL_RETRY_MAX_S = 15 * 60     # a model's retry is dropped this long after its refusal
RETRIES_KEPT = 64               # the retries kept (incidents.Book's load keeps as many)
RELEASE_HINT = "Release it on the Actions page."
LIMIT_WHY = "the firewall's hourly action limit was reached: no more actions this hour"
DEFENSE_SCORE = 5
FALLBACK_CODES = calibration.FALLBACK_CODES
FALLBACK_MINUTES = 30
HOLD_MINUTES = 5                # what a rule isolates for before the model looks (ruleshold.py)
HOLD_TOOLS = ("isolate_device", "action_extend")        # what a hold needs granted, in the order a refusal names them
HOLD_HEAD = "a five-minute hold by the rule"    # how its reason begins; the ledger's row is recognised by it
MODE_ORDER = ("management", "monitoring", "defense")
# seconds; const() reads them, so tests can shorten them (SWIRLAGENT_TEST=1 only)
DEFAULTS = {"RENEW_S": 15 * 60, "QUIET_S": 20 * 60, "REPORT_IDLE_S": 60 * 60}
_refused_overrides: set[str] = set()


def const(name: str) -> int:
    """DEFAULTS[name], or SWIRLAGENT_TEST_<name> (a whole number of seconds, 1 or more) when SWIRLAGENT_TEST=1.
    Read at every use: nothing is bound at import."""
    default = DEFAULTS[name]
    raw = os.environ.get(f"SWIRLAGENT_TEST_{name}")
    if raw is None:
        return default
    if os.environ.get("SWIRLAGENT_TEST") != "1":
        if name not in _refused_overrides:
            _refused_overrides.add(name)
            log.event("test_setting_refused", variable=f"SWIRLAGENT_TEST_{name}", why="SWIRLAGENT_TEST is not 1")
        return default
    try:
        value = int(raw)
    except ValueError:
        return default
    return value if value >= 1 else default


@dataclass
class Proposal:
    kind: str
    target: str
    minutes: int
    reason: str = ""

    def text(self) -> str:
        return f"{asked(self.kind, self.target)} for {self.minutes} min"


def asked(kind: str, target: str) -> str:
    """An action as it was asked for, in a report: "isolate_device <MAC>", "block traffic between <A> and <B>"."""
    return f"block {shown(target)}" if pair_ends(target) else f"{kind} {target}"


def said_of(answer: dict) -> str:
    """The model's verdict in the words of a rule that acts beside it."""
    kinds = [a.get("kind") for a in answer.get("actions") or [] if isinstance(a, dict)]
    return f"{answer['verdict']}, {answer['severity']}, " + (
        "no action" if not kinds else "only the block of one path" if set(kinds) == {"block_pair"} else
        "no action the agent carries out")


@dataclass
class Decision:
    proposal: Proposal
    why: str | None = None              # None: it may be carried out; else why it is not
    short: str | None = None            # a firewall refusal: its rule only, for the incident store

    @property
    def go(self) -> bool:
        return self.why is None


def _strings(obj) -> Iterable[str]:
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for v in obj.values():
            yield from _strings(v)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            yield from _strings(v)


def _seen(incident) -> list[str]:
    return [incident.host] + [s.host for s in incident.signals] + [x for s in incident.signals for x in _strings(s.facts)]


def incident_addresses(incident) -> set[str]:
    """Every address the incident itself names: its host, its signals' hosts and facts."""
    return {a for a in map(norm_addr, _seen(incident)) if a}


def peers_of(incident) -> set[str]:
    """The outside addresses the incident's evidence shows as peers of its host: what the firewall's evidence listed at
    its looks (`Incident.peers`), and what its host's own signals name that is no inside address."""
    host = norm_target(incident.host)
    told = {a for s in incident.signals if norm_target(s.host) == host for a in map(norm_addr, _strings(s.facts))
            if a and not signals._inside(a)}
    return (told | set(getattr(incident, "peers", ()))) - {host}


def peer_blocks(incident, answer: dict, owner: calibration.Owner | None = None) -> list:
    """The `block_ip` proposals of a verdict that name an outside address the evidence shows as a peer of the incident's
    host, and that is on none of the owner's lists: what a verdict may do when that host is protected."""
    peers, owner = peers_of(incident), owner or calibration.NOBODY
    return [p for p in proposals(answer) if p.kind == "block_ip" and norm_addr(p.target) in peers
            and owner.spared(p.target, None) is None]


def incident_macs(incident, lease: dict | None = None, neighbours: Iterable[str] = ()) -> set[str]:
    """Every MAC the incident names, plus the MAC of its host's lease row when there is one, plus the MACs the
    neighbour table maps to its host address (`neighbour_macs`), plus the MACs it isolated itself."""
    found = {m for m in map(norm_mac, _seen(incident)) if m}
    # And every device this incident itself isolated (a rule tied it to the host when it acted; a static device has
    # no lease, and an isolated one may be gone from the neighbour table by the late verdict).
    found |= {m for a in getattr(incident, "acted", []) if a.get("kind") == "isolate_device"
              for m in (norm_mac(a.get("target")),) if m}
    if isinstance(lease, dict) and norm_mac(lease.get("mac")):
        found.add(norm_mac(lease.get("mac")))
    return found | {m for m in map(norm_mac, neighbours) if m}


def rule_minutes(ceiling: int | None) -> int:
    """What a rule, or the model's default, asks for: 30 minutes, or the firewall's `max_action_minutes` when that
    is lower."""
    return min(DEFAULT_MINUTES, ceiling) if isinstance(ceiling, int) and ceiling >= 1 else DEFAULT_MINUTES


CEILING_RE = re.compile(r"the ceiling for the brain is (\d+)")
NEXT_RE = re.compile(r"the next is possible in (\d+) (min|s)\b")
RULE_RETRIES = 3
CUTOFF_WAIT_S = 600                  # the firewall's cut-off window (swirlgate/brain_act.py ENGINE_WINDOW)


def passing_wait(rule: str, text: str) -> int | None:
    """Seconds until a refusal's reason has passed (the hourly limit: as the firewall says; the cut-off: its
    window), or None when it does not pass by itself."""
    if rule == "limit":
        m = NEXT_RE.search(text)
        if m:
            return min(LIMIT_STOP_S, int(m.group(1)) * (60 if m.group(2) == "min" else 1))   # an hour is the window
        return LIMIT_STOP_S if "try again in a moment" not in text else 30
    if rule == "refusals":
        return CUTOFF_WAIT_S
    return None


def proposals(answer: dict, default: int = DEFAULT_MINUTES) -> list[Proposal]:
    """The verdict's actions as Proposals, in order; malformed entries are dropped (the schema already holds them).
    `default`: the minutes of one that gives none."""
    out = []
    raw = answer.get("actions") if isinstance(answer, dict) else None
    for a in raw if isinstance(raw, list) else []:
        if not isinstance(a, dict) or a.get("kind") not in ACT_KINDS or not isinstance(a.get("target"), str):
            continue
        minutes = a.get("minutes")
        if minutes is None:
            minutes = default
        if isinstance(minutes, bool) or not isinstance(minutes, int):
            continue
        # The action's reason is a fixed phrase (the model's own reason may quote what a device chose; it is shown on the
        # Actions page and in the firewall's messages).
        out.append(Proposal(a["kind"], incidents_mod.action_target(a).strip()[:incidents_mod.TARGET_MAX], minutes, MODEL_REASON))
    return out


def as_contained(incident, answer):
    """A verdict's isolation of the incident's host, when that host is a client of the firewall's own VPN, is the block of
    its address: the model names the device it wants cut off, and a client has no MAC here to isolate. Done to the
    answer itself, once, so that what is stored, carried out and told is the same action."""
    host = norm_addr(incident.host)
    raw = answer.get("actions") if isinstance(answer, dict) else None
    if host is None or contain_kind(host) != "block_ip" or not isinstance(raw, list):
        return answer
    out = []
    for a in raw:
        if isinstance(a, dict) and a.get("kind") == "isolate_device" and norm_mac(a.get("target")) is None:
            a = {**a, "kind": "block_ip", "target": host}
        if a not in out:
            out.append(a)
    return {**answer, "actions": out}


def gate(incident, answer: dict, mode: str) -> str | None:
    """Why no action of this verdict may be carried out, or None when the verdict passes the gate."""
    assert incident.codes, "an incident begins from a signal"
    if mode != "defense":
        return f"the mode is {mode}, not defense"
    if answer.get("verdict") != "real":
        return f"the verdict is {answer.get('verdict')}, not real"
    if answer.get("severity") != "urgent":
        return f"the severity is {answer.get('severity')}, not urgent"
    return None


def decide(incident, answer: dict, mode: str, *, listed: set[str], running: set[str],
           lease: dict | None = None, owner: calibration.Owner | None = None,
           neighbours: Iterable[str] = (), released: set[str] = frozenset(),
           ceiling: int | None = None, other: tuple | None = None, held: Iterable[str] = (),
           level: str | None = None) -> list[Decision]:
    """The gate and the agent-side checks for every proposed action, in order. `listed` is the tool names the
    firewall lists now, `running` the (normalised) targets of the timed actions running now, `lease` the host's
    lease row, `owner` the owner's protected hosts and testers, `neighbours` the MACs the neighbour table maps to
    the host. Pure: nothing is called. `ceiling`: the firewall's max_action_minutes, when known. `level`: the model's
    (powers.py)."""
    props = proposals(answer, rule_minutes(ceiling))
    level = level or powers.UNMEASURED
    why_all = powers.why_not(level, powers.START) or gate(incident, answer, mode)
    if why_all is not None:
        # A target a running action already covers is "already covered", not held back by the mode. A tester's or
        # protected host's own device is held for that, in every mode (the mode is no cause: defense would not act on
        # it either).
        who = owner or calibration.NOBODY
        own = {norm_target(incident.host)} | incident_macs(incident, lease, neighbours)
        host_why = who.spared(incident.host, lease)
        return [Decision(p, _spared(who, p.target, incident.host, lease, neighbours)
                         # an isolate in its own incident is about the source's device (no lease here to tie its MAC)
                         or (host_why if names_of(p.target) & own or p.kind == "isolate_device" else None)
                         or (COVERED if _covered(p, running, incident) else why_all)) for p in props]
    addrs, macs = incident_addresses(incident), incident_macs(incident, lease, neighbours)
    peers, host = peers_of(incident), norm_addr(incident.host)
    covered = set(running)
    out = []
    taken = 0
    owner = owner or calibration.NOBODY
    protected_host = owner.spared(incident.host, lease) == calibration.PROTECTED_WHY
    for p in props:
        d = Decision(p, _spared(owner, p.target, incident.host, lease, neighbours)
                     or (PERSON_RELEASED if names_of(p.target) & set(released) else None)
                     # The device on the incident's address now, on evidence another device's.
                     or (other[1] if other is not None and p.kind in ("isolate_device", "block_pair")
                         and names_of(p.target) & other[0] else None)
                     or _check(p, listed, covered, addrs, macs, taken, ceiling, set(held), peers, host, protected_host))
        if d.go:
            taken += 1
            covered.add(norm_target(p.target))
        out.append(d)
    _one_device_one_action(out, lease, neighbours, covered, norm_addr(incident.host))
    for d in out:
        # A block of the incident's own address while an isolate of this incident holds its device runs (no lease or
        # neighbour row is needed to tie them: the incident's own record does): the same device is covered once. So is
        # a path of that address.
        if d.go and d.proposal.kind != "isolate_device" and _covered(d.proposal, running, incident):
            d.why = COVERED
        # Last: the level is the reason only for a path that nothing else speaks against
        if d.go and (d.proposal.kind == "block_pair"
                     or d.proposal.kind == "block_ip" and norm_addr(d.proposal.target) not in addrs):
            d.why = powers.why_not(level, powers.PAIR)
    return out


DEVICE_ISOLATED = "its device {mac} is isolated: an inside device is isolated, not blocked as well"
COVERED = "already covered by a running action"
# Not "is isolated": the isolation is the same verdict's, and the firewall may still refuse it.
PAIR_WITH_ISOLATE = "already covered: the same verdict isolates its device, and one device gets one action"


def _covered(p: Proposal, running: set[str], incident) -> bool:
    """The proposal's target is already covered: a running action has it, or (an address) it is this
    incident's host and a running isolate of this incident holds its device."""
    if covers(running, p.target):
        return True
    return (norm_addr(incident.host) in names_of(p.target) and p.kind != "isolate_device"
            and any(a["kind"] == "isolate_device" and norm_mac(a["target"]) in running for a in incident.acted))


def covers(running: Iterable[str], target) -> bool:
    """Do the targets of running actions cover this one? A path is covered by itself, by an action on either of its ends and
    by a closed path of the same address whose outside prefix holds its outside end."""
    name = norm_target(target)
    if name is None or name in running:
        return name is not None
    ends = pair_ends(name)
    if ends is None:
        return False
    if set(ends) & set(running):
        return True
    outside = ipaddress.ip_network(ends[1])
    return any(o[0] == ends[0] and outside.subnet_of(ipaddress.ip_network(o[1])) for o in map(pair_ends, running) if o)


def _one_device_one_action(decisions: list[Decision], lease: dict | None, neighbours: Iterable[str],
                           covered: set[str], host: str | None) -> None:
    """One verdict isolated a device and blocked its DHCP address as well: two of the hour's actions for one
    device, and the block would outlive the lease (the next device to get the address would be blocked). A
    `block_ip` of the address of a device that this verdict, or a running action, isolates is dropped. So is a path of
    the incident's host when the verdict isolates that device: the heavier action wins. No MAC known for the address: the
    isolation can only be the host's."""
    tie: dict[str, str] = {}
    if isinstance(lease, dict) and norm_addr(lease.get("ip")) and norm_mac(lease.get("mac")):
        tie[norm_addr(lease.get("ip"))] = norm_mac(lease.get("mac"))
    isolated = {norm_mac(d.proposal.target) for d in decisions if d.go and d.proposal.kind == "isolate_device"}
    isolated |= {t for t in covered if norm_mac(t)}
    nmacs = {m for m in map(norm_mac, neighbours) if m}
    now = {norm_mac(d.proposal.target) for d in decisions if d.go and d.proposal.kind == "isolate_device"}
    for d in decisions:
        if d.go and d.proposal.kind == "block_pair" and now:
            mac = tie.get(pair_ends(d.proposal.target)[0]) or (next(iter(nmacs)) if len(nmacs) == 1 else None)
            if mac is None or mac in now:
                d.why = PAIR_WITH_ISOLATE
        if not d.go or d.proposal.kind != "block_ip":
            continue
        addr = norm_addr(d.proposal.target)
        mac = tie.get(addr) or (next(iter(nmacs)) if len(nmacs) == 1 and addr == host else None)
        if mac is not None and mac in isolated:
            d.why = DEVICE_ISOLATED.format(mac=mac)


def _spared(owner, target, host: str, lease: dict | None, neighbours: Iterable[str]) -> str | None:
    """owner.spared, with the neighbour table tying the host's address to its MAC as a lease row would. Of a path: its
    inside end first, as the device it is, then the outside one."""
    ends = pair_ends(target)
    if ends is not None:
        outside = owner.spared(ends[1], lease)
        return _spared(owner, ends[0], host, lease, neighbours) or (OUTSIDE_SPARED[outside] if outside else None)
    why = owner.spared(target, lease)
    for m in () if why is not None else sorted(set(neighbours)):
        why = why or owner.spared(target, {"ip": host, "mac": m})
    return why


# The outside end of a path is on one of the owner's lists. It says nothing of the incident's own host.
OUTSIDE_SPARED = {calibration.TESTER_WHY: "its outside end is a declared tester ([actions] testers): never a target",
                  calibration.PROTECTED_WHY: "its outside end is a protected host ([actions] protected): never a target"}


class Check(NamedTuple):
    """What one proposal is checked against: the tool names the firewall lists, the targets a running action covers,
    the incident's addresses and MACs, the actions this verdict already takes, the ceiling, the names a running
    isolation holds for the incident's device, the outside addresses the evidence shows as its host's peers, and the
    host's address."""
    p: Proposal
    listed: set[str]
    covered: set[str]
    addrs: set[str]
    macs: set[str]
    taken: int
    ceiling: int | None
    held: set[str]
    peers: set[str] = frozenset()
    host: str | None = None
    protected_host: bool = False


def _not_granted(c: Check) -> str | None:
    if c.p.kind not in c.listed:
        return not_granted_why(c.p.kind)
    return None


def _limit(c: Check) -> str | None:
    if c.taken >= ACTIONS_PER_VERDICT:
        return f"at most {ACTIONS_PER_VERDICT} actions for one verdict"
    return None


def _minutes(c: Check) -> str | None:
    low = min(MIN_MINUTES, c.ceiling) if isinstance(c.ceiling, int) and c.ceiling >= 1 else MIN_MINUTES
    if not low <= c.p.minutes <= MAX_MINUTES:
        return f"minutes must be {low}-{MAX_MINUTES}"
    return None


def _held(c: Check) -> str | None:
    if c.p.kind == "isolate_device" and norm_target(c.p.target) in c.held:
        # A running isolation holds the address (the incident's host, held): covered, before "not a device this
        # incident saw" (no MAC ties the flushed address). Only for this incident's own device (its addresses, the
        # MACs it names or is tied to); another device's covered MAC stays "not a device this incident saw" first
        # (the verdict is undone: the second look runs). `held` is the names a running isolation holds for this
        # incident's device (act_on_verdict's held_now: its MAC and the host), never a block: a block never covers
        # an isolation.
        return COVERED
    if c.p.kind == "block_pair" and names_of(c.p.target) & c.held:
        return COVERED          # the isolation of its device closes every path it has
    return None


def _conflict(c: Check) -> str | None:
    if c.p.kind == "isolate_device":
        target = norm_mac(c.p.target)
        conflict = ties._CONFLICT.get(norm_addr(c.p.target)) if target is None and norm_addr(c.p.target) in c.addrs \
            else None
        if conflict is not None:
            # two devices claim the incident's address: nobody's MAC by itself
            return shorten(NO_MAC_WHY + f"for sure: two devices claim this address (its lease names {conflict[0]}, the "
                           f"neighbour table sees {conflict[1]} on it now), so the firewall cannot isolate it", 300)
    return None


def _not_seen(c: Check) -> str | None:
    if c.p.kind == "isolate_device":
        target = norm_mac(c.p.target)
        if target is None or target not in c.macs:
            return f"{NOT_SEEN} (its MAC is not in the signals, the host's lease or the neighbour table)"
    return None


def _not_an_address(c: Check) -> str | None:
    if c.p.kind == "block_ip":
        target = norm_addr(c.p.target)
        if target is None or not (target in c.addrs or (c.protected_host and target in c.peers)):
            return "not an address from this incident"
    return None


NOT_A_PATH = "not a path of this incident: "


def _not_a_path(c: Check) -> str | None:
    if c.p.kind != "block_pair":
        return None
    ends = pair_ends(c.p.target)
    if ends is None:
        return NOT_A_PATH + "it needs an inside address (`target`) and an outside address (`outside`) of one family"
    if ends[0] != c.host:
        return NOT_A_PATH + "its inside end is not the address of the incident's host"
    if ends[1] not in c.peers:
        return NOT_A_PATH + "the evidence does not show its outside end as a peer of the host"
    return None


def _covered_target(c: Check) -> str | None:
    if norm_as(c.p.kind, c.p.target) is not None and covers(c.covered, c.p.target):
        return COVERED
    return None


# The rules of `_check`, in the order they answer; the first to give a reason wins. The order is the rule: `held`
# comes before "not a device this incident saw" (a running isolation of the incident's own device is covered although
# no MAC ties its flushed address), and "not a device this incident saw" before `covered` (another device's covered MAC
# is not the incident's: a verdict naming it is undone, so the second look runs, instead of being swallowed as
# "already covered"). A rule answers only for the kind it is about: conflict and not_seen for an isolate (a block and a
# path go by the address, whoever's MAC is behind it), not_an_address for a block, not_a_path for a path, held for an isolate
# and for a path (a block of an address is told apart by what runs); the others for all three.
CHECK_RULES = (
    ("not_granted", _not_granted),
    ("limit", _limit),
    ("minutes", _minutes),
    ("held", _held),
    ("conflict", _conflict),
    ("not_seen", _not_seen),
    ("not_an_address", _not_an_address),
    ("not_a_path", _not_a_path),
    ("covered", _covered_target),
)


def _check(p: Proposal, listed: set[str], covered: set[str], addrs: set[str], macs: set[str], taken: int,
           ceiling: int | None = None, held: set[str] = frozenset(), peers: set[str] = frozenset(),
           host: str | None = None, protected_host: bool = False) -> str | None:
    c = Check(p, listed, covered, addrs, macs, taken, ceiling, held, peers, host, protected_host)
    for _, rule in CHECK_RULES:
        why = rule(c)
        if why is not None:
            return why
    return None


def refusal_kind(text: str) -> str:
    """The firewall's refusal (swirlgate/brain_act.py) as one word: tester, protected, lifetime, limit, group,
    refusals or engine (anything else the engine or the root helper said)."""
    t = text.lower()
    if re.search(r"action \d+ already covers ", t):    # a running action holds the target
        return "covered"
    if "declared tester" in t:                  # the firewall refuses a tester itself
        return "tester"
    if "protected" in t:
        return "protected"
    if "ceiling" in t or "max_action_minutes" in t:
        return "lifetime"
    if "actions_per_hour" in t or "places an hour" in t:
        return "limit"
    if "does not grant" in t or "no brain is paired" in t or "not in the running configuration" in t:
        return "group"
    if "turned down" in t:
        return "refusals"
    return "engine"


def notify(channel, severity: str, title: str, text: str, about: dict | None = None, plain_on_dup: bool = False,
           device: str | None = None) -> bool:
    """`about` an action the rule just started ({"action": id}) or a host a person should isolate ({"isolate":
    target}) puts it in the firewall's budget for those (notices.py). `device`: the host the message is about, which
    the firewall names by MAC for the owner."""
    return notices.send(channel, {"severity": severity, "title": shorten(title, TITLE_MAX),
                                  "text": shorten(text, NOTIFY_TEXT_MAX)},
                        "defense_notify_refused", about=about, plain_on_dup=plain_on_dup, device=device)


CUT_NOTE = ("The firewall's alert read was cut when this was seen (a flood, or more than it reads at once): the "
            "picture is incomplete, there may be more.")


PROTECTED_UNKNOWN_NOTE = ("The scan was too large to list every host it reached; protected hosts may be among them "
                          "(the rule for attacks on protected hosts acts only on those named).")


def cut_note(incident) -> str:
    """CUT_NOTE (with a leading space) when a signal of the incident came from a cut `alerts` read. And
    PROTECTED_UNKNOWN_NOTE when the firewall could not list every host its scan reached while there are protected
    hosts (the firewall says so only then): in every message and report about the incident."""
    sigs = [s for s in getattr(incident, "signals", ()) or () if isinstance(s.facts, dict)]
    out = f" {CUT_NOTE}" if any(s.facts.get("read_cut") for s in sigs) else ""
    return out + (f" {PROTECTED_UNKNOWN_NOTE}" if any(s.facts.get("protected_unknown") for s in sigs) else "")


def why_no_mac(listed: set[str], host: str | None = None) -> str:
    """Why a host's MAC is not known, truthfully: the brain could not look (its mode's grants hold neither `leases`
    nor `neighbours`), or it looked and found none. And the firewall's probe of the address got no answer, when it
    probed."""
    if not {"leases", "neighbours"} & set(listed):
        return "to the brain (this mode's grants do not let it read the leases or the neighbour table)"
    conflict = ties._CONFLICT.get(norm_addr(host)) if host is not None else None
    if conflict is not None:
        return (f"for sure: two devices claim this address (its lease names {conflict[0]}, the neighbour table sees "
                f"{conflict[1]} on it now)")
    if host is not None and norm_addr(host) in ties._UNANSWERED:
        return ("(no lease, not in the neighbour table, and it did not answer the firewall's ARP probe: switched off, "
                "isolated already, or not answering ARP)")
    return "(no lease, not in the neighbour table)"


# The not-done texts the causes are read from, one constant each (the writer and the reader share it).
NOT_GRANTED_WHY = "is not granted to the brain right now"
REFUSED_BY = "refused by the firewall ({})"
REFUSED_PREFIX = REFUSED_BY.split("{")[0]


def not_granted_why(kind: str) -> str:
    return f"{kind} {NOT_GRANTED_WHY}"


def lacking(listed: set[str], hold, kind: str = "isolate_device") -> str | None:
    """The tool a rule needs and the firewall does not list now, or None. A hold needs its lengthening too: without it
    nothing is started that could not be carried on. `kind`: what the rule does to this host (`contain_kind`)."""
    return next((t for t in ((kind, *HOLD_TOOLS[1:]) if hold else (kind,)) if t not in listed), None)


def contain_kind(host) -> str:
    """What a rule does to a host: a client of the firewall's own VPN has no MAC here, so its address is blocked; any
    other device is isolated."""
    return "block_ip" if signals.is_vpn(host) else "isolate_device"


def contain_word(host) -> str:
    return "block" if contain_kind(host) == "block_ip" else "isolate"


def no_mac(incident, host: str, listed: set[str], minutes: int) -> dict:
    """The not-done entry for a host whose MAC nobody knows, so its message leads with "NOT isolated
    <address>: its MAC is not known (…)" and says plainly why, never "the rule … acted on" it."""
    return {"kind": "isolate_device", "target": norm_target(host) or host, "minutes": minutes,
            "why": shorten(NO_MAC_WHY + why_no_mac(listed, host) + ", so the firewall cannot isolate it", 300)}


def isolate_about(channel, host: str) -> dict:
    """What a "a person should isolate <host>" message is about: the MAC when it is known, else the address.
    An address whose device the brain cannot see now (no neighbour table in this mode) goes as
    the address: the firewall ties it to the device on it now (its lease and its neighbour table)."""
    mac = norm_mac(host)
    if mac is None:
        tie = host_tie(channel, host)
        mac = norm_mac(tie.get("mac")) if isinstance(tie, dict) else None
        if not lease_mac_usable(channel, mac):
            mac = None
    return {"isolate": mac or norm_target(host) or host}


def acted_about(incident, by: str) -> dict | None:
    """The newest action `by` started for this incident, as `about` (None when it has no id)."""
    ids = [a["id"] for a in incident.acted if a["by"] == by and a.get("id") and not a.get("rearmed")]
    return {"action": ids[-1]} if ids else None


def acted_device(incident, by: str, host: str) -> str:
    """The device a rule's message is about: the MAC its newest action isolated, when it acted (the isolate removes
    the address's neighbour entry, so the firewall could no longer tie the address to that MAC); else the incident's
    host."""
    done = [a["target"] for a in incident.acted if a["by"] == by and a.get("id") and not a.get("rearmed")
            and a["kind"] == "isolate_device"]
    return norm_mac(done[-1]) or host if done else host


def device_names_of(incident) -> set[str]:
    """Every name the agent knows for the incident's device: its address, the MACs its signals carry, its tie."""
    out = {norm_target(incident.host)} | incident_macs(incident)
    if getattr(incident, "device_mac", None):
        out.add(norm_mac(incident.device_mac))
    out.discard(None)
    return out


PERSON_RELEASED = "a person released it for this incident: not started again while it would have run"
# An action the incident's permit (pipeline `Pipeline.permit`) did not allow at the moment it was to be carried
# out: a tester, a protected source, a person's decision about its evidence, a released target.
HELD_WHY = "held by the brain: "


def rule_took(incident, kinds=("rule", "calibration")) -> bool:
    """Did a rule (the fallback's `rule`, the protected-host rule's `calibration`) start an action for this incident
    that still counts (not one a person released before newer evidence came, nor a hold that ended before it did)?"""
    return any(a["by"] in kinds and not a.get("rearmed") and not (a.get("hold") and a.get("expiry_rearmed"))
               for a in incident.acted)


def hold_reason(what: str, model: bool) -> str:
    """The reason of a rule's hold, which the firewall's own message shows the owner. `model`: one is there to ask."""
    return f"{HOLD_HEAD} ({what}) while the model looks; its verdict decides how the hold ends" \
        if model else f"{HOLD_HEAD} ({what}); no model can look at it now, and without a verdict the hold is lengthened"


def longer_after_expiry(incident, kind: str, target: str, minutes: int, ceiling: int | None) -> int:
    """After an expiry re-arm the same action is twice as long, up to the ceiling, and never past MAX_MINUTES."""
    prev = [a["minutes"] for a in incident.acted if a.get("kind") == kind and a.get("expiry_rearmed")
            and (norm_target(a.get("target")) or a.get("target")) == target]
    if not prev:
        return minutes
    cap = min(ceiling, MAX_MINUTES) if isinstance(ceiling, int) and ceiling >= 1 else MAX_MINUTES
    return min(max(minutes, 2 * max(prev)), cap)


def rearm_after_expiry(incidents_, now: float, fw=lambda t: t, skip=()) -> list:
    """An action of the incident's own that ended by expiry (not released) while the incident has evidence newer
    than that action's start (judge_new against its start on the firewall's clock: alerts the IDS still saw while
    the device was held count; what got it isolated does not) makes it a case again, once per action
    (`expiry_rearmed`): the rules' latches clear for their own codes, it is due, `rearm_kind` "expiry". Returns the
    incidents re-armed."""
    out = []
    for inc in incidents_:
        if not inc.is_open(now):
            continue
        ended = [a for a in inc.acted if a.get("kind") in ACT_KINDS and not a.get("released")
                 and now >= a["at"] + a["minutes"] * 60 and not a.get("expiry_rearmed")
                 # A hold the model called a false alarm: only once the incident's score has grown since that verdict.
                 and not (a.get("hold") == "false_alarm" and inc.score <= a.get("score", 0))]
        if not ended:
            continue
        a = max(ended, key=lambda x: x["at"])
        start = fw(a["at"])
        # A person's release in this incident is its latest human decision: old evidence starts nothing again after it,
        # whichever action ended.
        person = [a2["released_at"] for a2 in inc.acted if a2.get("person") and a2.get("released")
                  and isinstance(a2.get("released_at"), (int, float)) and not isinstance(a2.get("released_at"), bool)]
        bar = max([start] + person)
        if not incidents.judge_new(inc, bar, None):
            continue
        for e in ended:
            e["expiry_rearmed"] = True
        if inc in skip:
            continue                                # re-armed by its release this round already (the doubling holds)
        if incidents.judge_new(inc, start, None, calibration.ATTACK_CODES):
            inc.protected_rule = False
        if incidents.judge_new(inc, start, None, fallback_codes_of(inc)):
            inc.fallback = False
        inc.triaged_score = inc.defense_score = None
        inc.rearm_kind = "expiry"
        inc.rearmed = f"New evidence after {asked(a['kind'], a['target'])} ended by itself: the rules may act again."
        log.event("rearmed_after_expiry", incident=inc.id, action=a.get("id"))
        out.append(inc)
    return out


def rearm_after_release(incidents_, now: float, person: tuple | None = None) -> list:
    """An open incident whose action a person released, and which has evidence newer than that release (the
    firewall's release time against its evidence times, by the second: `incidents.at_or_after`), is a case to look at
    again: the model triages it again, and a rule that already acted for it may act again when the new evidence is
    its own kind (the protected-host rule: `ids.severe` / `zeek.scan` newer than the release; the fallback:
    the codes it fired on, `fallback_codes_of`). The released action no longer counts as "a person released it" for the device.
    Evidence from before the release changes nothing and each release re-arms at most once (marked `rearmed`), so
    repeated releases never loop on the same evidence. Returns the incidents re-armed (the round adds them to its
    due list)."""
    out = []
    for inc in incidents_:
        if not inc.is_open(now) or inc.evidence_at is None or inc.score < incidents.TRIAGE_SCORE:
            continue
        rel = [a for a in inc.acted if a.get("person") and a.get("released") and not a.get("rearmed")
               and isinstance(a.get("released_at"), (int, float)) and not isinstance(a.get("released_at"), bool)]
        # Newer by the firewall's times, or demonstrably (an older firewall gives none); undecidable is not newer: the
        # person's release stands, said once in the journal. "Newer" is incidents.judge_new here too.
        answers = [(a, incidents.judge_new(inc, a["released_at"], _release_seen(a))) for a in rel]
        if person and person[0] is not None and any(ok for _, ok in answers):
            # A person's mode change after the release is the later decision: the evidence must be newer than that too (else
            # one message would say "new evidence …" and "old evidence …").
            later = incidents.judge_new(inc, person[0], person[1])
            answers = [(a, ok if a["released_at"] >= person[0] else (ok and later)) for a, ok in answers]
        new = [a for a, ok in answers if ok]
        for a, ok in answers:
            if not ok and incidents.newer_than(inc, a["released_at"], _release_seen(a)) is None \
                    and not a.get("unsure_said"):
                a["unsure_said"] = True
                log.event("release_kept_evidence_time_unknown", incident=inc.id, action=a.get("id"))
        if not new:
            continue
        since = max(a["released_at"] for a in new)
        seen = max(_release_seen(a) or 0.0 for a in new) or None

        def newer(codes, inc=inc, since=since, seen=seen) -> bool:
            # the rule's own kind of evidence, newer than the release (a windowed code that only stays in its window
            # has no time of its own and is not newer)
            return incidents.judge_new(inc, since, seen, codes)
        for a in new:
            a["rearmed"] = True
        if newer(calibration.ATTACK_CODES):
            inc.protected_rule = False
        if newer(fallback_codes_of(inc)):
            inc.fallback = False
        inc.triaged_score, inc.defense_score = None, None
        what = ", ".join(sorted({shown(a["target"]) for a in new}))
        when = when_text(since)
        inc.rearm_kind = "release"
        inc.rearmed = (f"New evidence from this device after a person released {what} ({when}): looked at again, "
                       "and the rules may act again.")
        inc.note(now, f"new evidence after a person's release of {what}: looked at again")
        log.event("rearmed_after_release", incident=inc.id, released=len(new))
        out.append(inc)
    return out


def _release_seen(action: dict) -> float | None:
    """When the agent learnt of this release (its own clock); an older book has none: None (no agent-clock proof)."""
    v = action.get("released_seen")
    return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else None


def rearm_line(incident) -> str:
    """This round's line for a re-armed incident's message (with a leading space), else ""."""
    note = getattr(incident, "rearmed", None)
    return f" {note}" if note else ""
NOT_DONE_TAIL = "a person should isolate it"
PATH_TAIL = "a person should block it, or isolate the device"
OTHER_TAIL = "a person should look at it"     # the evidence is another (isolated) device's
NOTIFY_ONLY_WHY = "the rule only notifies ([brain] fallback = \"notify\")"   # a person's job by setting


def person_should(entry: dict) -> bool:
    """An action the brain wanted and did not take for a reason a person can act on: a firewall refusal other than a
    protected target or a declared tester, the agent's own hourly stop, the tool not granted in defense. Not: a
    tester, a protected host, a person's release, a target already covered, a target the incident never saw, the
    mode gate (the second look under defense acts)."""
    why = str(entry.get("why") or "")
    if why.startswith(REFUSED_PREFIX):
        return why.split("(", 1)[1].split(")", 1)[0] not in ("protected", "tester")
    return (why == LIMIT_WHY or why.endswith(NOT_GRANTED_WHY) or why.startswith(NO_MAC_WHY) or why == NOTIFY_ONLY_WHY
            or why.startswith(OTHER_DEVICE_WHY))


def firewall_spared(entry: dict) -> str | None:
    """"protected" or "tester" when the firewall itself refused the action because its target is on the owner's
    protected list or is a declared tester; else None."""
    why = str(entry.get("why") or "")
    for kind in ("protected", "tester"):
        if why.startswith(REFUSED_BY.format(kind)):
            return kind
    return None


def spared_kind(entry: dict) -> str | None:
    """`firewall_spared`, and also the agent's own check: it holds the action back before the firewall is asked when
    it already knows the owner's protected list. A declared tester's own check keeps its plain not-done entry."""
    if str(entry.get("why") or "") == calibration.PROTECTED_WHY:
        return "protected"
    return firewall_spared(entry)


def is_spared_line(line: str) -> bool:
    """A "Suggested, not done:" line of an isolation that `spared_kind` headlines instead."""
    return line.startswith("Suggested, not done:") and any(
        f"— {why}" in line for why in (REFUSED_BY.format("protected"), REFUSED_BY.format("tester"),
                                       calibration.PROTECTED_WHY))


def protected_source_listed(incident) -> bool:
    """The incident's host is a protected device that is on the owner's list now, and no tester."""
    return bool(getattr(incident, "protected_src", False) and getattr(incident, "protected_listed", False)
                and not getattr(incident, "tester", False))


def own_protected_entry(incident, answer: dict) -> dict:
    """The not-done entry of a verdict's isolation that never needed asking: the verdict's own isolate target, else
    the incident's host."""
    target = next((a.get("target") for a in answer.get("actions") or [] if a.get("kind") == "isolate_device"), None)
    return {"kind": "isolate_device", "target": norm_target(target) or incident.host, "minutes": 30,
            "why": calibration.PROTECTED_WHY}


SPARED_WHY = {"protected": "it is on your protected list ([actions] protected), so the firewall refused it",
              "tester": "it is a declared tester ([actions] testers), so the firewall refused it"}
# The agent's own check holds a protected device back without asking the firewall
SPARED_OWN_WHY = "it is on your protected list ([actions] protected), so the brain did not try it"
SPARED_OWN_POINTS_WHY = ("it is on your protected list ([actions] protected), so the brain left it alone on purpose "
                         "(the list is working as set)")
# A path the firewall refused so: it does not say which of the two ends it was, and it protects more than the owner's list.
PATH_SPARED_WHY = {"protected": "one of its two ends is protected ([actions] protected, or an address the box itself needs), "
                                "so the firewall refused it",
                   "tester": "one of its two ends is a declared tester ([actions] testers), so the firewall refused it"}
SPARED_TAIL = "the list is working as set, not a fault; nothing is done against it and nothing is asked of you"
# The same refusal when the evidence points at the protected device itself (a real verdict, or a rule's attack signals,
# about the incident's own host): the list worked, and the owner is the one who can look at the device, because the
# brain will not touch it. A declared tester keeps its calm words: its traffic is expected.
SPARED_POINTS_WHY = ("it is on your protected list ([actions] protected), so the firewall refused it on purpose "
                     "(the list is working as set)")
SPARED_POINTS_TAIL = ("but the evidence points at this protected device itself, and looking at it is up to you: "
                      "the brain will not touch it")
# What a firewall that knows a change on trial adds to the refusal when only that change protects the target. The
# firewall's own constant has the same text (tests/fixtures/refusal_wording.json pins both); an older firewall adds
# nothing and gets the plain wording.
ON_TRIAL_MARK = "(the protection is in a change that is still on trial)"
SPARED_ON_TRIAL_WHY = ("it is on your protected list in a change that is applied but not confirmed yet "
                       "([actions] protected), so the firewall refused it")
SPARED_ON_TRIAL_TAIL = ("not a fault; nothing is done against it for now and nothing is asked of you, but the "
                        "protection ends if that change is rolled back")
SPARED_ON_TRIAL_POINTS_TAIL = ("but the evidence points at this protected device itself, and looking at it is up to "
                               "you: the brain will not touch it for now, and the protection ends if that change is "
                               "rolled back")


def spared_words(kind: str, why: str, points_at_it: bool) -> tuple[str, str]:
    """The two halves of the headline for an isolation the firewall refused because its target is protected or a
    declared tester: what it is, and what that means for the owner. `points_at_it`: the evidence is about this very
    device (never for a tester: its traffic is expected)."""
    if kind == "protected" and ON_TRIAL_MARK in why:
        return SPARED_ON_TRIAL_WHY, SPARED_ON_TRIAL_POINTS_TAIL if points_at_it else SPARED_ON_TRIAL_TAIL
    own = why == calibration.PROTECTED_WHY
    if kind == "protected" and points_at_it:
        return (SPARED_OWN_POINTS_WHY if own else SPARED_POINTS_WHY), SPARED_POINTS_TAIL
    return (SPARED_OWN_WHY if own else SPARED_WHY[kind]), SPARED_TAIL


def covered_or_spared(entry: dict) -> bool:
    """A not-done action that needs nobody: the target is already covered (a running action, its device isolated), a
    person released it, or it is a tester or a protected host (never a target)."""
    why = str(entry.get("why") or "")
    return (why.startswith("already covered") or why == PERSON_RELEASED or why.startswith("its device ")
            or why.startswith(HELD_WHY)
            or why in (calibration.TESTER_WHY, calibration.PROTECTED_WHY, *OUTSIDE_SPARED.values())
            or why.startswith(REFUSED_BY.format("protected")) or why.startswith(REFUSED_BY.format("tester")))


def mode_gated(entry: dict) -> bool:
    """Not done because the mode was below defense (gate()). A person's job only when the mode does not reach
    defense after the verdict (with_verdict decides): then no second look will act, e.g. in shadow mode
    (`[brain] may_enter = "monitoring"`) or when the firewall refused the mode the verdict asked for."""
    why = str(entry.get("why") or "")
    return why.startswith("the mode is ") and why.endswith(", not defense")


MODEL_REASON = "the model's verdict"   # an action the model asked for


def device(incident, target: str, own: bool = True) -> str:
    """The not-done target as the owner finds the device: the MAC with the incident's address, or the address. A
    target that is neither (the model's text; prompt injection) is never shown as it is. `own` False (another
    device's MAC the model named): no address, which would be the incident host's."""
    target = norm_target(target) or "a target the brain could not use"
    host = norm_addr(incident.host)
    return f"{target} (address {host})" if norm_mac(target) and host and own else target


def evidence_points_at(incident, entry: dict, rule: bool, alone: bool, real: bool | None) -> bool:
    """Is the refused target the incident's own host, and is the evidence about it real: a real verdict, or a rule
    (which acts only on attack signals)? `real` None: the incident's stored verdict says."""
    if real is None:
        real = rule or (getattr(incident, "verdict", None) or {}).get("verdict") == "real"
    if not real:
        return False
    target = norm_target(entry.get("target"))
    if (ends := pair_ends(target)) is not None:         # the brain's own check spares a path for its inside end
        target = ends[0]
    macs = {m for m in device_names_of(incident) if norm_mac(m)}
    return target is not None and (target in device_names_of(incident) or (norm_mac(target) is not None
                                                                             and not macs and alone))


def undone_headline(incident, entry: dict, rule: bool = False, alone: bool = True, real: bool | None = None) -> str:
    """"NOT isolated <device>: <why> — a person should isolate it": the decisive words of a message, first. `rule`:
    a rule wanted it ("the rule could not act: …"). `real`: the verdict about the incident is real (None: as the
    incident's stored verdict says, and a rule's always is): a protected device the evidence points at is then said
    to be one the owner should look at."""
    verb = "isolated" if entry.get("kind") == "isolate_device" else "blocked"
    why = str(entry.get("why") or "")
    if entry.get("kind") == "block_pair":
        return _path_headline(incident, entry, why, rule, alone, real)
    target = norm_mac(entry.get("target"))
    # The host's address goes with a MAC only when that MAC is the host's (the rule's tie, its signals' or its
    # lease's MAC), or, the host's MAC unknown, when the message names no other MAC (`alone`).
    macs = {m for m in device_names_of(incident) if norm_mac(m)}
    # A MAC the verdict named and the incident never saw is another device's, whatever else is known.
    own = (rule or target is None or target in macs or (not macs and alone)) \
        and not str(entry.get("why") or "").startswith(NOT_SEEN)
    spared = spared_kind(entry)
    if spared is not None:
        # The owner's own list did its work: no one is asked to isolate what the owner protected.
        what, tail = spared_words(spared, why, evidence_points_at(incident, entry, rule, alone, real))
        return f"NOT {verb} {device(incident, entry.get('target', '?'), own)}: {what} — {tail}"
    why = _plain_why(entry)
    why = f"the rule could not act: {why}" if rule else why
    # The device on the address is not the one the evidence is about: a person should look, not isolate it.
    tail = OTHER_TAIL if str(entry.get("why") or "").startswith(OTHER_DEVICE_WHY) else NOT_DONE_TAIL
    return f"NOT {verb} {device(incident, entry.get('target', '?'), own)}: {why} — {tail}"


def _path_headline(incident, entry: dict, why: str, rule: bool, alone: bool, real: bool | None) -> str:
    """`undone_headline` of a path that was not closed."""
    ends = pair_ends(entry.get("target"))
    what = f"NOT blocked {shown(entry['target']) if ends else 'a path the brain could not use'}"
    spared = spared_kind(entry)
    if spared is not None and why == calibration.PROTECTED_WHY and ends:
        said, tail = spared_words(spared, why, evidence_points_at(incident, entry, rule, alone, real))
        return f"{what}: {said.replace('it is', f'{ends[0]} is', 1)} \u2014 {tail}"
    if spared is not None:
        return f"{what}: {PATH_SPARED_WHY[spared]} \u2014 {SPARED_TAIL}"
    look = why.startswith((OTHER_DEVICE_WHY, NOT_A_PATH))       # nothing says that this path is the one to close
    return f"{what}: {_plain_why(entry)} \u2014 {OTHER_TAIL if look else PATH_TAIL}"


def _plain_why(entry: dict) -> str:
    """A not-done entry's reason in the headline's words."""
    why = str(entry.get("why") or "")
    if why.startswith(REFUSED_PREFIX):
        return f"the firewall refused it ({why.split('(', 1)[1].split(')', 1)[0]})"
    if why == LIMIT_WHY:
        return "the hourly action limit was reached"
    return f"{why.split(',')[0]}, where the brain may not act" if mode_gated(entry) else why


def _told_class(entry: dict) -> str:
    """What kind of "not done" an entry is, for the one-per-incident comparison: the mode held it, or its own reason."""
    kind = str(entry.get("kind") or "")
    return f"{kind}|mode" if mode_gated(entry) else f"{kind}|{str(entry.get('why') or '')[:80]}"


def _told_keys(entries, same_device=()) -> set[str]:
    """One key per (device, kind of "not done"); `same_device`: other names of the entries' device (its MAC when
    the entry named the address, and so on)."""
    out = set()
    for e in entries:
        if not isinstance(e, dict):
            continue
        names = {t for t in (norm_target(x) for x in [e.get("target"), *same_device] if isinstance(x, str)) if t}
        out |= {f"{n}|{_told_class(e)}" for n in names}
    return out


def _names_of_host(incident, entries) -> list[str]:
    """The incident's host and the MACs its signals carry, when an entry is about that host."""
    host = norm_target(incident.host)
    macs = sorted(incident_macs(incident))
    if any(isinstance(e, dict) and norm_target(e.get("target")) in {host, *macs} for e in entries):
        return [x for x in [host, *macs] if x]
    return []


def not_isolated_told(incident, entries, also=()) -> None:
    """A "NOT isolated …" urgent about these not-done entries went out for this incident, at its present
    evidence. `also`: another name the message gave the same device (the rule's `about`, a MAC for an address)."""
    keys = _told_keys(entries, list(also) + _names_of_host(incident, entries))
    incident.isolate_told = sorted(set(incident.isolate_told) | keys)[-64:]
    incident.isolate_told_ev = incident.evidence_at


def tie_to_host(channel, incident, entries) -> str | None:
    """The MAC the incident's host address is tied to, when the earlier "NOT isolated" urgent named the address and
    this one names its device by MAC (so the repeat check cannot tell they are one device). Reads the host's tie
    (`host_tie`: the lease row and, where it can be read, the neighbour table), once, and only when that decides the
    check; the tie is the one the rules act on and nothing else: no row, no readable leases, another MAC in the row
    or another device also answering for the address leave the two as different devices."""
    host = norm_addr(incident.host)
    ev, then = incident.evidence_at, incident.isolate_told_ev
    if not host or not incident.isolate_told or ev is None or then is None or ev > then:
        return None
    told = set(incident.isolate_told)
    named = {norm_mac(e.get("target")) for e in entries if isinstance(e, dict)} - {None}
    if len(named) != 1 or all(f"{host}|{_told_class(e)}" not in told for e in entries if isinstance(e, dict)):
        return None
    if _told_keys(entries) <= told:
        return None                                 # already the same device: nothing to read
    row = host_tie(channel, host)
    mac = norm_mac(row.get("mac")) if isinstance(row, dict) else None
    return mac if mac in named and norm_addr(row.get("ip")) == host else None


def not_isolated_repeat(incident, entries, tied: str | None = None) -> bool:
    """Would this "NOT isolated …" urgent say again what the incident's earlier one said, with nothing new since (no
    newer evidence, no device or reason it did not give)? One per incident unless something new happened. `tied`:
    a MAC that `tie_to_host` found to be the incident host's device: an entry naming it is the host's entry."""
    if tied:
        entries = [{**e, "target": incident.host} if isinstance(e, dict) and norm_mac(e.get("target")) == tied else e
                   for e in entries]
    keys = _told_keys(entries)
    if not incident.isolate_told or not keys or not keys <= set(incident.isolate_told):
        return False
    ev, then = incident.evidence_at, incident.isolate_told_ev
    return ev is not None and then is not None and ev <= then


def incident_host(inc, action: dict) -> str:
    """The address an action was about: its own target when an address, else the incident's host."""
    return action["target"] if norm_addr(action["target"]) else inc.host


def device_releases(incidents_, now: float) -> list[tuple]:
    """Every person's release in the book that would still have run, as (incident, action, the device's names: its
    MAC and addresses). A release holds the device, whichever form an action names it in, in every incident of the
    book, until evidence newer than the release (`judge_new`; in its own incident, the re-arm)."""
    out = []
    for inc in incidents_:
        for a in inc.acted:
            if a.get("person") and not a.get("rearmed") and now < a["at"] + a["minutes"] * 60:
                names = set(a.get("device") or [norm_target(a["target"]) or a["target"]])
                if a["kind"] == "isolate_device" and norm_addr(inc.host):
                    names.add(norm_addr(inc.host))       # an older book: the isolate's own incident host
                out.append((inc, a, names))
    return out


def sync_releases(channel, incidents, now: float, fw_now: float | None = None) -> bool:
    """The actions the book still believes running, against the firewall's `actions`: one a person (or anything but
    this agent) released is marked released, `person` when not a brain. One call, only when there is something to
    look up. True when the book changed."""
    fw_now = now if fw_now is None else fw_now
    todo = {a["id"]: (inc, a) for inc in incidents for a in inc.acted
            if not a["released"] and a.get("id") and now < a["at"] + a["minutes"] * 60}
    if not todo:
        return False
    try:
        out = channel.call("actions")
    except (ToolRefused, ChannelDown):
        return False
    changed = False
    for row in (out.get("recent") or []) if isinstance(out, dict) else []:
        if not isinstance(row, dict) or row.get("released_at") is None or row.get("id") not in todo:
            continue
        inc, a = todo[row["id"]]
        by = row.get("released_by")
        a["released"] = True
        a["person"] = not by_brain(by)
        at = row.get("released_at")
        if isinstance(at, (int, float)) and not isinstance(at, bool) and at > 0:
            a["released_at"] = float(min(at, fw_now))   # a release is never later than the round that learnt it
        a["released_seen"] = float(fw_now)      # the round that learnt it (on the firewall's clock)
        incidents_mod.note_arrival(fw_now, now)   # and on the agent's clock (order of arrival)
        if a["person"]:
            # The device the person released, as the firewall ties it now: its MAC (the target of an isolate, else the
            # lease or neighbour row of the address) and its address(es).
            mac = norm_mac(a["target"])
            if mac is None:
                tie = host_tie(channel, incident_host(inc, a))
                mac = norm_mac(tie.get("mac")) if isinstance(tie, dict) else None
            a["device_mac"] = mac
            a["device"] = sorted({x for x in (norm_target(a["target"]), norm_addr(inc.host), mac) if x})
        inc.note(now, f"action {a['id']} ({asked(a['kind'], a['target'])}) released "
                      + ("by a person" if a["person"] else "by the brain"))
        changed = True
    return changed


def who(channel, host: str) -> str:
    """The host as a person acts on it (isolation is by MAC on the Actions page): its address and, when the lease or
    the neighbour table knows it, its MAC."""
    mac = norm_mac(host)
    if mac is not None:
        return mac
    tie = host_tie(channel, host)
    mac = norm_mac(tie.get("mac")) if isinstance(tie, dict) else None
    return f"{host} (MAC {mac})" if mac else host


RULE_CAUSES = ("ceiling", "hold", "release", "not_granted", "no_mac", "refused", "other_device")
# The owner reads words, never the cause's internal name.
CAUSE_WORDS = {"ceiling": "[brain] may_enter kept the mode below defense", "hold": "a person's decision held it",
               "release": "a person had released the device", "not_granted": "isolate_device was not granted",
               "no_mac": "the device's MAC was not known", "refused": "the firewall refused it",
               "other_device": "its evidence was from before another device's isolation"}
CEILING_HELD = "[brain] may_enter is "         # the agent's own hold of a raise above the ceiling (Pipeline._held)
MAY_ENTER_REFUSED = "the brain may not enter "  # the firewall's refusal of one (swirlgate/brain.py set_mode)


NOT_SEEN = "not a device this incident saw"
NOT_SEEN_ANY = "the verdict named only devices this incident never saw"     # the line about the incident's own host

# Who an actor (`by` of a mode change, `released_by` of an action) is. The brain writes `brain:<name>` (a
# console user name cannot hold ':'); the firewall's own clocks write `swirlgate` (a reserved user name);
# anything else, and nothing at all, is a person's (fail safe: a person's decision is never overridden by
# mistake).
BRAIN_ACTOR, FIREWALL_ACTOR = "brain:", "swirlgate"


def by_brain(by) -> bool:
    return isinstance(by, str) and by.startswith(BRAIN_ACTOR)


def by_firewall(by) -> bool:
    return by == FIREWALL_ACTOR


def by_person(by) -> bool:
    return not by_brain(by) and not by_firewall(by)


def spared_why(incident) -> str | None:
    """"tester" / "protected" from the incident's `fw_spared` (a dict {"why", "target"}, or an older
    book's bare string)."""
    v = getattr(incident, "fw_spared", None)
    return v.get("why") if isinstance(v, dict) else v


def spared_holds(incident, tie_mac: str | None) -> str | None:
    """The firewall's tester / protected mark counts only while it is about this host now: its target is the host's
    address, or the MAC the host is tied to now (lease, or the only neighbour MAC); while no tie can be read at all
    the mark holds (with a target or an older book's bare string). Returns its why, or None."""
    v = getattr(incident, "fw_spared", None)
    if v is None:
        return None
    why, target = (v.get("why"), v.get("target")) if isinstance(v, dict) else (v, None)
    if tie_mac is None:
        # No tie can be read now (management: no leases, no neighbour row): nothing says the mark is about another
        # device, so it holds; a bare string holds only then.
        return why
    if target is not None and (norm_target(target) == norm_target(incident.host) or norm_target(target) == tie_mac):
        return why
    return None


def undone_cause(entries, device_mac=None, limit: bool = False) -> str | None:
    """Why a verdict's isolate ended with nothing done, as a passing cause the pipeline can see lift
    (`verdict_pending`): `not_granted`, `no_mac` (its MAC is not known: the host has no tie yet), `refused` (another
    refusal than a tester's, a protected host's or the hourly limit, which has its retry); else None."""
    for e in entries:
        if e.get("kind") != "isolate_device":
            continue
        why = str(e.get("why") or "")
        if why == not_granted_why("isolate_device"):
            return "not_granted"
        if why.startswith(NO_MAC_WHY) or (why.startswith(NOT_SEEN) and device_mac is None):
            return "no_mac"
        if why.startswith(OTHER_DEVICE_WHY):
            return "other_device"                   # a new look re-checks whose the evidence is
        m = re.match(re.escape(REFUSED_PREFIX) + r"(\w+)\)", why)
        if m and m.group(1) not in ("tester", "protected", "limit"):
            return "refused"
        if limit and m and m.group(1) == "limit":
            return "limit"                          # for the stale relook's comparison only
    return None


def raise_cause(refusal: str) -> str:
    """Why a rule's (or a verdict's) raise of the mode was not done: `ceiling` ([brain] may_enter, held by the agent
    itself or refused by the firewall: an older one that does not say `may_enter`), `hold` (the incident's permit
    held it), `refused` (any other refusal)."""
    text = refusal[len(verdicts.HELD):] if verdicts.held(refusal) else str(refusal)
    if text.startswith(CEILING_HELD) or MAY_ENTER_REFUSED in text:
        return "ceiling"
    return "hold" if verdicts.held(refusal) else "refused"


def tried_now(incident, now: float) -> bool:
    """A rule already tried for this incident in this round (its latch is clear when a passing cause
    stopped it): not tried twice in one round."""
    p = getattr(incident, "rule_pending", None)
    return isinstance(p, dict) and p.get("agent") == now


def settle_rule(incident, rule: str, now: float, fw_now: float) -> bool:
    """After a rule's attempt. `incident.rule_cause` (set by the attempt, never stored) None: its effect is in force
    (an action started, the device already held, a permanent refusal, a notify-only rule): the latch stays and any
    pending attempt is over. Else a passing cause stopped it: the latch is cleared and the attempt recorded in
    `rule_pending` (the rule acts again on newer evidence once the cause is gone, pipeline `_retry_rules`). Returns
    whether the owner should be told: False when this cause was told already for the incident."""
    cause, incident.rule_cause = getattr(incident, "rule_cause", None), None
    if cause is None:
        if incident.rule_pending is not None and incident.rule_pending.get("rule") == rule:
            incident.rule_pending = None
        return True
    if rule == "protected":
        incident.protected_rule = False
    else:
        incident.fallback = False
    codes = calibration.ATTACK_CODES if rule == "protected" else fallback_codes_of(incident)
    stamps = [incident.code_at[c] for c in codes if c in incident.code_at]
    old = incident.rule_pending or {}
    told = list(old.get("told") or [])
    tell = cause not in told
    # "newer than the attempt": from the second after its newest stamp (judge_new counts the same second as new)
    incident.rule_pending = {"rule": rule, "cause": cause, "at": (max(stamps) if stamps else float(fw_now)) + 1,
                             "seen": float(fw_now), "agent": float(now), "told": told + ([cause] if tell else []),
                             "noted": old.get("noted")}
    if not tell:
        log.event("rule_still_not_done", incident=incident.id, rule=rule, cause=cause)
    return tell


class PutBack(NamedTuple):
    """What the incident's channel (pipeline `_Told`) did after one of its raises of defense, from a lower mode,
    found the host a declared tester's or a protected host's device (by the tie read in defense). `outcome`:
    "landed" (the mode went down to `mode`), "kept" (another incident still needs defense: `mode` is defense),
    "person" (a person set the mode meanwhile: it stays), "failed" (the lowering was refused or the channel
    dropped: `mode` is defense). `seq`: the channel's mode_set call it belongs to (each call starts with no
    record)."""
    kind: str
    outcome: str
    mode: str
    seq: int


def put_back_of(channel, since: int | None = None) -> PutBack | None:
    """The record of the channel's last mode_set call, when that call was a raise of defense that found a tester or a
    protected host; with `since` (the channel's `seq` before the caller's own call), only one the caller's call made.
    None for anything else (no record, a plain channel, a call that was no such raise)."""
    v = getattr(channel, "put_back", None)
    if not isinstance(v, PutBack):
        return None
    return v if since is None or v.seq > since else None


def mode_seq(channel) -> int:
    """The number of mode_set calls the incident's channel made so far (0 for a plain channel)."""
    v = getattr(channel, "seq", 0)
    return v if isinstance(v, int) and not isinstance(v, bool) else 0


def severe_at(incident, targets) -> bool:
    """Did an `ids.severe` signal from the incident's host (rather than only a scan) name one of the protected
    `targets`? The trigger of the rule for attacks on protected hosts (backstop._ids_hit)."""
    return any(s.code == "ids.severe" and s.host == incident.host and isinstance(s.facts, dict)
               and set(s.facts.get("targets") or []) & set(targets) for s in incident.signals)


def protected_attack_line(incident, targets, owner=None) -> str:
    """A protected source attacking a protected target is told as an urgent once per incident,
    with this one cause and what a person should do. A target the list no longer names (the alert's own firewall
    flag matched it) is "protected when it was attacked"."""
    named = [t if owner is None or owner.is_protected(t, None) else f"{t} (protected when it was attacked)"
             for t in targets]
    return (f"{incident.host} is on the protected list, so the brain will not act against it, and it is attacking "
            f"protected {', '.join(named)}: a person should look at that device.")


def put_back_outcome(refusal: str | None) -> str:
    """What a lowering's answer means: landed (None), the agent's own hold because a person set the mode (person) or
    another incident needs it (kept), anything else (failed)."""
    if refusal is None:
        return "landed"
    if refusal.startswith(verdicts.LOWER_HELD):
        return "person" if "a person set" in refusal else "kept"
    return "failed"


def person_set_mode(refusal: str | None) -> str:
    """The mode a person set, from the agent's own hold ("not lowered: a person set <mode> …");
    defense when it does not say (the raise's mode)."""
    m = re.search(r"a person set (\w+)", refusal or "")
    return m.group(1) if m and m.group(1) in MODE_ORDER else "defense"


def put_back_line(rec: PutBack, host: str, how: str = "its MAC, read once defense allowed it") -> str:
    """The one sentence for a raise that found a tester / protected host: true for each outcome. `how`: how the brain
    knew (its own read of the tie, or the firewall's refusal of the isolate)."""
    who = (f"{host} is {'a declared tester' if rec.kind == 'tester' else 'a protected host'} ({how}); nothing is done "
           "against it")
    if rec.outcome == "landed":
        return f"Mode: raised to defense, then put back to {rec.mode}: {who}."
    if rec.outcome == "kept":
        return f"Mode: defense stays, another incident needs it: {who}."
    if rec.outcome == "person":             # the mode that runs, which a person set
        return f"Mode: {rec.mode} stays, a person set it: {who}."
    return (f"Mode: raised to defense, and it could not be put back: the mode is defense. {who}. Set the mode on "
            "Brain → Status, or defense ends after 20 quiet minutes.")


# What, beside a severe alert, makes the fallback rule act: the host reaches for many others (a spread, a scan), it keeps
# sending severe alerts at another host (a run), or the alert went from one network of this firewall into
# another. One severe alert with none of them (at a host of the source's own network, at an outside address, at the
# firewall itself) is the model's to judge.
FALLBACK_BREADTH = ("ids.spread", "zeek.scan", "ids.sustained", "ids.crossing")
# A scan needs no severe alert beside it: mapping the other networks is what a taken-over device does before any
# exploit an IDS rule knows, and the thresholds that make the signal (many hosts or ports, mostly unanswered) are the
# bar. The firewall counts only what passes through it, so it is a scan across networks or of the firewall itself.
SCAN = "zeek.scan"


def scan_alone(incident) -> bool:
    """Does the fallback rule apply to the incident for its scan only (no severe alert of its host)?"""
    if incident.signals:
        return "ids.severe" not in {s.code for s in incident.signals if s.host == incident.host}
    return "ids.severe" not in incident.codes


def breadth_of(incident) -> str | None:
    """The code that gives an incident's host its breadth for the fallback rule: a spreading pattern first, else a scan
    (`zeek.scan` only counts once it is over the scan thresholds: the signal does not exist below them, but for the
    minutes of a scan that went on), else a run of severe alerts at another host (`ids.sustained`), else a severe alert at a
    host in another network of this firewall (`ids.crossing`)."""
    return next((c for c in FALLBACK_BREADTH if c in incident.codes), None)


_BREADTH_WORDS = {"ids.spread": "a spreading pattern", "zeek.scan": "a scan", "ids.sustained": "more of them that kept coming",
                  "ids.crossing": "an attack on a device in another of your networks"}


def rule_name(incident) -> str:
    """The fallback rule's name in a message and a record: the severe alert and the breadth signals the incident
    holds, so that a message never claims a spread that did not happen (`ids.severe+zeek.scan` for a scan)."""
    return "+".join(fallback_codes_of(incident))


def fallback_codes_of(incident) -> tuple[str, ...]:
    """The codes the fallback rule fired on for this incident: the severe alert and every breadth code it has, or the
    scan alone. The one list `rule_signals` words and whose evidence the rule judges."""
    if SCAN in incident.codes and scan_alone(incident):
        return (SCAN,)
    return ("ids.severe",) + tuple(c for c in FALLBACK_BREADTH if c in incident.codes)


def fallback_other_device(channel, incident, mac: str | None, unknown_ok: bool = False) -> dict | None:
    """The claim of another device (`evidence.other_device`) on the evidence the fallback rule fired on. The rule needs a
    severe alert AND breadth, so the device on the address now is acted on only when its own evidence has both: a
    severe alert newer than the other device's isolation and at least one breadth code (a spread, a scan) newer too. A
    mix with the other device's evidence in it is not one device's attack, and nothing is isolated. A scan alone is
    judged by the scan."""
    seen: dict = {}
    lead, *breadth = fallback_codes_of(incident)
    claim = other_device(channel, incident, mac, unknown_ok=unknown_ok, codes=(lead,), seen=seen)
    if claim is not None:
        return claim                                    # the severe alert (the scan) is the other device's
    claim = seen.get("claim")
    if claim is None or not breadth:
        return None
    since = claim["since"] + EVIDENCE_MARGIN_S + 1
    return None if incidents.judge_new(incident, since, None, breadth) else claim


def rule_signals(incident) -> str:
    """What made the fallback rule act, in words: "A severe alert and a scan came from it (ids.severe, zeek.scan)"."""
    lead, *seen = fallback_codes_of(incident)
    if lead == SCAN:
        return f"A scan came from it ({SCAN})"
    words = [_BREADTH_WORDS[c] for c in seen]
    what = "a severe alert and " + words[0] if len(words) == 1 else \
        "a severe alert, " + " and ".join(words) if words else "a severe alert"
    return f"{what[0].upper()}{what[1:]} came from it ({', '.join(['ids.severe'] + seen)})"


def fallback_reason(incident, said: str | None = None) -> str:
    """The reason a rule action carries: the mode raise and the isolation, with no verdict or with one that did nothing."""
    name = rule_name(incident)
    return f"no model verdict; rule {name}" if said is None else f"rule {name}; the verdict took no action"


def fallback_applies(incident) -> bool:
    """A severe alert (`ids.severe`) together with breadth (`ids.spread` or `zeek.scan`), a run of them (`ids.sustained`) or
    a target in another network of this firewall (`ids.crossing`), for the same inside host (not the box, not the merged noise
    incident); or a scan (`zeek.scan`) of that host alone. A severe alert at nobody here that did not go on is not enough."""
    if norm_target(incident.host) is None or breadth_of(incident) is None:
        return False
    if incident.signals:                     # after a restart the signals are gone; the codes are the incident's own
        mine = {s.code for s in incident.signals if s.host == incident.host}
        return SCAN in mine or "ids.severe" in mine and any(c in mine for c in FALLBACK_BREADTH)
    return SCAN in incident.codes or "ids.severe" in incident.codes


def keep_rule(incident, answer: dict, mode: str) -> dict:
    """A verdict that comes after the rule acted does not undo it: a lower mode it asks for is not taken."""
    want = answer.get("mode")
    if (rule_took(incident) and want in MODE_ORDER and mode in MODE_ORDER
            and MODE_ORDER.index(want) < MODE_ORDER.index(mode)):
        return {**answer, "mode": "stay"}
    return answer


def _firewall_info(channel) -> dict:
    """`mode_get`'s answer ({} when the firewall refuses to say). A link that is down is not an answer: ChannelDown
    goes to the round, so that no "a person set nothing" or "the mode is not defense" is read from it."""
    try:
        out = channel.call("mode_get", {})
    except ToolRefused:
        return {}
    return out if isinstance(out, dict) else {}


def person_mode_now(channel) -> str | None:
    """The mode a person set after the brain's raise (the firewall's `mode_get` says a person set a mode other than
    defense), or None. A put-back never moves the mode a person set, up or down."""
    try:
        info = _firewall_info(channel)
    except ChannelDown:
        raise
    except Exception:                      # noqa: BLE001 — a channel that cannot say: nothing known of a person
        return None
    mode, by = info.get("mode"), info.get("by")
    return mode if mode in MODE_ORDER and mode != "defense" and by_person(by) else None


def _firewall_mode(channel) -> str | None:
    """The mode the firewall holds right now (`mode_get`), or None when it cannot say."""
    mode = _firewall_info(channel).get("mode")
    return mode if isinstance(mode, str) else None

class Defense:
    """The agent's side of defense for the daemon's life: the hourly stop after a `limit` refusal, and the mode
    as the last round left it, when defense began and when it was last renewed."""

    def __init__(self) -> None:
        self.stop_until: float | None = None
        self.last_mode: str | None = None
        self.entered_at: float | None = None
        self.renewed_at: float | None = None
        # The time a thing is done, from the poll's time (the pipeline adds how long its round has run); the identity
        # here, for a caller without a round.
        self.seen = lambda now: now
        self.undone: list[dict] = []        # what this verdict (or rule) wanted and did not do, for its message
        self.covered_now = False            # this look's action was refused as "already covers" (pipeline `_one`)
        # A rule found the device held only after its raise (the tie read in defense): it says so in its report line and
        # sends nothing (the callers return before their message).
        self.quiet = False
        self.ceiling: int | None = None     # brain_config's max_action_minutes (the pipeline sets it each round)
        # A rule's action refused for a passing reason (the cut-off, the hourly limit), tried again once that has passed
        # while its incident is still active. In memory: a restart drops it.
        self.retries: dict[str, dict] = {}
        # The MAC a rule's isolation was about to be issued against, by incident: what a look that a dropped link cut
        # short reports as the device its evidence belongs to.
        self.rule_device: dict[str, str] = {}
        self.verdict_retried: dict = {}     # the pipeline's (a new look's cause)
        self.elsewhere = None
        # (incident) -> its permit now (pipeline `Pipeline.permit`), asked immediately before every action (`_execute`)
        # and by the defense clock (`counts`); None (a caller without a pipeline): everything allowed.
        self.permit = None
        self.level = lambda: powers.UNMEASURED      # what the model's verdicts may do now (the pipeline sets it)
        self.counts = None                  # (incident, now) -> does it renew defense / keep it from ending
        self.to_agent = lambda t: t         # a firewall time on the agent's clock
        self.fw = lambda t: t               # an agent time on the firewall's clock
        self.note = None                    # (mode_get's answer) -> None: the pipeline records a person's decision

    def running_elsewhere(self, now: float) -> set[str]:
        try:
            return set(self.elsewhere(now)) if self.elsewhere is not None else set()
        except Exception:                   # noqa: BLE001 — a hint only
            return set()

    def not_doing(self, incident, entry: dict, rule: bool = False) -> None:
        """Record what was not done: in the incident's book, and for the message of this verdict; `rule`: a
        rule wanted it."""
        incident.not_doing(entry)
        self.undone.append({**entry, "rule": True} if rule else entry)

    def _info(self, channel) -> dict:
        info = _firewall_info(channel)
        if info and self.note is not None:
            try:
                self.note(info)
            except Exception as e:          # noqa: BLE001 — a record never costs defense's clock
                log.event("decision_not_noted", error=type(e).__name__)
        return info

    def stopped(self, now: float) -> bool:
        return self.stop_until is not None and self.stop_until - LIMIT_STOP_S <= now < self.stop_until

    def entering(self, mode: str) -> bool:
        return mode == "defense" and self.last_mode != "defense"

    def enter(self, now: float) -> None:
        self.entered_at = self.renewed_at = now

    def hold(self, channel, book, mode: str, now: float) -> str:
        """In defense: renew it while an incident is active, leave it after QUIET_S with none. Returns the mode."""
        if mode != "defense":
            self.entered_at = self.renewed_at = None
            return mode
        if self.entered_at is None:
            self.enter(now)
        quiet = const("QUIET_S")
        # A declared tester's incident neither renews defense nor keeps it from ending; nor does a protected
        # source's (defense is never raised on its account) or one a person's decision holds (its evidence was decided
        # about): the permit says which may.
        strong = [i for i in book.incidents.values() if i.score >= DEFENSE_SCORE
                  and (self.counts(i, now) if self.counts is not None else not getattr(i, "tester", False))]
        active = [i for i in strong if now - i.last_at <= quiet]
        if active:
            if now - self.renewed_at >= const("RENEW_S"):
                info = self._info(channel)
                now_mode = info.get("mode") if isinstance(info.get("mode"), str) else None
                if now_mode is not None and now_mode != "defense":
                    # A person (or the firewall's own clock) ended defense since this round's poll: a renewal would raise it again
                    # against their choice.
                    log.event("defense_renewal_skipped", mode=now_mode)
                    self.entered_at = self.renewed_at = None
                    return now_mode
                newest = max(active, key=lambda i: (i.last_at, i.id))
                # A renewal only when the firewall's defense clock would run out before this side leaves on quiet (no new
                # evidence: it leaves QUIET_S after the last one anyway). An older firewall that does not say when defense ends:
                # renewed regardless.
                from .digest import parse_iso
                ends = self.to_agent(parse_iso(info.get("defense_ends_at")))
                # And only when the next renewal tick still falls inside defense (new evidence before then must find defense
                # held).
                if ends is not None and ends >= max(newest.last_at + quiet, now + const("RENEW_S") + 120):
                    log.event("defense_renewal_not_needed", incident=newest.id, last_signal=int(newest.last_at))
                else:
                    verdicts._mode_set(channel, "defense", f"incident {newest.id} still active")
                self.renewed_at = now                      # taken or not: the next try is a renewal period on
            return mode
        reference = max([self.entered_at] + [i.last_at for i in strong])
        if now - reference < quiet:
            return mode
        # The firewall's word first (a person who changed the mode since is recorded before the brain's own change
        # replaces their `by`); a defense a person already ended is not "left" by the brain.
        info = self._info(channel)
        if isinstance(info.get("mode"), str) and info["mode"] != "defense":
            self.entered_at = self.renewed_at = None
            return info["mode"]
        if verdicts._mode_set(channel, "monitoring", f"quiet for {round(quiet / 60)} minutes") is None:
            for i in book.incidents.values():
                if i.defense:
                    i.note(now, "defense left: quiet")
            return "monitoring"
        return mode

    def act_on_verdict(self, channel, incident, answer: dict, mode: str, now: float,
                       owner: calibration.Owner | None = None) -> list[str]:
        """Carry out what passes, record what does not; a false alarm releases what the model started for this
        incident. Returns the lines for the verdict's report."""
        lines = self.release_false_alarm(channel, incident, now) if answer.get("verdict") == "false_alarm" else []
        props = proposals(answer, rule_minutes(self.ceiling))
        if not props:
            return lines
        listed: set[str] = set()
        running: set[str] = set()
        lease, neigh = None, set()
        held_now = None
        other = None
        level = self.level()
        if powers.why_not(level, powers.START) is None and gate(incident, answer, mode) is None:
            listed = listed_to_act(channel)
            if any(p.kind in listed for p in props):
                # An isolation is covered only by a running isolation, never by a block of the address (a block does not cut
                # the device off from its own network).
                blocks = not any(p.kind == "isolate_device" for p in props)
                running = running_targets(channel, listed, blocks) | still_running(incident, now) | \
                    self.running_elsewhere(now)
                if any(p.kind != "block_ip" for p in props):
                    held_now = held_isolate(channel, incident)      # remembered when it covers the device
                    if held_now is not None:        # as below defense: its MAC and the host
                        running |= {norm_mac(held_now.get("target")), norm_target(incident.host)} - {None}
                if any(p.kind == "isolate_device" or norm_addr(incident.host) in names_of(p.target) for p in props) \
                        or (owner is not None and owner.needs_leases()):
                    lease = triage._lease_row(channel, incident.host)
                    neigh = neighbour_macs(channel, incident.host)
                    if address_mac(lease, neigh, incident.host)[1] is not None:
                        lease, neigh = None, set()      # two devices claim the address: no tie at all
                    tie = address_mac(lease, neigh, incident.host)[0]
                    # The verdict's own reading of the incident counts the other device's attack signals too (the model saw them and
                    # decides); a DNS burst alone still never makes that device the sender of this incident's attack.
                    seen: dict = {}
                    claim = other_device(channel, incident, tie, codes=VERDICT_CODES, seen=seen) \
                        if any(p.kind != "block_ip" for p in props) else None
                    if seen:                            # the verdict's own read: a mixed case is recorded, else cleared
                        incident.split = split_record(incident, seen["claim"], tie) \
                            if claim is None and seen["claim"] is not None else None
                    if claim is not None:               # neither the address nor that device's MAC
                        other = ({norm_target(incident.host), tie} - {None}, other_why(claim, tie),
                                 other_record(claim, tie))
                        log.event("evidence_of_another_device", incident=incident.id, action=claim["action"])
                    props = self._addresses_to_macs(channel, incident, answer, lease, neigh, now) if claim is None \
                        else props
                    answer = {**answer, "actions": [{"kind": p.kind, "target": p.target, "minutes": p.minutes,
                                                     "reason": p.reason} for p in props]}
        else:
            # What already runs: this incident's own actions and the book's, and the firewall's ledger (a person's own
            # isolation of the device: "already covered", never "a person should").
            running = still_running(incident, now) | self.running_elsewhere(now)
            if any(p.kind != "block_ip" for p in props):
                held_now = held_isolate(channel, incident)
                if held_now is not None:
                    running |= {norm_mac(held_now.get("target")), norm_target(incident.host)} - {None}
        for d in decide(incident, answer, mode, listed=listed, running=running, lease=lease, owner=owner,
                        neighbours=neigh, ceiling=self.ceiling, other=other,
                        held={norm_mac(held_now.get("target")), norm_target(incident.host)} - {None}
                        if held_now is not None else (), level=level):
            # No agent-side stop after a limit refusal: the call is cheap (refused before the root helper), and the
            # firewall's refusal is what names the device to the owner, in its own budget.
            if d.go:
                line = self._execute(channel, incident, d, now, by="model")
                if line is not None:
                    lines.append(line)
            if not d.go:
                p = d.proposal
                target = norm_target(p.target) or "(not an address or a MAC)"     # no model text in the store
                self._own_spared(incident, d, target, lease, neigh)
                entry = {"kind": p.kind, "target": target, "minutes": p.minutes, "why": shorten(d.short or d.why, 300)}
                if other is not None and (d.why or "").startswith(OTHER_DEVICE_WHY):
                    entry["other"] = other[2]          # whose the evidence is, for the reports
                self.not_doing(incident, entry)
                own = self._own_running(incident, p, now) if d.why == COVERED else None
                # (A path of a device this incident itself isolated is covered by that, and there is no more to say of it.)
                held = held_now if d.why == COVERED and own is None and held_now is not None and names_of(target) & {
                    norm_mac(held_now.get("target")), norm_target(incident.host)} \
                    and not (p.kind == "block_pair" and isolating(incident, now)) else None
                if held is not None:            # held by another's isolation: say so
                    lines.append(note_hold(incident, held, now))
                    self.covered_now = held     # the look is not counted (pipeline `_one`)
                elif own is not None:           # what was done already, said as done
                    lines.append(f"Done: {VERB.get(own['kind'], own['kind'])} {shown(own['target'])} for {own['minutes']} min"
                                 + (f" (action {own['id']})" if own.get("id") else "")
                                 + f", by the {'model' if own['by'] == 'model' else 'rule'}, before this verdict "
                                   "(it asked for it again: nothing more to do)")
                else:
                    lines.append(f"Suggested, not done: {p.text()} — {d.why}")
        return lines

    @staticmethod
    def _own_spared(incident, d: Decision, target: str, lease: dict | None, neigh) -> None:
        """The agent's own check held the action because its target is a declared tester or a protected host, and
        that target is this incident's host (its address, the MAC its lease or a neighbour row ties it to): the
        incident is marked as the firewall's refusal marks it (`fw_spared`), so the verdict's raise is put back and
        its message is not sent. A protected host that is only some other target (a block's) marks nothing."""
        kind = {calibration.TESTER_WHY: "tester", calibration.PROTECTED_WHY: "protected"}.get(d.why)
        if kind is None or spared_why(incident) == kind:
            return
        target = (pair_ends(target) or (target,))[0]        # of a path, these two reasons are its inside end's
        names = {norm_target(incident.host)} | {m for m in map(norm_mac, neigh or ()) if m}
        if isinstance(lease, dict) and norm_mac(lease.get("mac")):
            names.add(norm_mac(lease.get("mac")))
        if target in names - {None}:
            incident.fw_spared = {"why": kind, "target": target}
            log.event("spared_by_agent", incident=incident.id, why=kind)

    def _own_running(self, incident, p: Proposal, now: float) -> dict | None:
        """The incident's own running action that covers the proposal, if any."""
        target = norm_target(p.target)
        for a in reversed(incident.acted):
            if a["released"] or now >= a["at"] + a["minutes"] * 60:
                continue
            if a["target"] == target or (a["kind"] == "isolate_device" and target == norm_addr(incident.host)):
                return a
        return None

    def _addresses_to_macs(self, channel, incident, answer: dict, lease: dict | None, neigh: set[str],
                           now: float) -> list[Proposal]:
        """A model that could not read the leases names its isolate by the incident's address (a static host it saw
        only as an address); the device behind that address is the one the incident saw, once the firewall's tables
        tie it to one MAC (the lease, or the neighbour table, which a firewall that supports it probes). Only the
        incident's own host; anything else stays as the model wrote it."""
        out = []
        host = norm_addr(incident.host)
        for p in proposals(answer, rule_minutes(self.ceiling)):
            addr = norm_addr(p.target) if p.kind == "isolate_device" else None
            if addr is not None and addr == host:
                mac, _ = address_mac(lease, neigh, host)        # no MAC when lease and table disagree
                if mac is not None:
                    log.event("isolate_target_from_address", incident=incident.id)
                    incident.note(now, f"the verdict named {addr} to isolate: its device is {mac}")
                    p = Proposal(p.kind, mac, p.minutes, p.reason)
            out.append(p)
        return out

    def fallback(self, channel, incident, mode: str, setting: str | None, now: float,
                 owner: calibration.Owner | None = None, *, cause: str = "the model gave no verdict",
                 said: str | None = None, hold: str | None = None) -> str:
        """No model verdict for this incident (`cause`: what happened). Returns the mode afterwards. `said`: there is a
        verdict, and it took no action ("real, warn, no action"): the rule acts as it would without one, and says so.
        `hold`: the rule holds first (ruleshold.py): under the same conditions, with this reason, for HOLD_MINUTES, and
        with no message of its own when it did (the firewall's says it)."""
        self.quiet = False
        if incident.fallback or incident.protected_rule or not fallback_applies(incident) or tried_now(incident, now):
            return mode                     # one rule per incident, also when the protected-host rule came first
        if getattr(incident, "spared", False):
            incident.note(now, "a declared tester, a protected host or a person's mode change: the rule did not act")
            return mode                     # known from the firewall's mark, without the leases
        owner = owner or calibration.NOBODY
        if SCAN in incident.codes and scan_alone(incident) and calibration.protected_targets(
                incident, owner, triage.lease_macs(channel) if owner.protected and owner.protected.macs else {}):
            return mode                     # a scan of a protected host is the other rule's, with its own words and hold
        why = "before the model looked" if hold else "no model verdict" if said is None else f"the model said {said}"
        if owner.testers or owner.protected:         # a protected source is spared like a tester
            spared = owner.spared(incident.host, host_tie(channel, incident.host) if owner.needs_leases() else None)
            if spared is not None:
                incident.note(now, f"{why}: {calibration.who_of(spared)}, so the rule did not act")
                return mode
        held = held_isolate(channel, incident)
        if held is not None:
            # A running isolation holds the device now (a person's own, say): the rule neither raises nor isolates nor asks a
            # person to, in every setting ("notify" too); no latch (`fallback` unset).
            note_hold(incident, held, now)
            return mode
        incident.fallback = True            # `defense` only once defense is entered or an action ran
        incident.rule_cause = None          # None = its effect is in force (notify: the message)
        host = incident.host
        head = f"No model looked at this: {cause}." if said is None else f"The rule acted; the model said {said}."
        head = "The rule wanted to hold it before the model looks." if hold else head
        reason = hold or fallback_reason(incident, said)
        name = rule_name(incident)
        if setting == "notify":
            incident.note(now, f"{why}: the rule only notified (fallback = notify)")
            # The same NOT-done record as the other paths, so the re-offer after the device was isolated and freed sees this
            # one too.
            incident.not_doing({"kind": contain_kind(host), "target": norm_target(host) or host,
                                "minutes": rule_minutes(self.ceiling), "why": NOTIFY_ONLY_WHY})
            title = "no model verdict" if said is None else f"the model said {said.split(',')[0]}"
            was, incident.urgent_told = incident.urgent_told, True
            sent = notify(channel, "urgent", f"Incident {incident.id}: rule {name}, {title}: a person should "
                                      f"{contain_word(host)} {host}",
                   (head if said is None else f"The model said {said}.")
                   + f" Rule {name} for {host}: a person should {contain_word(host)} {who(channel, host)} on the "
                   f"Actions page. {rule_signals(incident)}. "
                   f"Nothing was done.{cut_note(incident)}{rearm_line(incident)}", about=isolate_about(channel, host), device=host)
            if not sent:
                untell_if_held(incident, was)       # refused as held: not sent
            return mode
        steps = []
        before = mode
        seq = mode_seq(channel)
        if mode != "defense":
            refusal = verdicts._mode_set(channel, "defense", reason)
            if refusal is not None:
                incident.note(now, "the rule wanted defense: not permitted")
                incident.rule_cause = raise_cause(refusal)
                # The same NOT-done record as the protected-host rule's refused raise, so the held-device rule, the
                # one-per-incident rule and the re-offer after a release see this path too. The tie's MAC only where the
                # neighbour table can confirm it (else the address, which the firewall ties to the device on it now).
                tie = norm_mac(host) or (lambda t: norm_mac(t.get("mac")) if isinstance(t, dict) else None)(
                    host_tie(channel, host))
                tie = tie if lease_mac_usable(channel, tie) else None
                entry = {"kind": contain_kind(host), "target": tie or norm_target(host) or host,
                         "minutes": rule_minutes(self.ceiling), "why": f"the mode is {mode}, not defense"}
                claim = fallback_other_device(channel, incident, tie, unknown_ok=True)
                if claim is not None:
                    # The evidence is from before another device's isolation: never "a person should isolate" the device on the
                    # address now; told once with the ruling's words.
                    incident.rule_cause = "other_device"
                    entry = other_entry(incident, claim, tie, rule_minutes(self.ceiling))
                own = said is not None and any(not e.get("rule") and (person_should(e) or mode_gated(e))
                                               for e in self.undone)
                self.not_doing(incident, entry, rule=True)
                if not settle_rule(incident, "fallback", now, self.fw(now)):
                    return mode                 # this cause was told already
                if own:
                    # The verdict has its own not-done actions: its message names them and this entry together, in the
                    # same round; a message of the rule's own would be a second urgent about one device.
                    log.event("not_isolated_not_repeated", incident=incident.id, by="fallback", with_verdict=True)
                    return mode
                if not_isolated_repeat(incident, [entry]):
                    log.event("not_isolated_not_repeated", incident=incident.id, by="fallback")
                    return mode                 # this incident's "NOT isolated" went out, nothing new since
                first = undone_headline(incident, entry, rule=True)
                about = isolate_about(channel, host)
                was, incident.urgent_told = incident.urgent_told, True
                sent = notify(channel, "urgent", f"Incident {incident.id}: {first}",
                              f"{first}. {head if said is None else f'The model said {said}.'} Rule {name} "
                              f"for {host} wanted defense and "
                              + ("did not raise it: " if verdicts.held(refusal) else "the firewall did not allow it: ")
                              + f"{shorten(' '.join(refusal.removeprefix(verdicts.HELD).split()), 200).rstrip('.')}. "
                              + (f"A person should look at {host}." if claim is not None else
                                 f"A person should {contain_word(host)} {who(channel, host)}.")
                              + f"{cut_note(incident)}{rearm_line(incident)}",
                              about=about, plain_on_dup=True, device=host)
                if sent:
                    not_isolated_told(incident, [entry], also=[(about or {}).get("isolate"), host])
                else:
                    untell_if_held(incident, was)
                return mode
            mode = "defense"
            incident.note(now, "mode raised to defense by the rule")
            steps.append("raised the mode to defense")
        spared_now = put_back_of(channel, seq) if before != "defense" else None
        if spared_now is not None:
            # The raise let the agent read the host's tie: a declared tester's / protected host's device (by MAC). Nothing is
            # done, nobody is asked to isolate it; the line says what became of the raise (put back, kept for another incident,
            # or not put back).
            mode = spared_now.mode
            steps.append(put_back_line(spared_now, host).rstrip("."))
        else:
            incident.defense = True
        done = covered_now = False
        listed = listed_to_act(channel)
        mac = norm_mac(host)
        if spared_now is not None:
            pass
        elif contain_kind(host) == "block_ip":
            done, covered_now, step = self.block_client(
                channel, incident, host, now, reason, hold, by="rule",
                held_first=(rule_minutes(self.ceiling), fallback_reason(incident), "rule") if hold else None)
            steps.append(step)
        elif lacks := lacking(listed, hold):
            incident.rule_cause = "not_granted"
            steps.append(f"{lacks} is not granted, so nothing was isolated")
            tie = norm_mac(host) or (lambda t: norm_mac(t.get("mac")) if isinstance(t, dict) else None)(host_tie(channel, host))
            if tie:
                self.not_doing(incident, {"kind": "isolate_device", "target": tie, "minutes": rule_minutes(self.ceiling),
                                          "why": not_granted_why(lacks)}, rule=True)
        else:
            if mac is None:                       # a static-address host is in the neighbour table
                tie = host_tie(channel, host)
                mac = norm_mac(tie.get("mac")) if isinstance(tie, dict) else None
            held = held_isolate(channel, incident) if mac is None else None
            if held is not None:
                # Read in defense, the address is held (a running isolation flushed it): the held line, no latch, nothing for a
                # person, no message; the look is not counted (pipeline `_one`).
                steps.append(note_hold(incident, held, now).rstrip("."))
                incident.fallback = False
                self.covered_now, self.quiet = held, True
            elif mac is None:
                incident.rule_cause = "no_mac"
                steps.append(f"the MAC of {host} is not known {why_no_mac(listed, host)}, so nothing was isolated")
                self.not_doing(incident, no_mac(incident, host, listed, rule_minutes(self.ceiling)), rule=True)
            elif (claim := fallback_other_device(channel, incident, mac)) is not None:
                # The evidence is from before another device's isolation began: it is that device's; the one on the address now
                # is not isolated on it.
                incident.rule_cause = "other_device"
                entry = other_entry(incident, claim, mac, rule_minutes(self.ceiling))
                steps.append(f"nothing was isolated: {entry['why']}")
                self.not_doing(incident, entry, rule=True)
            elif mac in running_targets(channel, listed) | still_running(incident, now):
                held = held_isolate(channel, incident) if mac not in still_running(incident, now) else None
                if held is not None and norm_mac(held.get("target")) == mac:
                    steps.append(note_hold(incident, held, now).rstrip("."))
                    incident.fallback = False   # no latch: a look after the hold ends runs the rule again
                    self.covered_now = held     # and the look is not counted (pipeline `_one`)
                else:
                    steps.append(f"{mac} is already isolated by a running action")
            else:
                # A device a person released is the incident's permit's to hold (`_execute`), as for every other action: one
                # guard.
                minutes = rule_minutes(self.ceiling)
                d = Decision(Proposal("isolate_device", mac, HOLD_MINUTES if hold else minutes, reason))
                done = self._execute(channel, incident, d, now, by="rule",
                                     held_first=(minutes, fallback_reason(incident), "rule") if hold else None) is not None
                if done:
                    steps.append(f"isolated {mac} for {d.proposal.minutes} minutes")
                elif (d.short or "").startswith("already covered"):
                    covered_now = True              # a running action covers it: nobody's job
                    steps.append(f"{mac}: {d.short}")
                    self.not_doing(incident, {"kind": "isolate_device", "target": mac, "minutes": minutes,
                                              "why": d.short}, rule=True)
                elif (d.short or "").startswith(HELD_WHY) or d.short == PERSON_RELEASED:
                    incident.rule_cause = "release" if d.short == PERSON_RELEASED else "hold"
                    steps.append(f"{mac}: {d.short.removeprefix(HELD_WHY)}")
                elif before != "defense" and firewall_spared({"why": d.short}) is not None:
                    from .backstop import _put_back
                    mode = _put_back(channel, incident, before, now, d.short)
                    self.not_doing(incident, {"kind": "isolate_device", "target": mac, "minutes": minutes,
                                              "why": d.short}, rule=True)
                    steps.append(f"isolating {mac}: {d.short}; " + (f"the mode went back to {mode}" if mode != "defense"
                                 else "the raise could not be put back"))
                else:
                    self.not_doing(incident, {"kind": "isolate_device", "target": mac, "minutes": minutes,
                                              "why": d.short or d.why}, rule=True)
                    steps.append(f"isolating {mac}: {d.why}")
        mark_told = settle_rule(incident, "fallback", now, self.fw(now))
        if not mark_told or self.quiet or (hold and done):
            return mode                         # this cause was told already: no second urgent
        undone = [e for e in self.undone if person_should(e) or firewall_spared(e)]
        if done or not undone:
            title = f"Incident {incident.id}: the rule {name} {'acted on' if done else 'did nothing for'} {host}"
            first = ""
        else:                                   # what was NOT done, first
            title = f"Incident {incident.id}: " + undone_headline(incident, undone[-1], rule=True)
            first = undone_headline(incident, undone[-1], rule=True) + ". "
        if incident.tester:                                 # no message for a declared tester
            log.event("notify_not_sent_tester", incident=incident.id, severity="urgent")
            return mode
        severity = "warn" if spared_now is not None and spared_now.outcome == "landed" else "urgent"
        was = incident.urgent_told
        if severity == "urgent":
            incident.urgent_told = True
        if said is not None and not done:
            head = f"The rule did not act; the model said {said}."     # "acted" only when it did
        sent = notify(channel, severity, title,
                      f"{first}{head} Rule {name} for {host}: " + "; ".join(steps) + f". {rule_signals(incident)}."
                      + (f" {RELEASE_HINT}" if done else "" if spared_now is not None or covered_now
                         else f" A person should look at {host}.") + cut_note(incident) + rearm_line(incident),
                      about=(acted_about(incident, "rule") if done else None) or isolate_about(channel, host),
                      plain_on_dup=True, device=acted_device(incident, "rule", host) if done else host)
        if sent and not done and undone:
            # Marked told only when the message was taken (a refused one is not told: the verdict's own message for the
            # device must not then stay quiet as a repeat).
            not_isolated_told(incident, undone)
        if not sent:
            untell_if_held(incident, was)           # refused as held: not sent
        return mode

    def block_client(self, channel, incident, host: str, now: float, reason: str, hold, *, by: str,
                     held_first: tuple[int, str, str] | None) -> tuple[bool, bool, str]:
        """A rule's action on a client of the firewall's own VPN: its address is blocked, for the rule's minutes or as a
        hold. Returns (done, a running action covers it, the words for what happened)."""
        listed = listed_to_act(channel)
        minutes = rule_minutes(self.ceiling)
        addr = norm_addr(host)
        if lacks := lacking(listed, hold, "block_ip"):
            incident.rule_cause = "not_granted"
            self.not_doing(incident, {"kind": "block_ip", "target": addr, "minutes": minutes,
                                      "why": not_granted_why(lacks)}, rule=True)
            return False, False, f"{lacks} is not granted, so nothing was blocked"
        if addr in running_targets(channel, listed) | still_running(incident, now):
            return False, True, f"{addr} is already blocked by a running action"
        d = Decision(Proposal("block_ip", addr, HOLD_MINUTES if hold else minutes, reason))
        if self._execute(channel, incident, d, now, by=by, held_first=held_first) is not None:
            return True, False, f"blocked {addr} for {d.proposal.minutes} minutes"
        short = d.short or d.why or ""
        if short.startswith(HELD_WHY) or short == PERSON_RELEASED:
            incident.rule_cause = "release" if short == PERSON_RELEASED else "hold"
            return False, False, f"{addr}: {short.removeprefix(HELD_WHY)}"
        self.not_doing(incident, {"kind": "block_ip", "target": addr, "minutes": minutes, "why": short}, rule=True)
        return False, short.startswith("already covered"), f"blocking {addr}: {d.why}"

    def retry_rules(self, channel, book, now: float) -> bool:
        """The rules' actions refused for a passing reason, again once it has passed, while the incident had new
        evidence in the last QUIET_S. True when the book changed."""
        changed = False
        for iid, r in list(self.retries.items()):
            if r["at"] - now > LIMIT_STOP_S + 60:
                # The brain's wall clock jumped back (no firewall wait is that long): never due.
                del self.retries[iid]
                changed = True
                log.event("rule_retry_dropped", incident=iid, why="clock")
                continue
            if r.get("spent"):
                # Superseded or spent: kept only to carry `tries` to the next look's refusal.
                if now - r.get("refused_at", r["at"]) > LIMIT_STOP_S:
                    del self.retries[iid]
                    changed = True
                continue
            if now < r["at"]:
                continue
            del self.retries[iid]
            if r.get("by") == "model" and now - r.get("refused_at", r["at"]) > MODEL_RETRY_MAX_S:
                log.event("rule_retry_dropped", incident=iid, why="stale")
                # A spent record keeps its count, so the new look's refusal does not start again.
                self.retries[iid] = {**r, "at": now, "refused_at": now, "spent": True}
                stale = book.incidents.get(iid)
                if stale is not None and stale.is_open(now):
                    stale.triaged_score = None
                    log.event("verdict_relook_after_stale", incident=iid)
                    # Its look refused for the limit again tells nothing new (verdict_still_not_done).
                    self.verdict_retried[iid] = "limit"
                changed = True
                continue
            changed = True                  # the retries are kept with the book
            inc = book.incidents.get(iid)
            if inc is None:
                log.event("rule_retry_dropped", incident=iid, why="closed")
                continue
            # Quiet is measured from the refusal, not from now: a retry the firewall scheduled is not dropped because the agent
            # waited as told; every drop writes one journal line.
            if r.get("refused_at", now) - inc.last_at > const("QUIET_S") \
                    or (r["tries"] > RULE_RETRIES and inc.last_at <= r.get("refused_at", now)):
                # The next hour's attempt only on evidence newer than the last refusal.
                log.event("rule_retry_dropped", incident=iid, why="quiet")
                continue
            try:
                listed = listed_to_act(channel)
                why = ("not_listed" if r["kind"] not in listed else
                       "closed" if not inc.is_open(now) else    # e.g. while the agent was down
                       "level" if r["by"] == "model" and powers.why_not(
                           self.level(), powers.PAIR if r["kind"] == "block_pair" else powers.START) else
                       "running" if r["target"] in running_targets(channel, listed) | still_running(inc, now) else
                       "stopped" if self.stopped(now) else None)
                if why == "stopped":
                    r["at"] = self.stop_until          # waits: the firewall said when
                    self.retries[iid] = r
                    continue
                if why is not None:
                    log.event("rule_retry_dropped", incident=iid, why=why)
                    continue
                d = Decision(Proposal(r["kind"], r["target"], r["minutes"], r["reason"]))
                self.retries[iid] = r           # a refusal counts this try (`tries`), not a new one
                done = self._execute(channel, inc, d, now, by=r["by"])
                if self.retries.get(iid) is r:  # done, or refused past RULE_RETRIES: no more
                    del self.retries[iid]
                who = "the brain" if r["by"] == "model" else "the rule"        # (a verdict's action is retried too)
                inc.note(now, f"{who} tried again: {done}" if done else f"{who} tried again: {d.why}")
            except ChannelDown:
                self.retries.setdefault(iid, r)     # the due retry stays for the next round
                raise
            changed = True
        return changed

    def release_false_alarm(self, channel, incident, now: float) -> list[str]:
        """A later triage said `false_alarm`: release what the model started for this incident and still runs.
        A rule's action is not the model's to undo: it stays until it ends or a person releases it (a rule's
        five-minute hold has its own ending, ruleshold.py)."""
        todo = [a for a in incident.acted if a["by"] == "model" and not a["released"] and a["id"]
                and now < a["at"] + a["minutes"] * 60]
        if not todo:
            return []
        listed = listed_to_act(channel)
        lines = []
        barred = powers.why_not(self.level(), powers.RELEASE)
        for a in todo:
            what = f"{asked(a['kind'], a['target'])} (action {a['id']})"
            if barred is not None:
                lines.append(f"Not released: {what} — {barred}")
                continue
            if "action_release" not in listed:
                lines.append(f"Not released: {what} — {not_granted_why('action_release')}")
                continue
            try:
                channel.call("action_release", {"id": a["id"], "reason": f"{incident.id}: a later look found a false alarm"})
            except ToolRefused as e:
                log.event("defense_release_refused", id=a["id"], error=str(e)[:100])
                lines.append(f"Not released: {what} — {shorten(' '.join(str(e).split()), 200)}")
                continue
            a["released"] = True
            incident.note(now, f"released {what}: a false alarm")
            notify(channel, "warn", f"Incident {incident.id}: released {shown(a['target'])}",
                   f"released: it was a false alarm. A later look at incident {incident.id} found it a false alarm, so "
                   f"the brain ended {what} early.")
            lines.append(f"Released: {what} — it was a false alarm")
        return lines

    def _execute(self, channel, incident, d: Decision, now: float, *, by: str,
                 held_first: tuple[int, str, str] | None = None) -> str | None:
        """One tool call. Done: recorded, noted, notified (by="model"; the rule sends its own one notification),
        and the report's line returned. Refused: `d.why` says so (the caller records it), None is returned.
        `held_first`: this is a rule's hold; (minutes, reason, by) is the rule's own action, which is what is tried again
        when the hold is refused for a passing reason: the moment to hold first has gone by then."""
        p = d.proposal
        target = norm_as(p.kind, p.target)
        if by in ("rule", "calibration") and p.kind == "isolate_device" and target:
            self.rule_device[incident.id] = target
        permit = self.permit(incident) if self.permit is not None else None
        held = (not permit.may_act(target)) if permit is not None else bool(names_of(target) & released_by_person(incident, now))
        if held:
            # The one guard of every action (a verdict's, a rule's, a retry's): the incident's permit at this moment
            # (without a pipeline: a person's release only). Not a refusal a person can act on (no "NOT isolated … a person
            # should" for it).
            d.why = d.short = (PERSON_RELEASED if permit is None or permit.act else
                               shorten(HELD_WHY + permit.why_act(target), 300))
            log.event("defense_action_held", kind=p.kind, incident=incident.id,
                      why=permit.status if permit is not None else "released")
            incident.note(now, f"{asked(p.kind, target)}: {d.why}")
            return None
        if held_first is None:
            longer = longer_after_expiry(incident, p.kind, target, p.minutes, self.ceiling)
            if longer != p.minutes:
                p = d.proposal = replace(p, minutes=longer)
        why = p.reason or "a real, urgent incident"
        # The model often starts its reason with the id the agent adds; the id is not repeated.
        while incident.id and why.startswith(incident.id):
            why = why[len(incident.id):].lstrip(" :-—") or "a real, urgent incident"
        args = dict(zip(ARG_OF[p.kind], pair_ends(target) or (target,)))
        above = None
        try:
            try:
                out = channel.call(p.kind, {**args, "minutes": p.minutes,
                                            "reason": shorten(f"{incident.id}: {why}", REASON_MAX)})
            except ToolRefused as e:
                # Refused, not shortened, so the model knows what it got; the agent then asks once more at the ceiling, and the
                # report says both.
                m = CEILING_RE.search(str(e))
                top = int(m.group(1)) if m else self.ceiling
                if refusal_kind(str(e)) != "lifetime" or top is None or not 1 <= top < p.minutes:
                    raise
                log.event("defense_action_at_ceiling", kind=p.kind, asked=p.minutes, ceiling=top)
                above, p.minutes = p.minutes, top
                out = channel.call(p.kind, {**args, "minutes": p.minutes,
                                            "reason": shorten(f"{incident.id}: {why}", REASON_MAX)})
        except ToolRefused as e:
            rule = refusal_kind(str(e))
            wait = passing_wait(rule, str(e))
            if rule in ("tester", "protected") and p.kind != "block_pair":     # a path's outside end is not the host
                incident.fw_spared = {"why": rule, "target": target}
            if rule == "limit":
                self.stop_until = now + (wait or LIMIT_STOP_S)       # until the firewall says the next is possible
            if wait is not None \
                    and not (by == "model" and p.kind != "isolate_device"
                             and (self.retries.get(incident.id) or {}).get("kind") == "isolate_device"
                             and (self.retries.get(incident.id) or {}).get("target") != target) \
                    and not (by == "model" and (self.retries.get(incident.id) or {}).get("by") not in (None, "model")):
                # The isolate always keeps the slot (a model's refused block of another target never replaces a pending isolate
                # entry, spent or not: the device is contained first). One slot per incident, and a rule's retry wins it: a model's
                # refusal never replaces a rule's pending entry. A verdict's action is retried too (it was the model's isolate the
                # limit refused, and the rule does not run after a verdict that proposed one); the journal says when it is due.
                entry = self.retries.get(incident.id)
                if entry is not None and by != "model" and entry.get("by") == "model":
                    entry = None                    # a rule's retry replaces a model's entry, tries from 1
                # The count goes across looks too. It is counted in an hour from the first refusal of the count (`since`, the
                # firewall's hourly window): at most RULE_RETRIES retries in that hour; then one more attempt when the next hour
                # begins (or at the firewall's time, if later) while the incident keeps having new evidence (else run_retries drops
                # it as `quiet`), and the count starts again. Otherwise a steady attacker would never be isolated.
                same = bool(entry) and entry["target"] == target and entry["kind"] == p.kind
                since = entry.get("since", entry.get("refused_at", now)) if same else now
                if same and now - since < LIMIT_STOP_S:         # the hour's edge is the next hour
                    tries = entry["tries"] + 1
                else:
                    tries, since = 1, now
                if entry is not None and not entry.get("spent") and (entry["target"], entry["kind"]) != (target, p.kind):
                    # One slot per incident: say which retry this refusal replaces.
                    log.event("rule_retry_dropped", incident=incident.id, why="replaced", target=entry["target"])
                due = now + wait if tries <= RULE_RETRIES else max(now + wait, since + LIMIT_STOP_S)
                again = held_first or (p.minutes, p.reason, by)
                self.retries[incident.id] = {"kind": p.kind, "target": target, "minutes": again[0],
                                             "reason": again[1], "by": again[2], "at": due, "tries": tries,
                                             "refused_at": now, "since": since}
                log.event("rule_retry_set", incident=incident.id, kind=p.kind, by=by, due_in=int(due - now),
                          tries=tries)
                while len(self.retries) > RETRIES_KEPT:     # bounded as on load
                    old = min(self.retries, key=lambda k: self.retries[k].get("refused_at", self.retries[k]["at"]))
                    del self.retries[old]
                    log.event("rule_retry_dropped", incident=old, why="full")
            log.event("defense_action_refused", kind=p.kind, rule=rule)
            if rule == "covered":
                # The firewall says an action already covers it (a person's isolation): nobody's job, no retry, no "NOT isolated
                # … a person should"; the look is not counted (pipeline `_one`).
                m = re.match(r"action (\d+) already covers", str(e))
                self.covered_now = {"id": int(m.group(1))} if m else True
                d.short = d.why = shorten(f"already covered by a running action: {' '.join(str(e).split())}", 300)
                incident.note(now, f"{asked(p.kind, target)}: {d.why}")
                return None
            # The mark of a protection that is only on trial stays in the words the entry carries to the headline.
            d.short = REFUSED_BY.format(rule) + (f" {ON_TRIAL_MARK}" if rule == "protected" and ON_TRIAL_MARK in str(e)
                                                  else "")
            d.why = shorten(f"{d.short}: {' '.join(str(e).split())}", 300)
            incident.note(now, f"{asked(p.kind, target)} {REFUSED_BY.format(rule)}")
            return None
        aid = out.get("id") if isinstance(out, dict) else None
        aid = aid if isinstance(aid, int) and not isinstance(aid, bool) and aid >= 1 else None
        at = float(self.seen(now))
        incident.did({"id": aid, "kind": p.kind, "target": target, "minutes": p.minutes, "at": at, "by": by,
                      "released": False, **({"hold": "open"} if held_first else {})})
        timing.acted(incident, by, p.kind, timing.started_at(out, p.minutes))
        incident.defense = True
        what = f"{VERB[p.kind]} {shown(target)} for {p.minutes} min"
        incident.note(at, what + (f" (action {aid})" if aid else "") + (" by the rule" if by != "model" else "")
                      + (", a hold until the model's verdict" if held_first else ""))
        # The per-action urgent message is the firewall's own (it holds the kind, the target, the time and this reason,
        # and its budget is actions_per_hour): no copy from here.
        return (f"Done: {p.text()}" + (f" (action {aid})" if aid else "")
                + (f" — {above} min was refused (lifetime): {p.minutes} min is the firewall's ceiling" if above else ""))
