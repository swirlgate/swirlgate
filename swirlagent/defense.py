"""Defense: acting on a verdict, staying no longer than needed.

The firewall is the control: it lists `block_ip` and `isolate_device` only in a mode that grants them, and refuses
a protected target, a lifetime above the ceiling and one action too many an hour. What this module checks first
only mirrors that, so a hopeless call costs no refusal and no audit row; it is not the control.

The gate. A verdict's proposed actions are carried out only when all of these hold: the mode the incident was
triaged in is defense; the verdict is `real`; the severity is `urgent`; the action's kind is in what the firewall
lists for the brain right now (`channel.tools()`). Then, per action:
- at most ACTIONS_PER_VERDICT, and `minutes` within MIN_MINUTES-MAX_MINUTES (none: DEFAULT_MINUTES);
- a target that a running action already covers is skipped;
- an `isolate_device` target must be a MAC the incident saw (its host, its signals' facts, or its host's lease row)
  or one the firewall's neighbour table maps to the incident's host address (a static-address device has no lease);
- a `block_ip` target must be an address from the incident (its host or its signals' facts).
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
  person): `action_release`, then a warn notification "released: it was a false alarm".

The fallback (`Defense.fallback`): when the model gives no verdict (none set, down, a failed task) for an incident
that holds `ids.severe` and `ids.spread` for the same inside host, the one case a rule acts. With `act` (the
default):
- below defense, `mode_set` defense with FALLBACK_REASON (a refusal, `may_enter` below defense, ends it there);
- then, if `isolate_device` is listed and the host's MAC is known (the host is a MAC, its lease row has one, or the
  neighbour table has one for it), isolate it for FALLBACK_MINUTES with the same reason;
- one urgent notification says what the rule did and that no model looked.
With `notify`: only an urgent "a person should isolate <host> (MAC …)". The rule acts at most once per incident. A
model that answers later neither repeats the action (it is covered) nor undoes it (a false alarm releases only the
model's own actions, and a verdict for that incident does not lower the mode). A declared tester never takes the
rule: its incident is reported, nothing more. The notification says what happened to the model (`cause`), its
title names the rule, and the incident counts as a defense incident only once defense was entered or an action ran.

The clock constants can be shortened for tests through SWIRLAGENT_TEST_<NAME> (seconds), honoured only when
SWIRLAGENT_TEST=1; otherwise they are refused with a log line, and the defaults hold.
"""
from __future__ import annotations

import ipaddress
import os
import re
import time
from collections.abc import Iterable
from dataclasses import dataclass, replace
from typing import NamedTuple

from . import calibration, incidents, log, notices, triage, verdicts
from . import incidents as incidents_mod
from .loop import shorten
from .channel import ChannelDown, ToolRefused

ACT_KINDS = ("block_ip", "isolate_device")
ARG_OF = {"block_ip": "address", "isolate_device": "mac"}
VERB = {"block_ip": "blocked", "isolate_device": "isolated"}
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
FALLBACK_CODES = ("ids.severe", "ids.spread")
FALLBACK_REASON = "no model verdict; rule ids.severe+ids.spread"
INSURANCE_REASON = "rule ids.severe+ids.spread; the verdict took no action"
FALLBACK_MINUTES = 30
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

_MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")


@dataclass
class Proposal:
    kind: str
    target: str
    minutes: int
    reason: str = ""

    def text(self) -> str:
        return f"{self.kind} {self.target} for {self.minutes} min"


@dataclass
class Decision:
    proposal: Proposal
    why: str | None = None              # None: it may be carried out; else why it is not
    short: str | None = None            # a firewall refusal: its rule only, for the incident store

    @property
    def go(self) -> bool:
        return self.why is None


def norm_mac(value) -> str | None:
    if not isinstance(value, str):
        return None
    s = value.strip().lower().replace("-", ":")
    return s if _MAC_RE.match(s) else None


def norm_addr(value) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None


def norm_target(value) -> str | None:
    """A MAC or an address, normalised; anything else (a prefix, a name) is None."""
    return norm_mac(value) or norm_addr(value)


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


_UNANSWERED: dict[str, float] = {}      # address -> when the firewall's probe of it got no answer
UNANSWERED_S = 300
# address -> the running isolation whose start flushed its neighbour entry, as the firewall's `neighbours`
# answer names it ({"action", "mac", "since", "until"}); popped when absent
_NOTED: dict[str, dict] = {}
_READ_AT: dict[str, float] = {}         # address -> when (monotonic) its neighbour row was last read
NOTED_FRESH_S = 10                      # a read this recent is this look's (no second call)


def neighbour_macs(channel, host: str) -> set[str]:
    """The MACs the firewall's neighbour table maps to `host` (an address), when `neighbours` is listed. A firewall
    that supports it probes an inside address its table does not hold (one ARP/NDP request) and says so
    (`probed`); an address that did not answer is remembered for the message (`why_no_mac`)."""
    addr = norm_addr(host)
    if addr is None:
        return set()
    try:
        if not any(isinstance(t, dict) and t.get("name") == "neighbours" for t in channel.tools()):
            return set()
        out = channel.call("neighbours", {"address": addr})
    except (ChannelDown, ToolRefused) as e:
        log.event("neighbour_lookup_failed", address=addr, why="down" if isinstance(e, ChannelDown) else "refused",
                  detail=" ".join(str(e).split())[:120])
        return set()
    rows = out.get("neighbours") if isinstance(out, dict) else None
    found = {m for m in (norm_mac(r.get("mac")) for r in rows or [] if isinstance(r, dict)
                         and norm_addr(r.get("address")) == addr) if m}
    if isinstance(out, dict) and out.get("probed") is True and not found:
        now = time.monotonic()
        for a in [a for a, t in _UNANSWERED.items() if now - t > UNANSWERED_S]:
            del _UNANSWERED[a]
        _UNANSWERED[addr] = now
    else:
        _UNANSWERED.pop(addr, None)
    _READ_AT[addr] = time.monotonic()
    noted = _noted_of(out.get("isolated") if isinstance(out, dict) else None)
    if noted is not None:
        _NOTED[addr] = noted
    else:
        _NOTED.pop(addr, None)                      # an older firewall, or nothing noted
    return found


def _noted_of(v) -> dict | None:
    """The `isolated` field of a `neighbours` answer, checked (an id, a MAC, two times), or None."""
    if not isinstance(v, dict) or not isinstance(v.get("action"), int) or isinstance(v.get("action"), bool):
        return None
    mac = norm_mac(v.get("mac"))
    times = [v.get(k) for k in ("since", "until")]
    if mac is None or not all(isinstance(t, (int, float)) and not isinstance(t, bool) for t in times):
        return None
    return {"action": v["action"], "mac": mac, "since": float(times[0]), "until": float(times[1])}


def sees_now(channel) -> bool:
    """Can the brain read the neighbour table now (which device is on an address, not only whose lease it is)?"""
    return any(isinstance(t, dict) and t.get("name") == "neighbours" for t in _tools(channel))


def lease_mac_usable(channel, mac: str | None) -> bool:
    """May the lease's MAC stand for the device on the address? Yes where the neighbour table confirms it
    (host_tie), or where that MAC is not isolated now. A lease MAC that a running isolation holds may be another
    device's than the one sending (an attacker on an isolated device's address): then the address goes, and the
    firewall ties it to the device on it now."""
    if mac is None or sees_now(channel):
        return True
    return mac not in running_targets(channel, listed_names(channel), blocks=False)


def _tools(channel) -> list:
    try:
        return list(channel.tools())
    except Exception:                      # noqa: BLE001 — a channel that cannot list: as if nothing is listed
        return []


def host_tie(channel, host: str) -> dict | None:
    """The host's lease row; when it has none with a MAC (a static address), a row of the same shape from the
    neighbour table ({"ip", "mac"}) when that table gives exactly one MAC for it. It ties the address to the MAC."""
    lease = triage._lease_row(channel, host)
    if isinstance(lease, dict) and norm_mac(lease.get("mac")):
        if not sees_now(channel):
            return lease
        mac, conflict = address_mac(lease, neighbour_macs(channel, host), host)
        # No MAC for acting, but the lease's MAC stays for the tester / protected check.
        return lease if conflict is None else {"ip": norm_addr(host), "mac": None, "lease_mac": conflict[0],
                                               "conflict": conflict}
    found = neighbour_macs(channel, host)
    return {"ip": norm_addr(host), "mac": next(iter(found))} if len(found) == 1 else lease


_CONFLICT: dict[str, tuple[str, str]] = {}     # address -> (the lease's MAC, the MAC seen on it now)


def address_mac(lease: dict | None, neigh, host: str | None = None) -> tuple[str | None, tuple | None]:
    """THE one tie of an address to a MAC, for the rules, the verdict and the fallback: the lease's MAC, or the
    neighbour table's when there is no lease. When the two name different MACs (another device took the address, or
    the device changed its MAC), there is no MAC: the paths take their no-MAC way (nothing isolated by itself, a
    person told, the address as `about`); never the neighbour's MAC by itself (a stale entry could name an innocent
    device). Returns (MAC or None, (lease MAC, seen MAC) or None)."""
    lease_mac = norm_mac(lease.get("mac")) if isinstance(lease, dict) else None
    seen = {norm_mac(m) for m in neigh or ()} - {None}
    addr = norm_addr(host) if host else None
    if lease_mac and len(seen) == 1 and lease_mac not in seen:
        conflict = (lease_mac, next(iter(seen)))
        if addr:
            _CONFLICT[addr] = conflict
        return None, conflict
    if addr and lease_mac and seen:
        _CONFLICT.pop(addr, None)                   # the two tables agree again
    if lease_mac:
        return lease_mac, None
    return (next(iter(seen)), None) if len(seen) == 1 else (None, None)


def framer_mac(channel, owner, host: str) -> str | None:
    """The MAC behind the brain's own address when it is another device's (the likely impersonator, for the framed
    message to name), or None. The firewall's `brain_host` first: the brain's own tool, so it does not depend on the
    mode's grants, and the firewall knows which MACs are the brain's. An older firewall without it: the neighbour
    table (who answers for the address now) before the lease (who should: for a brain that got its address from the
    box's DHCP that is the brain's own MAC, which named nobody)."""
    if "brain_host" in listed_names(channel) and owner.is_brain(host):     # its answer is about the brain's address
        try:
            out = channel.call("brain_host")
        except (ChannelDown, ToolRefused):
            out = None
        if isinstance(out, dict):
            mac = norm_mac(out.get("answers_from"))
            return mac if out.get("own") is False and mac and not owner.is_brain(mac=mac) else None
    if not owner.is_brain(host):
        return None
    seen = neighbour_macs(channel, host)
    if seen:
        others = {m for m in seen if not owner.is_brain(mac=m)}
        return next(iter(others)) if len(others) == 1 else None
    tie = host_tie(channel, host)
    mac = norm_mac(tie.get("mac")) if isinstance(tie, dict) else None
    return None if mac is None or owner.is_brain(mac=mac) else mac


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
            return int(m.group(1)) * (60 if m.group(2) == "min" else 1)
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
        out.append(Proposal(a["kind"], a["target"].strip()[:64], minutes, MODEL_REASON))
    return out


def listed_names(channel) -> set[str]:
    """What the firewall lists for this brain now; nothing when it cannot be asked."""
    try:
        return {t.get("name") for t in channel.tools() if isinstance(t, dict)}
    except ChannelDown:
        return set()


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
           ceiling: int | None = None, other: tuple | None = None, held: Iterable[str] = ()) -> list[Decision]:
    """The gate and the agent-side checks for every proposed action, in order. `listed` is the tool names the
    firewall lists now, `running` the (normalised) targets of the timed actions running now, `lease` the host's
    lease row, `owner` the owner's protected hosts and testers, `neighbours` the MACs the neighbour table maps to
    the host. Pure: nothing is called. `ceiling`: the firewall's max_action_minutes, when known."""
    props = proposals(answer, rule_minutes(ceiling))
    why_all = gate(incident, answer, mode)
    if why_all is not None:
        # A target a running action already covers is "already covered", not held back by the mode. A tester's or
        # protected host's own device is held for that, in every mode (the mode is no cause: defense would not act on
        # it either).
        who = owner or calibration.NOBODY
        own = {norm_target(incident.host)} | incident_macs(incident, lease, neighbours)
        host_why = who.spared(incident.host, lease)
        return [Decision(p, _spared(who, p.target, incident.host, lease, neighbours)
                         # an isolate in its own incident is about the source's device (no lease here to tie its MAC)
                         or (host_why if norm_target(p.target) in own or p.kind == "isolate_device" else None)
                         or (COVERED if _covered(p, running, incident) else why_all)) for p in props]
    addrs, macs = incident_addresses(incident), incident_macs(incident, lease, neighbours)
    covered = set(running)
    out = []
    taken = 0
    owner = owner or calibration.NOBODY
    for p in props:
        d = Decision(p, _spared(owner, p.target, incident.host, lease, neighbours)
                     or (PERSON_RELEASED if norm_target(p.target) in released else None)
                     # The device on the incident's address now, on evidence another device's.
                     or (other[1] if other is not None and p.kind == "isolate_device"
                         and norm_target(p.target) in other[0] else None)
                     or _check(p, listed, covered, addrs, macs, taken, ceiling, set(held)))
        if d.go:
            taken += 1
            covered.add(norm_target(p.target))
        out.append(d)
    _one_device_one_action(out, lease, neighbours, covered, norm_addr(incident.host))
    return out


DEVICE_ISOLATED = "its device {mac} is isolated: an inside device is isolated, not blocked as well"
COVERED = "already covered by a running action"


def _covered(p: Proposal, running: set[str], incident) -> bool:
    """The proposal's target is already covered: a running action has it, or (an address) it is this
    incident's host and a running isolate of this incident holds its device."""
    target = norm_target(p.target)
    if target is None:
        return False
    if target in running:
        return True
    return (norm_addr(target) is not None and target == norm_addr(incident.host)
            and any(a["kind"] == "isolate_device" and norm_mac(a["target"]) in running for a in incident.acted))


def _one_device_one_action(decisions: list[Decision], lease: dict | None, neighbours: Iterable[str],
                           covered: set[str], host: str | None) -> None:
    """One verdict isolated a device and blocked its DHCP address as well: two of the hour's actions for one
    device, and the block would outlive the lease (the next device to get the address would be blocked). A
    `block_ip` of the address of a device that this verdict, or a running action, isolates is dropped."""
    tie: dict[str, str] = {}
    if isinstance(lease, dict) and norm_addr(lease.get("ip")) and norm_mac(lease.get("mac")):
        tie[norm_addr(lease.get("ip"))] = norm_mac(lease.get("mac"))
    isolated = {norm_mac(d.proposal.target) for d in decisions if d.go and d.proposal.kind == "isolate_device"}
    isolated |= {t for t in covered if norm_mac(t)}
    nmacs = {m for m in map(norm_mac, neighbours) if m}
    for d in decisions:
        if not d.go or d.proposal.kind != "block_ip":
            continue
        addr = norm_addr(d.proposal.target)
        mac = tie.get(addr) or (next(iter(nmacs)) if len(nmacs) == 1 and addr == host else None)
        if mac is not None and mac in isolated:
            d.why = DEVICE_ISOLATED.format(mac=mac)


def _spared(owner, target, host: str, lease: dict | None, neighbours: Iterable[str]) -> str | None:
    """owner.spared, with the neighbour table tying the host's address to its MAC as a lease row would."""
    why = owner.spared(target, lease)
    for m in () if why is not None else sorted(set(neighbours)):
        why = why or owner.spared(target, {"ip": host, "mac": m})
    return why


def _check(p: Proposal, listed: set[str], covered: set[str], addrs: set[str], macs: set[str], taken: int,
           ceiling: int | None = None, held: set[str] = frozenset()) -> str | None:
    if p.kind not in listed:
        return not_granted_why(p.kind)
    if taken >= ACTIONS_PER_VERDICT:
        return f"at most {ACTIONS_PER_VERDICT} actions for one verdict"
    low = min(MIN_MINUTES, ceiling) if isinstance(ceiling, int) and ceiling >= 1 else MIN_MINUTES
    if not low <= p.minutes <= MAX_MINUTES:
        return f"minutes must be {low}-{MAX_MINUTES}"
    if p.kind == "isolate_device":
        if norm_target(p.target) in held:
            # A running isolation holds the address (the incident's host, held): covered, before "not a device this incident
            # saw" (no MAC ties the flushed address). Only for this incident's own device (its addresses, the MACs it names or is
            # tied to); another device's covered MAC stays "not a device this incident saw" first (the verdict undone: the second
            # look runs). `held` is the names a running isolation holds for this incident's device (act_on_verdict's held_now:
            # its MAC and the host), never a block: a block never covers an isolation.
            return "already covered by a running action"
        target = norm_mac(p.target)
        conflict = _CONFLICT.get(norm_addr(p.target)) if target is None and norm_addr(p.target) in addrs else None
        if conflict is not None:
            return shorten(NO_MAC_WHY + f"for sure: two devices claim this address (its lease names {conflict[0]}, the "
                           f"neighbour table sees {conflict[1]} on it now), so the firewall cannot isolate it", 300)
        if target is None or target not in macs:
            return f"{NOT_SEEN} (its MAC is not in the signals, the host's lease or the neighbour table)"
    else:
        target = norm_addr(p.target)
        if target is None or target not in addrs:
            return "not an address from this incident"
    if target in covered:
        return "already covered by a running action"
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
    conflict = _CONFLICT.get(norm_addr(host)) if host is not None else None
    if conflict is not None:
        return (f"for sure: two devices claim this address (its lease names {conflict[0]}, the neighbour table sees "
                f"{conflict[1]} on it now)")
    if host is not None and norm_addr(host) in _UNANSWERED:
        return ("(no lease, not in the neighbour table, and it did not answer the firewall's ARP probe: switched off, "
                "isolated already, or not answering ARP)")
    return "(no lease, not in the neighbour table)"


# The not-done texts the causes are read from, one constant each (the writer and the reader share it).
NOT_GRANTED_WHY = "is not granted to the brain right now"
REFUSED_BY = "refused by the firewall ({})"
REFUSED_PREFIX = REFUSED_BY.split("{")[0]


def not_granted_why(kind: str) -> str:
    return f"{kind} {NOT_GRANTED_WHY}"


NO_MAC_WHY = "its MAC is not known "          # a not-done entry for an address with no MAC
NO_MAC_THEN = "its MAC was not known when the brain tried"     # the re-offer, once the address is tied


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


def running_targets(channel, listed: set[str], blocks: bool = True) -> set[str]:
    """The targets of the timed actions running now (any actor), from `actions` when it is listed; `blocks` False:
    without the blocks (a block of an address does not cover an isolation of its device)."""
    if "actions" not in listed:
        return set()
    try:
        out = channel.call("actions")
    except ToolRefused:
        return set()
    live = out.get("live") if isinstance(out, dict) else None
    return {t for t in (norm_target(a.get("target")) for a in live or [] if isinstance(a, dict)
                        and (blocks or a.get("kind") != "block_ip")) if t}


def device_names_of(incident) -> set[str]:
    """Every name the agent knows for the incident's device: its address, the MACs its signals carry, its tie."""
    out = {norm_target(incident.host)} | incident_macs(incident)
    if getattr(incident, "device_mac", None):
        out.add(norm_mac(incident.device_mac))
    out.discard(None)
    return out


def held_isolate(channel, incident, ledger=None) -> dict | None:
    """The running `isolate_device` in the firewall's ledger (whoever started it: a person's own too) that holds the
    incident's device now: its target is the one MAC behind the incident's address (its lease and the neighbour table
    agree, or one of them alone names it), or the incident's host when that is a MAC. A block never holds a device (a
    bridged device still reaches its network); an unknown MAC, or a lease and a neighbour table that disagree
    (another device on the address), is not held. `ledger`: an `actions` answer already read this round. None when
    not held (or `actions` not granted)."""
    if ledger is None:
        if "actions" not in listed_names(channel):
            return None
        try:
            ledger = channel.call("actions")
        except ToolRefused:
            return None
    live = [a for a in (ledger.get("live") or []) if isinstance(a, dict) and a.get("kind") == "isolate_device"] \
        if isinstance(ledger, dict) else []
    if not live:
        return None                         # nothing isolated anywhere: no tie to read
    mac = norm_mac(incident.host)
    if mac is None:
        if norm_addr(incident.host) is None or "neighbours" not in listed_names(channel):
            return None                     # without the neighbour table the lease alone may name another device
        lease = triage._lease_row(channel, incident.host)
        macs = {norm_mac(lease.get("mac"))} if isinstance(lease, dict) else set()
        macs |= {norm_mac(m) for m in neighbour_macs(channel, incident.host)}
        macs.discard(None)
        if not macs:
            # Nothing ties the address, and the firewall says a running isolation's start flushed it (the isolated device
            # had it then): that isolation holds it.
            noted = _NOTED.get(norm_addr(incident.host))
            return next((a for a in live if noted is not None and a.get("id") == noted["action"]), None)
        if len(macs) != 1:
            return None                     # two devices claim the address: not held
        mac = next(iter(macs))
    return next((a for a in live if norm_mac(a.get("target")) == mac), None)


HELD_TAIL = ": nothing more to do while it runs."

# Evidence dated no later than this after another device's isolation began is that device's (an alert in flight
# when the isolation took hold).
EVIDENCE_MARGIN_S = 5
OTHER_DEVICE_WHY = "its evidence is from before "      # the not-done entry's why (person_should, the cause)
# At the verdict site, the codes whose evidence can be the device's on the address now.
VERDICT_CODES = tuple(dict.fromkeys(calibration.ATTACK_CODES + FALLBACK_CODES + ("ids.many", "login.failures",
                                                                                  "ban.local")))


def claim_of(channel, incident, mac: str | None, ledger=None, unknown_ok: bool = False) -> dict | None:
    """Another device A that the incident's address belongs to by the record: a running isolate of A that (i) the
    firewall says flushed the address (the `isolated` field of `neighbours`, `_NOTED`), or (ii) this incident itself
    isolated A once (its `acted`, any state) and A is isolated now. `mac` is the MAC the caller would act on now (the
    tie); A must differ from it. The newest such isolate: {"action", "mac", "since"} (since: its start, the
    firewall's clock), or None. `unknown_ok` (the refused raise below defense): the MAC on the address now may be
    unknown (None: no tie in this mode); then any such claim counts."""
    addr, mac = norm_addr(incident.host), norm_mac(mac)
    if addr is None or (mac is None and not unknown_ok):
        return None
    if ledger is None and "actions" in listed_names(channel):
        try:
            ledger = channel.call("actions")
        except (ChannelDown, ToolRefused):
            ledger = None
    live = [a for a in (ledger.get("live") or []) if isinstance(a, dict) and a.get("kind") == "isolate_device"] \
        if isinstance(ledger, dict) else []
    found = []
    # the note as the firewall gives it NOW (a read of this look; none where the mode does not grant the table)
    noted = None
    if "neighbours" in listed_names(channel):
        if time.monotonic() - _READ_AT.get(addr, float("-inf")) > NOTED_FRESH_S:
            neighbour_macs(channel, addr)       # not read in this look yet: read it now
        noted = _NOTED.get(addr)
    if noted is not None and noted["mac"] != mac and (not isinstance(ledger, dict) or any(
            a.get("id") == noted["action"] for a in live)):
        found.append({"action": noted["action"], "mac": noted["mac"], "since": noted["since"]})
    own = {m for a in getattr(incident, "acted", []) if a.get("kind") == "isolate_device"
           for m in (norm_mac(a.get("target")),) if m and m != mac}
    for a in live:
        since = a.get("created_at")
        if norm_mac(a.get("target")) in own and isinstance(since, (int, float)) and not isinstance(since, bool):
            found.append({"action": a.get("id"), "mac": norm_mac(a.get("target")), "since": float(since)})
    return max(found, key=lambda c: c["since"]) if found else None


def other_device(channel, incident, mac: str | None, ledger=None, unknown_ok: bool = False,
                 codes=None) -> dict | None:
    """The claim of another device (`claim_of`) when the incident's newest evidence is dated no later than that
    device's isolation began (+ EVIDENCE_MARGIN_S): the evidence is that device's, and the device on the address now
    (`mac`) is not acted on. Evidence after it (that device could not have sent it): None, the device there now is
    acted on; once that isolation ends, `claim_of` finds nothing. `codes`, the acting site's codes (as
    `_retry_rules`): only evidence of those can be the device's on the address now (a DNS burst or a mistyped login
    from it never makes it the sender of another's attack)."""
    claim = claim_of(channel, incident, mac, ledger, unknown_ok)
    if claim is None or incidents.judge_new(incident, claim["since"] + EVIDENCE_MARGIN_S + 1, None,
                                            list(codes) if codes is not None else None):
        return None
    return claim


def other_why(claim: dict, mac: str | None) -> str:
    """The not-done entry's why for the ruling's case: whose evidence, who holds the address now; with no tie read, that the device on it now may be another."""
    now = (f"another device ({mac}) holds the address now and was not isolated" if mac else
           "nothing was isolated (the device on the address now may be another)")
    return shorten(f"{OTHER_DEVICE_WHY}{claim['mac']} was isolated by action {claim['action']}; {now}", 300)


def other_entry(incident, claim: dict, mac: str | None, minutes: int) -> dict:
    """The not-done entry (about the address: a person should look at it). With the claim
    itself (`other`), so the reports can say whose the evidence is (`evidence_of`)."""
    return {"kind": "isolate_device", "target": norm_target(incident.host) or incident.host, "minutes": minutes,
            "why": other_why(claim, mac), "other": other_record(claim, mac)}


def other_record(claim: dict, mac: str | None) -> dict:
    return {"mac": claim["mac"], "action": claim["action"], "since": claim["since"], "now": mac}


def evidence_of(incident) -> str | None:
    """When the ruling said the incident's evidence is another device's, one line for the reports' model (the
    digest, the incident report): whose evidence it is, and that the device on the address now sent nothing that
    counted; None otherwise."""
    rec = next((e["other"] for e in reversed(incident.not_done) if isinstance(e.get("other"), dict)), None)
    if rec is None or not isinstance(rec.get("since"), (int, float)):
        return None
    # Only while the ruling's decision still stands: no evidence of the acting kinds newer than the other device's
    # isolation (+ the margin: the ruling's own judgement), and no isolate of the device on the address since (it
    # attacked on its own and was acted on: it is the sender now).
    now_mac = norm_mac(rec.get("now"))
    if now_mac is not None and any(a.get("kind") == "isolate_device" and norm_mac(a.get("target")) == now_mac
                                   for a in getattr(incident, "acted", [])):
        return None
    if incidents.judge_new(incident, rec["since"] + EVIDENCE_MARGIN_S + 1, None, list(VERDICT_CODES)):
        return None
    now = (f"{rec['now']} holds the address now" if rec.get("now") else "the device on the address now may be another")
    return (f"The evidence is from {rec.get('mac')}, isolated by action {rec.get('action')} at {when_text(rec['since'])};"
            f" {now} and sent nothing that counted: never name it as the sender.")


def held_line(a: dict) -> str:
    """The report's words for a device a running isolation holds."""
    who = f" by {a['actor']}" if a.get("actor") else ""
    exp = a.get("expires_at")
    until = when_text(exp) if isinstance(exp, (int, float)) and not isinstance(exp, bool) else None
    return (f"{a.get('target')} is already isolated{who}" + (f" until {until}" if until else "")
            + (f" (action {a['id']})" if a.get("id") is not None else "") + HELD_TAIL)


def untell_if_held(incident, urgent_told: bool | None = None) -> None:
    """The rule's message was refused because an isolation holds the device under the name the brain gave (the
    firewall decides where the brain cannot read the tie): the owner was not told, so its cause is not marked told; a
    later attempt (the device seen again, under another MAC say) is judged again by the firewall. And `urgent_told`
    goes back to what it was before that message (`urgent_told`, when given): an urgent the firewall refused as held
    was not sent (the digest's "already sent", the quiet flag of a later verdict)."""
    m = verdicts.HELD_RE.search(notices.LAST_REFUSAL[0] or "")
    if m:
        pending = getattr(incident, "rule_pending", None)
        if isinstance(pending, dict) and pending.get("told"):
            pending["told"] = []
        if urgent_told is not None:
            incident.urgent_told = urgent_told
        forget_held_no_mac(incident, m)


def forget_held_no_mac(incident, m=None) -> None:
    """The firewall refused a message about the incident's device as held (a running isolation holds it): "its MAC
    is not known" was the brain's blindness, not the device's state. No no_mac cause stays in the record (no rule or
    verdict retry is armed for it) and no "MAC not known" not-done row about the host. The look still counts (the
    brain cannot tell the held device's evidence from another's here: a new look comes as for any incident, on new
    codes or a grown score); `m`: the refusal's match (the action that holds it, for REFUSED_HELD)."""
    REFUSED_HELD[incident.id] = int(m.group(2).split()[1]) if m is not None else None     # not "told" either
    for name in ("rule_pending", "verdict_pending"):
        pending = getattr(incident, name, None)
        if isinstance(pending, dict) and pending.get("cause") == "no_mac":
            setattr(incident, name, None)
            log.event("no_mac_held", incident=incident.id, pending=name)
    host = norm_target(incident.host)
    incident.not_done = [e for e in incident.not_done if not (str(e.get("why") or "").startswith(NO_MAC_WHY)
                                                              and norm_target(e.get("target")) == host)]


# incident id -> the firewall's action that holds its device, for a message of this look the firewall refused as
# held (pipeline `_one` / `_no_verdict` read it)
REFUSED_HELD: dict[str, int | None] = {}


def note_hold(incident, a: dict, now: float) -> str:
    """A look that finds the device truly held records only what its report needs (one line in the incident's
    timeline) and leaves no latch behind: a later look, on evidence after the hold ends, runs the rules and tells as
    a first look would. Returns the line."""
    line = held_line(a)
    if not any(e.get("what") == line for e in incident.log):     # once per hold, not once per look
        incident.note(now, line)
    return line


def still_running(incident, now: float) -> set[str]:
    """What this incident started and is not over yet (by its own clock)."""
    return {a["target"] for a in incident.acted if not a["released"] and now < a["at"] + a["minutes"] * 60}


def isolating(incident, now: float) -> bool:
    """An isolate this incident started (by any path, under any name of the device) is
    in force: the incident is one host, so it is contained."""
    return any(a["kind"] == "isolate_device" and not a["released"] and now < a["at"] + a["minutes"] * 60
               for a in incident.acted)


def released_by_person(incident, now: float) -> set[str]:
    """What a person released of this incident's actions while it would still have run: the brain does not start it
    again for the same incident on the evidence the person saw. Not after evidence newer than the release
    (`rearm_after_release`: the entry is marked `rearmed`)."""
    return {a["target"] for a in incident.acted
            if a.get("person") and not a.get("rearmed") and now < a["at"] + a["minutes"] * 60}


PERSON_RELEASED = "a person released it for this incident: not started again while it would have run"
# An action the incident's permit (pipeline `Pipeline.permit`) did not allow at the moment it was to be carried
# out: a tester, a protected source, a person's decision about its evidence, a released target.
HELD_WHY = "held by the brain: "


def when_text(at: float) -> str:
    """A decision's time for a message, with its date (a time of day alone would hide a stamp far ahead)."""
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(at))


def rule_took(incident, kinds=("rule", "calibration")) -> bool:
    """Did a rule (the fallback's `rule`, the protected-host rule's `calibration`) start an action for this incident
    that still counts (not one a person released before newer evidence came)?"""
    return any(a["by"] in kinds and not a.get("rearmed") for a in incident.acted)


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
        ended = [a for a in inc.acted if a.get("kind") in ("isolate_device", "block_ip") and not a.get("released")
                 and now >= a["at"] + a["minutes"] * 60 and not a.get("expiry_rearmed")]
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
        if incidents.judge_new(inc, start, None, FALLBACK_CODES):
            inc.fallback = False
        inc.triaged_score = inc.defense_score = None
        inc.rearm_kind = "expiry"
        inc.rearmed = f"New evidence after {a['kind']} {a['target']} ended by itself: the rules may act again."
        log.event("rearmed_after_expiry", incident=inc.id, action=a.get("id"))
        out.append(inc)
    return out


def rearm_after_release(incidents_, now: float, person: tuple | None = None) -> list:
    """An open incident whose action a person released, and which has evidence newer than that release (the
    firewall's release time against its evidence times, by the second: `incidents.at_or_after`), is a case to look at
    again: the model triages it again, and a rule that already acted for it may act again when the new evidence is
    its own kind (the protected-host rule: `ids.severe` / `zeek.scan` newer than the release; the fallback:
    `ids.severe` or `ids.spread`). The released action no longer counts as "a person released it" for the device.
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
        if newer(FALLBACK_CODES):
            inc.fallback = False
        inc.triaged_score, inc.defense_score = None, None
        what = ", ".join(sorted({a["target"] for a in new}))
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


def covered_or_spared(entry: dict) -> bool:
    """A not-done action that needs nobody: the target is already covered (a running action, its device isolated), a
    person released it, or it is a tester, a protected host or the brain's own (never a target)."""
    why = str(entry.get("why") or "")
    return (why.startswith("already covered") or why == PERSON_RELEASED or why.startswith("its device ")
            or why.startswith(HELD_WHY)
            or why in (calibration.TESTER_WHY, calibration.PROTECTED_WHY, calibration.BRAIN_WHY)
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


def undone_headline(incident, entry: dict, rule: bool = False, alone: bool = True) -> str:
    """"NOT isolated <device>: <why> — a person should isolate it": the decisive words of a message, first. `rule`:
    a rule wanted it ("the rule could not act: …")."""
    verb = "isolated" if entry.get("kind") == "isolate_device" else "blocked"
    why = str(entry.get("why") or "")
    if why.startswith(REFUSED_PREFIX):
        why = f"the firewall refused it ({why.split('(', 1)[1].split(')', 1)[0]})"
    elif why == LIMIT_WHY:
        why = "the hourly action limit was reached"
    elif mode_gated(entry):
        why = f"{why.split(',')[0]}, where the brain may not act"
    why = f"the rule could not act: {why}" if rule else why
    target = norm_mac(entry.get("target"))
    # The host's address goes with a MAC only when that MAC is the host's (the rule's tie, its signals' or its
    # lease's MAC), or, the host's MAC unknown, when the message names no other MAC (`alone`).
    macs = {m for m in device_names_of(incident) if norm_mac(m)}
    own = rule or target is None or target in macs or (not macs and alone)
    # The device on the address is not the one the evidence is about: a person should look, not isolate it.
    tail = OTHER_TAIL if str(entry.get("why") or "").startswith(OTHER_DEVICE_WHY) else NOT_DONE_TAIL
    return f"NOT {verb} {device(incident, entry.get('target', '?'), own)}: {why} — {tail}"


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


def not_isolated_repeat(incident, entries) -> bool:
    """Would this "NOT isolated …" urgent say again what the incident's earlier one said, with nothing new since (no
    newer evidence, no device or reason it did not give)? One per incident unless something new happened."""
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
        inc.note(now, f"action {a['id']} ({a['kind']} {a['target']}) released "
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
    codes = calibration.ATTACK_CODES if rule == "protected" else FALLBACK_CODES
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
            "Add-ons → Brain, or defense ends after 20 quiet minutes.")


def fallback_applies(incident) -> bool:
    """ids.severe and ids.spread for the same inside host (not the box, not the merged noise incident)."""
    if norm_target(incident.host) is None or not all(c in incident.codes for c in FALLBACK_CODES):
        return False
    if incident.signals:                     # after a restart the signals are gone; the codes are the incident's own
        return all(any(s.code == c and s.host == incident.host for s in incident.signals) for c in FALLBACK_CODES)
    return True


def keep_rule(incident, answer: dict, mode: str) -> dict:
    """A verdict that comes after the rule acted does not undo it: a lower mode it asks for is not taken."""
    want = answer.get("mode")
    if (rule_took(incident) and want in MODE_ORDER and mode in MODE_ORDER
            and MODE_ORDER.index(want) < MODE_ORDER.index(mode)):
        return {**answer, "mode": "stay"}
    return answer



def _firewall_info(channel) -> dict:
    """`mode_get`'s answer ({} when the firewall cannot say)."""
    try:
        out = channel.call("mode_get", {})
    except (ChannelDown, ToolRefused):
        return {}
    return out if isinstance(out, dict) else {}


def person_mode_now(channel) -> str | None:
    """The mode a person set after the brain's raise (the firewall's `mode_get` says a person set a mode other than
    defense), or None. A put-back never moves the mode a person set, up or down."""
    try:
        info = _firewall_info(channel)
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
        self.verdict_retried: dict = {}     # the pipeline's (a new look's cause)
        self.elsewhere = None
        # (incident) -> its permit now (pipeline `Pipeline.permit`), asked immediately before every action (`_execute`)
        # and by the defense clock (`counts`); None (a caller without a pipeline): everything allowed.
        self.permit = None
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
        if gate(incident, answer, mode) is None:
            listed = listed_names(channel)
            if any(p.kind in listed for p in props):
                # An isolation is covered only by a running isolation, never by a block of the address (a block does not cut
                # the device off from its own network).
                blocks = not any(p.kind == "isolate_device" for p in props)
                running = running_targets(channel, listed, blocks) | still_running(incident, now) | \
                    self.running_elsewhere(now)
                if any(p.kind == "isolate_device" for p in props):
                    held_now = held_isolate(channel, incident)      # remembered when it covers the device
                    if held_now is not None:        # as below defense: its MAC and the host
                        running |= {norm_mac(held_now.get("target")), norm_target(incident.host)} - {None}
                if any(p.kind == "isolate_device" or norm_addr(p.target) == norm_addr(incident.host) for p in props) \
                        or (owner is not None and owner.needs_leases()):
                    lease = triage._lease_row(channel, incident.host)
                    neigh = neighbour_macs(channel, incident.host)
                    if address_mac(lease, neigh, incident.host)[1] is not None:
                        lease, neigh = None, set()      # two devices claim the address: no tie at all
                    tie = address_mac(lease, neigh, incident.host)[0]
                    # The verdict's own reading of the incident counts the other device's attack signals too (the model saw them and
                    # decides); a DNS burst alone still never makes that device the sender of this incident's attack.
                    claim = other_device(channel, incident, tie, codes=VERDICT_CODES) \
                        if any(
                        p.kind == "isolate_device" for p in props) else None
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
            if any(p.kind == "isolate_device" for p in props):
                held_now = held_isolate(channel, incident)
                if held_now is not None:
                    running |= {norm_mac(held_now.get("target")), norm_target(incident.host)} - {None}
        for d in decide(incident, answer, mode, listed=listed, running=running, lease=lease, owner=owner,
                        neighbours=neigh, ceiling=self.ceiling, other=other,
                        held={norm_mac(held_now.get("target")), norm_target(incident.host)} - {None}
                        if held_now is not None else ()):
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
                held = held_now if d.why == COVERED and own is None and held_now is not None and target in (
                    norm_mac(held_now.get("target")), norm_target(incident.host)) else None
                if held is not None:            # held by another's isolation: say so
                    lines.append(note_hold(incident, held, now))
                    self.covered_now = held     # the look is not counted (pipeline `_one`)
                elif own is not None:           # what was done already, said as done
                    lines.append(f"Done: {VERB.get(own['kind'], own['kind'])} {own['target']} for {own['minutes']} min"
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
                 said: str | None = None) -> str:
        """No model verdict for this incident (`cause`: what happened). Returns the mode afterwards. `said`: there is a
        verdict, and it took no action ("real, warn, no action"): the rule acts as it would without one, and says so."""
        self.quiet = False
        if incident.fallback or incident.protected_rule or not fallback_applies(incident) or tried_now(incident, now):
            return mode                     # one rule per incident, also when the protected-host rule came first
        if getattr(incident, "spared", False):
            incident.note(now, "a declared tester, a protected host or a person's mode change: the rule did not act")
            return mode                     # known from the firewall's mark, without the leases
        owner = owner or calibration.NOBODY
        why = "no model verdict" if said is None else f"the model said {said}"
        if owner.testers or owner.protected or owner.brain:  # a protected source is spared like a tester (the brain: framed)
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
        reason = FALLBACK_REASON if said is None else INSURANCE_REASON
        if setting == "notify":
            incident.note(now, f"{why}: the rule only notified (fallback = notify)")
            # The same NOT-done record as the other paths, so the re-offer after the device was isolated and freed sees this
            # one too.
            incident.not_doing({"kind": "isolate_device", "target": norm_target(host) or host,
                                "minutes": rule_minutes(self.ceiling), "why": NOTIFY_ONLY_WHY})
            title = "no model verdict" if said is None else f"the model said {said.split(',')[0]}"
            was, incident.urgent_told = incident.urgent_told, True
            sent = notify(channel, "urgent", f"Incident {incident.id}: rule ids.severe+ids.spread, {title}: a person should "
                                      f"isolate {host}",
                   (head if said is None else f"The model said {said}.")
                   + f" Rule ids.severe+ids.spread for {host}: a person should isolate {who(channel, host)} on the "
                   f"Actions page. A severe alert and a spreading pattern came from it (ids.severe, ids.spread). "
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
                entry = {"kind": "isolate_device", "target": tie or norm_target(host) or host,
                         "minutes": rule_minutes(self.ceiling), "why": f"the mode is {mode}, not defense"}
                claim = other_device(channel, incident, tie, unknown_ok=True, codes=FALLBACK_CODES)
                if claim is not None:
                    # The evidence is from before another device's isolation: never "a person should isolate" the device on the
                    # address now; told once with the ruling's words.
                    incident.rule_cause = "other_device"
                    entry = other_entry(incident, claim, tie, rule_minutes(self.ceiling))
                self.not_doing(incident, entry, rule=True)
                if not settle_rule(incident, "fallback", now, self.fw(now)):
                    return mode                 # this cause was told already
                if not_isolated_repeat(incident, [entry]):
                    log.event("not_isolated_not_repeated", incident=incident.id, by="fallback")
                    return mode                 # this incident's "NOT isolated" went out, nothing new since
                first = undone_headline(incident, entry, rule=True)
                about = isolate_about(channel, host)
                was, incident.urgent_told = incident.urgent_told, True
                sent = notify(channel, "urgent", f"Incident {incident.id}: {first}",
                              f"{first}. {head if said is None else f'The model said {said}.'} Rule ids.severe+ids.spread "
                              f"for {host} wanted defense and "
                              + ("did not raise it: " if verdicts.held(refusal) else "the firewall did not allow it: ")
                              + f"{shorten(' '.join(refusal.removeprefix(verdicts.HELD).split()), 200).rstrip('.')}. "
                              + (f"A person should look at {host}." if claim is not None else
                                 f"A person should isolate {who(channel, host)}.")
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
        listed = listed_names(channel)
        mac = norm_mac(host)
        if spared_now is not None:
            pass
        elif "isolate_device" not in listed:
            incident.rule_cause = "not_granted"
            steps.append("isolate_device is not granted, so nothing was isolated")
            tie = norm_mac(host) or (lambda t: norm_mac(t.get("mac")) if isinstance(t, dict) else None)(host_tie(channel, host))
            if tie:
                self.not_doing(incident, {"kind": "isolate_device", "target": tie, "minutes": rule_minutes(self.ceiling),
                                          "why": not_granted_why("isolate_device")}, rule=True)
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
            elif (claim := other_device(channel, incident, mac, codes=FALLBACK_CODES)) is not None:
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
                d = Decision(Proposal("isolate_device", mac, minutes, reason))
                done = self._execute(channel, incident, d, now, by="rule") is not None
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
                elif before != "defense" and (d.short or "") in (REFUSED_BY.format("tester"),
                                                                 REFUSED_BY.format("protected")):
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
        if not mark_told or self.quiet:
            return mode                         # this cause was told already: no second urgent
        undone = [e for e in self.undone if person_should(e)]
        if done or not undone:
            title = f"Incident {incident.id}: the rule ids.severe+ids.spread {'acted on' if done else 'did nothing for'} {host}"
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
                      f"{first}{head} Rule ids.severe+ids.spread for {host}: " + "; ".join(steps) + "."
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
                listed = listed_names(channel)
                why = ("not_listed" if r["kind"] not in listed else
                       "closed" if not inc.is_open(now) else    # e.g. while the agent was down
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
        A rule's action is not the model's to undo: it stays until it ends or a person releases it."""
        todo = [a for a in incident.acted if a["by"] == "model" and not a["released"] and a["id"]
                and now < a["at"] + a["minutes"] * 60]
        if not todo:
            return []
        listed = listed_names(channel)
        lines = []
        for a in todo:
            what = f"{a['kind']} {a['target']} (action {a['id']})"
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
            notify(channel, "warn", f"Incident {incident.id}: released {a['target']}",
                   f"released: it was a false alarm. A later look at incident {incident.id} found it a false alarm, so "
                   f"the brain ended {what} early.")
            lines.append(f"Released: {what} — it was a false alarm")
        return lines

    def _execute(self, channel, incident, d: Decision, now: float, *, by: str) -> str | None:
        """One tool call. Done: recorded, noted, notified (by="model"; the rule sends its own one notification),
        and the report's line returned. Refused: `d.why` says so (the caller records it), None is returned."""
        p = d.proposal
        target = norm_mac(p.target) if p.kind == "isolate_device" else norm_addr(p.target)
        permit = self.permit(incident) if self.permit is not None else None
        held = (not permit.may_act(target)) if permit is not None else target in released_by_person(incident, now)
        if held:
            # The one guard of every action (a verdict's, a rule's, a retry's): the incident's permit at this moment
            # (without a pipeline: a person's release only). Not a refusal a person can act on (no "NOT isolated … a person
            # should" for it).
            d.why = d.short = (PERSON_RELEASED if permit is None or permit.act else
                               shorten(HELD_WHY + permit.why_act(target), 300))
            log.event("defense_action_held", kind=p.kind, incident=incident.id,
                      why=permit.status if permit is not None else "released")
            incident.note(now, f"{p.kind} {target}: {d.why}")
            return None
        prev = [a["minutes"] for a in incident.acted if a.get("kind") == p.kind and a.get("expiry_rearmed")
                and (norm_target(a.get("target")) or a.get("target")) == target]
        if prev:
            # After an expiry re-arm the same action is twice as long, up to the ceiling, and never past MAX_MINUTES.
            cap = min(self.ceiling, MAX_MINUTES) if isinstance(self.ceiling, int) and self.ceiling >= 1 else MAX_MINUTES
            longer = min(max(p.minutes, 2 * max(prev)), cap)
            if longer != p.minutes:
                p = d.proposal = replace(p, minutes=longer)
        why = p.reason or "a real, urgent incident"
        # The model often starts its reason with the id the agent adds; the id is not repeated.
        while incident.id and why.startswith(incident.id):
            why = why[len(incident.id):].lstrip(" :-—") or "a real, urgent incident"
        asked = None
        try:
            try:
                out = channel.call(p.kind, {ARG_OF[p.kind]: target, "minutes": p.minutes,
                                            "reason": shorten(f"{incident.id}: {why}", REASON_MAX)})
            except ToolRefused as e:
                # Refused, not shortened, so the model knows what it got; the agent then asks once more at the ceiling, and the
                # report says both.
                m = CEILING_RE.search(str(e))
                top = int(m.group(1)) if m else self.ceiling
                if refusal_kind(str(e)) != "lifetime" or top is None or not 1 <= top < p.minutes:
                    raise
                log.event("defense_action_at_ceiling", kind=p.kind, asked=p.minutes, ceiling=top)
                asked, p.minutes = p.minutes, top
                out = channel.call(p.kind, {ARG_OF[p.kind]: target, "minutes": p.minutes,
                                            "reason": shorten(f"{incident.id}: {why}", REASON_MAX)})
        except ToolRefused as e:
            rule = refusal_kind(str(e))
            wait = passing_wait(rule, str(e))
            if rule in ("tester", "protected"):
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
                self.retries[incident.id] = {"kind": p.kind, "target": target, "minutes": p.minutes,
                                             "reason": p.reason, "by": by, "at": due, "tries": tries,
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
                incident.note(now, f"{p.kind} {target}: {d.why}")
                return None
            d.short = REFUSED_BY.format(rule)
            d.why = shorten(f"{d.short}: {' '.join(str(e).split())}", 300)
            incident.note(now, f"{p.kind} {target} {REFUSED_BY.format(rule)}")
            return None
        aid = out.get("id") if isinstance(out, dict) else None
        aid = aid if isinstance(aid, int) and not isinstance(aid, bool) and aid >= 1 else None
        at = float(self.seen(now))
        incident.did({"id": aid, "kind": p.kind, "target": target, "minutes": p.minutes, "at": at, "by": by,
                      "released": False})
        incident.defense = True
        what = f"{VERB[p.kind]} {target} for {p.minutes} min"
        incident.note(at, what + (f" (action {aid})" if aid else "") + (" by the rule" if by != "model" else ""))
        # The per-action urgent message is the firewall's own (it holds the kind, the target, the time and this reason,
        # and its budget is actions_per_hour): no copy from here.
        return (f"Done: {p.text()}" + (f" (action {aid})" if aid else "")
                + (f" — {asked} min was refused (lifetime): {p.minutes} min is the firewall's ceiling" if asked else ""))
