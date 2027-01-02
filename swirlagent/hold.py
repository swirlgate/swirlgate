"""Is the device held: which running actions hold the incident's device, and what the reports say about it.

"Held" here is the firewall's ledger (`actions`): a running `isolate_device` of the one MAC behind the incident's
address, whoever started it (`held_isolate`), the targets every running action covers (`running_targets`), and what
this incident itself started and has not ended (`still_running`, `isolating`, `released_by_person`). A block never
holds a device. This is not the person's hold of a mode or of an incident's evidence (those are the pipeline's), and
not a verdict's "covered" test (`defense.decide`).
"""
from __future__ import annotations

from . import boxclock, device, log, notices, triage
from .channel import ToolRefused
from .device import NO_MAC_WHY, listed_to_act, neighbour_macs, norm_addr, norm_mac, norm_target, sees_now
from .loop import when_text


BLOCKS = ("block_ip", "block_pair")       # the kinds that leave a device on its own network: neither covers an isolation


def lease_mac_usable(channel, mac: str | None) -> bool:
    """May the lease's MAC stand for the device on the address? Yes where the neighbour table confirms it
    (host_tie), or where that MAC is not isolated now. A lease MAC that a running isolation holds may be another
    device's than the one sending (an attacker on an isolated device's address): then the address goes, and the
    firewall ties it to the device on it now."""
    if mac is None or sees_now(channel):
        return True
    return mac not in running_targets(channel, listed_to_act(channel), blocks=False)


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
                        and (blocks or a.get("kind") not in BLOCKS)) if t}


def held_isolate(channel, incident, ledger=None) -> dict | None:
    """The running `isolate_device` in the firewall's ledger (whoever started it: a person's own too) that holds the
    incident's device now: its target is the one MAC behind the incident's address (its lease and the neighbour table
    agree, or one of them alone names it), or the incident's host when that is a MAC. A block never holds a device (a
    bridged device still reaches its network); an unknown MAC, or a lease and a neighbour table that disagree
    (another device on the address), is not held. `ledger`: an `actions` answer already read this round. None when
    not held (or `actions` not granted)."""
    if ledger is None:
        if "actions" not in listed_to_act(channel):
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
        if norm_addr(incident.host) is None or "neighbours" not in listed_to_act(channel):
            return None                     # without the neighbour table the lease alone may name another device
        lease = triage._lease_row(channel, incident.host)
        macs = {norm_mac(lease.get("mac"))} if isinstance(lease, dict) else set()
        macs |= {norm_mac(m) for m in neighbour_macs(channel, incident.host)}
        macs.discard(None)
        if not macs:
            # Nothing ties the address, and the firewall says a running isolation's start flushed it (the isolated device
            # had it then): that isolation holds it.
            noted = device._NOTED.get(norm_addr(incident.host))
            return next((a for a in live if noted is not None and a.get("id") == noted["action"]), None)
        if len(macs) != 1:
            return None                     # two devices claim the address: not held
        mac = next(iter(macs))
    return next((a for a in live if norm_mac(a.get("target")) == mac), None)


HELD_TAIL = ": nothing more to do while it runs."


def held_line(a: dict) -> str:
    """The report's words for a device a running isolation holds."""
    who = f" by {a['actor']}" if a.get("actor") else ""
    exp, left = a.get("expires_at"), a.get("seconds_left")
    # The time left, when the firewall says it (its wall clock can be wrong while the action still ends on time); else the
    # end as a clock time.
    if isinstance(left, (int, float)) and not isinstance(left, bool):
        until = f", {max(1, -(-int(left) // 60))} min left"
    elif isinstance(exp, (int, float)) and not isinstance(exp, bool):
        until = f" until {when_text(exp)}"
    else:
        until = ""
    return (f"{a.get('target')} is already isolated{who}" + until
            + (f" (action {a['id']})" if a.get("id") is not None else "") + HELD_TAIL)


def note_held_refusal(incident, m) -> None:
    """The firewall refused a message about the incident's device as held (`m`: verdicts.HELD_RE's match): who holds it
    goes in the incident's timeline, once per hold. The report and the digest then say that the device is held, where the
    owner had no message."""
    when = f"{m.group(4)} min left" if m.group(4) else f"until {m.group(3)}"
    held = f"{m.group(1)} is already isolated (the firewall's {m.group(2)}, "
    if not any(str(e.get("what") or "").startswith(held) for e in incident.log):
        incident.note(boxclock.CLOCK.now(), f"{held}{when})" + HELD_TAIL)


def untell_if_held(incident, urgent_told: bool | None = None) -> None:
    """The rule's message was refused because an isolation holds the device under the name the brain gave (the
    firewall decides where the brain cannot read the tie): the owner was not told, so its cause is not marked told; a
    later attempt (the device seen again, under another MAC say) is judged again by the firewall. And `urgent_told`
    goes back to what it was before that message (`urgent_told`, when given): an urgent the firewall refused as held
    was not sent (the digest's "already sent", the quiet flag of a later verdict)."""
    from . import verdicts      # here, not at the top: `verdicts` imports `defense`, which imports this module
    m = verdicts.HELD_RE.search(notices.LAST_REFUSAL[0] or "")
    if m:
        note_held_refusal(incident, m)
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


def still_running(incident, now: float, blocks: bool = True) -> set[str]:
    """What this incident started and is not over yet (by its own clock); `blocks` False: without the blocks (a block of
    an address does not cover an isolation of its device)."""
    return {a["target"] for a in incident.acted if not a["released"] and now < a["at"] + a["minutes"] * 60
            and (blocks or a["kind"] not in BLOCKS)}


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
