"""The rule for attacks on protected hosts, like the rule that acts without a verdict, but with a model verdict
present.

When the verdict for an incident whose host is an inside address, neither protected nor a declared tester, comes
while that host's `ids.severe` or `zeek.scan` signal (a scan from inside counts the same) names a protected
destination (its `targets`), and the model said `real` or `unclear` without an action that would isolate it, the
agent upgrades the answer to severity `urgent` and isolates the host for OVERRIDE_MINUTES: below defense it first
raises the mode with `mode_set` (a refusal, `may_enter` below defense, ends it there: the urgent notification says
a person should isolate the host). The action is recorded `by="calibration"` and logged `calibration_override`; the
verdict's report and the incident's timeline say "the rule for attacks on protected hosts acted; the model said
…". `false_alarm` from the model is respected, and so is an action of the model's own that the gate will take (or
will take once the raised mode re-triages it). A tester, never. Everything below still holds: the firewall refuses
what it refuses, and a refusal is reported.

Without a verdict (the model is not set, down, refusing, hung, or the hourly triage limit was reached) the same
rule acts from `without_verdict` (before any verdict, as a hold, where ruleshold.py says so): the same exceptions and limits, the reason ending "; no model verdict", one
urgent notification of its own ("the rule for attacks on protected hosts acted on <host>"), at most once per
incident (`Incident.protected_rule`). With `[brain] fallback = "notify"` it only notifies that a person should
isolate the host. A verdict that comes later for the same incident does not take the rule again; a later
`false_alarm` releases only the model's own actions, and this rule's hold runs out."""
from __future__ import annotations

from . import calibration, defense, log, triage, verdicts

OVERRIDE_MINUTES = 30
OVERRIDE_REASON = "rule: severe IDS alerts at a protected host"
SCAN_REASON = "rule: an inside scan of a protected host"        # zeek.scan counts like ids.severe
HEAD = "The rule for attacks on protected hosts acted"
HEAD_TRIED = "The rule for attacks on protected hosts wanted to act"     # when nothing started
NO_VERDICT = "; no model verdict"                                 # the reason's tail without a verdict


def _ids_hit(incident, found: list[str]) -> bool:
    """Did an `ids.severe` signal (rather than only a `zeek.scan`) name one of the protected targets?"""
    return any(s.code == "ids.severe" and s.host == incident.host and isinstance(s.facts, dict)
               and set(s.facts.get("targets") or []) & set(found) for s in incident.signals)


def reason_of(incident, found: list[str]) -> str:
    """The reason the rule's action carries: what the incident's host did to the protected hosts `found`."""
    return OVERRIDE_REASON if _ids_hit(incident, found) else SCAN_REASON


def _model_acts(incident, answer: dict, mode: str, lease: dict | None) -> bool:
    """The model's own verdict isolates or blocks the host: now (defense), or after the mode it asked for. Closing one
    path of the host does neither: the rules isolate all the same."""
    if answer.get("verdict") != "real" or answer.get("severity") != "urgent":
        return False
    if mode != "defense" and answer.get("mode") != "defense":
        return False
    mine = {incident.host.lower()}
    if isinstance(lease, dict):
        mine |= {str(lease.get("ip", "")).lower(), str(lease.get("mac", "")).lower()}
    return any(defense.norm_target(p.target) in mine for p in defense.proposals(answer))


def targets(incident, answer: dict, mode: str, owner: calibration.Owner, lease: dict | None,
            macs: dict | None = None) -> list[str]:
    """The protected destinations that make the rule act on this verdict, or [] when it does not apply."""
    if answer.get("verdict") not in ("real", "unclear") or defense.norm_target(incident.host) is None:
        return []
    if getattr(incident, "spared", False):
        return []
    if owner.spared(incident.host, lease) is not None:          # a tester, or a protected host as the source
        return []
    found = calibration.protected_targets(incident, owner, macs)
    if not found or _model_acts(incident, answer, mode, lease):
        return []
    return found


def run(dfn, channel, incident, answer: dict, mode: str, now: float,
        owner: calibration.Owner | None) -> tuple[str, dict, list[str]] | None:
    """Returns (the mode afterwards, the answer to report, the report's lines), or None when the rule does not act."""
    owner = owner or calibration.NOBODY
    if (not owner.protected or answer.get("verdict") not in ("real", "unclear") or incident.protected_rule
            or defense.rule_took(incident, ("rule",)) or defense.tried_now(incident, now)  # once per incident
            or defense.isolating(incident, now)):   # the verdict isolated it (by MAC, the host untied)
        return None
    lease = defense.host_tie(channel, incident.host)        # the neighbour table for a static-address host
    macs = triage.lease_macs(channel) if owner.protected.macs else {}
    found = targets(incident, answer, mode, owner, lease, macs)
    if not found:
        return None
    held = defense.held_isolate(channel, incident)
    if held is not None:            # truly held now (an isolation of its MAC): say who, no latch
        dfn.covered_now = held
        return mode, answer, [defense.note_hold(incident, held, now)]
    host = incident.host
    said = defense.said_of(answer)
    incident.protected_rule = True                          # once per incident, with or without a verdict
    log.event("calibration_override", incident=incident.id, verdict=answer["verdict"], severity=answer["severity"])

    ids = _ids_hit(incident, found)
    lines = [f"{HEAD}: {host} {'sent severe IDS alerts at' if ids else 'scanned'} protected {', '.join(found)}; "
             f"the model said {said}."]
    upgraded = {**answer, "severity": "urgent", "mode": "stay"}
    mark, before = len(dfn.undone), len(incident.acted)
    mode, more = _act(dfn, channel, incident, mode, now, lease, OVERRIDE_REASON if ids else SCAN_REASON)
    if dfn.quiet:
        defense.settle_rule(incident, "protected", now, dfn.fw(now))
        return mode, answer, more
    # The note says what the rule did, so it must not say "acted" before the rule has tried.
    did = "acted" if len(incident.acted) > before else "wanted to act"
    incident.note(now, f"the rule for attacks on protected hosts {did}; the model said {said}")
    if incident.rule_cause == "release" and len(incident.acted) == before:
        upgraded = {**upgraded, "severity": answer.get("severity", "urgent")}
    if len(incident.acted) == before:
        lines[0] = HEAD_TRIED + lines[0][len(HEAD):]     # "acted" only when an action started
    if not defense.settle_rule(incident, "protected", now, dfn.fw(now)):
        del dfn.undone[mark:]                   # this cause was told already: no second urgent
        upgraded = {**upgraded, "severity": answer.get("severity", "urgent")}
    return mode, upgraded, lines + more


def _act(dfn, channel, incident, mode: str, now: float, lease: dict | None, reason: str,
         hold: str | None = None) -> tuple[str, list[str]]:
    """Raise to defense (a refusal ends it there) and isolate the host for OVERRIDE_MINUTES. Returns the mode and
    the lines saying what happened. `hold`: the rule holds first (ruleshold.py), with this reason."""
    host = incident.host
    lines: list[str] = []
    before = mode
    dfn.quiet = False
    incident.rule_cause = None                              # None = its effect is in force
    if incident.tester or incident.protected_src:
        # A host already known as a declared tester's or a protected host's device is never raised for
        # (the callers check it first; this is the last door: no second raise after a put-back that failed)
        lines.append(f"{host} is {'a declared tester' if incident.tester else 'a protected host'}: nothing was done.")
        return mode, lines
    if mode != "defense":
        # The ruling before the raise (as on the refused path): evidence that is another device's (its isolation began
        # after it) raises nothing. Below defense only what this mode reads can say so (the incident's own isolate of that
        # device; the firewall's note comes with the neighbour table, i.e. in defense).
        pre = defense.norm_mac(host) or (defense.norm_mac(lease.get("mac")) if isinstance(lease, dict) else None)
        pre = pre if defense.norm_mac(host) or defense.lease_mac_usable(channel, pre) else None
        claim = defense.other_device(channel, incident, pre, unknown_ok=True, codes=calibration.ATTACK_CODES)
        if claim is not None:
            incident.rule_cause = "other_device"
            entry = defense.other_entry(incident, claim, pre, defense.rule_minutes(dfn.ceiling))
            lines.append(f"Nothing was isolated and the mode was not raised: {entry['why'][0].lower()}"
                         f"{entry['why'][1:]}. A person should look at {host}.")
            dfn.not_doing(incident, entry, rule=True)
            return mode, lines
        seq = defense.mode_seq(channel)
        refusal = verdicts._mode_set(channel, "defense", f"{incident.id}: {hold or reason}")
        if refusal is not None:
            incident.rule_cause = defense.raise_cause(refusal)
            incident.note(now, "the rule for attacks on protected hosts wanted defense: "
                          + ("held back (old evidence)" if verdicts.held(refusal) else "not permitted"))
            said = refusal[len(verdicts.HELD):] if verdicts.held(refusal) else refusal
            lines.append(("It wanted defense and did not raise it: " if verdicts.held(refusal) else
                          "It wanted defense and the firewall did not allow it: ")
                         + f"{defense.shorten(' '.join(said.split()), 200).rstrip('.')}. A person should isolate "
                         f"{defense.who(channel, host)}.")
            # Nothing was done, so the message leads with "NOT isolated <device>" (the firewall adds
            # the MAC the brain may not read in this mode), never "the rule … acted"
            # The lease's MAC only where it can stand for the device on the address now
            mac = defense.norm_mac(host) or (defense.norm_mac(lease.get("mac")) if isinstance(lease, dict) else None)
            mac = mac if defense.norm_mac(host) or defense.lease_mac_usable(channel, mac) else None
            claim = defense.other_device(channel, incident, mac, unknown_ok=True, codes=calibration.ATTACK_CODES)
            if claim is not None:
                # The evidence is from before another device's isolation began: never "a
                # person should isolate" the device on the address now; the ruling's words, told once
                incident.rule_cause = "other_device"
                entry = defense.other_entry(incident, claim, mac, defense.rule_minutes(dfn.ceiling))
                lines[-1] = lines[-1].rsplit(" A person should isolate ", 1)[0] + f" A person should look at {host}."
                dfn.not_doing(incident, entry, rule=True)
                return mode, lines
            dfn.not_doing(incident, {"kind": "isolate_device", "target": mac or defense.norm_target(host) or host,
                                     "minutes": defense.rule_minutes(dfn.ceiling),
                                     "why": f"the mode is {mode}, not defense"}, rule=True)
            return mode, lines
        put_back = defense.put_back_of(channel, seq)
        if put_back is not None:
            # The raise let the agent read the host's tie: a declared tester's or a protected host's device
            # (by MAC): nothing is done, as when the firewall refuses it; the line says what became of
            # the raise (put back, kept for another incident, or not put back)
            lines.append(defense.put_back_line(put_back, host))
            return put_back.mode, lines
        mode = "defense"
        incident.note(now, "mode raised to defense by the rule for attacks on protected hosts")
        lines.append("Mode raised to defense by the rule.")
        # The tie read before the raise was the mode's (in monitoring the plain lease); read it
        # again with defense's grants before anything is isolated
        lease = defense.host_tie(channel, host)
    incident.defense = True
    if defense.contain_kind(host) == "block_ip":
        done, _, said = dfn.block_client(
            channel, incident, host, now, hold or reason, hold, by="rule" if hold else "calibration",
            held_first=(defense.rule_minutes(dfn.ceiling), reason, "calibration") if hold else None)
        lines.append(said[0].upper() + said[1:] + (f", by the rule. {defense.RELEASE_HINT}" if done else
                                                   f". A person should look at {host}."))
        return mode, lines
    listed = defense.listed_to_act(channel)
    mac = defense.norm_mac(host) or (defense.norm_mac(lease.get("mac")) if isinstance(lease, dict) else None)
    if mac is None:
        # The tie was read before the mode was raised, when the mode's grants may not hold
        # `leases`/`neighbours`; defense's grants may: read it again now
        tie = defense.host_tie(channel, host)
        mac = defense.norm_mac(tie.get("mac")) if isinstance(tie, dict) else None
    if lacks := defense.lacking(listed, hold):
        incident.rule_cause = "not_granted"
        lines.append(f"{lacks} is not granted, so nothing was isolated. A person should isolate {host}.")
        if mac is not None:
            dfn.not_doing(incident, {"kind": "isolate_device", "target": mac, "minutes": defense.rule_minutes(dfn.ceiling),
                                     "why": defense.not_granted_why(lacks)}, rule=True)
    elif mac is None and (held := defense.held_isolate(channel, incident)) is not None:
        # Read in defense, the address is held (a running isolation flushed it): the held line,
        # no latch, nothing for a person, no message (the callers return); the look is not counted (pipeline `_one`)
        lines.append(defense.note_hold(incident, held, now))
        incident.protected_rule = False
        dfn.covered_now, dfn.quiet = held, True
    elif mac is None:
        incident.rule_cause = "no_mac"
        lines.append(f"The MAC of {host} is not known {defense.why_no_mac(listed, host)}, so nothing was isolated. "
                     "A person should isolate it.")
        dfn.not_doing(incident, defense.no_mac(incident, host, listed, defense.rule_minutes(dfn.ceiling)), rule=True)
    elif (claim := defense.other_device(channel, incident, mac, codes=calibration.ATTACK_CODES)) is not None:
        # The evidence is from before another device's isolation began: it is that device's;
        # the one on the address now is not isolated on it
        incident.rule_cause = "other_device"
        entry = defense.other_entry(incident, claim, mac, defense.rule_minutes(dfn.ceiling))
        lines.append(f"Nothing was isolated: {entry['why'][0].lower()}{entry['why'][1:]}. A person should look at "
                     f"{host}.")
        dfn.not_doing(incident, entry, rule=True)
    elif mac in defense.running_targets(channel, listed) | defense.still_running(incident, now):
        held = defense.held_isolate(channel, incident) if mac not in defense.still_running(incident, now) else None
        if held is not None and defense.norm_mac(held.get("target")) == mac:
            lines.append(defense.note_hold(incident, held, now))
            incident.protected_rule = False     # no latch: a look after the hold ends runs the rule again
            dfn.covered_now = held              # and the look is not counted (pipeline `_one`)
        else:
            lines.append(f"{mac} is already isolated by a running action.")
    else:          # past the hourly limit too: the firewall refuses it and names the device to the owner
        minutes = defense.rule_minutes(dfn.ceiling)             # 30, or the firewall's ceiling when lower
        d = defense.Decision(defense.Proposal("isolate_device", mac, defense.HOLD_MINUTES if hold else minutes,
                                              hold or reason))
        done = dfn._execute(channel, incident, d, now, by="rule" if hold else "calibration",
                            held_first=(minutes, reason, "calibration") if hold else None)
        if done is not None:
            lines.append(f"{done}, by the rule. {defense.RELEASE_HINT}")
        elif (d.short or "").startswith("already covered"):
            lines.append(f"{mac}: {d.short}.")
            dfn.not_doing(incident, {"kind": "isolate_device", "target": mac, "minutes": minutes, "why": d.short},
                          rule=True)
        elif (d.short or "").startswith(defense.HELD_WHY) or d.short == defense.PERSON_RELEASED:
            incident.rule_cause = "release" if d.short == defense.PERSON_RELEASED else "hold"
            lines.append(f"{mac}: {d.short.removeprefix(defense.HELD_WHY)}.")
            dfn.not_doing(incident, {"kind": "isolate_device", "target": mac, "minutes": minutes, "why": d.short},
                          rule=True)
        else:
            short = d.short or d.why
            if before != "defense" and defense.firewall_spared({"why": short}) is not None:
                # The agent could not tell (the firewall's mark missing, an older firewall): the firewall
                # did. The rule raised defense for nothing: the mode goes back, and the incident is the spared kind
                mode = _put_back(channel, incident, before, now, short)
                dfn.not_doing(incident, {"kind": "isolate_device", "target": mac, "minutes": minutes, "why": short},
                              rule=True)
                lines.append(f"{mac} is {'a declared tester' if 'tester' in short else 'a protected host'}: nothing "
                             f"was done, and " + (f"the mode went back to {mode}." if mode != "defense"
                                                     else "the raise could not be put back."))
                return mode, lines
            dfn.not_doing(incident, {"kind": "isolate_device", "target": mac, "minutes": minutes,
                                     "why": short}, rule=True)
            lines.append(f"Isolating {mac}: {d.why}. A person should look at {host}.")
    return mode, lines


def _put_back(channel, incident, mode: str, now: float, why: str, outcome: list | None = None,
              whose: str = "the rule's") -> str:
    """The mode the rule raised from, set again (the brain may always go down); the incident marked as a
    tester's or a protected host's. Returns the mode now; `outcome`, when given, gets the lowering's
    outcome appended (defense.put_back_outcome). `whose`: whose isolate the firewall refused."""
    if "tester" in why:
        incident.tester = True
    else:
        incident.protected_src = True
    kind = "tester" if "tester" in why else "protected"
    if defense.spared_why(incident) != kind:                # kept until a removal (its target, if
        incident.fw_spared = {"why": kind, "target": None}  # _execute saw the refusal)
    person = defense.person_mode_now(channel)
    # A person set a mode after the raise: the put-back does nothing, the person's mode stands
    refusal = f"{verdicts.LOWER_HELD}a person set {person}" if person is not None else \
        verdicts._mode_set(channel, mode, f"{incident.id}: {whose} target is "
                           + ("a declared tester" if "tester" in why else "a protected host"))
    log.event("rule_raise_put_back", incident=incident.id, mode=mode, ok=refusal is None)
    result = defense.put_back_outcome(refusal)
    if outcome is not None:
        outcome.append(result)
    incident.note(now, f"the firewall refused {whose} isolate ({why}): " + {
        "landed": f"mode back to {mode}", "person": f"{defense.person_set_mode(refusal)} stays, a person set it",
        "kept": "defense stays, another incident needs it",
        "failed": f"the raise could not be put back ({defense.shorten(refusal or '', 100)})"}[result])
    if result == "person":
        return defense.person_set_mode(refusal)     # the mode a person set runs
    return mode if refusal is None else "defense"


def protected_hit(channel, incident, owner: calibration.Owner) -> tuple[list[str], dict | None]:
    """The protected hosts this incident's inside host attacked (ids.severe or zeek.scan), and its tie (lease or
    neighbour row); ([], …) when the rule cannot apply: no protected list, not an inside host, a tester or a
    protected host as the source."""
    if not owner.protected or defense.norm_target(incident.host) is None:
        return [], None
    if not any(c in incident.codes for c in calibration.ATTACK_CODES):
        return [], None
    if getattr(incident, "spared", False):        # a tester or protected host (the firewall's mark too)
        return [], None
    lease = defense.host_tie(channel, incident.host)
    if owner.spared(incident.host, lease) is not None:
        return [], lease
    macs = triage.lease_macs(channel) if owner.protected.macs else {}
    return calibration.protected_targets(incident, owner, macs), lease


def without_verdict(dfn, channel, incident, mode: str, now: float, owner: calibration.Owner | None,
                    setting: str, cause: str, *, hold: bool = False, model: bool = True) -> tuple[str, list[str]]:
    """The rule for attacks on protected hosts when the model gave no verdict (`cause`, the agent's words).
    Returns the mode afterwards and the protected targets it saw ([] when the rule did not apply). `hold`: the rule
    holds first (ruleshold.py): the same conditions, for defense.HOLD_MINUTES, and no message of its own when it did
    (the firewall's says it); `model`: a model is there to give the verdict that follows."""
    owner = owner or calibration.NOBODY
    found, lease = protected_hit(channel, incident, owner)
    if not found or incident.protected_rule or defense.rule_took(incident, ("rule",)) or defense.tried_now(incident, now):
        return mode, found
    held = defense.held_isolate(channel, incident)
    if held is not None:
        # A running isolation of its MAC holds the device now (a person's own, say): the rule
        # neither raises nor isolates nor asks a person to; it says who holds it and sets no latch
        defense.note_hold(incident, held, now)
        return mode, found
    incident.protected_rule = True
    host = incident.host
    ids = _ids_hit(incident, found)
    what = f"{host} {'sent severe IDS alerts at' if ids else 'scanned'} protected {', '.join(found)}"
    # "No model looked at this" only when none had; else say why the rule did not wait this time
    looked = isinstance(getattr(incident, "verdict", None), dict) and incident.verdict.get("verdict") is not None
    head = (f"The model had looked at it earlier; this time: {cause}." if looked
            else f"No model looked at this: {cause}.")
    head = "The rule wanted to hold it before the model looks." if hold else head
    log.event("protected_rule_without_verdict", incident=incident.id, setting=setting)
    if setting == "notify":
        incident.note(now, "no model verdict: the rule for attacks on protected hosts only notified (fallback = notify)")
        incident.not_doing({"kind": "isolate_device", "target": defense.norm_target(host) or host,       # as above
                            "minutes": defense.rule_minutes(dfn.ceiling), "why": defense.NOTIFY_ONLY_WHY})
        was, incident.urgent_told = incident.urgent_told, True
        sent = defense.notify(channel, "urgent", f"Incident {incident.id}: protected-host rule, no model verdict: a person should "
                                          f"isolate {host}",
                       f"{head} The rule for attacks on protected hosts: {what}. A person should isolate "
                       f"{defense.who(channel, host)} on the Actions page. Nothing was done.{defense.cut_note(incident)}{defense.rearm_line(incident)}",
                       about=defense.isolate_about(channel, host), device=host)
        if not sent:
            defense.untell_if_held(incident, was)       # refused as held: not sent
        return mode, found
    reason = reason_of(incident, found) + NO_VERDICT
    held_as = defense.hold_reason(reason_of(incident, found).removeprefix("rule: "), model) if hold else None
    before = len(incident.acted)
    mark = len(dfn.undone)
    seq = defense.mode_seq(channel)
    mode, lines = _act(dfn, channel, incident, mode, now, lease, reason, held_as)
    # The note says what the rule did, so it must not say "acted" before the rule has tried.
    incident.note(now, ("before the model looked" if hold else "no model verdict") + ": the rule for attacks on protected hosts "
                  + ("acted" if len(incident.acted) > before else "wanted to act"))
    put_back = defense.put_back_of(channel, seq)
    if not defense.settle_rule(incident, "protected", now, dfn.fw(now)) or dfn.quiet:
        del dfn.undone[mark:]                   # this cause was told already: nothing more
        return mode, found                      # or the device is held (found after the raise): nothing
    if hold and len(incident.acted) > before:
        return mode, found
    # Only an action this call started is "the rule acted on <MAC>" (an earlier one, of a decision a person
    # made since, is not; an isolate the firewall refused started nothing)
    acted = defense.acted_about(incident, "calibration") if len(incident.acted) > before else None
    # A refused defense (shadow mode) is not done too: a person's job
    undone = [e for e in dfn.undone if defense.person_should(e) or (e.get("rule") and defense.mode_gated(e))]
    about = None
    if undone and acted is None:                    # what was NOT done, first
        first = defense.undone_headline(incident, undone[-1], rule=True)
        title, text = f"Incident {incident.id}: {first}", f"{first}. {head} {HEAD_TRIED}: {what}. " + " ".join(lines)
        about = defense.isolate_about(channel, host)
        if defense.not_isolated_repeat(incident, undone):
            # This incident's "NOT isolated" urgent already went out (the verdict's, say), nothing new since;
            # the rule did nothing here (no action of its own), so nothing else is lost
            log.event("not_isolated_not_repeated", incident=incident.id, by="rule")
            return mode, found
    else:
        mac = defense.acted_device(incident, "calibration", host) if acted else host
        title = (f"Incident {incident.id}: the protected-host rule isolated {mac} (address {host})" if mac != host
                 else f"Incident {incident.id}: the rule for attacks on protected hosts "
                 f"{'acted on' if acted else 'did nothing for'} {host}")        # put back, nothing done
        text = f"{head} {HEAD if acted else HEAD_TRIED}: {what}. " + " ".join(lines)
    text += defense.cut_note(incident) + defense.rearm_line(incident)
    if incident.tester:                                 # the firewall said tester: no message (the owner)
        log.event("notify_not_sent_tester", incident=incident.id, severity="urgent")
        return mode, found
    if acted and incident.rearm_kind == "expiry":
        # An expiry re-arm whose action started: the firewall's own "Isolated … (the brain)" is
        # the owner's signal; the brain writes the journal line and the incident note only
        incident.note(now, f"the rule acted again (action {acted.get('action')}) after its action ended by itself")
        log.event("expiry_rearm_acted", incident=incident.id, by="rule")
        return mode, found
    released_only = acted is None and (incident.rule_pending or {}).get("cause") == "release"
    # A protected source whose raise was put back (nothing done): told as any incident, a warn
    # Only for a put-back of THIS rule's raise that really took the mode down
    severity = "warn" if released_only or (put_back is not None and put_back.outcome == "landed") else "urgent"
    was = incident.urgent_told
    if severity == "urgent":
        incident.urgent_told = True
    sent = defense.notify(channel, severity, title, text,
                          about=None if released_only else (acted or about or defense.isolate_about(channel, host)),
                          # A full budget for messages about actions never drops the rule's Done message
                          plain_on_dup=True,
                          device=defense.acted_device(incident, "calibration", host) if acted else host)
    if not sent:
        defense.untell_if_held(incident, was)           # an urgent refused as held was not sent
    if sent and undone and acted is None:
        defense.not_isolated_told(incident, undone, also=[(about or {}).get("isolate"), host])  # the rule's: its host
    return mode, found
