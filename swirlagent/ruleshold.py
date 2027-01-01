"""The rule's hold: a rule isolates first, for five minutes, and the model's verdict decides how that ends.

Where the fallback rule or the rule for attacks on protected hosts applies to an incident, and the firewall can lengthen
a running action (`possible`), the rule does not wait for a verdict: it isolates the host for HOLD_MINUTES before the
model is asked (`Pipeline._hold_first`; the conditions, the exceptions and the raise of the mode are the rules' own). Then:

- `real`: lengthened to the rule's minutes, or to the minutes the model gave for that device when the gate allows them;
- `unclear`: lengthened to the rule's minutes when a protected host was the target; else it runs out, and one warn asks
  a person to look;
- `false_alarm`: released at once, and one info says why. Had the rule waited for the verdict, the device would not have
  been cut off at all, so the release gives away nothing that waiting would have kept. When a protected host was the target
  it is not released and runs out: a model can be talked into a false alarm by text a device chose, and there the five
  minutes do not depend on it. It also runs out when the firewall does not release it. Either way the rule holds the
  incident again only once its score has grown;
- no verdict when it is about to end: lengthened to the rule's minutes, as the rule acts without a verdict.

A model at the level `explains` (powers.py) decides none of this: after `real` or `unclear` the rule lengthens the hold
before it ends, as without a verdict, and a `false_alarm` does not release it: it runs out.

The held device is isolated; a client of the firewall's own VPN, which has no MAC here, is held by a block of its address
(`defense.contain_kind`), and everything below is the same for it.

The hold is an entry of `Incident.acted` like any action, `by` "rule", with `hold`: one of STATES, and with `score`, the
score its verdict was given at; `untold` while a release's one message is still owed (a link that drops in between). The
lengthening is the same action: the entry's `minutes` become its whole length. The firewall announces the start, every
lengthening and the release itself, so the agent does not repeat those; it tells what the firewall cannot know: why a hold
was released (the firewall's message has only the reason the hold began with), a hold that runs out, and a lengthening that
was refused."""
from __future__ import annotations

import math

from . import backstop, calibration, defense, incidents, log, powers, triage, verdicts
from .channel import ToolRefused
from .device import listed_to_act, norm_addr, norm_target
from .loop import shorten

HOLD_MINUTES = defense.HOLD_MINUTES
TOOL = "action_extend"
RELEASE = "action_release"
LAST_S = 60                     # a hold with this little left and no verdict is lengthened
SLACK_S = 10                    # what the firewall's count of an action may be ahead of the agent's
# "open": no verdict yet; "refused": a lengthening was refused, so it ends by itself
STATES = incidents.HOLD_STATES


def possible(listed, ceiling: int | None, mode: str, said: bool, kind: str = "isolate_device") -> bool:
    """May a rule hold first? Only when the firewall can lengthen an action, and its ceiling for an action's whole length
    leaves room for a lengthening at the hold's end. The tool list shows the tool only in a mode that grants it, so below
    defense, where the rule raises the mode first, the firewall's own statement (`said`: brain_config's
    `limits.extend_actions`) counts as well; in defense the list is the answer. An older firewall gives neither."""
    return ({kind, TOOL} <= set(listed) or (said and mode != "defense")) \
        and (ceiling is None or ceiling >= 2 * HOLD_MINUTES)


def running(incident, now: float) -> dict | None:
    """The incident's hold that runs now, whatever its state."""
    return next((a for a in reversed(incident.acted) if a.get("hold") in STATES and not a["released"]
                 and now < a["at"] + a["minutes"] * 60), None)


def undecided(incident, now: float) -> dict | None:
    """The incident's running hold whose end a verdict can still decide (a later look may judge it again)."""
    a = running(incident, now)
    return a if a is not None and a["hold"] in ("open", "unclear", "false_alarm") else None


def reopen(incident, now: float) -> None:
    """The rule may hold an incident again whose hold ended as a false alarm once its score has grown since."""
    last = next((a for a in reversed(incident.acted) if a.get("hold") in STATES), None)
    if last is not None and last["hold"] == "false_alarm" and running(incident, now) is None \
            and incident.score > last.get("score", 0) and not last.get("expiry_rearmed"):
        last["expiry_rearmed"] = True
        incident.fallback = incident.protected_rule = False


def start(dfn, channel, incident, mode: str, now: float, owner: calibration.Owner, model: bool) -> str:
    """The rule that applies to the incident isolates its host for HOLD_MINUTES, before the model is asked: the fallback
    rule, else the rule for attacks on protected hosts, each with its own conditions, exceptions, raise of the mode and
    words for what it could not do. Returns the mode afterwards."""
    mode = dfn.fallback(channel, incident, mode, "act", now, owner,
                        hold=defense.hold_reason(defense.rule_name(incident), model))
    if not incident.fallback and not defense.tried_now(incident, now):
        mode, _ = backstop.without_verdict(dfn, channel, incident, mode, now, owner, "act", "", hold=True, model=model)
    return mode


def about(incident, a: dict, target) -> bool:
    """Is an action's `target` the held device: its MAC, its blocked address, or the incident's own address?"""
    t = norm_target(target)
    return t is not None and t in (norm_target(a["target"]), norm_addr(incident.host))


def _left(a: dict, now: float) -> int:
    return max(1, math.ceil((a["at"] + a["minutes"] * 60 - now) / 60))


def _verb(a: dict) -> str:
    return defense.VERB[a["kind"]]


def _name(a: dict) -> str:
    return a["target"] + (f" (action {a['id']})" if a.get("id") else "")


def _ledger_row(channel, a: dict) -> dict:
    """The firewall's own row of the running action, {} when `actions` cannot be read or does not hold it."""
    try:
        out = channel.call("actions") if "actions" in listed_to_act(channel) else {}
    except ToolRefused:
        out = {}
    return next((r for r in out.get("live") or [] if isinstance(r, dict) and r.get("id") == a.get("id")), {}) \
        if isinstance(out, dict) else {}


def _fits(channel, a: dict, minutes: int, ceiling: int | None, now: float) -> tuple[int, float]:
    """The minutes to ask for, and the seconds the action has left: `minutes`, or what the ceiling leaves of the action's
    whole length when that is less (what it has used is the firewall's own count, when `actions` can be read)."""
    left, used = a["at"] + a["minutes"] * 60 - now, now - a["at"]
    row = _ledger_row(channel, a)
    num = [row.get(k) for k in ("seconds_left", "created_at", "expires_at")]
    if all(isinstance(x, (int, float)) and not isinstance(x, bool) for x in num):
        left, used = num[0], num[2] - num[1] - num[0]
    if ceiling is not None:
        minutes = min(minutes, int((ceiling * 60 - max(0, used) - SLACK_S) // 60))
    return minutes, left


def lengthen(dfn, channel, incident, a: dict, minutes: int, now: float, reason: str) -> str:
    """Ask the firewall to let the hold run for `minutes` from now. Returns the report's line. Refused: the owner is told
    once and the hold ends by itself."""
    permit = dfn.permit(incident) if dfn.permit is not None else None
    if permit is not None and not permit.may_act(a["target"]):
        # A person's decision, a tester or a protected host: as for every other action, nothing more is done.
        why = permit.why_act(a["target"])
        incident.note(now, f"the hold of {_name(a)} was not lengthened: {why}")
        a["hold"] = "refused"
        return f"The rule's hold of {_name(a)} was not lengthened: {why}. It ends by itself."
    minutes = defense.longer_after_expiry(incident, a["kind"], a["target"], minutes, dfn.ceiling)
    ask, left = _fits(channel, a, minutes, dfn.ceiling, now)
    if ask * 60 <= left:
        a["hold"] = "lengthened"            # it runs that long already
        return f"Done: {_verb(a)} {_name(a)} by the rule's hold, which runs for {_left(a, now)} min more."
    try:
        if TOOL not in listed_to_act(channel):
            raise ToolRefused(defense.not_granted_why(TOOL))
        try:
            channel.call(TOOL, {"id": a["id"], "minutes": ask, "reason": shorten(reason, defense.REASON_MAX)})
        except ToolRefused as e:
            # Above a ceiling the agent has not read yet: asked once more within the one the firewall names, as an action is.
            m = defense.CEILING_RE.search(str(e))
            again = _fits(channel, a, minutes, int(m.group(1)), now)[0] if m else 0
            if not 0 < again < ask:
                raise
            ask = again
            channel.call(TOOL, {"id": a["id"], "minutes": ask, "reason": shorten(reason, defense.REASON_MAX)})
    except ToolRefused as e:
        return _refused(dfn, channel, incident, a, ask, now, " ".join(str(e).split()))
    at = float(dfn.seen(now))
    a["minutes"], a["hold"] = max(1, math.ceil((at - a["at"]) / 60 + ask)), "lengthened"
    incident.note(at, f"the hold of {_name(a)} was lengthened: {ask} min from now")
    log.event("hold_lengthened", incident=incident.id, action=a.get("id"), minutes=ask)
    return f"Done: {_verb(a)} {_name(a)} by the rule's hold, lengthened to {ask} min from now."


def _refused(dfn, channel, incident, a: dict, minutes: int, now: float, text: str) -> str:
    log.event("hold_not_lengthened", incident=incident.id, action=a.get("id"), error=text[:100])
    if "already released" in text:
        a["hold"] = "refused"
        incident.note(now, f"the hold of {_name(a)} was released before it could be lengthened")
        return f"The rule's hold of {_name(a)} was released before this: not lengthened."
    why = defense.not_granted_why(TOOL) if text.endswith(defense.NOT_GRANTED_WHY) else \
        defense.REFUSED_BY.format(defense.refusal_kind(text))
    incident.not_doing({"kind": a["kind"], "target": a["target"], "minutes": minutes, "why": why})
    incident.note(now, f"the hold of {_name(a)} was not lengthened: {why}")
    head = f"{a['target']} NOT {_verb(a)} for longer \u2014 {defense.NOT_DONE_TAIL}"
    said = f"the firewall refused it ({defense.refusal_kind(text)})" if why.startswith(defense.REFUSED_PREFIX) else why
    if defense.notify(channel, "urgent", f"Incident {incident.id}: {head}",
                      f"{head}. Lengthening the rule's hold: {said}: {shorten(text, 200).rstrip('.')}. The hold of "
                      f"{_name(a)}, address {incident.host}, ends by itself in about {_left(a, now)} min."
                      f"{defense.cut_note(incident)}", device=a["target"]):
        incident.urgent_told = True
    a["hold"] = "refused"                   # last: a link that drops at the message leaves the hold to be settled again
    return f"Not lengthened: the rule's hold of {_name(a)}: {shorten(text, 200)}. It ends by itself."


def _model_minutes(dfn, incident, a: dict, answer: dict, mode: str) -> int | None:
    """The minutes the verdict asks for this device, when the gate lets the verdict act and they are within its limits."""
    if defense.gate(incident, answer, mode) is not None:
        return None
    p = next((p for p in defense.proposals(answer, defense.rule_minutes(dfn.ceiling))
              if p.kind in ("isolate_device", a["kind"]) and about(incident, a, p.target)), None)
    return p.minutes if p is not None and defense.MIN_MINUTES <= p.minutes <= defense.MAX_MINUTES else None


def settle(dfn, channel, incident, answer: dict, mode: str, now: float, owner: calibration.Owner | None,
           stale: bool = False) -> tuple[dict, list[str]]:
    """A verdict on an incident whose device the rule holds. Returns the answer without its isolation of that device (it
    is the hold, not a second action) and the report's lines. `stale`: the model did not see evidence that came while
    it answered, so its "unclear" or "false alarm" decides nothing yet (the next look does)."""
    a = running(incident, now)
    if a is None:
        a = _untold(incident) if answer.get("verdict") == "false_alarm" else None
        return answer, [] if a is None else [_tell_released(channel, incident, a, now)]
    rest = {**answer, "actions": [x for x in answer.get("actions") or [] if not (
        isinstance(x, dict) and x.get("kind") in ("isolate_device", a["kind"]) and about(incident, a, x.get("target")))]}
    if undecided(incident, now) is None:
        said = {"lengthened": "lengthened before this verdict", "refused": "which ends by itself"}[a["hold"]]
        return rest, [f"Done: {_verb(a)} {_name(a)} by the rule's hold, {said} ({_left(a, now)} min left)."]
    verdict = answer.get("verdict")
    if verdict in ("real", "unclear") and (barred := powers.why_not(dfn.level(), powers.LENGTHEN)) is not None:
        a["hold"] = "open"
        return rest, [f"Done: {_verb(a)} {_name(a)} by the rule's hold ({_left(a, now)} min left). The rule decides how it ends, as "
                      f"without a verdict: {barred}."]
    if verdict == "real":
        minutes = _model_minutes(dfn, incident, a, answer, mode) or defense.rule_minutes(dfn.ceiling)
        return rest, [lengthen(dfn, channel, incident, a, minutes, now, verdicts.verdict_reason(incident, answer))]
    if verdict == "unclear" and _protected_target(channel, incident, owner):
        return rest, [lengthen(dfn, channel, incident, a, defense.rule_minutes(dfn.ceiling), now,
                               f"{incident.id}: the model could not tell, and a protected host was the target")]
    if stale or verdict not in ("unclear", "false_alarm"):
        return rest, []
    why, news = "", a["hold"] != verdict or a.get("untold") is True
    if verdict == "false_alarm" and news:
        if _asked_again(incident):
            return rest, []
        if _protected_target(channel, incident, owner):
            why = "a protected host was the target"
        elif (barred := powers.why_not(dfn.level(), powers.RELEASE)) is not None:
            why = barred
        else:
            line, why = _release(channel, incident, a, now)
            if line is not None:
                return rest, [line]
    left = _left(a, now)
    line = f"Done: {_verb(a)} {_name(a)} by the rule's hold. " + (
        f"It is not released ({why}): it ends by itself in {left} min." if why else
        f"This verdict does not lengthen it: it ends by itself in {left} min.")
    if news:
        _tell_running_out(channel, incident, a, verdict, left, why)
        incident.note(now, f"the hold of {_name(a)} is not lengthened (the model said {verdict})"
                           + (f" and not released ({why})" if why else "") + ": it ends by itself")
    a["hold"], a["score"] = verdict, _judged_score(incident)
    a.pop("untold", None)
    return rest, [line]


def _protected_target(channel, incident, owner: calibration.Owner | None) -> bool:
    """Was a protected host the target? Its own rule made the hold, or the signals say so."""
    return bool(incident.protected_rule or backstop.protected_hit(channel, incident, owner or calibration.NOBODY)[0])


def _judged_score(incident) -> int:
    return incident.triaged_score if incident.triaged_score is not None else incident.score


def _asked_again(incident) -> bool:
    """Is the model asked again about evidence this verdict did not see? A verdict carried out after a dropped link says so
    only here: what the call itself knew of newer evidence is gone by then."""
    return incident.triaged_score is None or incident.score - incident.triaged_score >= incidents.RETRIAGE_GROWTH


def _release(channel, incident, a: dict, now: float) -> tuple[str | None, str]:
    """End the hold early, on a false alarm. Returns (the report's line, ""), or (None, why the firewall did not do it).
    Asked once per hold: refused, it runs out."""
    if RELEASE not in listed_to_act(channel):
        return None, defense.not_granted_why(RELEASE)
    by = _ledger_row(channel, a).get("extended_by")
    if isinstance(by, str) and defense.by_person(by):
        a["hold"], a["score"] = "false_alarm", _judged_score(incident)
        incident.note(now, f"the hold of {_name(a)} was not released: a person lengthened it")
        return f"Done: {_verb(a)} {_name(a)} by the rule's hold. It is not released: a person lengthened it.", ""
    # Before the call: when its answer is lost, the entry says what the release was for and that nobody was told.
    a["hold"], a["score"], a["untold"] = "false_alarm", _judged_score(incident), True
    try:
        channel.call(RELEASE, {"id": a["id"], "reason": f"{incident.id}: the model called it a false alarm"})
    except ToolRefused as e:
        text = " ".join(str(e).split())
        log.event("hold_not_released", incident=incident.id, action=a.get("id"), error=text[:100])
        if "already released" in text or "already ended" in text:
            del a["untold"]
            return f"The rule's hold of {_name(a)} was over before this verdict could release it.", ""
        return None, f"the firewall refused it: {shorten(text, 200).rstrip('.')}"
    a["released"] = True
    log.event("hold_released", incident=incident.id, action=a.get("id"))
    return _tell_released(channel, incident, a, now), ""


def _untold(incident) -> dict | None:
    """The incident's newest hold, when it was released on a false alarm and the message about it did not go."""
    a = next((a for a in reversed(incident.acted) if a.get("hold") in STATES), None)
    return a if a is not None and a["released"] and a.get("untold") and not a.get("person") else None


def _tell_released(channel, incident, a: dict, now: float) -> str:
    """The one message about a release: why. That the device is released is the firewall's own message."""
    defense.notify(channel, "info", f"Incident {incident.id}: the model called it a false alarm",
                   f"The model called this a false alarm, so the rule's five-minute hold of {_name(a)}, address "
                   f"{incident.host}, was ended early. Signals: {verdicts._signals_text(incident)}."
                   f"{defense.cut_note(incident)}", device=a["target"])
    a.pop("untold", None)                   # last: a link that drops at the message leaves it owed
    incident.note(now, f"released the hold of {_name(a)}: the model called it a false alarm")
    return f"Released: {_name(a)}, {_verb(a)} by the rule's hold — the model called it a false alarm."


def _tell_running_out(channel, incident, a: dict, verdict: str, left: int, why: str = "") -> None:
    if verdict == "false_alarm":
        severity, what = "info", "the model called it a false alarm"
        text = (f"The model called this a false alarm. The rule's five-minute hold of {_name(a)}, address {incident.host}, is "
                f"not released ({why}): it ends by itself in about {left} min. A person can release it earlier on the "
                "Actions page.")
    else:
        severity, what = "warn", "the model could not tell"
        text = (f"The model could not tell whether this is an attack, and no protected host was the target. The rule's "
                f"five-minute hold of {_name(a)}, address {incident.host}, is not lengthened: it ends by itself in about "
                f"{left} min, and the device is back on the network then. A person should look at it.")
    defense.notify(channel, severity, f"Incident {incident.id}: {what}, the hold of {a['target']} ends in {left} min",
                   f"{text} Signals: {verdicts._signals_text(incident)}.{defense.cut_note(incident)}", device=a["target"])


def about_to_end(incident, now: float, every: float = 0) -> dict | None:
    """The incident's hold that has no verdict and LAST_S or less left. `every`: the seconds to the next time this is
    asked; a hold that would be over by then counts too."""
    a = running(incident, now)
    return a if a is not None and a["hold"] == "open" and int(a["at"] + a["minutes"] * 60 - now) <= max(LAST_S, every + 15) \
        else None


def without_verdict(dfn, channel, incident, now: float, owner: calibration.Owner | None) -> None:
    """The hold ends in a moment and no verdict came: it is lengthened to the rule's own minutes, with the reason the rule
    gives when it acts without one."""
    a = running(incident, now)
    if a is None:
        return
    # A verdict was given, by a model whose level lets it decide nothing: the rule does not say that none came
    words = powers.why_not(dfn.level(), powers.LENGTHEN) is not None and (incident.verdict or {}).get("verdict") is not None
    if defense.fallback_applies(incident) and (incident.fallback or not incident.protected_rule):
        reason = defense.fallback_reason(incident, "" if words else None)
    else:
        found = calibration.protected_targets(incident, owner or calibration.NOBODY,
                                              triage.lease_macs(channel) if owner and owner.protected.macs else {})
        # After a restart the signals are gone; the incident's codes are its own.
        reason = (backstop.reason_of(incident, found) if found else backstop.OVERRIDE_REASON if "ids.severe" in incident.codes
                  else backstop.SCAN_REASON) + ("; the verdict took no action" if words else backstop.NO_VERDICT)
    lengthen(dfn, channel, incident, a, defense.rule_minutes(dfn.ceiling), now, f"{incident.id}: {reason}")
