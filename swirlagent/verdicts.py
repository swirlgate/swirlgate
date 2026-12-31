"""What happens with an incident. No model here: the answer is already parsed.

Calls made, per path (all through the channel, nothing else):
  model answered   [mode_set]  [notify]  report(kind=incident)
  no model verdict [mode_set monitoring]  notify(warn, once per incident)  report(kind=incident, "no model verdict")
  over the hour    [one notify per hour: the brain is kept busy]  report(kind=incident, signals only)
  quiet            mode_set(management, "quiet for 60 minutes")
The report is always the last call and goes through reports.send: refused or not delivered, it changes nothing
before it (the mode, the actions, the notifications) and raises nothing.
`incident` ids go in `report`'s `incident` argument, so the Brain page groups them."""
from __future__ import annotations

import re
import threading
from contextlib import contextmanager

from . import defense, hold, log, notices, reports
from .loop import quoted, shorten
from .channel import ToolRefused
from .device import pair_ends
from .incidents import action_target

MODE_ORDER = ("management", "monitoring", "defense")
QUIET_S = 3600
NO_MODEL_RAISE_SCORE = 5
TITLE_MAX, REASON_MAX, NOTIFY_TEXT_MAX = 112, 200, 1000      # 112: the firewall puts "[brain] " (8) in front


NO_MODEL_SET = "no model is set"
NO_PROPOSAL = "the brain's verdict proposed no action"
NO_PROBE = "the model did not answer (its last probe failed)"
OVER_LIMIT = "the hourly triage limit was reached"


def cause_of(why: str) -> str:
    """What happened, in one clause, from a failed task's `why` (loop.Outcome)."""
    w = why or ""
    if w.startswith("model: the model answered HTTP"):
        code = w.split("HTTP", 1)[1].split(":", 1)[0].strip()
        return f"the model refused (HTTP {code})" if code.isdigit() else "the model refused"
    if w in ("time", "busy") or w.startswith("model: the model did not answer in time"):
        return "the model ran out of time"
    if w.startswith("model: cannot reach"):
        return "the model did not answer (it could not be reached)"
    return "the model gave no usable answer"            # invalid answer, steps, cut, not JSON, …


def _signals_text(incident) -> str:
    return "; ".join(f"{s.code} ({s.host}, weight {s.weight})" for s in incident.signals) or ", ".join(incident.codes)


def _title(incident, what: str) -> str:
    return shorten(f"Incident {incident.id}: {what}", TITLE_MAX)


def verdict_title(incident, answer: dict) -> str:
    """A verdict's message title from fixed parts only: the incident id, its verdict and
    severity (the schema's words), the host (an address, a MAC or the agent's own name for it) and the signal codes;
    never the model's free text, which may quote what a device chose (its DHCP host name, a DNS name)."""
    codes = ", ".join(sorted(getattr(incident, "codes", {}) or {})[:4])
    return _title(incident, f"{answer.get('verdict')} ({answer.get('severity')}), {incident.host}"
                            + (f": {codes}" if codes else ""))


def verdict_reason(incident, answer: dict) -> str:
    """The reason a verdict's mode change or action carries (the console's Brain and
    Actions pages, the firewall's own messages): a fixed phrase and the incident id, never the model's words."""
    return f"{incident.id}: the model's verdict ({answer.get('verdict')}, {answer.get('severity')})"


def _notify(channel, severity: str, title: str, text: str, device: str | None = None) -> bool:
    return notices.send(channel, {"severity": severity, "title": shorten(title, TITLE_MAX),
                                  "text": shorten(text, NOTIFY_TEXT_MAX)}, "incident_notify_refused", device=device)


def _device(incident, undone: list) -> str | None:
    """The device a NOT-done message is about, for the firewall to name by MAC: the first undone
    target that is a MAC or an address, else the incident's host."""
    about = _isolate_about(undone)
    path = next((ends for e in undone if isinstance(e, dict) and (ends := pair_ends(e.get("target")))), None)
    return about["isolate"] if about else path[0] if path else defense.norm_target(incident.host)


def _isolate_about(undone: list) -> dict | None:
    """The first undone target that is a MAC or an address, as `about`; none (a model's target that is
    neither): no `about`, an ordinary message, never a refusal the firewall would count as steering. Nor for a path that
    was not closed: that says nothing of the device as a whole, and must not stand for a later message about it."""
    for e in undone:
        target = defense.norm_target(e.get("target")) if isinstance(e, dict) else None
        if target and e.get("kind") != "block_pair":
            return {"isolate": target}
    return None


_HOLD = threading.local()
HELD = "not raised: "                 # the start of a raise the agent itself held back
LOWER_HELD = "not lowered: "          # a lowering another incident still needs


@contextmanager
def hold_down(why):
    """While an incident is handled, every raise of the mode is asked of its permit
    (pipeline `Pipeline.permit`) at the moment of the raise, whoever asks for it (a verdict, a rule, the closer look
    without a verdict). `why(mode)` -> the reason that raise is not allowed, or None (also when `mode` is no raise)."""
    before = getattr(_HOLD, "v", None)
    _HOLD.v = why
    try:
        yield
    finally:
        _HOLD.v = before


def held(text: str | None) -> bool:
    return isinstance(text, str) and (text.startswith(HELD) or text.startswith(LOWER_HELD))


def _mode_set(channel, mode: str, reason: str) -> str | None:
    """None when the firewall took it, else its refusal text (or the agent's own hold, `HELD`)."""
    fn = getattr(_HOLD, "v", None)
    held_why = fn(mode) if fn is not None else None
    if held_why:
        if held_why.startswith(LOWER_HELD):
            log.event("mode_lower_held", mode=mode)
            return held_why
        log.event("mode_raise_held", mode=mode)
        return HELD + held_why
    try:
        channel.call("mode_set", {"mode": mode, "reason": shorten(" ".join(reason.split()), REASON_MAX)})
    except ToolRefused as e:
        log.event("mode_set_refused", mode=mode, error=str(e)[:100])
        return str(e)
    return None


def wanted_mode(answer: dict, current: str) -> str | None:
    """The mode a verdict may switch to, or None. A false alarm never changes it; going up needs `real`;
    `unclear` may raise to monitoring and never to defense; going down is open to real and unclear."""
    want, verdict = answer.get("mode"), answer.get("verdict")
    if want not in MODE_ORDER or want == current or verdict == "false_alarm" or current not in MODE_ORDER:
        return None
    if MODE_ORDER.index(want) > MODE_ORDER.index(current):
        if verdict == "real" or (verdict == "unclear" and want == "monitoring"):
            return want
        return None
    return want


# The firewall's "(until <clock>)" is its wall clock, which can be wrong while the action still ends on time; newer
# firewalls add "(<n> min left)" after it. An older agent reads the first group only, so it stays.
HELD_RE = re.compile(r"about\.isolate: (\S+) has had its action: the firewall's (action \d+) holds it now "
                     r"\(until ([^)]*)\)(?: \((\d+) min left\))?")


def once_held(lines: list) -> list:
    """A held line (ending in HELD_TAIL) the rule and the verdict both wrote is said once."""
    seen: set = set()
    out = []
    for ln in lines:
        if isinstance(ln, str) and ln.endswith(defense.HELD_TAIL):
            if ln in seen:
                continue
            seen.add(ln)
        out.append(ln)
    return out


DONE_RE = re.compile(r"Done: \S+ (traffic between \S+ and \S+|\S+) for \d+ min(?: \(action (\d+)\))?")


def once_done(lines: list) -> list:
    """One "Done:" line for each action, the first. A rule isolates a device while the model answers, and the verdict
    asks for the same isolation: the look has a line for the first and one for the second, and both are one action."""
    seen: set = set()
    out = []
    for ln in lines:
        m = DONE_RE.match(ln)
        if m:
            key = m.group(2) or m.group(1)
            if key in seen:
                continue
            seen.add(key)
        out.append(ln)
    return out


def tell_rest(channel, incident, refusal: str | None, undone: list, tail=()) -> list:
    """A NOT-isolated message the firewall refused because one device it names is held now (an
    isolation of its MAC runs): the free, unacted devices it also names are told in a message of their own, the held
    one said as held, never as "a person should". Returns the entries told ([] when nothing was sent)."""
    m = HELD_RE.search(refusal or "")
    if not m:
        return []
    # The firewall's refusal names who holds it and until when, also where the brain cannot read the
    # ledger's tie (shadow management): the incident's report says so
    hold.note_held_refusal(incident, m)
    gone = {defense.norm_target(m.group(1)), defense.norm_target((_isolate_about(undone) or {}).get("isolate"))}
    if defense.norm_target(incident.host) in gone:
        gone |= defense.device_names_of(incident)           # the host held: under every name the brain knows it
        defense.forget_held_no_mac(incident, m)             # its "MAC not known" was not its state
    rest = [e for e in undone if not defense.names_of(e.get("target")) & gone]
    if not rest:
        return []
    alone = len({defense.norm_mac(e.get("target")) for e in rest} - {None}) <= 1
    heads = [defense.undone_headline(incident, e, rule=bool(e.get("rule")), alone=alone) for e in rest]
    text = "\n".join(heads + [f"{m.group(1)} is already isolated (the firewall's {m.group(2)}): not asked of a "
                              "person."] + list(tail))
    ok = notices.send(channel, {"severity": "urgent", "title": _title(incident, heads[0]),
                                "text": shorten(text, NOTIFY_TEXT_MAX)}, "incident_notify_refused",
                      about=_isolate_about(rest), plain_on_dup=True, device=_device(incident, rest))
    return rest if ok else []


def with_verdict(channel, incident, answer: dict, current: str, action_lines: list[str] | None = None,
                 undone: list[dict] | None = None, implied: str | None = None,
                 mode_refusal: str | None = None, old_evidence: str | None = None, tell: bool = True,
                 put_back_done: bool = False, spared: list[dict] | None = None) -> str:
    """The model answered. Returns the mode afterwards (as far as this knows). `action_lines` is what defense did
    with the proposed actions; without it they are listed as proposed and not executed. `undone`: what the brain
    wanted and did not do that a person should do instead: the notification's title and first line say it, and it
    goes in the firewall's budget for hosts to isolate. `mode_refusal`: the firewall already refused the defense
    this verdict wants (the pipeline asked before its actions): that refusal is used, not asked for a second time.
    `old_evidence`: the incident's evidence is older than a person's (or the firewall's) last mode change: an
    incident that already had an urgent message gets none again (the report still goes). `spared`: what the firewall
    itself refused because the target is protected or a declared tester: the message says it first, in the words of
    every other action that was not done, without asking anyone to do it."""
    action_lines = once_done(action_lines or [])
    quiet = bool(old_evidence) and getattr(incident, "urgent_told", False)
    if quiet:
        log.event("urgent_not_repeated", incident=incident.id)
    # The model's words (it may quote what a device chose) are marked, in the body only
    lines = [f"The model's words: {quoted(answer['summary'])}"] + [f"- {quoted(r, 200)}" for r in answer.get("reasons", [])]
    lines.append(f"Signals: {_signals_text(incident)}")
    words = list(lines)                                    # the model's text and the signals
    if defense.cut_note(incident):                         # the owner hears the picture is cut
        lines.append(defense.cut_note(incident).strip())   # (or that a scan's hosts were not all listed)
    if getattr(incident, "rearmed", None):                 # looked at again after a person's release
        lines.append(incident.rearmed)
    want = wanted_mode(answer, current)
    # The verdict's raise was put back already (its line is in `action_lines`): no second mode line
    # From the RECORD (`put_back_done`, the caller's put-back of this verdict's raise), never by
    # matching the line's text (it names the mode a person set, which a fixed text does not match)
    put_back_told = put_back_done
    protected_line = None
    if want == "defense" and put_back_told:
        want = None
    elif want == "defense" and getattr(incident, "protected_src", False) and not getattr(incident, "tester", False):
        # The rule for a protected host as the source (one place: here and the rules' `spared`): nothing
        # is done against it, so defense on its account could do nothing; a closer look (monitoring) may be raised,
        # and the owner is told as for any incident
        # The text follows the list as it is now (`protected_listed`, from `_judge`)
        what = ("is a protected host, never a target" if getattr(incident, "protected_listed", True)
                else "was a protected host when this evidence came (taken off the list since)")
        protected_line = (len(lines), f"Mode: wanted defense, not raised: {incident.host} {what}, so defense could do "
                                      "nothing against it")
        lines.append(protected_line[1] + ".")
        log.event("mode_not_raised_protected_source", incident=incident.id)
        want = "monitoring" if current == "management" else None
    if want is not None and getattr(incident, "tester", False):
        # the owner: a declared tester's incident never changes the mode (its owner scans on purpose)
        lines.append(f"Mode: wanted {want}, not changed: {incident.host} is a declared tester ([actions] testers), "
                     "whose incidents never change the mode.")
        log.event("mode_not_changed_tester", incident=incident.id, wanted=want)
        want = None
    refusal = None
    after = current
    put_back = None
    if want is not None:
        seq = defense.mode_seq(channel)
        refusal = mode_refusal if mode_refusal is not None and want == "defense" else \
            _mode_set(channel, want, verdict_reason(incident, answer))
        if refusal is None and want == "defense" and current in ("management", "monitoring"):
            # Only this call's own raise of defense from a lower mode, never a record of an
            # earlier call (a lowering, a raise to monitoring, or a raise made before this verdict)
            put_back = defense.put_back_of(channel, seq)
        if put_back is not None:
            # the raise let the agent read the host's tie: a declared tester's or a protected host's device (by MAC):
            # nothing is done against it and no person is asked to isolate it; the line says what became of the
            # raise; a protected source is told as any incident (a warn), unless the raise could not be put back
            after = put_back.mode
            lines.append(defense.put_back_line(put_back, incident.host))
            if put_back.kind == "protected" and put_back.outcome != "failed" and answer.get("severity") == "urgent":
                answer = {**answer, "severity": "warn"}
        elif protected_line is not None:
            at, text = protected_line
            if refusal is None:
                after = want
                lines[at] = f"{text}; raised to monitoring for a closer look."
            else:
                lines[at] = (f"{text}; monitoring {shorten(refusal, 200)}" if held(refusal) else
                             f"{text}; monitoring not permitted: {shorten(refusal, 150)}").rstrip(".") + "."
        elif refusal is None:
            after = want
            lines.append(f"Mode changed: {current} -> {want}.")
        elif held(refusal):                     # the agent's own hold, in its own words
            lines.append(f"Mode: wanted {want}, {shorten(refusal, 200)}")
        else:
            lines.append(f"Mode: wanted {want}, not permitted: {shorten(refusal, 150)}")
    # What the mode gate held back is a person's job only when the mode does not reach defense now
    # (shadow mode, `may_enter = "monitoring"`, or the firewall refused the mode): no second look will act then
    # (and only for a verdict the gate would have let through in defense: real and urgent)
    acts = answer.get("verdict") == "real" and answer.get("severity") == "urgent"
    # A rule's own wish (the protected-host rule, refused defense) stays whatever the verdict's words
    undone = [e for e in undone or [] if not defense.mode_gated(e) or (after != "defense" and (acts or e.get("rule")))]
    done_any = any(ln.startswith("Done:") or "by the rule" in ln for ln in action_lines or [])
    if put_back is not None:
        undone = []                             # nothing is ever done against it, nor asked of a person
    elif not undone and implied and acts and answer.get("mode") == "defense" and after != "defense":
        # Real and urgent, defense wanted and not reached, and no target the model could
        # name (it cannot read the lease in management): the incident's own host is what a person should isolate
        undone = [{"kind": "isolate_device", "target": implied, "minutes": 30, "why": f"the mode is {after}, not defense"}]
    elif not undone and implied and acts and not answer.get("actions") and not done_any:
        # Real and urgent, nothing proposed and nothing done (shadow mode from management: the model
        # kept to may_enter and asked for neither defense nor an action): what was not done still comes first
        why = f"the mode is {after}, not defense" if after != "defense" else NO_PROPOSAL
        undone = [{"kind": "isolate_device", "target": implied, "minutes": 30, "why": why}]
    if action_lines:
        lines.extend(action_lines)
    elif answer.get("actions"):
        lines.append("Proposed (not executed): " + "; ".join(
            f"{defense.asked(a['kind'], str(action_target(a)))} for {a['minutes']} min" for a in answer["actions"]))
    if undone:
        # The decisive words come first, because the notification is cut at 1000 characters: what was not done, then what
        # was, then the model's words.
        alone = len({defense.norm_mac(e.get("target")) for e in undone} - {None}) <= 1
        heads = [defense.undone_headline(incident, e, rule=bool(e.get("rule")), alone=alone,
                                         real=answer["verdict"] == "real") for e in undone]
        done = [ln for ln in action_lines or [] if ln.startswith("Done:") or "by the rule" in ln]
        # The model's own words ("… isolate it") come after, marked as its assessment, never as a deed
        # Every fact line (mode changed, not released, …) before the model's words, so the
        # 1,000-character cut takes the words, never a fact
        facts = [ln for ln in lines if ln not in done and ln not in words]
        said = [ln for ln in lines if ln in words]
        said[0] = f"The brain's assessment (a suggestion: only a \"Done:\" line is done): {said[0]}"
        text = "\n".join(heads + done + facts + said)
        tied = None if quiet else defense.tie_to_host(channel, incident, undone)
        if not quiet and defense.not_isolated_repeat(incident, undone, tied):
            # The rule's "NOT isolated" urgent already went out and the late verdict would say the same again. One per
            # incident unless something new happened; the report keeps it.
            quiet = True
            log.event("not_isolated_not_repeated", incident=incident.id, by="verdict")
        sent = tell and not quiet and notices.send(
            channel, {"severity": "urgent", "title": _title(incident, heads[0]), "text": shorten(text, NOTIFY_TEXT_MAX)},
            "incident_notify_refused", about=_isolate_about(undone), plain_on_dup=True, device=_device(incident, undone))
        if tell and not quiet and not sent:
            # Refused because ONE device it names is held now: the others are told
            refused = notices.LAST_REFUSAL[0]
            rest = tell_rest(channel, incident, refused, undone, done + facts + said)
            if rest:
                sent, undone = True, rest
            else:
                incident.untold = notices.lost(refused)
        if sent:
            incident.untold = False
            incident.urgent_told = True
            defense.not_isolated_told(incident, undone, also=[incident.host] if tied else ())
    elif answer["verdict"] in ("real", "unclear") and answer["severity"] in ("warn", "urgent") \
            and not (quiet and answer["severity"] == "urgent"):
        done = [ln for ln in action_lines or [] if ln.startswith("Done:")]
        # An urgent the gate held back asks a person to act: the firewall names the device's MAC
        gated = acts and after != "defense"
        heads = [defense.undone_headline(incident, e, real=answer["verdict"] == "real") for e in spared or []]
        wished = protected_line is not None or answer.get("mode") == "defense" or any(
            a.get("kind") == "isolate_device" for a in answer.get("actions") or [])
        if not heads and wished and answer["verdict"] == "real" and defense.protected_source_listed(incident):
            # The mark spared the device before any isolate was asked: the same words as when the list refuses it
            heads = [defense.undone_headline(incident, defense.own_protected_entry(incident, answer), real=True)]
        if heads:
            # (its own "Suggested, not done" line is the headline's, in words that do not read as a request)
            lines = heads + [ln for ln in lines if not defense.is_spared_line(ln) and not (
                defense.protected_source_listed(incident) and ln.startswith("Suggested, not done: isolate_device")
                and ln.endswith(", not defense"))]
        sent = tell and notices.send(channel, {"severity": answer["severity"],
                                           "title": _title(incident, heads[0]) if heads else verdict_title(incident, answer),
                                  "text": shorten("\n".join(heads + done + [ln for ln in lines if ln not in done
                                                                     and ln not in words and ln not in heads]
                                                          + [ln for ln in lines if ln in words]), NOTIFY_TEXT_MAX)},
                        "incident_notify_refused", device=defense.norm_target(incident.host) if gated else None)
        if tell:
            incident.untold = not sent and notices.lost(notices.LAST_REFUSAL[0])
        if sent and answer["severity"] == "urgent":
            incident.urgent_told = True
    # A NOT-done urgent already says "Mode: wanted …"; and the agent's own hold is
    # said in the verdict's message, not in a warning of its own
    if tell and refusal is not None and not undone and not quiet and not held(refusal):
        _notify(channel, "warn", _title(incident, f"wanted {want}, not permitted"),
                f"The brain wanted {want} for this incident and the firewall did not allow it. The model's words: "
                f"{quoted(answer['summary'])}")
    reports.send(channel, {"kind": "incident", "severity": answer["severity"], "incident": incident.id,
                           "title": _title(incident, f"{answer['verdict']}, {incident.host}"),
                           "body": "\n".join(once_held(lines))[:8000]})
    return after


def closer_look(channel, incident, current: str, why: str) -> str:
    """With no verdict to go by, score 5 or more raises management to monitoring. Returns the mode afterwards."""
    if getattr(incident, "tester", False):
        log.event("mode_not_raised_tester", incident=incident.id)     # the owner: a declared tester
    elif incident.score >= NO_MODEL_RAISE_SCORE and current == "management":
        if _mode_set(channel, "monitoring", f"{incident.id}: {why}, score {incident.score}") is None:
            return "monitoring"
    return current


def without_model(channel, incident, current: str, why: str = "no model verdict", *, notify: bool = True,
                  cause: str | None = None, report: bool = True, protected: list[str] | None = None,
                  owner=None, held: str | None = None) -> str:
    """No answer to use: report and notify the signals; score 5 or more raises management to monitoring. `notify`
    False (a retry that got no verdict either): the report only. `cause`: what happened, in one clause;
    `report` False (a retry that made no model call has nothing new): neither. `protected`: the protected
    hosts the incident's host attacked, named in the text. `held`: why a person's decision holds the incident (the
    message is then the one warn that says what was held)."""
    text = (f"Result: {why}" + (f" ({cause})" if cause else "") + f". Signals: {_signals_text(incident)}. "
            f"Score {incident.score}."
            + (f" Aimed at protected {', '.join(protected)}." if protected else "") + defense.cut_note(incident)
            + (f" Nothing is done for it: {held}." if held else ""))
    after = closer_look(channel, incident, current, why)
    if not report:
        return after
    severity = "warn"
    if protected and getattr(incident, "protected_src", False) and not getattr(incident, "tester", False):
        text += " " + defense.protected_attack_line(incident, protected, owner)
        # Urgent only for severe IDS alerts at the protected target (a scan alone stays a warn)
        if defense.severe_at(incident, protected):
            severity = "warn" if getattr(incident, "urgent_told", False) else "urgent"
    if notify and _notify(channel, severity, _title(incident, f"{why}, {incident.host}"), text) \
            and severity == "urgent":
        incident.urgent_told = True
    reports.send(channel, {"kind": "incident", "severity": severity, "incident": incident.id,
                           "title": _title(incident, f"{why}, {incident.host}"), "body": text})
    return after


REFUSED_TITLE = "The firewall refused the brain {n} times in 10 minutes — a person should look at the brain"


def refused(channel, incident, count: int, what) -> None:
    """The brain.refused signal, by rule and in fixed words: what the firewall refused, how
    often, and that a person should look. Never a model verdict, which could call it harmless."""
    parts = [f"{k} \u00d7{v}" for k, v in (what or {}).items() if isinstance(k, str) and isinstance(v, int)][:8]
    text = (f"The firewall refused {count} of the brain's requests in the last 10 minutes"
            + (f": {', '.join(parts)}." if parts else ".")
            + " A brain that is being steered asks for what it may not have (a tool outside its mode, a protected "
              "target, a tool that does not exist); this warning is a rule's, not the model's judgement, so the model "
              "cannot call it harmless. A person should look at Brain → Status and the audit trail (brain.refused, "
              "mcp.refused.*).")
    title = shorten(REFUSED_TITLE.format(n=count), TITLE_MAX)
    _notify(channel, "warn", title, text)
    reports.send(channel, {"kind": "incident", "severity": "warn", "incident": incident.id, "title": title,
                           "body": text})


def over_limit(channel, incident, say_busy: bool, acted: bool = False) -> None:
    """The hourly guard: the signals only, and one notification per hour that the brain is being kept busy (in its
    own class, once an hour outside the 20 a noisy hour fills)."""
    if say_busy:
        notices.send(channel, {"severity": "warn", "title": "The brain is being kept busy",
                               "text": "More than 12 incidents needed triage within an hour. The rest are reported "
                                       "with their signals only, and the rules still act on them."},
                     "incident_notify_refused", busy=True)
    if acted:                                   # the firewall's report reserve is for this one
        done = "; ".join(e["what"] for e in incident.log[-4:]) if incident.log else ""
        reports.send(channel, {"kind": "incident", "severity": "urgent", "incident": incident.id,
                               "title": _title(incident, f"triage limit reached, a rule acted, {incident.host}"),
                               "body": f"No model looked at this ({OVER_LIMIT}). Signals: {_signals_text(incident)}. "
                                       f"Score {incident.score}. {done}"[:8000]})
        return
    reports.fold(incident.id, shorten(f"{incident.id} {incident.host}: {_signals_text(incident)}; score "
                                      f"{incident.score}", 190))


def quiet(channel) -> bool:
    """Monitoring and nothing at score 3 for 60 minutes: back to management. True when the firewall took it."""
    return _mode_set(channel, "management", "quiet for 60 minutes") is None
