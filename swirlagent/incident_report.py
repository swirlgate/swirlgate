"""The incident report at the end of defense: once per incident that was handled in
defense, when the mode leaves defense or the incident has had no new signal for an hour.

With a model: task `incident_report` (loop.run, 20 steps, 5 minutes, no act tool in its tool set) answers
{title, timeline, done, open, for_a_person}. Without one (none configured, down, or the task failed): the same
sections filled from the incident's own record (its timeline, the actions it started), no prose. Either way the
agent appends "Suggested, not done" from the record, with the reasons, and the text goes to the Brain page as
`report(kind="incident")` under the incident's id. Plain text: no markup is rendered there."""
from __future__ import annotations

import time

from . import boxclock, log, loop, reports
from .defense import VERB, rule_name

TITLE_MAX, BODY_MAX = 120, 8000
SECTIONS = (("timeline", "Timeline"), ("done", "Done"), ("open", "Open"), ("for_a_person", "For a person"))
UNDO = "Every action ends by itself. To end one early: Firewall > Actions, Release."


def stamp(at: float) -> str:
    """A time of the agent's clock as the owner reads it: the box's clock, local time (as digest._local), never UTC."""
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(boxclock.CLOCK.to_wall(at)))


def _hhmm(at: float) -> str:
    return time.strftime("%H:%M", time.localtime(boxclock.CLOCK.to_wall(at)))


def zone(at: float) -> str:
    """The local zone's offset at `at`, for the packet ("UTC+03:00")."""
    z = time.strftime("%z", time.localtime(at))
    return f"UTC{z[:3]}:{z[3:]}" if len(z) == 5 else "local time"


def _action(a: dict, rule: str) -> str:
    out = f"{VERB.get(a['kind'], a['kind'])} {a['target']} for {a['minutes']} min"
    if a.get("id"):
        out += f" (action {a['id']})"
    out += {"rule": f", by the rule {rule} (no model verdict, or one that took no action)",
            "calibration": ", by the rule for attacks on protected hosts (no model verdict, or one that did not act)"}.get(
        a.get("by"), ", by the model's verdict")
    return out + (", released early" if a.get("released") else "")


def _running(inc, now: float) -> list[dict]:
    return [a for a in inc.acted if not a["released"] and now < a["at"] + a["minutes"] * 60]


def packet(inc, now: float) -> dict:
    """What the model is shown: the incident and the agent's own record of it. Facts are the rules' (no device text).
    `evidence_of` when the ruling said the evidence is another (isolated) device's."""
    from .defense import evidence_of
    return {"task": "incident_report", "now": stamp(now), "times": f"local time ({zone(now)})",
            "incident": {"id": inc.id, "host": inc.host, "score": inc.score, "codes": sorted(inc.codes),
                         "opened": stamp(inc.opened_at), "last_signal": stamp(inc.last_at), "verdict": inc.verdict,
                         "signals": [{"code": s.code, "weight": s.weight, "facts": s.facts} for s in inc.signals],
                         **({"evidence_of": e} if (e := evidence_of(inc)) else {})},
            "timeline": [{"at": stamp(e["at"]), "what": e["what"]} for e in inc.log],
            "done": [{**a, "at": stamp(a["at"]), "ends": stamp(a["at"] + a["minutes"] * 60)} for a in inc.acted],
            "suggested_not_done": list(inc.not_done)}


def plain(inc, now: float) -> dict:
    """The report's sections from the record alone."""
    events = [(inc.opened_at, 0, f"first signal ({', '.join(sorted(inc.codes))})")]
    events += [(e["at"], 1, e["what"]) for e in inc.log]
    events.append((inc.last_at, 2, "last signal"))
    timeline = [f"{_hhmm(at)} {what}" for at, _, what in sorted(events, key=lambda e: (e[0], e[1]))]
    running = _running(inc, now)
    open_ = [f"{VERB.get(a['kind'], a['kind'])} {a['target']} runs until {stamp(a['at'] + a['minutes'] * 60)}"
             for a in running] or ["Nothing this incident started is still running."]
    person = [UNDO] if inc.acted else []
    if (inc.verdict or {}).get("no_model"):
        person.append("No model looked at this incident: check the host yourself.")
    if inc.not_done:
        person.append("Some suggested actions were not taken (below): decide whether one is needed.")
    return {"title": f"Incident {inc.id}: {inc.host}, defense report", "timeline": timeline,
            "done": [_action(a, rule_name(inc)) for a in inc.acted], "open": open_,
            "for_a_person": person or ["Nothing to do: nothing was started."]}


def render(sections: dict, inc, by_model: bool) -> str:
    lines = [f"Incident {inc.id}, host {inc.host}, score {inc.score}. "
             + ("Written by the model from the agent's record." if by_model else "From the agent's record (no model).")
             + f" Times are local ({zone(time.time())})."]
    for key, heading in SECTIONS:
        items = [i for i in sections.get(key) or [] if isinstance(i, str)]
        lines += ["", f"{heading}:"] + ([f"- {i}" for i in items] or ["- nothing"])
    if inc.not_done:
        lines += ["", "Suggested, not done:"]
        rows: dict[str, int] = {}               # identical rows once, with a count
        for a in inc.not_done:
            row = f"- {a['kind']} {a['target']} for {a['minutes']} min — {a['why']}"
            rows[row] = rows.get(row, 0) + 1
        lines += [row + (f" ({n} times)" if n > 1 else "") for row, n in rows.items()]
    return "\n".join(lines)[:BODY_MAX]


def run(channel, model, inc, now: float) -> None:
    """Write the incident's end report (the model's when it answers) and mark it reported. The report goes through
    reports.send: refused by the hourly limit or not delivered, it waits there (warn: the next round; info: the
    hour), and the model is not asked again. ChannelDown from the model's reads propagates."""
    sections, by_model = None, False
    if model is not None:
        out = loop.run("incident_report", packet(inc, now), channel=channel, model=model)
        if out.ok:
            sections, by_model = out.answer, True
        else:
            log.event("incident_report_failed", why=out.why)
    if sections is None:
        sections = plain(inc, now)
    # At least a warn when the incident asked a person to isolate a device (its urgent did)
    from . import defense
    # Also when the firewall's own NOT-done notice told the owner (the brain's message deduped): the
    # incident has a not-done entry a person should act on
    told = bool(inc.acted) or bool(getattr(inc, "isolate_told", None)) or bool(getattr(inc, "urgent_told", False)) \
        or any(defense.person_should(e) for e in getattr(inc, "not_done", None) or [])
    reports.send(channel, {"kind": "incident", "severity": "warn" if told else "info", "incident": inc.id,
                           # fixed, never the model's title
                           "title": loop.shorten(f"Incident {inc.id}: {inc.host}, defense report", TITLE_MAX),
                           "body": render(sections, inc, by_model)})
    inc.reported = True
