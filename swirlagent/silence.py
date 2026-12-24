"""Rules to silence, when a person on the firewall's console asks for them.

The heartbeat's answer names an open request (`silence_request: <id>`); the daemon then starts this job at once. It
reads the table with the tool of the same name, asks the model once through the closed loop (task `silence`, which has
no tools) and answers with `propose_silence`. The firewall judges the answer against the table it sent; the same check
is made here first, so an answer that names a rule it may not is not sent as if it could.

An incident goes first: in defense the request is declined, and otherwise the task waits for the one model slot, where a
triage always goes ahead (loop.py). What the agent cannot answer it declines with one of the firewall's words, never
with a text of its own."""
from __future__ import annotations

import json
from collections.abc import Callable

from . import log, loop
from .channel import ChannelDown, ToolRefused
from .daemon import Job

INTERVAL = 15                     # the job only looks at what the last heartbeat said; a new request starts it at once
RETRY = 15


def _row_ok(row) -> bool:
    return isinstance(row, dict) and isinstance(row.get("sid"), int) and not isinstance(row["sid"], bool)


def fit(rules: list[dict], context_tokens: int) -> list[dict]:
    """The rows that fit whole in the half of the context a packet may take: the rules that may be proposed first, in
    the firewall's order. A table cut in the middle of a row would not be JSON."""
    room = int(context_tokens * loop.CHARS_PER_TOKEN * loop.CONTEXT_USE) // 2 - 200
    out, used = [], 0
    for row in sorted(rules, key=lambda r: r.get("may_propose") is not True):
        used += len(json.dumps(loop.wrap_untrusted({"rules": [row], "untrusted": ["rules[].name", "rules[].class"]})["rules"][0],
                               separators=(",", ":"))) + 1
        if used > room:
            break
        out.append(row)
    return out


def allowed(proposals: list[dict], rules: list[dict]) -> list[dict]:
    """The proposals for a rule that was sent and may be proposed, each SID once, the reason on one clean line."""
    may = {r["sid"] for r in rules if r.get("may_propose") is True}
    out = {}
    for p in proposals:
        reason = " ".join(loop.clean_text(p["reason"]).split())
        if p["sid"] in may and p["sid"] not in out and reason:
            out[p["sid"]] = {"sid": p["sid"], "reason": reason}
    return list(out.values())


def handle(channel, request: str, model, mode: str | None) -> None:
    """Answer one request, or decline it."""
    def send(**answer) -> None:
        try:
            channel.call("propose_silence", {"request": request, **answer})
        except ToolRefused as e:                    # it ran out of time, or the grant went away: nothing to do about it
            log.event("silence_answer_refused", error=" ".join(str(e).split())[:100])

    if mode == "defense":
        return send(cannot="incident")
    model.ensure(channel)
    if model.model is None:
        return send(cannot="no_model")
    if model.model_ok is False:
        return send(cannot="model_failed")
    try:
        got = channel.call("silence_request")
    except ToolRefused as e:
        log.event("silence_request_refused", error=" ".join(str(e).split())[:100])
        return None
    if got.get("request") != request:               # it ended, or a newer one took its place (the next beat names it)
        return None
    rules = fit([r for r in got.get("rules") or [] if _row_ok(r)], model.model.context_tokens)
    packet = {"hours": got.get("hours"), "rules": rules, "untrusted": ["rules[].name", "rules[].class"]}
    out = loop.run("silence", packet, channel=channel, model=model.model)
    if not out.ok:
        log.event("silence_failed", why=out.why)
        return send(cannot="busy" if out.why == "busy" else "model_failed")
    keep = allowed(out.answer["proposals"], rules)
    log.event("silence_answered", proposed=len(keep), left_out=len(out.answer["proposals"]) - len(keep))
    return send(proposals=keep)


def silence_job(model, wanted: Callable[[], object], mode: Callable[[], str | None]) -> Job:
    """`wanted()`: the request id in the last heartbeat's answer, or None. Each id is handled once; one the firewall
    could not be reached for is tried again while the heartbeat still names it."""
    done: list[str] = []

    def run(channel) -> None:
        request = wanted()
        if not isinstance(request, str) or not request or request in done:
            return
        done.append(request)
        del done[:-16]
        try:
            handle(channel, request, model, mode())
        except ChannelDown:
            done.remove(request)
            raise
    return Job("silence", INTERVAL, run, after_beat=True, retry=RETRY, background=True)
