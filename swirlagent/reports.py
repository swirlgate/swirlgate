"""Every `report` the agent writes goes through `send` here. A report is the owner's reading matter; acting is
the job: a report the firewall refuses or cannot take never stops watching, triage, defense, actions or the
fallback rule, and nothing that calls `send` sees an exception because of it.

The firewall takes at most 30 reports an hour from the brain (swirlgate/brain_reports.py, PER_HOUR). Whoever
can make incidents can fill that, so the agent's answer to the limit is to wait, not to fail:

- `send(channel, args)` answers True when the firewall took the report, else False. A `ToolRefused` or a
  `ChannelDown` from `report` is caught (only from `report`) and logged as `report_refused kind=… why=…`, at
  most once a minute per kind.
- Urgent reports are the incident reports of severity warn or urgent. One that the limit refused or a channel
  that was down did not deliver is kept and tried again on the next monitoring round (`round_end`), each at most once a round, oldest first;
  a round stops at the first limit refusal. After a limit refusal the kept ones wait 5 minutes, then 10, then
  20 (a defense round is 10 s: every round was an audit row); a report taken ends the back-off.
- The signals-only reports of a busy hour (the triage limit) are folded into one report
  (`fold`), sent at the end of the next round and then at most once an hour.
- Everything else (checkups, digests, info-level incident reports) is non-urgent. After the hourly limit
  refused a report, non-urgent ones are not sent until an hour after that refusal: they wait here (the newest
  per kind and incident) and go out at the first round after the hour, as do non-urgent ones a channel that
  was down did not deliver.
- Any other refusal (a bad argument, the tool not granted) is final: logged, not kept.
- What waits is in memory only (a restart of the agent drops it); at most KEEP of each sort wait, the oldest
  give way.

`notify` is a separate tool with its own cap: it is never sent through here, so a refused report never holds
a notification back."""
from __future__ import annotations

import threading
import time

from . import log
from .channel import ChannelDown, ToolRefused

HOLD_S = 3600                 # after a limit refusal, non-urgent reports wait this long
LOG_EVERY_S = 60              # one report_refused line per kind in this time
KEEP = 30                     # at most this many urgent reports and this many non-urgent ones wait
BACKOFF_S, BACKOFF_MAX_S = 300, 1200     # after a limit refusal, kept urgent ones wait 5, 10, 20, 20 … minutes
FOLD_EVERY_S = 3600           # one folded report of signals-only incidents an hour
FOLD_MAX = 40                 # lines in it
LIMIT_TEXT = "reports an hour"            # what brain_reports.add's refusal says

clock = time.time             # looked up at each call (tests replace it)


class _State:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.held_until = 0.0                     # non-urgent reports wait until then
        self.urgent: list[tuple[int, dict]] = []  # (the round it was kept in, args), oldest first
        self.waiting: dict[tuple, dict] = {}      # (kind, incident) -> args, oldest first
        self.rounds = 0
        self.logged: dict[str, float] = {}        # kind -> when report_refused was last logged
        self.retry_at = 0.0                       # kept urgent reports are not tried before then
        self.backoff = 0.0
        self.fold: dict[str, str] = {}            # incident id -> its signals-only line, oldest first
        self.fold_sent_at: float | None = None


_S = _State()


def reset() -> None:
    """Forget everything kept (tests)."""
    global _S
    _S = _State()


def urgent(args: dict) -> bool:
    return args.get("kind") == "incident" and args.get("severity") in ("warn", "urgent")


def is_limit(error: Exception) -> bool:
    return isinstance(error, ToolRefused) and LIMIT_TEXT in str(error)


def _later(error: Exception | None) -> bool:
    """Worth another try later: the hourly limit, or a channel that was down. Any other refusal is final."""
    return error is not None and (is_limit(error) or isinstance(error, ChannelDown))


def held(now: float | None = None) -> bool:
    """True while non-urgent reports wait for the hour to turn."""
    return (clock() if now is None else now) < _S.held_until


def waiting() -> dict:
    """How many reports wait: {"urgent": n, "other": n} (for logs and tests)."""
    with _S.lock:
        return {"urgent": len(_S.urgent), "other": len(_S.waiting)}


def _log(kind: str, why: str, now: float) -> None:
    with _S.lock:
        last = _S.logged.get(kind)
        if last is not None and 0 <= now - last < LOG_EVERY_S:
            return
        _S.logged[kind] = now
    log.event("report_refused", kind=kind, why=why)


def _call(channel, args: dict, now: float) -> tuple[bool, Exception | None]:
    """One `report` call: (taken, the error). A limit refusal starts the hold (an hour from the first refusal)."""
    try:
        channel.call("report", args)
    except (ToolRefused, ChannelDown) as e:
        why = ("channel down: " if isinstance(e, ChannelDown) else "") + " ".join(str(e).split())[:100]
        _log(str(args.get("kind")), why, now)
        if is_limit(e):
            with _S.lock:
                if now >= _S.held_until:
                    _S.held_until = now + HOLD_S
                if now >= _S.retry_at:            # back off instead of trying every round (an audit row each)
                    _S.backoff = min(BACKOFF_MAX_S, _S.backoff * 2) if _S.backoff else BACKOFF_S
                    _S.retry_at = now + _S.backoff
        return False, e
    with _S.lock:
        _S.backoff, _S.retry_at = 0.0, 0.0
    return True, None


def fold(incident: str, line: str) -> None:
    """A signals-only incident of a busy hour goes into one folded report, sent at the next round's end and then at
    most once an hour, instead of a report each (a flood of decoys would spend the 30 reports an hour)."""
    with _S.lock:
        _S.fold.pop(incident, None)
        _S.fold[incident] = line
        while len(_S.fold) > FOLD_MAX:
            _S.fold.pop(next(iter(_S.fold)))


def _send_fold(channel, now: float) -> None:
    with _S.lock:
        if not _S.fold or (_S.fold_sent_at is not None and now - _S.fold_sent_at < FOLD_EVERY_S):
            return
        items = list(_S.fold.items())
    body = "\n".join(line for _, line in items)
    args = {"kind": "incident", "severity": "warn", "incident": "",
            "title": f"Triage limit reached: {len(items)} incident{'s' if len(items) != 1 else ''} with signals only",
            "body": ("More incidents needed triage than the hourly limit allows. These were not looked at by the "
                     "model; the rules still acted on them where they apply.\n" + body)[:8000]}
    taken, _ = _call(channel, args, now)
    if taken:
        with _S.lock:
            for key, _line in items:
                _S.fold.pop(key, None)
            _S.fold_sent_at = now


def _keep(args: dict) -> None:
    with _S.lock:
        if urgent(args):
            _S.urgent = [(r, a) for r, a in _S.urgent if a != args] + [(_S.rounds, args)]
            del _S.urgent[:-KEEP]
        else:
            key = (args.get("kind"), args.get("incident"))
            _S.waiting.pop(key, None)
            _S.waiting[key] = args
            while len(_S.waiting) > KEEP:
                _S.waiting.pop(next(iter(_S.waiting)))


def send(channel, args: dict) -> bool:
    """Write one report. True: the firewall took it. False: refused or not delivered (logged, maybe kept for
    later, see the module's text). Never raises because of the report."""
    now = clock()
    if not urgent(args) and held(now):
        _keep(args)
        _log(str(args.get("kind")), "the hourly report limit was reached: it waits for the hour to turn", now)
        return False
    taken, error = _call(channel, args, now)
    if not taken and _later(error):
        _keep(args)                               # any other refusal (a bad argument, not granted) is final
    return taken


def round_end(channel) -> None:
    """Once per monitoring round, as its last step: the urgent reports kept before this round once more each, then
    the waiting non-urgent ones when the hour has turned. A limit refusal ends the attempts of the round."""
    now = clock()
    with _S.lock:
        this_round = _S.rounds
        _S.rounds += 1
        due = [(r, a) for r, a in _S.urgent if r < this_round] if now >= _S.retry_at else []
    _send_fold(channel, now)
    for r, args in due:
        taken, error = _call(channel, args, now)
        if not _later(error):
            with _S.lock:
                _S.urgent = [(r2, a) for r2, a in _S.urgent if a is not args]
        elif not taken:
            return
    if held(now):
        return
    with _S.lock:
        todo = list(_S.waiting.items())
    for key, args in todo:
        taken, error = _call(channel, args, now)
        if not _later(error):
            with _S.lock:
                if _S.waiting.get(key) is args:
                    del _S.waiting[key]
        elif not taken:
            return
