"""Monitoring's second stage: signals become incidents.

Signals for the same `host` that arrive within 15 minutes of each other are one incident. Its score is the sum of
its codes' weights, each code counted once. Below 3 it is only remembered in memory and dropped when it closes;
from 3 up it needs one triage, and again only when the score has grown by 3 since that triage. A triage that gave
no verdict (the task failed, the model is down, the hourly guard) is the exception: while the incident is still
open it is due again RETRY_FAILED_S after that failure, at most RETRY_MAX times per incident; then it waits for its
score to grow as above. A verdict ends the retries. A retry that made no model call (the probe says the model is
down) is not counted, and no retry comes once the first failure is RETRY_SPAN_S old; the failure's time is when it
was seen, not the poll's. With no model configured there is nothing to retry (the fallback rule is the answer).

`Book` is pure: every method takes `now` (seconds), nothing here reads the clock. At most 20 incidents are open at
once; when more are, the lowest scores are merged into one "noise" incident, so a flood of small alarms is one
triage and not two hundred. "Closed" is not a flag: an incident is open while its last signal is at most 15
minutes old; a closed one is kept (for `quiet_since` and the reports) and dropped 7 days after its last signal.

Repeats. An incident closes 15 minutes after its last signal, so a device that does the same harmless thing every
half hour would open a new incident each time and ask the model again with the same evidence, and the answers would
differ. So when a host has no open incident, its fresh signals are checked against the host's latest closed
incident (`Book.repeat_of`): when that one ended in a `false_alarm` or `unclear` verdict, did nothing and asked for
nothing (no action, no "not done", no defense, no fallback rule, no urgent), is at most REPEAT_S past its last signal
and has fewer than REPEAT_MAX repeats, and the signals bring nothing its verdict did not see (`new_evidence`), they
open no incident: the repeat is counted on the closed one (`repeats`, `repeat_at`) and its verdict stands. A `real`
verdict never takes repeats, and neither does one the agent could not compare (a book written before the shape was
kept has none). Anything new opens an incident of its own: a code the verdict did not see, a SID or an address it did
not name, a protected host, or a count at least REPEAT_GROWTH times the largest it saw and REPEAT_MORE above it.

The store (`incidents.json`) holds ids, hosts, codes, scores, times and a verdict's shape (verdict, severity, mode,
the parsed actions as kind/target/minutes, a "no model" flag). It never holds a signal's facts, the model's summary
or its reasons: those are payload text and live in the report. Only incidents with a score of 3 or more are
stored. Per incident it keeps:
- `acted`: the actions this incident started (id, kind, target, minutes, when, by model, rule or calibration,
  released, and `person` when a person released it, learnt from the firewall's `actions` each round; `hold` and
  `score` when a rule started it before the model looked, ruleshold.py);
- `not_done`: the ones suggested and not done, with the agent's own reason;
- `log`: a short record of what happened when (the agent's sentences, never a payload);
- three flags: `defense` (it was handled in defense), `fallback` (the no-model rule was taken for it) and
  `reported` (its end report is out);
- the retry record: `failures` (triages with no verdict), `failed_at` and `told` (the one "no model verdict"
  notification went out), so a restart keeps the retry count and does not notify again;
- `defense_score`: the score when it was last looked at in defense (by the model, or by a rule that did defense's
  work), so entering defense again, or a restart in defense, does not triage it again while its evidence has not
  grown;
- `judged`: the shape of the evidence the model saw at its verdict (per code: the SIDs and addresses named, and the
  largest count), and `repeats`, `repeat_first`, `repeat_at`: how many times that same evidence came again after the
  incident closed (see "Repeats" below);
- `times`: when its evidence began, was seen, judged and acted on (timing.py), each written once.
The book's `defense` record (the mode the last round left, when defense began and was last renewed, when that was
written) makes a restart in defense not an "entering defense" (pipeline.py). The file is written atomically: temp
file, 0640, chowned to the agent's user when root writes it, rename. A missing or corrupt file is an empty book."""
from __future__ import annotations

import json
import math
import re
import time
from dataclasses import dataclass, field, replace
from pathlib import Path

from . import boxclock, log, paths, timing
from .loop import shorten as _short
from .signals import Signal

WINDOW_S = 15 * 60              # signals for one host within this are one incident
TRIAGE_SCORE = 3                # an incident from this score up needs triage
RETRIAGE_GROWTH = 3             # an already triaged incident again when its score grew this much
RETRY_FAILED_S = 300            # a triage that gave no verdict is tried again this long after it
RETRY_MAX = 3                   # at most this many such retries per incident
RETRY_SPAN_S = 3600             # and none once the first failure is this long ago (uncounted retries end too)
KEEP_S = 7 * 86400              # how long the store keeps an incident after its last signal
MAX_OPEN = 20
NOISE_HOST = "noise"
REPEAT_S = 6 * 3600             # a closed incident takes repeats of its evidence this long after its last signal
REPEAT_MAX = 8                  # ... and at most this many; the next one is judged again
REPEAT_GROWTH = 4               # a count this many times the largest the verdict saw ...
REPEAT_MORE = 10                # ... and at least this much above it is new evidence
REPEAT_CODES = ("ids.severe", "ids.many", "ids.spread", "zeek.scan")    # the codes whose repeats can be told from new
SHAPE_KEYS = 40                 # names kept per code in a shape
SIGNALS_MAX = 12                # the packet's signals per incident (latest per code; noise: latest overall)

ID_RE = re.compile(r"^[A-Za-z0-9-]{1,32}$")
_CODE_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_HOST_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
_TARGET_RE = re.compile(r"^[A-Za-z0-9._:/-]{1,64}(?:,[A-Za-z0-9._:/-]{1,64})?$")      # a closed path has two ends
TARGET_MAX = 129
PEERS_MAX = 64                  # the outside addresses kept per incident (the newest)
VERDICTS = ("real", "false_alarm", "unclear")
SEVERITIES = ("info", "warn", "urgent")
MODES = ("stay", "management", "monitoring", "defense")
ACTION_KINDS = ("block_ip", "isolate_device", "block_pair")
ACTIONS_MAX = 3
ACTED_MAX, NOT_DONE_MAX, LOG_MAX = 20, 20, 40
TEXT_MAX = 300


@dataclass
class Incident:
    id: str
    host: str
    opened_at: float
    last_at: float
    codes: dict = field(default_factory=dict)       # code -> weight (each code once)
    triaged_score: int | None = None                # the score when it was last triaged
    verdict: dict | None = None                     # the stored shape, see clean_verdict(); None until triaged
    signals: list = field(default_factory=list)     # latest Signal per code, for the packet; never persisted
    acted: list = field(default_factory=list)       # {id, kind, target, minutes, at, by, released}
    not_done: list = field(default_factory=list)    # {kind, target, minutes, why}
    log: list = field(default_factory=list)         # {at, what}, the agent's own sentences
    defense: bool = False                           # handled in defense (it gets an end report)
    fallback: bool = False                          # the no-model rule was taken for it
    reported: bool = False                          # its end report went out
    failures: int = 0                               # triages that gave no verdict (failed, no model, the guard)
    failed_at: float | None = None                  # when the last of them was
    first_failed_at: float | None = None            # when the first of them was (bounds the retries in time)
    told: bool = False                              # its one "no model verdict" notification went out
    protected_rule: bool = False                    # the rule for attacks on protected hosts acted without a verdict
    defense_score: int | None = None                # the score when it was last looked at in defense
    # When its newest evidence happened (the firewall's time of the alert or scan when it gives one,
    # else the poll's), and whether an urgent message about it went out: evidence from before a person's (or the
    # firewall's) mode change raises nothing and repeats no urgent (pipeline.py `_old_evidence`)
    evidence_at: float | None = None
    urgent_told: bool = False
    # The firewall did not take its verdict's message (a full budget), or it was dropped as too old: the owner has not
    # heard of it, and the digest says so. Cleared by a verdict's message that went out
    untold: bool = False
    # What "NOT isolated …" urgents already said for this incident ("<device>|<kind>|<why>"), and its
    # evidence time then: the same again, with nothing new, is not sent twice (defense.not_isolated_repeat)
    isolate_told: list = field(default_factory=list)
    isolate_told_ev: float | None = None
    # The firewall time of the last device change (an action's start, release or end) the
    # agent offered its NOT-isolated message again for (pipeline `_offer_again`): once per change
    offered_change: float | None = None
    # The newest evidence time per code (as evidence_at), so a person's release can be compared with what
    # came after it code by code (defense.rearm_after_release); `rearmed`: this round's line saying it was looked at
    # again (never stored)
    code_at: dict = field(default_factory=dict)
    rearmed: str | None = None
    rearm_kind: str | None = None                   # "release", "person", "removal" or "retry" (this round)
    # A rule's attempt that a PASSING cause stopped (the ceiling, a hold, a release, ...):
    # {"rule", "cause", "at", "seen", "agent", "told"}; the rule acts again on newer evidence once the cause is gone
    rule_pending: dict | None = None
    # ... and a verdict blocked the same way: {"cause", "at", "seen"}: a new look on newer evidence once lifted
    verdict_pending: dict | None = None
    # What a firewall link's drop cut short in a look (see `owed_of`): a model verdict's actions or message, or a rule's.
    # Carried out from this record when the link is back, a verdict never judged by the model a second time; cleared
    # when the look ends.
    verdict_owed: dict | None = None
    # What the rules saw at the incident's last look ({"protected": [targets], "fallback": bool}): a
    # protected target or the fallback's codes that join later make it due again (pipeline `_retry_rules`)
    rule_seen: dict | None = None
    rule_cause: str | None = None                   # the last attempt's passing cause (defense.settle_rule; not stored)
    # The agent-clock side of the same question, for evidence the firewall gives no time for: per windowed
    # code, the poll after which it demonstrably grew (signals.Signal.after); per other code, the poll that read it.
    # `timed`: the book has these (a book of an older agent does not: its evidence_at stands for everything)
    code_after: dict = field(default_factory=dict)
    code_seen: dict = field(default_factory=dict)
    code_unsure: list = field(default_factory=list)
    timed: bool = False
    scan_hist: list = field(default_factory=list)   # [poll time, the scan's failed count]
    # The scan's per-minute counts from every read while the incident is open (the firewall's
    # 10-minute window moves on; what came after a decision is summed over all of them): minute start (firewall clock)
    # -> [unanswered connections that are scan evidence, the first such second or None, inside hosts first reached]
    scan_minutes: dict = field(default_factory=dict)
    # A person's mode change held this incident's actions (firewall clock, and the agent-clock
    # time it saw the change); lifted by evidence newer than it (pipeline `_lift_person_holds`)
    held_since: float | None = None
    held_seen: float | None = None
    person_hold: bool = False                       # this round: no rule or verdict acts for it (never stored)
    device_mac: str | None = None                   # the MAC its address is tied to now (never stored)
    protected_listed: bool = True                   # its host is on the protected list now (never stored)
    hold_unsure: bool = False                       # that hold because no time could be compared
    # The agent's round before the one that opened it (agent clock): an incident absent from a round after
    # a decision is new against that decision even when its evidence has no time
    prior_round: float | None = None
    # Every evidence time the firewall gave (per code, as whole seconds) and every scan minute, with
    # when the agent first read it (its clock): past a large step of the firewall's clock, a value first read after
    # the step is new against a decision from before it, whatever its number; kept VALUES_KEEP_S
    # after their first read (a value can only come back while it is in a read window), VALUES_CAP at most
    values: dict = field(default_factory=dict)
    minute_read: dict = field(default_factory=dict)
    # The shape of what the model saw when it gave its verdict: code -> {"keys": [...], "max": n} (`shape_of`); the
    # incident's repeats are judged against it. Empty: no verdict yet, or a book of an older agent
    judged: dict = field(default_factory=dict)
    # Another device's isolation began between this incident's evidence (evidence.split_record): {mac, action, since, now,
    # old, new}; set at a verdict, read by the reports and the triage (evidence.split_line)
    split: dict | None = None
    # The outside addresses the firewall's evidence showed as peers of its host at its looks, the newest last: what a
    # verdict may close a path to (defense.peers_of)
    peers: list = field(default_factory=list)
    repeats: int = 0                                # the same evidence again after it closed (Book.repeat_of)
    repeat_first: float | None = None
    repeat_at: float | None = None
    repeat_seen: float | None = None                # the newest evidence time (firewall clock) of the repeats joined
    # Windowless evidence (failed logins, refusals): when the agent read it, on its own clock (which
    # never steps), compared with a decision's arrival (`ARRIVED`)
    code_read: dict = field(default_factory=dict)
    # When its host stopped being a declared tester / a protected host (the agent's clock of the
    # round that saw the configuration change): evidence from before that stays the tester's
    tester_until: float | None = None
    protected_until: float | None = None
    until_lifted: bool = False                      # its newer evidence was looked at again
    # The firewall refused an action against this host as a declared tester or a
    # protected host ("tester" / "protected"): kept (stored), never erased by a later judgement, cleared only by the
    # host's removal from that list
    fw_spared: dict | str | None = None     # {"why", "target"}; an older book's bare string
    was_spared: bool = False                        # it was a tester's / protected host's at some point
    # The one message that what defense held back for it was not carried out
    # because its evidence is older than a person's mode change went out
    held_told: bool = False
    # the owner: its host is a declared tester ([actions] testers): collected, triaged and reported, but it never
    # raises, lowers or holds the mode and does not keep the quiet clocks from running (pipeline `_mark_tester`)
    tester: bool = False
    # Its host is a protected host (by address, or by MAC as the firewall marks it): no rule acts on it
    protected_src: bool = False
    # Its moments from the first evidence to the first action (timing.py); None: a book of an agent that kept none
    times: dict | None = None
    recorded: bool = False                          # its line is in incidents.jsonl (timing.record)

    @property
    def spared(self) -> bool:
        """A declared tester or a protected host as the source, or an incident a
        person's mode change holds: no rule raises the mode or acts for it."""
        return self.tester or self.protected_src or self.person_hold

    def note(self, at: float, what: str) -> None:
        """One line of the incident's own timeline (the agent's words, never a payload)."""
        self.log = (self.log + [{"at": float(at), "what": _short(what, TEXT_MAX)}])[-LOG_MAX:]

    def did(self, entry: dict) -> None:
        self.acted = (self.acted + [entry])[-ACTED_MAX:]
        # Done now, so no longer "suggested, not done" (a first verdict in monitoring
        # proposed it, the second look under defense carried it out)
        self.not_done = [n for n in self.not_done if (n["kind"], n["target"]) != (entry["kind"], entry["target"])]

    def saw_peers(self, addresses) -> None:
        new = list(dict.fromkeys(addresses))
        self.peers = ([p for p in self.peers if p not in new] + new)[-PEERS_MAX:]

    def not_doing(self, entry: dict) -> None:
        self.not_done = (self.not_done + [entry])[-NOT_DONE_MAX:]

    @property
    def score(self) -> int:
        return sum(self.codes.values())

    def is_open(self, now: float) -> bool:
        return now - self.last_at <= WINDOW_S

    def repeatable(self, now: float, continuing: bool = False) -> bool:
        """May the same evidence coming again join this closed incident instead of opening a new one? Only after a
        verdict of `false_alarm` or `unclear` that the agent can compare with (`judged`), that did nothing and asked for
        nothing, inside REPEAT_S of the last signal and fewer than REPEAT_MAX repeats (the bound counts occurrences,
        not polls: `continuing`, the batch is the occurrence already counted going on, is not stopped by it). Not
        while its verdict is still owed (a link's drop cut it short): the owner has not been told yet, and the
        evidence is judged on its own."""
        v = self.verdict if isinstance(self.verdict, dict) else {}
        return (v.get("verdict") in ("false_alarm", "unclear") and v.get("no_model") is not True and bool(self.judged)
                and self.triaged_score is not None and not self.is_open(now) and now - self.last_at <= REPEAT_S
                and (self.repeats < REPEAT_MAX or continuing) and self.verdict_owed is None
                and not (self.acted or self.not_done or self.defense or self.fallback
                         or self.protected_rule or self.urgent_told or self.told
                         or self.tester_until is not None or self.protected_until is not None))

    def needs_triage(self, now: float | None = None) -> bool:
        if self.score < TRIAGE_SCORE:
            return False
        if self.triaged_score is None or self.score - self.triaged_score >= RETRIAGE_GROWTH:
            return True
        return now is not None and self.retry_due(now)

    def retry_due(self, now: float) -> bool:
        """The last triage gave no verdict, RETRY_FAILED_S ago or more, the incident is still open, and it has
        been retried fewer than RETRY_MAX times."""
        return (isinstance(self.verdict, dict) and self.verdict.get("no_model") is True and self.failed_at is not None
                and 1 <= self.failures <= RETRY_MAX and now - self.failed_at >= RETRY_FAILED_S and self.is_open(now)
                and (self.first_failed_at is None or now - self.first_failed_at <= RETRY_SPAN_S))


WINDOWED_CODES = ("ids.severe", "ids.crossing", "ids.sustained", "ids.many", "ids.spread", "zeek.scan", "dns.burst")    # re-read from a time window
SCAN_HIST = 40
SCAN_MINUTES = 64           # minutes of a scan an incident keeps
SCAN_RENEW_FAILED = 10      # a scan "goes on" after a person's decision: this many new unanswered


ARRIVAL_LAG_S = 120     # a scan minute (60 s) + a round (30 s) + Zeek's timeout for an unanswered one


def _retries(raw) -> dict:
    """The kept retries of a stored book (an older book has none); a bad entry is skipped."""
    out: dict = {}
    if not isinstance(raw, dict):
        return out
    for iid, r in list(raw.items())[:64]:
        if not isinstance(iid, str) or not isinstance(r, dict) or r.get("kind") not in ACTION_KINDS \
                or not isinstance(r.get("target"), str) or not isinstance(r.get("by"), str) \
                or not all(_num(r.get(k)) for k in ("at", "minutes", "tries")):
            continue
        out[iid] = {"kind": r["kind"], "target": r["target"], "minutes": int(r["minutes"]),
                    "reason": r.get("reason") if isinstance(r.get("reason"), str) else None, "by": r["by"],
                    "at": float(r["at"]), "tries": int(r["tries"])}
        if _num(r.get("refused_at")):
            out[iid]["refused_at"] = float(r["refused_at"])
        if _num(r.get("since")):                    # the first refusal of its hour's count
            out[iid]["since"] = float(r["since"])
        if r.get("spent") is True:
            out[iid]["spent"] = True
    return out


def judge_new(inc, change: float | None, seen: float | None = None, codes=None, arrived: float | None = None) -> bool:
    """THE answer to "is this incident's evidence newer than a decision at `change` (firewall clock)?" for every hold
    (a person's mode change, a release, a removal, the firewall's own mode change, a pairing). `newer_than` decides
    what can be dated; what cannot (no time from the firewall) is new when the incident was absent from a
    round made after the decision (it opened after it: the decision cannot have been about it); else the decision
    stands (undecidable is not new)."""
    arrived = seen if arrived is None else arrived     # the decision's round, as `seen` (`note_arrival`)
    newer = newer_than(inc, change, seen, codes, arrived)
    if newer is not None:
        return newer
    prior = getattr(inc, "prior_round", None)
    a = ARRIVED.get(arrived) if arrived is not None else None
    if BIG and change is not None and a is not None and side(inc.opened_at) != side(a):
        return inc.opened_at > a + ARRIVAL_LAG_S       # across a large step, by arrival
    if change is not None and arrived in ARRIVED and any(lo <= x <= hi for lo, hi in BANDS for x in (change, prior)
                                                      if x is not None):
        # Across a clock step the round times are no order: by order of arrival at the agent (its own clock): the
        # incident was first seen in a round after the one that learnt the decision, and at least ARRIVAL_LAG_S after it
        # (evidence read late, a scan minute or Zeek's timeout after its stamps, is not "after the decision" by arrival).
        return inc.opened_at > ARRIVED[arrived] + ARRIVAL_LAG_S
    if change is not None and any(lo <= x <= hi for lo, hi in BANDS for x in (change, prior) if x is not None):
        return False        # inside a band with no arrival known for the decision: it stands
    return prior is not None and change is not None and prior >= change


def scan_rows(rows) -> dict:
    """The firewall's `failed_minutes` rows as {start: [unanswered, first second, hosts first
    reached]} (an older firewall's rows have no third or fourth number: None and 0)."""
    out: dict = {}
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, (list, tuple)) or len(row) < 2:
            continue
        start, n, first, fresh = (list(row) + [None, 0])[:4]
        if not _num(start) or not _num(n):
            continue
        out[str(int(start))] = [int(n), first if _num(first) else None, int(fresh) if _num(fresh) else 0]
    return out


def merge_scan_minutes(inc, rows, now: float | None = None) -> None:
    """Fold one read's minutes into the incident's (a minute only grows: the larger count).
    `now` (the agent's clock of the read): when each minute was first read."""
    have = inc.scan_minutes
    for start, (n, first, fresh) in scan_rows(rows).items():
        if now is not None:
            _first_read(inc.minute_read, start, now)
        old = have.get(start)
        if old is None:
            have[start] = [n, first, fresh]
        else:
            firsts = [x for x in (old[1], first) if x is not None]
            have[start] = [max(old[0], n), min(firsts) if firsts else None, max(old[2], fresh)]
    if len(have) > SCAN_MINUTES:
        for start in sorted(have, key=int)[:len(have) - SCAN_MINUTES]:
            del have[start]



def fw_scan_after(inc, change: float | None, arrived: float | None = None) -> int | None:
    """How much the incident's scan grew after `change`, from the firewall's
    per-minute counts of every read while the incident was open (`Incident.scan_minutes`; a book without them: the
    latest signal's): its unanswered connections that are scan evidence, or the inside hosts it first reached (a sweep
    of hosts that answer grows too), whichever is more. A minute counts when it starts at or after the change; the
    minute that holds the change counts its unanswered connections only when its first one is at or after the change
    (they may all be from before), and its first-reached hosts not at all. None: the firewall gave no minutes."""
    if change is None:
        return None
    minutes = getattr(inc, "scan_minutes", None) or {}
    if not minutes:
        sig = next((s for s in reversed(getattr(inc, "signals", []) or []) if s.code == "zeek.scan"
                    and isinstance(s.facts, dict) and isinstance(s.facts.get("failed_minutes"), list)), None)
        if sig is None:
            return None
        minutes = scan_rows(sig.facts["failed_minutes"])
    if not minutes:
        return None             # no minutes is no count (the scan's own time decides), never 0
    failed = reached = 0
    skipped = False
    for start, (n, first, fresh) in minutes.items():
        fr = inc.minute_read.get(start) if BIG and arrived is not None else None
        if fr is not None and side(fr) != side(arrived):
            # A minute first read on the other side of a large step than the decision: by arrival
            if side(fr) > side(arrived):
                failed += n
                reached += fresh
            continue
        if dated(int(start), change) is None or (first is not None and dated(first, change) is None):
            skipped = True      # a minute inside a clock step's band is not counted as after
            continue
        whole = int(start) >= change
        if whole or (first is not None and first >= math.floor(change)):
            failed += n
        if whole:
            reached += fresh
    if skipped and max(failed, reached) < SCAN_RENEW_FAILED:
        return None             # undatable (the scan's own time decides, by the band rule too)
    return max(failed, reached)


def scan_growth(inc, since: float) -> int:
    """The unanswered connections the scan added in the polls from `since` on (the agent's clock):
    the sum of each poll's rise over the one before it (a fall is the window's old end leaving)."""
    rows = [r for r in getattr(inc, "scan_hist", []) if isinstance(r, list) and len(r) == 2]
    # a scan first seen at or after `since` is new as a whole (its firewall time is checked besides)
    grown = rows[0][1] if rows and rows[0][0] >= since else 0
    for (t0, f0), (t1, f1) in zip(rows, rows[1:]):
        if t1 >= since and f1 > f0:
            grown += f1 - f0
    return grown


def newer_than(inc, change: float | None, seen: float | None = None, codes=None,
               arrived: float | None = None) -> bool | None:
    """One answer for "is there evidence of this incident newer than a person's change?" (a
    mode change, a release). `change` is the change's time on the firewall's clock. Per code (`codes`: only those,
    else all): a firewall time is compared with `change` by the second (`at_or_after`); windowed evidence without one
    (an older firewall) only when it demonstrably grew after an earlier read made at or after `change` (that read's
    time is on the firewall's clock too: `add` moves it there from the agent's, which runs on when the box's clock is
    set); other evidence (read from a mark: failed logins, refusals) by the poll
    that read it — against `change`, or when `seen` is given (a release: the agent-clock time of the round that
    learnt it) only from a later poll than that. True: newer; False: not; None: undecidable (windowed evidence the
    firewall gave no time for that was read again without demonstrably growing, and nothing else newer). A book of
    an older agent: its newest evidence against `change`."""
    if not getattr(inc, "timed", False):
        seen_ev = inc.evidence_at if inc.evidence_at is not None else inc.last_at
        return at_or_after(seen_ev, change)
    unknown = False
    # Past a large step of the firewall's clock the decision's arrival (agent clock) decides between
    # values first read on different sides of the step; on its own side the values compare as usual
    key = seen if arrived is None else arrived
    a_any = ARRIVED.get(key) if key is not None else None
    a = a_any if BIG else None
    for c in (codes if codes is not None else list(inc.codes)):
        if c not in inc.codes:
            continue
        code_at = inc.code_at
        if a is not None and inc.values.get(c):
            vals = inc.values[c]
            if any(side(fr) > side(a) for fr in vals.values()) and (
                    c != "zeek.scan" or not inc.scan_minutes):
                return True
            same = [float(v) for v, fr in vals.items() if side(fr) == side(a)]
            code_at = {**inc.code_at, c: max(same)} if same else {k: t for k, t in inc.code_at.items() if k != c}
        after_fw = fw_scan_after(inc, change, a) if c == "zeek.scan" else None
        if after_fw is not None:
            # Against a person's decision, a scan counts as going on only when it grew by SCAN_RENEW_FAILED since (one stray
            # failed connection is no scan); counted from the firewall's own minutes (what the scan did after the change, by
            # its clock), so a scan the agent first read after the change is not new as a whole; over every read since, and
            # hosts first reached count as growth too.
            if after_fw >= SCAN_RENEW_FAILED:
                return True
        elif c in code_at:
            d = dated(code_at[c], change)
            if d is None:
                unknown = True
            elif d:
                if c != "zeek.scan":
                    return True
                if seen is None or scan_growth(inc, seen) >= SCAN_RENEW_FAILED:
                    return True
        if c in inc.code_after and change is not None:
            d = dated(inc.code_after[c], change)
            if d is None:
                unknown = True
            elif inc.code_after[c] >= change:
                return True
        if c in inc.code_read and a_any is not None:
            if inc.code_read[c] > a_any:
                return True
        elif c in inc.code_seen:
            if seen is not None:
                if inc.code_seen[c] > seen:
                    return True
            else:
                d = dated(inc.code_seen[c], change)
                if d is None:
                    unknown = True
                elif d:
                    return True
        if c in inc.code_unsure:
            unknown = True
    return None if unknown else False


BANDS: list = []        # the firewall-time bands of recent clock steps (pipeline `_step_seen`)
ARRIVED: dict = {}      # a decision's round (firewall time, as `seen`) -> that round on the agent's clock
BIG: list = []          # the agent-clock times at which steps larger than a band were first sensed
# The values store is bounded by time. A value can come back only while the firewall still has it in a read
# window: the longest any mode uses is the `alerts` window of the slowest poll interval brain_config allows
# (`poll_<mode>` up to monitor.MAX_INTERVAL, 3600 s; the scans' window is 10 minutes plus the minute rows' 12). Every
# value first read in the last VALUES_KEEP_S (that hour plus 10 minutes) is kept, so every value that can be read
# again is remembered, and past a large step a value not remembered is new. VALUES_CAP is a safety bound far above
# what that time can hold (one value per read, a read every 5 s at the fastest: 840): at it the value first read
# longest ago is dropped, and read again past a large step it would count as new (toward acting).
VALUES_KEEP_S = 70 * 60
VALUES_CAP = 4096


def _first_read(table: dict, key: str, now: float) -> None:
    """`table[key]` = when it was first read (agent clock); entries first read more than
    VALUES_KEEP_S before `now` are forgotten, and past VALUES_CAP the one first read longest ago."""
    table.setdefault(key, float(now))
    for k in [k for k, t in table.items() if now - t > VALUES_KEEP_S]:
        del table[k]
    if len(table) > VALUES_CAP:
        for k in sorted(table, key=table.get)[:len(table) - VALUES_CAP]:
            del table[k]


def remember_value(inc, code: str, at: float, now: float) -> None:
    """The firewall's evidence time `at` for `code`, first read at `now` (agent clock)."""
    _first_read(inc.values.setdefault(code, {}), str(int(at)), now)


def side(t: float | None) -> int:
    """How many large steps were sensed at or before agent time `t`."""
    return 0 if t is None else sum(1 for b in BIG if b <= t)


def note_arrival(seen, agent) -> None:
    """Remember on the agent's clock the round that learnt a decision (a person's mode change, a release), for
    ordering by arrival across a clock step (`judge_new`); kept with the book (`Book.arrivals`)."""
    if _num(seen) and _num(agent):
        ARRIVED[float(seen)] = float(agent)
        while len(ARRIVED) > 256:
            ARRIVED.pop(next(iter(ARRIVED)))


def dated(evidence: float | None, change: float | None) -> bool | None:
    """The band rule: `at_or_after`, or None (undatable) when the evidence's stamp lies inside a clock step's band
    (the step's size on either side of its moment: there the firewall's stamps from before the step and after it
    overlap), or the change's does and the evidence is not past that band. Undatable is not new (`judge_new`): the
    decision stands, unless the incident was first seen after the decision reached the agent."""
    if evidence is not None and change is not None:
        for lo, hi in BANDS:
            if lo <= evidence <= hi and not (change > hi):
                return None
            if lo <= change <= hi and evidence <= hi:
                return None
    return at_or_after(evidence, change)


def at_or_after(evidence: float | None, change: float | None) -> bool:
    """Is evidence at `evidence` new against a person's (or the firewall's) change at `change` (a mode change, a
    release)? Both are the firewall's times in whole seconds, so they are compared by the second, and the same
    second counts as new: a same-second attack is never dropped as old; the price is that evidence from the
    fraction of a second before the change counts as after it. Evidence is old only when its second is earlier than
    the change's."""
    if evidence is None or change is None:
        return True
    return math.floor(evidence) >= math.floor(change)


TARGET_CODES = ("ids.severe", "zeek.scan")     # calibration.ATTACK_CODES: their `targets` are the hosts attacked
TARGETS_KEPT = 10


def _keep_targets(inc: Incident, sig: Signal) -> Signal:
    """The latest signal per code replaces the one before; for an attack code the hosts it named as
    attacked stay (a later severe alert at another host must not drop the protected host of an earlier one)."""
    if sig.code not in TARGET_CODES or not isinstance(sig.facts, dict):
        return sig
    old = next((s for s in inc.signals if s.code == sig.code and s.host == sig.host and isinstance(s.facts, dict)), None)
    before = [t for t in (old.facts.get("targets") or []) if isinstance(t, str)] if old is not None else []
    now = [t for t in (sig.facts.get("targets") or []) if isinstance(t, str)]
    merged = now + [t for t in before if t not in now]
    if merged == now:
        return sig
    return replace(sig, facts={**sig.facts, "targets": merged[:TARGETS_KEPT]})


_MAGNITUDE = {"ids.severe": "count", "ids.many": "distinct_sids", "ids.spread": "inside_targets", "zeek.scan": "failed"}


def shape_of(sig: Signal) -> tuple[set[str], int]:
    """What a signal names and how large it is, for judging a repeat: the SIDs, the (inside) targets and the protected
    targets of its facts as strings, and its count (the fact `_MAGNITUDE` names for its code; 0 when it has none). Only
    what the rules wrote into the facts is read, never a device's text."""
    facts = sig.facts if isinstance(sig.facts, dict) else {}
    keys: set[str] = set()
    for fact, prefix in (("sids", "sid"), ("targets", "to"), ("protected_targets", "protected")):
        for v in facts.get(fact) or []:
            if isinstance(v, (str, int)) and not isinstance(v, bool):
                keys.add(f"{prefix}:{v}"[:80])
    n = facts.get(_MAGNITUDE.get(sig.code, ""))
    return keys, n if isinstance(n, int) and not isinstance(n, bool) and n > 0 else 0


_DISTINCT = {"ids.many": ("distinct_sids",), "ids.spread": ("inside_targets",),
             "zeek.scan": ("responders", "max_responder_ports")}
_NOISY = ("ids.severe", "zeek.scan")      # the codes whose `_MAGNITUDE` is a count of events, not of distinct things


def distinct_of(sig: Signal) -> dict[str, int]:
    """The counts of DISTINCT things a signal's facts carry (rules, inside targets, responders, ports of one
    responder), by fact name; only what `_DISTINCT` names for its code."""
    facts = sig.facts if isinstance(sig.facts, dict) else {}
    return {f: facts[f] for f in _DISTINCT.get(sig.code, ()) if isinstance(facts.get(f), int)
            and not isinstance(facts.get(f), bool) and facts[f] > 0}


def judged_of(signals) -> dict:
    """The shape of the signals a verdict was given on, per code (`Incident.judged`); only the codes whose repeats can
    be told from new evidence."""
    out: dict = {}
    for sig in signals:
        if sig.code not in REPEAT_CODES:
            continue
        keys, n = shape_of(sig)
        dist = distinct_of(sig)
        old = out.get(sig.code)
        if old is not None:
            keys, n = keys | set(old["keys"]), max(n, old["max"])
            dist = {f: max(dist.get(f, 0), old["dist"].get(f, 0)) for f in {*dist, *old["dist"]}}
        out[sig.code] = {"keys": sorted(keys)[:SHAPE_KEYS], "max": n, "dist": dist}
    return out


def new_evidence(prior: "Incident", batch) -> bool:
    """Does this host's batch of fresh signals bring anything the verdict of `prior` did not see? A code it did not
    judge (or one whose repeats cannot be told apart: not in REPEAT_CODES), a SID, target or protected target it did not
    name, a count of distinct things (rules, inside targets, responders, ports) above the largest it saw, or a count of
    events (alerts, failed connections) REPEAT_GROWTH times the largest it saw and REPEAT_MORE above it. The first is
    exact because what is spread over more rules or hosts is a different attack; the second is not, because the facts
    name only the first few targets and a count of events moves with the window."""
    for sig in batch:
        seen = prior.judged.get(sig.code)
        if sig.code not in REPEAT_CODES or seen is None:
            return True
        keys, n = shape_of(sig)
        if keys - set(seen["keys"]):
            return True
        dist = seen.get("dist")
        for fact, count in distinct_of(sig).items():
            if dist is None:
                # A shape written before distinct counts were kept: `max` was that count for the codes with one
                # count (the scan's was another, which cannot be compared).
                was = seen["max"] if sig.code != "zeek.scan" else count
            else:
                was = dist.get(fact, 0)
            if count > was:
                return True
        if sig.code in _NOISY and n >= REPEAT_GROWTH * max(seen["max"], 1) and n - seen["max"] >= REPEAT_MORE:
            return True
    return False


OWED_SENT_MAX = 12            # messages of a cut look the owed record remembers


def owed_of(row) -> dict | None:
    """A look's owed record as the book may keep it, or None for anything malformed. {"answer": the model's verdict
    (its summary, reasons and proposed actions, cut as the answer schema cuts them), or None for a look that had no
    verdict (a rule's), "at": the agent time it was given, "n": how many of the incident's actions were recorded
    before it was acted on, "cut": True once a dropped link cut the look short, "latch": for a look with no
    verdict, what the rules' once-per-incident marks were before the look, "sent": the [severity, title] of each
    message the firewall took in the cut look, "ruled": True when a rule's own message already said what was done
    for the verdict's look, "cause": why a look without a verdict had none, "device": the MAC the incident's address
    was tied to when the verdict was given}."""
    if not isinstance(row, dict) or not isinstance(row.get("answer"), (dict, type(None))):
        return None
    a = row["answer"]
    at, n = row.get("at"), row.get("n")
    if isinstance(at, bool) or not isinstance(at, (int, float)) or isinstance(n, bool) or not isinstance(n, int) \
            or n < 0:
        return None
    sent = [[x[0], x[1][:200]] for x in row.get("sent") or [] if isinstance(x, (list, tuple)) and len(x) == 2
            and isinstance(x[0], str) and isinstance(x[1], str)][-OWED_SENT_MAX:] \
        if isinstance(row.get("sent"), (list, tuple)) else []
    out = {"at": float(at), "n": n, **({"cut": True} if row.get("cut") is True else {}),
           **({"sent": sent} if sent else {}), **({"ruled": True} if row.get("ruled") is True else {}),
           **({"device": row["device"][:64]} if isinstance(row.get("device"), str) and row["device"] else {})}
    if a is None:
        latch = row.get("latch")
        if not isinstance(latch, dict):
            return None
        keep = {k: latch[k] for k in ("fallback", "protected_rule", "told") if isinstance(latch.get(k), bool)}
        for k in ("failed_at", "first_failed_at"):
            if k in latch and (latch[k] is None or _num(latch[k])):
                keep[k] = None if latch[k] is None else float(latch[k])
        for k in ("triaged_score", "failures"):
            if k in latch and (latch[k] is None or (isinstance(latch[k], int) and not isinstance(latch[k], bool))):
                keep[k] = latch[k]
        cause = row.get("cause")
        return {"answer": None, "latch": keep, **out, **({"cause": cause[:200]} if isinstance(cause, str) and cause
                                                          else {})}
    if a.get("verdict") not in VERDICTS or a.get("severity") not in SEVERITIES or a.get("mode") not in MODES \
            or not isinstance(a.get("summary"), str) or not a["summary"]:
        return None
    reasons = [r[:200] for r in a.get("reasons") if isinstance(r, str) and r][:5] \
        if isinstance(a.get("reasons"), list) else []
    actions = []
    for x in a.get("actions") if isinstance(a.get("actions"), list) else []:
        if isinstance(x, dict) and x.get("kind") in ACTION_KINDS and isinstance(x.get("target"), str) \
                and isinstance(x.get("minutes"), int) and not isinstance(x.get("minutes"), bool) and x["minutes"] >= 1:
            actions.append({"kind": x["kind"], "target": action_target(x)[:TARGET_MAX], "minutes": x["minutes"],
                            "reason": str(x.get("reason") or "")[:200] or "-"})
    return {"answer": {"verdict": a["verdict"], "severity": a["severity"], "mode": a["mode"],
                       "summary": a["summary"][:400], "reasons": reasons, "actions": actions[:3]}, **out}


def action_target(action: dict):
    """The target of a proposed action as one text: a `block_pair`'s two fields in the firewall's written form (one that
    has it already is left as it is), any other kind's `target`."""
    target, outside = action.get("target"), action.get("outside")
    if action.get("kind") == "block_pair" and isinstance(target, str) and isinstance(outside, str):
        return f"{target.strip()},{outside.strip()}"
    return target


def clean_verdict(verdict: dict | None) -> dict:
    """The part of a model verdict the store may keep. None (no model answer) -> {"no_model": True}.
    The summary and the reasons are dropped, and so is anything unknown or malformed."""
    if not isinstance(verdict, dict):
        return {"no_model": True}
    out: dict = {}
    if verdict.get("no_model") is True:
        out["no_model"] = True
    for key, allowed in (("verdict", VERDICTS), ("severity", SEVERITIES), ("mode", MODES)):
        if verdict.get(key) in allowed:
            out[key] = verdict[key]
    actions = []
    for a in verdict.get("actions") if isinstance(verdict.get("actions"), list) else []:
        if not isinstance(a, dict) or a.get("kind") not in ACTION_KINDS:
            continue
        target, minutes = action_target(a), a.get("minutes")
        if not isinstance(target, str) or not _TARGET_RE.match(target):
            continue
        if isinstance(minutes, bool) or not isinstance(minutes, int) or minutes < 1:
            continue
        actions.append({"kind": a["kind"], "target": target, "minutes": minutes})
    if actions:
        out["actions"] = actions[:ACTIONS_MAX]
    return out or {"no_model": True}


def _day(now: float) -> str:
    """The date in an incident's id: the calendar day on the box's clock, which is the day the owner reads
    in every time the brain writes (the digest, the reports). An id opened at 02:29 on the 5th reads `…0205-…`, not
    the UTC day before. Ids already stored keep the date they were given; a counter is per date label, so the two
    kinds never collide."""
    return time.strftime("%Y%m%d", time.localtime(boxclock.CLOCK.to_wall(now)))


class Book:
    def __init__(self) -> None:
        self.incidents: dict[str, Incident] = {}
        self.repeated: list[str] = []                # closed incidents the last `add` counted a repeat on
        self.merged: list[Incident] = []             # incidents that ended in the noise one, for `take_ended`
        self._seq: dict[str, int] = {}               # date -> highest counter handed out (survives restarts)
        self.defense: dict = {}                      # {mode, entered_at, renewed_at, at} of the last round
        # When a person last set the mode by hand below defense (the firewall's clock)
        self.person_mode_at: float | None = None
        self.last_round: float | None = None         # the agent's last finished round (its clock)
        # For a host first seen after it left a list: [kind, "addr"|"mac", value, when]
        self.removed: list = []
        # The band rule (pipeline `_step_seen`): the offset in use (firewall minus agent, whole seconds)
        # and the steps of the firewall's clock, [agent time, band low, band high, offset after] (firewall times);
        # removals stamped while the offset was unsettled, [agent time, stamp] (dated at comparison, never rewritten)
        self.fw_offset: int | None = None
        self.steps: list = []
        # The rules' retries (defense.Defense.retries, the same dict), kept with the book so
        # an agent restart does not lose them: {incident id: {kind, target, minutes, reason, by, at, tries,
        # refused_at}}; `at` and `refused_at` are times of the agent's clock (boxclock), meaningful after a restart
        self.retries: dict = {}
        self.big: list = []                         # steps beyond a band: [agent time sensed, offset]
        self.uncertain: list = []
        self.arrivals: list = []                    # [[seen, agent]] (`note_arrival`), as saved
        self.person_mode_seen: float | None = None   # when the agent saw it (its own clock)
        # THE record of the decisions evidence is compared with, on the agent's clock
        # (pipeline `_note_decision`): the person's (`person_mode_at`, below defense; None after a person set
        # defense) and the firewall's own (a lowered may_enter, "defense time is up", a pairing). `*_key` is the
        # firewall's (by, since, mode) of the decision recorded, so a later decision replaces it even when its time is
        # earlier (a clock that was ahead and was corrected)
        self.person_mode: str | None = None
        self.person_key: list | None = None
        self.fw_mode_at: float | None = None
        self.fw_mode_seen: float | None = None
        self.fw_mode: str | None = None
        self.fw_key: list | None = None

    def _new_id(self, now: float) -> str:
        day = _day(now)
        n = max(self._seq.get(day, 0), *(self._counter(i, day) for i in self.incidents), 0) + 1
        # (the newest labels are kept: a zone change can move the date back, and a counter must never go down for a label)
        self._seq = dict(sorted({**self._seq, day: n}.items())[-3:])
        return f"{day}-{n:03d}"

    def seed(self, seq) -> None:
        """The firewall's highest counter per day (the heartbeat's `incident_seq`, from its
        stored reports), so a new book (state cleared, a reinstall) does not hand out an id again. Bad entries are
        skipped; nothing ever lowers a counter."""
        if not isinstance(seq, dict):
            return
        for day, n in seq.items():
            if isinstance(day, str) and re.fullmatch(r"\d{8}", day) and isinstance(n, int) \
                    and not isinstance(n, bool) and 0 <= n <= 999999:
                self._seq[day] = max(self._seq.get(day, 0), n)

    @staticmethod
    def _counter(incident_id: str, day: str) -> int:
        head, _, tail = incident_id.partition("-")
        return int(tail) if head == day and tail.isdigit() else 0

    @staticmethod
    def evidence_time(batch: list[Signal], fw_now: float) -> float:
        """When the batch's evidence happened, on the firewall's clock: the newest time the signals themselves carry
        (a time ahead of the firewall's clock by more than a few minutes is not believed), else the poll's."""
        ats = [s.at for s in batch if isinstance(s.at, (int, float)) and not isinstance(s.at, bool)
               and 0 < s.at <= fw_now + 300]
        return max(ats) if ats else fw_now

    @staticmethod
    def continues(prior: "Incident", batch: list[Signal], fw_now: float) -> bool:
        """Is this batch the occurrence already counted on `prior` going on? An occurrence is the evidence of one stretch
        of activity: it goes on while the evidence's own time is at most WINDOW_S (the quiet that ends an incident)
        past the newest evidence of the last repeat counted."""
        seen = prior.repeat_seen
        return prior.repeats > 0 and seen is not None and abs(Book.evidence_time(batch, fw_now) - seen) <= WINDOW_S

    def repeat_of(self, host: str, batch: list[Signal], now: float, fw_now: float | None = None) -> Incident | None:
        """The closed incident whose verdict stands for this host's batch of fresh signals (see "Repeats" above), or
        None: the host's latest incident is the only one asked, so a later `real` or unjudged one ends the chain."""
        if host in ("box", NOISE_HOST) or not batch:
            return None
        mine = [i for i in self.incidents.values() if i.host == host]
        prior = max(mine, key=lambda i: i.last_at) if mine else None
        if prior is None or not prior.repeatable(now, self.continues(prior, batch, now if fw_now is None else fw_now)) \
                or new_evidence(prior, batch):
            return None
        return prior

    def add(self, signals: list[Signal], now: float, fw_now: float | None = None) -> list[Incident]:
        """Fold the signals in; return every open incident that needs triage now (a score of 3 or more that was
        never triaged, grew by 3 since, or whose last triage gave no verdict RETRY_FAILED_S ago). It is returned
        again until `mark_triaged` is called for it. `now` is the agent's clock (the incident's life); `fw_now` the
        same moment on the firewall's (every evidence time is kept on the firewall's clock, the
        firewall's own as it gave them, the agent's poll times converted; default: the two clocks agree)."""
        fw_now = now if fw_now is None else fw_now
        shift = fw_now - now
        self.repeated = []
        joined: set[str] = set()                    # hosts whose batch is a repeat of a closed incident
        for host in sorted({s.host for s in signals if getattr(s, "fresh", True) and self._open_for(s.host, now) is None}):
            batch = [s for s in signals if s.host == host and getattr(s, "fresh", True)]
            prior = self.repeat_of(host, batch, now, fw_now)
            if prior is not None:
                when = self.evidence_time(batch, fw_now)
                if self.continues(prior, batch, fw_now):
                    # The same occurrence, still going on (a poll every few seconds sees one scan many times): not
                    # another repeat, only the time it was last seen.
                    prior.repeat_seen = max(prior.repeat_seen, when)
                else:
                    prior.repeats += 1
                    prior.repeat_first = now if prior.repeat_first is None else prior.repeat_first
                    prior.repeat_seen = when
                    prior.note(now, f"The same evidence again ({prior.repeats}); the verdict stands.")
                    self.repeated.append(prior.id)
                prior.repeat_at = now
                joined.add(host)
        for sig in signals:
            if sig.host in joined:
                continue
            inc = self._open_for(sig.host, now)
            fresh = getattr(sig, "fresh", True)
            if inc is None:
                if not fresh:
                    continue                # evidence already seen opens nothing (a closed incident stays closed)
                inc = Incident(self._new_id(now), sig.host, now, now)
                inc.prior_round = self.last_round       # the round before the one that opened it
                inc.times = timing.begin([getattr(s, "at", None) for s in signals if s.host == sig.host
                                          and getattr(s, "fresh", True)], fw_now)
                self.incidents[inc.id] = inc
            if fresh:                       # only new evidence moves the last-signal time
                inc.last_at = max(inc.last_at, now)
                at = getattr(sig, "at", None)
                own = isinstance(at, (int, float)) and not isinstance(at, bool) and 0 < at and (
                    at <= fw_now + 300 or str(int(at)) in inc.values.get(sig.code, {}))
                # A time already read is believed again (after a large step back an old stamp is ahead of the new clock: it stays
                # the same value, it is no new evidence at the poll's time).
                at = float(at) if own else fw_now   # the evidence's own time (a clock far ahead: the poll's)
                if own:
                    remember_value(inc, sig.code, at, now)
                inc.evidence_at = at if inc.evidence_at is None else max(inc.evidence_at, at)
                if own:                     # only the firewall's own times, compared with its release times
                    inc.code_at[sig.code] = max(inc.code_at.get(sig.code, at), at)
                elif sig.code in WINDOWED_CODES:
                    # An older firewall's windowed evidence has no time; only demonstrable growth counts
                    aft = getattr(sig, "after", None)
                    if isinstance(aft, (int, float)) and not isinstance(aft, bool):
                        aft = float(aft) + shift        # the agent's poll, on the firewall's clock
                        inc.code_after[sig.code] = max(inc.code_after.get(sig.code, aft), aft)
                    elif sig.code not in inc.code_unsure:
                        inc.code_unsure.append(sig.code)    # seen again, not provably newer: undecidable
                else:                       # events since a mark (failed logins, refusals, …): the poll that read them
                    inc.code_seen[sig.code] = max(inc.code_seen.get(sig.code, fw_now), fw_now)
                    inc.code_read[sig.code] = max(inc.code_read.get(sig.code, now), now)
                inc.timed = True
                if sig.code == "zeek.scan" and isinstance(sig.facts, dict) and isinstance(sig.facts.get("failed"), int):
                    inc.scan_hist = (inc.scan_hist + [[float(fw_now), int(sig.facts["failed"])]])[-SCAN_HIST:]
            if sig.code == "zeek.scan" and isinstance(sig.facts, dict) and sig.host == inc.host:
                # Every read's minutes, fresh or not (a sweep of hosts that answer moves no
                # scan time, and is growth all the same)
                merge_scan_minutes(inc, sig.facts.get("failed_minutes"), now)
            inc.codes[sig.code] = max(inc.codes.get(sig.code, 0), int(sig.weight))
            sig = _keep_targets(inc, sig)
            inc.signals = [s for s in inc.signals if s.code != sig.code or s.host != sig.host] + [sig]
            inc.signals = inc.signals[-SIGNALS_MAX:]
        self._merge_noise(now)
        return [i for i in self._open(now) if i.needs_triage(now)]

    def mark_triaged(self, incident_id: str, verdict: dict | None, now: float, *, retry: bool = True,
                     counted: bool = True) -> None:
        """Record that the incident was triaged at its current score. `verdict` None = no model verdict; `retry`
        False (no model is configured: the fallback rule is the answer) means it is not tried again. `now` is when
        the failure was seen (not the poll's time, which can be minutes earlier after a hung call). `counted`
        False: a retry that made no model call (the probe said the model is down) does not use up one of the
        RETRY_MAX tries; RETRY_SPAN_S after the first failure ends the retries anyway."""
        inc = self.incidents.get(incident_id)
        if inc is None:
            return
        inc.triaged_score = inc.score
        inc.verdict = clean_verdict(verdict)
        r = self.retries.get(incident_id)
        if verdict is not None and isinstance(r, dict) and r.get("by") == "model" and not r.get("spent"):
            # A model's retry is the verdict's: a newer verdict supersedes it (a re-proposed action refused again makes a
            # fresh retry, its `tries` carried over: defense.Defense._execute).
            r["spent"] = True
            from . import log
            log.event("rule_retry_dropped", incident=incident_id, why="superseded")
        if verdict is None and retry:                # counted, so it is tried again (at most RETRY_MAX times)
            if counted or inc.failures == 0:
                inc.failures += 1
            if inc.first_failed_at is None:
                inc.first_failed_at = float(now)
            inc.failed_at = float(now)

    def quiet_since(self, now: float, counts=None) -> float | None:
        """Time of the last signal of any incident with a score of 3 or more; None if there never was one. `counts`: which incidents keep the clock (the pipeline's permit); else all but a tester's."""
        times = [min(max(i.last_at, i.repeat_at or 0.0), now) for i in self.incidents.values() if i.score >= TRIAGE_SCORE
                 and (counts(i) if counts is not None else not i.tester)]
        return max(times) if times else None

    def take_ended(self, now: float) -> list[Incident]:
        """The incidents of the triage score or more that ended (closed, or merged into the noise incident) and whose
        times are not recorded yet. Asked before `expire`, which forgets some of them."""
        ended, self.merged = self.merged + [i for i in self.incidents.values() if not i.is_open(now)], []
        return [i for i in ended if i.score >= TRIAGE_SCORE and i.times is not None and not i.recorded]

    def expire(self, now: float) -> None:
        """Closed incidents below the triage score are forgotten; the rest are dropped after 7 days."""
        for iid, inc in list(self.incidents.items()):
            if now - inc.last_at > KEEP_S or (not inc.is_open(now) and inc.score < TRIAGE_SCORE):
                del self.incidents[iid]

    def _open(self, now: float) -> list[Incident]:
        return [i for i in self.incidents.values() if i.is_open(now)]

    def _open_for(self, host: str, now: float) -> Incident | None:
        found = [i for i in self._open(now) if i.host == host]
        return max(found, key=lambda i: i.last_at) if found else None

    def _merge_noise(self, now: float) -> None:
        opened = self._open(now)
        if len(opened) <= MAX_OPEN:
            return
        noise = next((i for i in opened if i.host == NOISE_HOST), None)
        others = sorted((i for i in opened if i is not noise), key=lambda i: (i.score, i.last_at))
        take = len(opened) - MAX_OPEN + (0 if noise else 1)      # a new noise incident takes one slot itself
        merged = others[:take]
        if noise is None:
            noise = Incident(self._new_id(now), NOISE_HOST, min(i.opened_at for i in merged), now)
            noise.times = timing.merged([i.times for i in merged])
            self.incidents[noise.id] = noise
        for inc in merged:
            for code, weight in inc.codes.items():
                noise.codes[code] = max(noise.codes.get(code, 0), weight)
            noise.signals = (noise.signals + inc.signals)[-SIGNALS_MAX:]
            noise.opened_at = min(noise.opened_at, inc.opened_at)
            noise.last_at = max(noise.last_at, inc.last_at)
            noise.acted = (noise.acted + inc.acted)[-ACTED_MAX:]             # what it started stays on record
            noise.not_done = (noise.not_done + inc.not_done)[-NOT_DONE_MAX:]
            noise.log = sorted(noise.log + inc.log, key=lambda e: e["at"])[-LOG_MAX:]
            noise.defense = noise.defense or inc.defense
            noise.protected_rule = noise.protected_rule or inc.protected_rule
            noise.defense_score = None                               # merged: its evidence is new as a whole
            if inc.evidence_at is not None:
                noise.evidence_at = max(noise.evidence_at or 0.0, inc.evidence_at)
            for code, at in inc.code_at.items():
                noise.code_at[code] = max(noise.code_at.get(code, at), at)
            for key in ("code_after", "code_seen"):
                mine, theirs = getattr(noise, key), getattr(inc, key)
                for code, at in theirs.items():
                    mine[code] = max(mine.get(code, at), at)
            noise.timed = noise.timed or inc.timed
            noise.code_unsure = sorted(set(noise.code_unsure) | set(inc.code_unsure))
            noise.urgent_told = noise.urgent_told or inc.urgent_told
            self.merged.append(inc)
            del self.incidents[inc.id]

    def as_dict(self) -> dict:
        keep = [i for i in self.incidents.values() if i.score >= TRIAGE_SCORE]
        for i, t in [(i, t) for i in keep for t in (*i.values.values(), i.minute_read)]:   # on save
            for k in [k for k, v in t.items() if v < i.last_at - VALUES_KEEP_S]:   # too, from its last signal back
                del t[k]
        return {"version": 1, "seq": dict(self._seq), "defense": dict(self.defense),
                "person_mode_at": self.person_mode_at, "last_round": self.last_round,
                "removed": list(self.removed)[-64:], "person_mode_seen": self.person_mode_seen,
                "fw_offset": self.fw_offset, "steps": list(self.steps), "retries": dict(self.retries), "big": list(self.big), "uncertain": list(self.uncertain)[-64:],
                "arrivals": [[k, v] for k, v in ARRIVED.items()][-256:],
                "person_mode": self.person_mode, "person_key": self.person_key, "fw_mode_at": self.fw_mode_at,
                "fw_mode_seen": self.fw_mode_seen, "fw_mode": self.fw_mode, "fw_key": self.fw_key,
                "incidents": [{"id": i.id, "host": i.host, "opened_at": i.opened_at, "last_at": i.last_at,
                               "codes": dict(i.codes), "score": i.score, "triaged_score": i.triaged_score,
                               "verdict": i.verdict, "acted": i.acted, "not_done": i.not_done, "log": i.log,
                               "defense": i.defense, "fallback": i.fallback, "reported": i.reported,
                               "failures": i.failures, "failed_at": i.failed_at,
                               "first_failed_at": i.first_failed_at, "told": i.told,
                               "protected_rule": i.protected_rule, "defense_score": i.defense_score,
                               "evidence_at": i.evidence_at,
                               "urgent_told": i.urgent_told, "untold": i.untold, "isolate_told": i.isolate_told,
                               "isolate_told_ev": i.isolate_told_ev, "offered_change": i.offered_change,
                               "code_at": dict(i.code_at),
                               "held_told": i.held_told, "tester": i.tester, "protected_src": i.protected_src,
                               "code_after": dict(i.code_after),
                               "code_seen": dict(i.code_seen), "code_unsure": list(i.code_unsure),
                               "scan_hist": list(i.scan_hist), "held_since": i.held_since,
                               "scan_minutes": {k: list(v) for k, v in i.scan_minutes.items()},
                               "held_seen": i.held_seen, "tester_until": i.tester_until,
                               "prior_round": i.prior_round,
                               "values": {c: dict(v) for c, v in i.values.items()},
                               "minute_read": dict(i.minute_read),
                               "code_read": dict(i.code_read),
                               "protected_until": i.protected_until, "until_lifted": i.until_lifted,
                               "rule_pending": i.rule_pending, "verdict_pending": i.verdict_pending,
                               "verdict_owed": i.verdict_owed,
                               "rule_seen": i.rule_seen,
                               "was_spared": i.was_spared, "fw_spared": i.fw_spared,
                               "timed": i.timed, "judged": i.judged, "split": i.split, "peers": i.peers, "repeats": i.repeats,
                               "repeat_first": i.repeat_first, "repeat_at": i.repeat_at,
                               "repeat_seen": i.repeat_seen, "times": i.times,
                               "recorded": i.recorded}
                              for i in sorted(keep, key=lambda i: i.opened_at)]}

    def save(self, path: Path | None = None) -> None:
        path = path or paths.incidents_file()
        uid, gid = paths.agent_ids()                # `sudo swirlagent …`: the daemon must keep it
        paths.write_atomic(path, json.dumps(self.as_dict()), 0o640, uid=uid, gid=gid)

    @classmethod
    def load(cls, path: Path | None = None) -> "Book":
        """The stored book; a missing, unreadable or corrupt file is an empty one, a bad entry is skipped."""
        book = cls()
        path = path or paths.incidents_file()
        try:
            data = json.loads(path.read_text())
            rows = data["incidents"]
            if not isinstance(rows, list):
                _keep_damaged(path, "no list of incidents")
                return book
            seq = data.get("seq")
            if isinstance(seq, dict):
                book._seq = {k: v for k, v in seq.items()
                             if isinstance(k, str) and re.fullmatch(r"\d{8}", k) and isinstance(v, int) and v >= 0}
            book.defense = _defense_record(data.get("defense"))
            pm = data.get("person_mode_at")
            book.person_mode_at = float(pm) if _num(pm) else None
            lr = data.get("last_round")
            book.last_round = float(lr) if _num(lr) else None
            book.removed = [r for r in (data.get("removed") or []) if isinstance(r, list) and len(r) == 4
                            and r[0] in ("tester", "protected") and r[1] in ("addr", "mac") and isinstance(r[2], str)
                            and _num(r[3])][-64:]
            ps = data.get("person_mode_seen")
            book.person_mode_seen = float(ps) if _num(ps) else None
            fo = data.get("fw_offset")
            book.fw_offset = int(fo) if _num(fo) else None
            book.steps = [[float(x) for x in r] for r in (data.get("steps") or [])
                          if isinstance(r, list) and len(r) == 4 and all(_num(x) for x in r)][-8:]
            book.big = [[float(x) for x in r] for r in (data.get("big") or [])
                        if isinstance(r, list) and len(r) == 2 and all(_num(x) for x in r)][-8:]
            book.uncertain = [[float(x) for x in r] for r in (data.get("uncertain") or [])
                              if isinstance(r, list) and len(r) == 2 and all(_num(x) for x in r)][-64:]
            book.retries = _retries(data.get("retries"))
            book.arrivals = [[float(x) for x in r] for r in (data.get("arrivals") or [])
                             if isinstance(r, list) and len(r) == 2 and all(_num(x) for x in r)][-256:]
            for key in ("fw_mode_at", "fw_mode_seen"):
                v = data.get(key)
                setattr(book, key, float(v) if _num(v) else None)
            for key in ("person_mode", "fw_mode"):
                v = data.get(key)
                setattr(book, key, v if v in MODES[1:] else None)
            for key in ("person_key", "fw_key"):
                v = data.get(key)
                setattr(book, key, list(v) if isinstance(v, list) and len(v) == 3
                        and all(isinstance(x, str) and len(x) <= 128 for x in v) else None)
        except FileNotFoundError:
            return cls()                    # none yet: a first start
        except (OSError, ValueError, KeyError, TypeError, AttributeError, OverflowError) as e:
            _keep_damaged(path, type(e).__name__)
            return cls()
        skipped = 0
        for row in rows:
            inc = _from_row(row)
            if inc is not None:
                book.incidents[inc.id] = inc
            else:
                skipped += 1
        if skipped:
            _keep_damaged(path, f"{skipped} incident(s) skipped")
        return book


def _num(v) -> bool:
    # A NaN, an infinity or an integer too large for a float is no number (math.isfinite raises on the latter).
    try:
        return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)
    except OverflowError:
        return False


def _from_row(row) -> Incident | None:
    try:
        if (not isinstance(row, dict) or not ID_RE.match(row["id"]) or not _HOST_RE.match(row["host"])
                or not _num(row["opened_at"]) or not _num(row["last_at"]) or not isinstance(row["codes"], dict)):
            return None
        codes = {k: v for k, v in row["codes"].items()
                 if isinstance(k, str) and _CODE_RE.match(k) and isinstance(v, int) and not isinstance(v, bool) and v >= 0}
        ts = row.get("triaged_score")
        if ts is not None and (isinstance(ts, bool) or not isinstance(ts, int)):
            ts = None
        verdict = row.get("verdict")
        inc = Incident(row["id"], row["host"], float(row["opened_at"]), float(row["last_at"]), codes, ts,
                       clean_verdict(verdict) if isinstance(verdict, dict) else None)
        inc.acted = [a for a in _list(row, "acted") if _acted_ok(a)][-ACTED_MAX:]
        inc.not_done = [a for a in _list(row, "not_done") if _not_done_ok(a)][-NOT_DONE_MAX:]
        inc.log = [{"at": float(e["at"]), "what": e["what"]} for e in _list(row, "log")
                   if isinstance(e, dict) and _num(e.get("at")) and _text(e.get("what"))][-LOG_MAX:]
        for key in ("code_after", "code_seen"):
            raw = row.get(key)
            setattr(inc, key, {k: float(v) for k, v in (raw.items() if isinstance(raw, dict) else ())
                               if isinstance(k, str) and _CODE_RE.match(k) and _num(v)})
        inc.code_unsure = [c for c in _list(row, "code_unsure") if isinstance(c, str) and _CODE_RE.match(c)][:16]
        for key in ("held_since", "held_seen", "tester_until", "protected_until", "prior_round"):
            v = row.get(key)
            setattr(inc, key, float(v) if _num(v) else None)
        inc.scan_hist = [[float(r[0]), int(r[1])] for r in _list(row, "scan_hist") if isinstance(r, list) and len(r) == 2
                         and _num(r[0]) and isinstance(r[1], int) and not isinstance(r[1], bool)][-SCAN_HIST:]
        vals = row.get("values")
        inc.values = {c: {k: float(t) for k, t in v.items() if isinstance(k, str) and k.lstrip("-").isdigit()
                          and _num(t)}
                      for c, v in (vals.items() if isinstance(vals, dict) else ())
                      if isinstance(c, str) and _CODE_RE.match(c) and isinstance(v, dict)}
        cr = row.get("code_read")
        inc.code_read = {k: float(t) for k, t in (cr.items() if isinstance(cr, dict) else ())
                         if isinstance(k, str) and _CODE_RE.match(k) and _num(t)}
        mr = row.get("minute_read")
        inc.minute_read = {k: float(t) for k, t in (mr.items() if isinstance(mr, dict) else ())
                           if isinstance(k, str) and k.lstrip("-").isdigit() and _num(t)}
        sm = row.get("scan_minutes")
        inc.scan_minutes = scan_rows([[int(k), *v] for k, v in (sm.items() if isinstance(sm, dict) else ())
                                      if isinstance(k, str) and k.lstrip("-").isdigit() and isinstance(v, list)
                                      and len(v) == 3])
        rp = row.get("rule_pending")
        inc.rule_pending = (dict(rp) if isinstance(rp, dict) and rp.get("rule") in ("protected", "fallback")
                            and isinstance(rp.get("cause"), str) and all(_num(rp.get(k)) for k in ("at", "seen", "agent"))
                            else None)
        if inc.rule_pending is not None:
            inc.rule_pending["told"] = [c for c in (rp.get("told") or []) if isinstance(c, str)][:8]
            # The re-look's date only as three finite numbers; anything else is dropped
            # (a damaged or hand-edited book must never stop the round)
            re_ = rp.get("rearmed")
            inc.rule_pending.pop("rearmed", None)
            if isinstance(re_, list) and len(re_) == 3 and all(_num(x) for x in re_):
                inc.rule_pending["rearmed"] = [float(x) for x in re_]
        fs = row.get("fw_spared")
        inc.fw_spared = (fs if fs in ("tester", "protected") else                # an older book: no target
                         {"why": fs["why"], "target": fs.get("target") if isinstance(fs.get("target"), str) else None}
                         if isinstance(fs, dict) and fs.get("why") in ("tester", "protected") else None)
        rs = row.get("rule_seen")
        inc.rule_seen = ({"protected": [t for t in rs.get("protected") or [] if isinstance(t, str)][:10],
                          "fallback": rs.get("fallback") is True} if isinstance(rs, dict) else None)
        if inc.rule_seen is not None and _num(rs.get("at")) and _num(rs.get("seen")):
            inc.rule_seen["at"], inc.rule_seen["seen"] = float(rs["at"]), float(rs["seen"])
        vp = row.get("verdict_pending")
        inc.verdict_pending = (dict(vp) if isinstance(vp, dict) and isinstance(vp.get("cause"), str)
                               and all(_num(vp.get(k)) for k in ("at", "seen")) else None)
        inc.verdict_owed = owed_of(row.get("verdict_owed"))
        for flag in ("defense", "fallback", "reported", "told", "protected_rule", "urgent_told", "untold",
                     "held_told", "tester", "timed", "protected_src", "until_lifted", "was_spared", "recorded"):
            setattr(inc, flag, row.get(flag) is True)
        ev = row.get("evidence_at")
        inc.evidence_at = float(ev) if _num(ev) else None       # a book of an older agent: its last_at stands for it
        inc.isolate_told = [t for t in _list(row, "isolate_told") if _text(t) and len(t) <= 200][-64:]
        tev = row.get("isolate_told_ev")
        inc.isolate_told_ev = float(tev) if _num(tev) else None
        ofc = row.get("offered_change")
        inc.offered_change = float(ofc) if _num(ofc) else None
        cat = row.get("code_at")
        inc.code_at = {k: float(v) for k, v in (cat.items() if isinstance(cat, dict) else ())
                       if isinstance(k, str) and _CODE_RE.match(k) and _num(v)}
        jd = row.get("judged")
        inc.judged = {c: {"keys": [k for k in v["keys"] if isinstance(k, str) and 0 < len(k) <= 80][:SHAPE_KEYS],
                          "max": v["max"],
                          **({"dist": {f: n for f, n in v["dist"].items() if isinstance(f, str) and len(f) <= 40
                                       and isinstance(n, int) and not isinstance(n, bool) and n >= 0}}
                             if isinstance(v.get("dist"), dict) else {})}
                      for c, v in (jd.items() if isinstance(jd, dict) else ())
                      if c in REPEAT_CODES and isinstance(v, dict) and isinstance(v.get("keys"), list)
                      and isinstance(v.get("max"), int) and not isinstance(v.get("max"), bool) and v["max"] >= 0}
        sp = row.get("split")
        inc.split = ({"mac": sp["mac"], "action": sp["action"], "since": float(sp["since"]),
                      "now": sp["now"] if isinstance(sp.get("now"), str) else None,
                      "old": [c for c in sp["old"] if isinstance(c, str) and _CODE_RE.match(c)][:8],
                      "new": [c for c in sp["new"] if isinstance(c, str) and _CODE_RE.match(c)][:8]}
                     if isinstance(sp, dict) and isinstance(sp.get("mac"), str) and len(sp["mac"]) <= 64
                     and _count(sp.get("action")) and _num(sp.get("since")) and isinstance(sp.get("old"), list)
                     and isinstance(sp.get("new"), list) else None)
        inc.peers = [p for p in _list(row, "peers") if _text(p) and len(p) <= 64][-PEERS_MAX:]
        n_rep = row.get("repeats")
        inc.repeats = n_rep if isinstance(n_rep, int) and not isinstance(n_rep, bool) and n_rep >= 0 else 0
        for key in ("repeat_first", "repeat_at", "repeat_seen"):
            v = row.get(key)
            setattr(inc, key, float(v) if _num(v) else None)
        failures, failed_at = row.get("failures"), row.get("failed_at")
        inc.failures = failures if isinstance(failures, int) and not isinstance(failures, bool) and failures >= 0 else 0
        inc.failed_at = float(failed_at) if _num(failed_at) else None
        ds = row.get("defense_score")
        inc.defense_score = ds if isinstance(ds, int) and not isinstance(ds, bool) and ds >= 0 else None
        first = row.get("first_failed_at")
        inc.first_failed_at = float(first) if _num(first) else (inc.failed_at if inc.failures else None)
        inc.times = timing.clean(row.get("times"))
        return inc
    except (KeyError, TypeError, ValueError, OverflowError):
        return None


BAD_SUFFIX = ".bad-"


def _keep_damaged(path: Path, why: str) -> None:
    """A damaged book is kept as `<name>.bad-<time>` (one copy: it replaces the previous one) and the
    journal says so once (`book_damaged`), so a person can see what was lost. Never raises."""
    kept = None
    try:
        for old in path.parent.glob(path.name + BAD_SUFFIX + "*"):
            old.unlink()
        kept = path.with_name(f"{path.name}{BAD_SUFFIX}{time.strftime('%Y%m%dT%H%M%S', time.gmtime())}")
        kept.write_bytes(path.read_bytes())
    except OSError:
        kept = None
    log.event("book_damaged", file=str(path), why=why, kept=str(kept) if kept else "none")


def _defense_record(raw) -> dict:
    """The stored defense record, only its known keys with the right types ({} for anything else)."""
    if not isinstance(raw, dict) or raw.get("mode") not in MODES[1:] or not _num(raw.get("at")):
        return {}
    out = {"mode": raw["mode"], "at": float(raw["at"])}
    for key in ("entered_at", "renewed_at"):
        out[key] = float(raw[key]) if _num(raw.get(key)) else None
    return out


def _list(row: dict, key: str) -> list:
    v = row.get(key)
    return v if isinstance(v, list) else []


def _text(v) -> bool:
    return isinstance(v, str) and 0 < len(v) <= TEXT_MAX and v.isprintable()


def _count(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and v >= 1


# How a rule's hold stands (ruleshold.py): no verdict yet, lengthened, not lengthened by a verdict
# (it runs out; a false alarm also releases it, `released`), or a lengthening refused.
HOLD_STATES = ("open", "lengthened", "unclear", "false_alarm", "refused")


def _acted_ok(a) -> bool:
    return (isinstance(a, dict) and a.get("kind") in ACTION_KINDS and isinstance(a.get("target"), str)
            and bool(_TARGET_RE.match(a["target"])) and _count(a.get("minutes")) and _num(a.get("at"))
            and a.get("by") in ("model", "rule", "calibration") and isinstance(a.get("released"), bool)
            and (a.get("id") is None or _count(a.get("id"))) and isinstance(a.get("person", False), bool)
            and a.get("hold") in (None, *HOLD_STATES) and _num(a.get("score", 0))
            and isinstance(a.get("untold", False), bool))


def _not_done_ok(a) -> bool:
    return (isinstance(a, dict) and a.get("kind") in ACTION_KINDS and isinstance(a.get("target"), str)
            and 0 < len(a["target"]) <= TARGET_MAX and a["target"].isprintable() and _count(a.get("minutes"))
            and _text(a.get("why")))
