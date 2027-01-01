"""Signals -> incidents -> triage -> verdict, once per poll round. `Pipeline.on_poll` is the hook
monitor.py calls with (channel, prev, cur). It keeps one `SignalState` and one incident `Book` for the
daemon's life and saves the book after every round that changed it.

Per incident the order is: triage, the stored verdict, defense / actions / the fallback rule, the rule for attacks
on protected hosts (backstop.py), the notifications, and the report last. Reports go through reports.send, which
never raises; the round ends with reports.round_end, which retries the kept ones.

A restart is not news. The defense clock lives in the book (`Book.defense`). The first round after a start restores
it when it was written less than `RENEW_S` ago and the firewall is still in defense; otherwise the start would
count as *entering* defense and every open incident of score 5 would get its "second look". The second look also
skips an incident whose score has not grown since it was last looked at in defense (`Incident.defense_score`).
The signals' own memory (signals.SignalState) starts empty; that cannot make an incident due, because a code is
counted once.

The rules do not wait behind the model. A model call runs in a thread of its own while the round's thread keeps
watching (`watch`, the monitor's poll, every WATCH_EVERY seconds):
- a new attack that the fallback rule or the rule for protected hosts covers gets that rule at once, as "no model
  verdict", and the model still triages it afterwards;
- the incident whose own call is running gets its rule once that call is RULE_WAIT_S old;
- where the firewall can lengthen an action, a rule waits for neither: it holds the host for five minutes before the
  model is asked (`_hold_first`), and a hold with no verdict is lengthened before it ends (`_holds_end`);
- the watch also runs the defense clock (`hold`: renew or leave).
Triage is the only call the round waits for.

Final reports at the end of defense go to `ReportWorker`, a thread with a queue, so a long run of reports never
keeps an attack from becoming an incident. At most REPORTS_BY_MODEL reports per hand-over are written by the model
(the incidents that acted first, then the highest scores); the rest, and any that waited longer than
REPORT_STALE_S, are written from the agent's record. The digest, the catch-up and the checkup are daemon jobs with
their own threads (daemon.py), and a model call that is not triage yields the model slot to a waiting triage
between steps (loop.py `give_way`). A thread beside the round reads a copy of the incident (`copy.deepcopy`), so
the watch's `book.add` never changes an incident under a model call's reader."""
from __future__ import annotations

import copy
import json
import queue
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from . import (backstop, boxclock, calibration, cutnotice, defense, fwclock, incident_report, incidents, log, loop, notices,
               paths, powers, reports, ruleshold, signals, timing, triage, verdicts)
from .channel import ChannelDown, ToolRefused
from .digest import parse_iso
from .incidents import Book


def client_key(cid) -> str | None:
    """What of a DHCP client id stays the same when a device changes its MAC. An RFC 4361 id (type 255: `ff`, a
    4-byte IAID, then the DUID; dhcpcd and others) takes its IAID from the interface, so it differs on every MAC while
    the DUID does not: it is compared by its DUID. A `01:<MAC>` id is the MAC itself and never matches another MAC;
    any other id is compared as it is."""
    if not isinstance(cid, str) or not cid.strip():
        return None
    text = cid.strip().lower()
    parts = text.split(":")
    if len(parts) >= 8 and parts[0] == "ff" and all(len(x) == 2 for x in parts):
        return "duid " + ":".join(parts[5:])
    return text


WATCH_EVERY = 15        # how often the round's thread polls while a model call runs
STEP_KEEP = 8           # ... at most this many bands kept
STEP_KEEP_S = 2 * 3600  # ... each for this long after it, plus its width
FUTURE_EVIDENCE_S = 120  # evidence stamped later than the firewall's own clock by more than this is not new
BAND_MAX_S = 15 * 60    # a band is at most this wide; a larger step is kept by arrival (`Book.big`)
BIG_KEEP_S = 24 * 3600  # ... such a step is kept this long
KEPT_MAX_S = 15 * 60    # a kept urgent older than this is dropped, not sent late
OWED_ACT_S = defense.MODEL_RETRY_MAX_S   # a verdict the link's drop cut short is acted on at most this long after it
CEILING_PROBE_S = 600   # a raise a ceiling held is asked again blind (no `may_enter`) at most this often per incident
RULE_WAIT_S = 45        # ... and how long the incident under triage waits for its own verdict before its rule acts
REPORTS_BY_MODEL = 3    # final reports the model writes per hand-over; the rest come from the record
REPORTS_BY_MODEL_PER_HOUR = 6   # ... and per rolling hour: under a long attack incidents end one by one, a hand-over each
WORDS_ONLY = "the model's level is explains, so its verdict is only shown"      # why the rules did not wait for more
LOOK_WAIT_S = 300       # an incident due this long is looked at with the first, whatever its rank (`_look_rank`)
REPORT_STALE_S = 900    # ... and one that waited this long for the worker is written from the record


LEDGER_KEEP = 200       # incident ids kept in the written-reports ledger
_LEDGER_LOCK = threading.Lock()


def ledger_read(path: Path | None) -> dict[str, float]:
    """The written-reports ledger, id -> the incident's opened_at (none: empty; a damaged file is empty
    too). An id counts only with its opened_at: a book lost and begun again reuses the day's ids."""
    if path is None:
        return {}
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError):
        return {}
    rows = data.get("written") if isinstance(data, dict) else None
    out: dict[str, float] = {}
    for r in rows if isinstance(rows, list) else []:
        if (isinstance(r, list) and len(r) == 2 and isinstance(r[0], str) and incidents.ID_RE.match(r[0])
                and isinstance(r[1], (int, float)) and not isinstance(r[1], bool)):
            out[r[0]] = float(r[1])
    return out


def ledger_add(path: Path | None, iid: str, opened_at: float) -> None:
    """Note `iid`'s final report as written, at once and atomically (the newest LEDGER_KEEP). A ledger
    that cannot be written is logged; the report stands."""
    if path is None:
        return
    with _LEDGER_LOCK:
        rows = [[i, at] for i, at in ledger_read(path).items() if i != iid] + [[iid, float(opened_at)]]
        try:
            paths.write_atomic(path, json.dumps({"written": rows[-LEDGER_KEEP:]}), 0o640, sync=True)
        except OSError as e:
            log.event("report_ledger_not_written", error=type(e).__name__)


class ReportWorker:
    """The final reports of defense, beside the round. `put` hands over a copy of the incident and
    returns at once; one thread writes them in order (incident_report.run), and `done()` gives the round the ids
    written since it last asked, so the round alone marks them `reported` in the book. Nothing here touches the book."""

    def __init__(self, model_of, clock=time.monotonic, ledger: Path | None = None) -> None:
        self.model_of = model_of                    # () -> the usable model now, or None
        self.clock = clock
        self.ledger = ledger                        # where a written report is noted at once
        self._q: queue.Queue = queue.Queue()
        self._done: queue.Queue = queue.Queue()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()

    def put(self, channel, snapshot, now: float, by_model: bool) -> None:
        with self._lock:                            # with _work's idle exit: a job is never left without a thread
            self._q.put((channel, snapshot, now, by_model, self.clock()))
            if self._thread is None:
                self._thread = threading.Thread(target=self._work, name="swirlagent-reports", daemon=True)
                self._thread.start()

    def done(self) -> list[str]:
        out = []
        while True:
            try:
                out.append(self._done.get_nowait())
            except queue.Empty:
                return out

    def idle(self, timeout: float = 0.0) -> bool:
        """True when nothing waits or runs (tests; `timeout` seconds to get there)."""
        end = time.monotonic() + timeout
        while True:
            if self._q.unfinished_tasks == 0:
                return True
            if time.monotonic() >= end:
                return False
            time.sleep(0.01)

    def _work(self) -> None:
        while True:
            try:
                channel, inc, now, by_model, queued = self._q.get(timeout=30)
            except queue.Empty:
                with self._lock:
                    if self._q.empty():
                        self._thread = None         # put() starts a new thread when there is work again
                        return
                continue
            written = False
            try:
                stale = self.clock() - queued > REPORT_STALE_S
                model = self.model_of() if by_model and not stale else None
                if by_model and stale:
                    log.event("incident_report_from_record", incident=inc.id, why="waited too long")
                incident_report.run(channel, model, inc, now)
                written = True
            except Exception as e:                  # noqa: BLE001 — a report never stops the next one
                log.event("incident_report_failed", incident=inc.id, why=f"{type(e).__name__}: {str(e)[:100]}")
                try:                                # the record's own report instead, without a model
                    incident_report.run(channel, None, inc, now)
                    written = True
                except Exception:                   # noqa: BLE001 — not marked: the round hands it over again
                    pass
            finally:
                if written:
                    ledger_add(self.ledger, inc.id, inc.opened_at)     # before the round marks it
                self._done.put((inc.id, written))
                self._q.task_done()


@dataclass(frozen=True)
class Permit:
    """THE answer to "what may be done for this incident now", one field per effect (`Pipeline.permit`).
    Every path that produces an effect asks it immediately before the effect: a raise of the mode (verdicts._mode_set,
    through `Pipeline._held`), an action (defense.Defense._execute), a message (`_Told`), defense's renewal and its
    quiet clock (defense.Defense.hold, `Pipeline._quiet`).

    status: "ok"; "old" (a person's or the firewall's mode change came after all of its evidence: no raise, the rest
    as usual); "person" (a person's mode change by hand below defense came after all of its evidence: nothing is
    done, one warn says what was held); "tester"; "protected" (a protected host as the source: nothing against the
    host itself, and of everything else only a block of an outside address it calls, `peers`)."""
    status: str
    why: str | None                     # why something is not allowed, in the owner's words
    raise_monitoring: bool
    raise_defense: bool
    hold_defense: bool                  # renews defense, keeps defense (and monitoring's quiet clock) from ending
    act: bool                           # may isolate or block at all
    notify: str                         # "all"; "warn": no urgent (the one warn about what was held); "none"
    released: frozenset = frozenset()   # targets a person released for it, with nothing newer since
    peers: frozenset = frozenset()      # a protected source: the outside addresses its evidence shows it calling

    def may_raise(self, mode: str) -> bool:
        return mode == "management" or (mode == "monitoring" and self.raise_monitoring) \
            or (mode == "defense" and self.raise_defense)

    def may_act(self, target) -> bool:
        return (self.act or target in self.peers) and not (defense.names_of(target) or {target}) & self.released

    def why_act(self, target) -> str:
        return (self.why or self.status) if not (self.act or target in self.peers) else defense.PERSON_RELEASED


class _HoldNotIsolated:
    """A channel that keeps a "NOT isolated" urgent of one incident until the round's end
    (Pipeline._flush_not_isolated); everything else goes through."""

    def __init__(self, channel, inc, into: list, at: float) -> None:
        self._channel, self._inc, self._into, self._at = channel, inc, into, at
        self._was = inc.urgent_told         # before this verdict's message (a held refusal puts it back)

    def call(self, tool: str, args: dict | None = None):
        if (tool == "notify" and isinstance(args, dict) and args.get("severity") == "urgent"
                and "NOT isolated" in str(args.get("title", ""))):
            self._into.append((self._channel, self._inc, dict(args), len(self._inc.acted), self._at, self._was))
            return {"queued": True, "held": "until the round's end"}
        return self._channel.call(tool, args) if args is not None else self._channel.call(tool)

    def __getattr__(self, name):
        return getattr(self._channel, name)


class _Told:
    """The channel for one incident's handling; every `notify` asks the incident's permit at the moment
    it is sent. The owner: a declared tester's stays here (journal `notify_not_sent_tester`): no pushed message
    at any severity, also when the tester scanned a protected host; its reports still go (the Brain page) and the
    daily digest names it in one line. An incident a person's decision holds pushes no urgent (its one
    warn says what was held; journal `notify_held`). Everything else is the channel's."""

    def __init__(self, channel, pipe, inc) -> None:
        self._channel, self._pipe, self.inc = channel, pipe, inc
        self._mode: str | None = None           # the mode this handling last set (else the last mode_get)
        self._rechecking = False
        # What the last mode_set call through this channel did, when it raised defense and found a tester's or
        # protected host's device (defense.PutBack); else None. Every mode_set starts with none; `seq` counts the calls
        # so a reader takes only the record of its own call (defense.put_back_of).
        self.put_back: defense.PutBack | None = None
        self.seq = 0
        # The messages the firewall took through this channel, as (severity, title), in order: what a look that a
        # dropped link cut short must not say again. `skip` is the same list from the look before the drop: a message
        # of the same severity and title is not sent a second time (each entry once).
        self.went: list[tuple[str, str]] = []
        self.skip: list[tuple[str, str]] = []

    def call(self, tool: str, args: dict | None = None):
        if tool == "notify":
            permit = self._pipe.permit(self.inc)
            severity = (args or {}).get("severity") if isinstance(args, dict) else None
            if permit.notify == "none":
                log.event("notify_not_sent_tester", incident=self.inc.id, severity=severity)
                return {"queued": False, "not_sent": "a declared tester"}
            if permit.notify == "warn" and severity == "urgent":
                log.event("notify_held", incident=self.inc.id, why=permit.status)
                return {"queued": False, "not_sent": "held by a person's decision"}
            key = (severity, (args or {}).get("title")) if isinstance(args, dict) else None
            if key in self.skip:
                self.skip.remove(key)
                log.event("notify_already_sent", incident=self.inc.id, severity=severity)
                return {"queued": True, "already_sent": True}
            out = self._channel.call(tool, args) if args is not None else self._channel.call(tool)
            if key is not None:
                self.went.append(key)
            return out
        if tool != "mode_set" or not isinstance(args, dict) or self._rechecking:
            return self._channel.call(tool, args) if args is not None else self._channel.call(tool)
        self.seq += 1
        self.put_back = None                    # no record outlives the call that made it
        info = self._pipe._mode_info
        guess = self._mode or (info.get("mode") if isinstance(info, dict) else None)
        out = self._channel.call(tool, args)
        self._mode = args.get("mode")
        if args.get("mode") == "defense" and not (isinstance(out, dict) and out.get("changed") is False):
            before = self._before(out, guess)
            if before in ("management", "monitoring"):
                self._after_raise(before)
        return out

    def _before(self, out, guess: str | None) -> str | None:
        """The mode this raise came FROM: the firewall's own word (`from` in the mode_set answer, else `mode_get`'s
        `from`), so a person who raised or lowered the mode within the round is never undercut by the put-back. The
        mode this handling last set, or the round's mode_get, only when the firewall says neither."""
        said = out.get("from") if isinstance(out, dict) else None
        if said in defense.MODE_ORDER:
            return said
        try:
            info = self._channel.call("mode_get")
        except (ChannelDown, ToolRefused):
            info = None
        if isinstance(info, dict) and info.get("mode") == "defense" and defense.by_brain(info.get("by")) \
                and info.get("from") in defense.MODE_ORDER:
            return info["from"]
        return guess

    def _after_raise(self, before: str) -> None:
        """A raise to defense from a lower mode, made for this incident, succeeded. Defense grants the leases and the
        neighbour table, so the host can now be tied to its MAC: the incident is judged again, and when its host is a
        declared tester or a protected host by that tie (listed by MAC, no firewall mark on its evidence) it is marked
        as the firewall's refusal marks it (`fw_spared`) and the raise is put back; a protected source then gets
        monitoring when it was management. Covers every raise through this channel, also a verdict that proposed no
        action. One judgement per raise; a failed read changes nothing. The record (`PutBack`) says what happened:
        the mode went down ("landed"), another incident still needs defense ("kept"), or the lowering was refused or
        the channel dropped ("failed"); the incident's note says the same."""
        inc, pipe = self.inc, self._pipe
        now = pipe._round[0] if pipe._round else boxclock.CLOCK.now()
        kind = None
        self._rechecking = True
        try:
            pipe._judge(self._channel, inc)
            kind = "tester" if inc.tester else "protected" if inc.protected_src else None
            if kind is None or (kind == "protected" and inc.id in pipe._peer_block):
                return                              # (raised to block the address a protected host calls: it stays)
            tie = defense.host_tie(self._channel, inc.host)
            mac = defense.norm_mac(tie.get("mac")) if isinstance(tie, dict) else None
            # The mark names the device by its MAC; by address only when the address itself is on the list (a static
            # tester by address: any device there is one). Otherwise no lasting mark, so a later device on the address does
            # not inherit it; this raise is put back all the same.
            owner = calibration.owner_of(pipe.model_state)
            listed = owner.spared(inc.host, None) is not None
            # The MAC only when the list itself spares that MAC: a device that took the address of a tester known from
            # the firewall's mark must not become a "declared tester" by its own MAC.
            mac = mac if mac is not None and owner.spared(mac, None) is not None else None
            target = mac or (defense.norm_target(inc.host) if listed else None)
            if target is not None:
                inc.fw_spared = {"why": kind, "target": target}
            log.event("spared_by_agent", incident=inc.id, why=kind)
            who = "a declared tester" if kind == "tester" else "a protected host"
            if any(o is not inc and o.defense and o.is_open(now) and pipe.permit(o, now).hold_defense
                   for o in pipe.book.incidents.values()):
                self._record(kind, "kept", "defense")
                inc.note(now, f"{who} (its MAC, read in defense): defense stays, another incident needs it")
                return
            person = defense.person_mode_now(self._channel)
            refusal = f"{verdicts.LOWER_HELD}a person set {person}" if person is not None else \
                verdicts._mode_set(self._channel, before, f"{inc.id}: the raise's host is {who}")
            log.event("rule_raise_put_back", incident=inc.id, mode=before, ok=refusal is None)
            if refusal is not None:
                held = refusal.startswith(verdicts.LOWER_HELD)          # the agent's own hold
                outcome = ("person" if held and "a person set" in refusal else "kept" if held else "failed")
                person = defense.person_set_mode(refusal)              # the mode that runs
                self._record(kind, outcome, person if outcome == "person" else "defense")
                inc.note(now, f"{who} (its MAC, read in defense): " + {
                    "person": f"{person} stays, a person set it", "kept": "defense stays, another incident needs it",
                    "failed": f"the raise could not be put back ({defense.shorten(refusal, 100)})"}[outcome])
                return
            self._mode = before
            self._record(kind, "landed", before)        # it landed, whatever the closer look does
            inc.note(now, f"{who} (its MAC, read in defense): the raise was put back to {before}")
            if kind == "protected" and before == "management" and defense.person_mode_now(self._channel) is None:
                if verdicts._mode_set(self._channel, "monitoring", f"{inc.id}: a protected host as the source, "
                                      "monitoring for a closer look") is None:
                    self._mode = "monitoring"
            self._record(kind, "landed", self._mode)
        except (ChannelDown, ToolRefused) as e:
            log.event("spared_recheck_failed", incident=inc.id, error=str(e)[:100])
            if kind is not None and self.put_back is None:
                self._record(kind, "failed", "defense")
                inc.note(now, "the raise could not be put back (the firewall did not answer)")
        finally:
            self._rechecking = False

    def _record(self, kind: str, outcome: str, mode: str) -> None:
        self.put_back = defense.PutBack(kind, outcome, mode, self.seq)

    def __getattr__(self, name):
        return getattr(self._channel, name)


class Pipeline:
    def __init__(self, model_state=None, *, book: Book | None = None, guard: triage.Guard | None = None,
                 save: bool = True, seq=None, clock=time.monotonic, own_refused=None, fw_offset=None) -> None:
        self.model_state = model_state                  # modelcfg.ModelState (model, model_ok); None: no model
        self.seq = seq                                  # () -> the last heartbeat's incident_seq, or None
        self.own_refused = own_refused                  # () -> the daemon's refused periods [start, end|None]
        self.clock = clock                              # how far into the round a failure is seen
        self._round: tuple[float, float] | None = None  # (the poll's time, the clock then)
        self.book = book if book is not None else Book.load()
        self.state = signals.SignalState()
        self.guard = guard or triage.Guard()
        self.report_guard = triage.Guard(REPORTS_BY_MODEL_PER_HOUR)
        self.save = save
        self.mode_since: tuple[str, float] | None = None
        self.defense = defense.Defense()                # acting on a verdict, the defense clock
        self.defense.retries = self.book.retries        # the rules' retries are kept with the book
        self.defense.seen = self._seen_at               # an action is stamped when it is done, not at the poll
        # What the book's incidents still have running (a verdict gated by the mode says it is done).
        self.defense.elsewhere = lambda now: {t for i in self.book.incidents.values()
                                              for t in defense.still_running(i, now)}
        # The firewall's times on the agent's clock. `fw_offset()` measures the offset now (boxclock.py); every
        # `mode_get` answer measures it too.
        self.fwclock = fwclock.FwClock()
        self.fw_offset = fw_offset
        self.defense.to_agent = self.fwclock.to_agent
        self.defense.fw = self._fw                      # a rule's attempt dated on the firewall's clock
        self.defense.permit = lambda inc: self.permit(inc)
        self.defense.level = lambda: getattr(self.model_state, "level", None) or powers.UNMEASURED
        self.defense.counts = lambda inc, now: self.permit(inc, now).hold_defense
        self.defense.note = self._note_decision        # what defense's own `mode_get` learnt
        # Incidents whose evidence grew while the model answered on an earlier copy:
        # id -> (the re-arm line, its kind), looked at again at the next round.
        self._look_again: dict[str, tuple] = {}
        # A protected source whose verdict blocks an outside address it calls, for as long as that verdict's raise of
        # defense is under way: the one raise made on such a host's account, and not put back
        self._peer_block: set[str] = set()
        self._last_mode_read: float | None = None       # the last mode_get's time (firewall clock)
        self._relooking: set[str] = set()               # incidents looked at again this round
        self._prev_round_agent: float | None = None     # the last round the offset agreed (agent clock)
        self._pending = False                           # a step in the firewall's clock sensed, not yet followed
        self._owner_round: float | None = None          # the round that last read the owner's lists
        self._sensed_at: float | None = None            # the round that first sensed the pending step
        self._first_measure = self.book.fw_offset is None   # the first offset after a start is no step
        if self.book.fw_offset is not None:
            self.fwclock.offset = int(self.book.fw_offset)      # the kept offset, no sample: the next measure decides
        incidents.BANDS = [(x[1], x[2]) for x in self.book.steps]
        incidents.BIG[:] = [x[0] for x in self.book.big]
        incidents.ARRIVED.clear()
        incidents.ARRIVED.update({a: g for a, g in self.book.arrivals})
        self.dirty = False                              # an end report marked an incident this round
        self.seen_in_defense: set[str] = set()          # incidents the model already judged in this round, in defense
        self._restored = False
        self.refused_told: dict[str, int] = {}          # incident -> the brain.refused count last warned about
        self.client_ids: dict[str, dict[str, tuple[float, str]]] = {}   # client id -> MAC -> (seen, incident)
        # (channel) -> (previous poll, a new poll), the monitor's own round. None: no watching (tests, and a caller
        # without a poller): the model call is waited for.
        self.watch = None
        self._round_mode: str | None = None
        self._confirmed = False                         # the last _mode_now had the firewall's answer
        self._mode_info: dict | None = None             # the last confirmed mode_get answer
        self._unsure_said: set[str] = set()             # incidents whose evidence time was undecidable
        self._last_round: float | None = None
        self._future_held = False                       # the last poll's future-dated evidence was read again
        self._not_isolated_held: list = []              # "NOT isolated" urgents kept to the round's end
        self._held_seen: dict = {}                      # incident id -> the evidence a held look already saw
        self._due_since: dict[str, float] = {}          # incident id -> when it first was due and not yet looked at
        self._shown: dict[str, dict] = {}               # incident id -> the shape of the signals its model was shown
        self._owner_seen = None                         # the owner's lists the last round had
        self._before_round: dict[str, set[int]] = {}    # the actions before the round's first rules
        # A verdict whose own action was left undone after it raised the mode: its message, held while the second
        # look runs at once (incident id -> (send, the lines of it the second look's message begins with)).
        self._held_verdict: dict[str, tuple] = {}
        self._unsent: list = []                         # held messages a dropped channel kept
        self._verdict_retried: dict = {}                # a new look's cause (its message rule)
        self.defense.verdict_retried = self._verdict_retried   # the stale relook marks it too
        # The final reports run beside the round only with a watch; without one (tests, a caller without a poller)
        # they are written in the round. A written report is noted at once in its own ledger, so a restart before
        # the round saved the book does not write it again; at the start the reports a restart cut off are resumed
        # (`_resume_reports`).
        self.ledger = paths.reports_written_file() if save else None
        self.reports = ReportWorker(self._usable_model, clock=clock, ledger=self.ledger)
        self._report_queued: set[str] = set()
        self._resume = True
        for iid, opened in ledger_read(self.ledger).items():
            inc = self.book.incidents.get(iid)
            if inc is not None and not inc.reported and abs(inc.opened_at - opened) < 1e-3:
                inc.reported, self.dirty = True, True
                log.event("incident_report_already_written", incident=iid)
        self._second_looking: set[str] = set()           # incidents inside their second look (it asks the model)
        self._rule_resumed: set[str] = set()             # incidents whose rule's look goes on to the model
        self._cause_of: dict[str, str] = {}              # the cause of an incident's last no-verdict look
        self.cut = cutnotice.CutNotice()                # a cut alert picture is told once

    def _fw(self, agent_time: float) -> float:
        """An agent-clock moment on the firewall's clock, with this round's offset."""
        return self.fwclock.fw(agent_time)

    def _not_from_the_future(self, found: list, now: float) -> list:
        """The signals whose evidence is dated after the firewall's own clock (`FUTURE_EVIDENCE_S` of slack): that is
        no alert of the last minutes but one from a clock that was ahead, read again because this one was set back.
        New evidence never is. Only judged while the firewall's clock is measured steadily and freshly
        (`FwClock.reading`); a signal with no time stays."""
        fw_now = self.fwclock.reading(now)
        if fw_now is None:
            return found
        return [s for s in found if not isinstance(s.at, (int, float)) or isinstance(s.at, bool)
                or s.at <= fw_now + FUTURE_EVIDENCE_S]

    def _evaluate(self, prev, cur, now: float) -> list:
        """The signals of this poll, less those dated after the firewall's own clock. A poll that shows such a signal
        is first taken as not yet read: the baseline the signals are made against goes back to what it was, and the
        next round reads the same evidence again, by when the heartbeat after a step of the firewall's clock has said
        so and real evidence is no longer taken for old (the guard looks at a measure that is fresh and agrees, but a
        step can come between the measure and the alert). Only a signal that is still in the future then is dropped for
        good, and the baseline moves on."""
        guarded = self.fwclock.reading(now) is not None
        saved = copy.deepcopy(self.state.__dict__) if guarded and not self._future_held else None
        found = signals.evaluate(prev, cur, self.state)             # firewall times as given
        kept = self._not_from_the_future(found, now) if guarded else found
        if len(kept) == len(found):
            self._future_held = False
            return found
        if saved is not None:
            self.state.__dict__.clear()
            self.state.__dict__.update(saved)
            self._future_held = True
            log.event("evidence_held_one_round", dropped=len(found) - len(kept))
            return []
        log.event("evidence_from_the_future", dropped=len(found) - len(kept))
        return kept

    def _usable_model(self):
        m = self.model_state
        if m is None or getattr(m, "model", None) is None or getattr(m, "model_ok", None) is False:
            return None
        return m.model

    def _restore_defense(self, channel, mode: str, now: float) -> None:
        """At the first round after a start, the defense record the book kept: when the firewall still holds defense
        and the record is younger than a renewal period, this is no entering (no second look) and the clock goes on
        where it was. Anything else is a fresh start. A book with no record while the firewall holds defense came
        from an older agent: the record is seeded from the firewall (_seed_defense)."""
        self._restored = True
        rec = self.book.defense
        if mode == "defense" and not rec:
            self._seed_defense(channel, now)
            return
        if (mode == "defense" and rec.get("mode") == "defense" and rec.get("entered_at") is not None
                and 0 <= now - rec["at"] <= defense.const("RENEW_S")):
            d = self.defense
            d.last_mode, d.entered_at = "defense", rec["entered_at"]
            d.renewed_at = rec["renewed_at"] if rec.get("renewed_at") is not None else rec["entered_at"]
            log.event("defense_resumed", entered_at=int(d.entered_at), renewed_at=int(d.renewed_at))

    def _seed_defense(self, channel, now: float) -> None:
        """The record is missing though the firewall holds defense, so this round is no entering: the clock is the
        firewall's (`mode_get`'s `since`; this round when it cannot say), and every incident triaged at its present
        score counts as looked at in defense (`defense_score`), so the second look does not ask the model again or
        tell the owner again. One whose score grew since its triage is new evidence and is looked at."""
        since = None
        try:
            out = channel.call("mode_get", {})
        except (ChannelDown, ToolRefused):
            out = None
        if isinstance(out, dict) and out.get("mode") == "defense":
            # (lowered since the poll: hold asks again before it renews); on the agent's clock
            since = self.fwclock.to_agent(parse_iso(out.get("since")))
        at = since if since is not None and since <= now else now
        d = self.defense
        d.last_mode, d.entered_at, d.renewed_at = "defense", at, at
        marked = 0
        for inc in self.book.incidents.values():
            # A verdict only: a triage that gave none is retried separately, and entering may still give it its look.
            if inc.triaged_score is not None and inc.triaged_score == inc.score and inc.defense_score is None \
                    and inc.verdict is not None and not inc.verdict.get("no_model"):
                inc.defense_score, marked = inc.score, marked + 1
        log.event("defense_resumed", entered_at=int(d.entered_at), renewed_at=int(d.renewed_at), source="firewall",
                  looked_at=marked)

    def _record_defense(self, now: float) -> bool:
        """The defense record for the book; True when it changed in a way worth a save."""
        d = self.defense
        rec = {"mode": d.last_mode, "entered_at": d.entered_at, "renewed_at": d.renewed_at, "at": float(now)}
        if d.last_mode not in ("management", "monitoring", "defense"):
            rec = {}
        old = {k: v for k, v in self.book.defense.items() if k != "at"}
        self.book.defense = rec
        return old != {k: v for k, v in rec.items() if k != "at"}

    def on_poll(self, channel, prev, cur) -> None:
        now, mode = cur.at, cur.mode
        # The round's clock runs from when its reads began (`Poll.started`), not from now: a `mode_get` sample later in
        # the round would be dated early by the reads' duration (3-4 s in defense) and look like a step.
        started = getattr(cur, "started", None)
        self._round = (now, started if isinstance(started, (int, float)) else self.clock())
        self.defense.ceiling = getattr(self.model_state, "ceiling", None)      # brain_config's limits
        if self.fw_offset is not None:
            self.fwclock.add(self.fw_offset(), at=now)
        before = self.fwclock.offset
        self.fwclock.begin_round()                          # one offset for the whole round
        self._step_seen(now, before, self.fwclock.offset)
        self._decisions_in_bounds(self._fw(now))
        if not self._restored:
            self._restore_defense(channel, mode, now)
        self._owner_changed(now, channel)
        if self._resume:
            self._resume_reports(channel, mode, now)
        if self.own_refused is not None:
            self.state.own_refused = [(float(a), None if b is None else float(b)) for a, b in self.own_refused()]
        self.state.th = getattr(self.model_state, "thresholds", None) or signals.DEFAULT_THRESHOLDS
        found = self._evaluate(prev, cur, now)
        try:
            self.cut.on_poll(channel, cur, now)
        except Exception as e:                          # noqa: BLE001 — a message about the picture never stops the round
            log.event("cut_notice_failed", error=type(e).__name__)
        if self.seq is not None:
            self.book.seed(self.seq())                  # ids continue from what the firewall holds
        due = self.book.add(found, now, self._fw(now))
        changed = self._reports_done() or bool(found)
        self._repeat_reports(channel)
        # Decide with the firewall's mode, not the round's, whenever the two disagree with the defense the agent holds
        # (a person lowered the mode, or the heartbeat is older than the agent's own raise): only the firewall's answer may
        # end the agent's defense.
        self._confirmed = False
        # Also whenever the heartbeat's mode is not the one the firewall last confirmed, so a person's change is learnt
        # in that round, direction included.
        known = self._mode_info.get("mode") if isinstance(self._mode_info, dict) else None
        if due or (mode == "defense") != (self.defense.last_mode == "defense") or (known is not None and known != mode):
            mode = self._mode_now(channel, mode)
        self._left_outside(channel, mode, now)
        for inc in self.book.incidents.values():
            inc.rearmed = inc.rearm_kind = None
        for iid, (line, kind) in list(self._look_again.items()):    # the look it is owed
            inc = self.book.incidents.get(iid)
            self._look_again.pop(iid)
            if inc is not None and inc.is_open(now):
                inc.rearmed, inc.rearm_kind = line, kind
                self._relooking.add(inc.id)
                due = due + [inc] if inc not in due else due
        synced, again = self._releases(channel, now)
        changed = synced or changed
        if again:
            changed = True
            due = due + [inc for inc in again if inc not in due]
            if not self._confirmed:
                mode = self._mode_now(channel, mode)
                self._left_outside(channel, mode, now)
        again = self._retry_rules(channel, mode, now)     # a rule or verdict a passing cause held
        if again:
            changed = True
            due = due + [inc for inc in again if inc not in due]
        again = self._owed_due(now)                         # a verdict a dropped link cut short
        if again:
            changed = True
            due = due + [inc for inc in again if inc not in due]
        self.seen_in_defense = set()
        due = self._in_look_order(due, now)
        try:
            self._before_round = {}
            self._send_unsent()                         # what a dropped channel kept back
            mode = self._rules_first(channel, due, mode, now) or mode
            for inc in due:
                mode = self._one(channel, inc, mode, now)
                changed = True
                self._save_book()                       # a verdict outlives a restart that follows it
            changed = self._holds_end(channel, now, self._poll_every(mode)) or changed
            changed = self.defense.retry_rules(channel, self.book, now) or changed
            changed = self._offer_again(channel, now) or changed
            was = self.defense.last_mode
            mode = self._defense_round(channel, mode, now)
            for iid in self.seen_in_defense:            # looked at in defense at this score
                inc = self.book.incidents.get(iid)
                if inc is not None and inc.defense_score != inc.score:
                    inc.defense_score, changed = inc.score, True
            self._flush_not_isolated()                  # after the second looks of entering defense
            self.book.last_round = self._fw(now)        # incidents opened from here on know it
            changed = self._record_defense(now) or changed or "defense" in (mode, was) or self.dirty
            self.dirty = False
            self._quiet(channel, mode, now)
            reports.round_end(channel)                  # last: the reports kept for later, once each
        finally:
            if self._not_isolated_held:                 # a round that failed half-way still tells what it held
                try:
                    self._flush_not_isolated()
                except ChannelDown:                     # kept for the next round; the book
                    pass                                # is still expired and saved below
            ended = self.book.take_ended(now)
            for inc in ended if self.save else []:
                timing.record(inc)
            changed = changed or bool(ended)
            before = len(self.book.incidents)
            self.book.expire(now)
            if changed or before != len(self.book.incidents):
                self._save_book()

    def _retry_rules(self, channel, mode: str, now: float) -> list:
        """An incident whose rule (`rule_pending`) or verdict (`verdict_pending`) a passing cause stopped is looked
        at again when it has evidence newer than that attempt (incidents.judge_new: undatable is not new) and the
        cause is gone (checked here without a firewall call but the round's `mode_get`). Not for a tester's, a
        protected source's or one a person's decision holds. Returns the incidents due again."""
        out = []
        for inc in self.book.incidents.values():
            pending = inc.rule_pending or inc.verdict_pending
            if pending is None or not inc.is_open(now):
                continue
            self._judge(channel, inc)                   # the lists as they are now, before the permit
            if inc.rule_pending is not None and defense.isolating(inc, now):
                # The device is isolated for this incident (the verdict, by its MAC): the rule's attempt is over (no no_mac
                # polling for an address the firewall cannot tie).
                inc.rule_pending, self.dirty = None, True
                log.event("rule_pending_settled", incident=inc.id, cause=pending["cause"])
                continue
            permit = self.permit(inc, now)
            if permit.status in ("tester", "protected", "person"):
                continue
            rule = inc.rule_pending
            if rule is not None and isinstance(rule.get("rearmed"), list) and len(rule["rearmed"]) == 3:
                rule["at"], rule["seen"], rule["agent"] = rule.pop("rearmed")
                pending = rule
            codes = (calibration.ATTACK_CODES if rule.get("rule") == "protected" else defense.fallback_codes_of(inc)) \
                if rule is not None else None
            if not incidents.judge_new(inc, pending["at"], pending["seen"], codes):
                continue                                # old evidence only: nothing
            if not self._cause_lifted(channel, inc, pending, permit, mode, now):
                noted = pending.get("noted")
                if not isinstance(noted, (int, float)) or now - noted >= 3600:
                    pending["noted"] = now
                    self.dirty = True
                    log.event("rule_still_pending", incident=inc.id, cause=pending["cause"])
                continue
            if rule is not None:
                # The re-look acts on this evidence. When it stops before the rule (a benign verdict, the rule no longer applies)
                # settle_rule never re-dates the attempt, and the same evidence would re-arm it every round. The date it would get
                # is kept: the next pass applies it unless settle_rule ran (its record has no such field).
                stamps = [inc.code_at[c] for c in codes if c in inc.code_at]
                rule["rearmed"] = [(max(stamps) if stamps else self._fw(now)) + 1, float(self._fw(now)), float(now)]
                inc.rearmed = (f"New evidence after the rule could not act "
                               f"({defense.CAUSE_WORDS.get(rule['cause'], 'a passing cause')}): looked at again.")
                inc.rearm_kind = "retry"
                inc.protected_rule = inc.fallback = False
                log.event("rule_retry", incident=inc.id, cause=rule["cause"])
            else:
                inc.verdict_pending = None
                inc.triaged_score = None                # one new look
                self._verdict_retried[inc.id] = pending["cause"]
                log.event("verdict_retry", incident=inc.id, cause=pending["cause"])
            self.dirty = True
            out.append(inc)
        return out + [i for i in self._joined(channel, now) if i not in out]

    @staticmethod
    def _tie_mac(channel, inc):
        """The MAC the firewall ties the incident's host to now (lease or neighbour row), or None. A verdict's wrong
        MAC for a host whose MAC is known is the model's error, not a passing cause."""
        tie = defense.host_tie(channel, inc.host)
        return defense.norm_mac(tie.get("mac")) if isinstance(tie, dict) else None

    def _rule_view(self, inc) -> dict:
        """What the rules for attacks on protected hosts and the fallback would see in the incident now (a
        local check on the evidence the book has)."""
        owner = calibration.owner_of(self.model_state)
        hit = calibration.protected_targets(inc, owner) if any(c in inc.codes for c in calibration.ATTACK_CODES) else []
        # Dated, so a join acts only on attack evidence newer than the look (judge_new).
        stamps = [inc.code_at[c] for c in calibration.ATTACK_CODES if c in inc.code_at]
        now = self._round[0] if self._round else 0.0
        return {"protected": sorted(hit), "fallback": defense.fallback_applies(inc),
                "at": (max(stamps) if stamps else self._fw(now)) + 1, "seen": self._fw(now)}

    def _joined(self, channel, now: float) -> list:
        """An incident looked at before a protected target (or the fallback's second code) was in it, whose score did
        not grow enough to be due, is due again when one joins it: its rule acts at once, as on a first look (same
        permit, holds, caps, one urgent). Not when a rule already took it or one is pending, nor for a tester's, a
        protected source's, one a person's decision holds, or a released device."""
        out = []
        for inc in self.book.incidents.values():
            if (not inc.is_open(now) or inc.triaged_score is None or inc.protected_rule or inc.fallback
                    or inc.rule_pending is not None or defense.rule_took(inc) or inc.host == "box"
                    or inc.needs_triage(now)):          # (due anyway: its look runs the rules as a first look)
                continue
            view, seen = self._rule_view(inc), inc.rule_seen
            if seen is None:                            # an older book: from now on
                inc.rule_seen, self.dirty = view, True
                continue
            new = set(view["protected"]) - set(seen.get("protected") or [])
            if not new and not (view["fallback"] and not seen.get("fallback")):
                continue
            if "at" in seen and not incidents.judge_new(inc, seen["at"], seen["seen"], calibration.ATTACK_CODES):
                continue                                # old evidence only (a list change)
            self._judge(channel, inc)                   # the lists as they are now, before the permit
            permit = self.permit(inc, now)
            if permit.status in ("tester", "protected", "person") or not permit.may_act(inc.device_mac or inc.host):
                continue                                # held: its own re-arm lifts it (newer evidence)
            inc.rearmed = ("A protected host joined the incident after it was looked at: the rule acts." if new else
                           "Severe alerts and a spread are both in the incident now: the rule acts.")
            inc.rearm_kind = "joined"
            log.event("rule_joined", incident=inc.id, protected=sorted(new)[:3], fallback=not new)
            self.dirty = True
            out.append(inc)
        return out

    def _cause_lifted(self, channel, inc, pending: dict, permit, mode: str, now: float) -> bool:
        """Is what stopped the attempt gone? Local checks only (the round's
        `mode_get`, the permit, the tool list)."""
        cause = pending.get("cause")
        if cause == "not_granted":                     # the tool list alone (in defense too)
            return "isolate_device" in defense.listed_to_act(channel)
        if cause == "ceiling":
            if not self._confirmed:
                self._mode_now(channel, mode)
            info = self._mode_info if isinstance(self._mode_info, dict) else {}
            if info.get("mode") == "defense" or info.get("may_enter") == "defense":
                return True
            if info.get("may_enter") is not None:
                return False                # the firewall says its ceiling: a lower one is a ceiling that stays
            # A firewall that does not say its ceiling: the raise is asked again on newer evidence, at most once in
            # CEILING_PROBE_S after the last attempt (every attempt, refused again or not, dates `agent`); the
            # firewall refuses it cheaply while the ceiling is still low
            return now - float(pending.get("agent") or 0) >= CEILING_PROBE_S
        if cause == "hold":
            return permit.raise_defense and permit.act
        if cause == "release":
            return permit.may_act(inc.device_mac or inc.host)
        if cause == "no_mac":
            tie = defense.host_tie(channel, inc.host)
            return isinstance(tie, dict) and defense.norm_mac(tie.get("mac")) is not None
        if cause == "refused":
            return now - float(pending.get("agent") or 0) >= 3600
        if cause == "other_device":
            return True                 # newer evidence: the rule asks again whose it is (other_device)
        return False

    def _releases(self, channel, now: float) -> tuple[bool, list]:
        """What a person released since the last look: evidence newer than such a release makes the incident a case
        again. Run by the round and by the watch while a model call runs (on the round's own thread, never beside
        the round's use of the book). Returns (the book changed, the incidents re-armed)."""
        synced = defense.sync_releases(channel, self.book.incidents.values(), now, self._fw(now))
        again = defense.rearm_after_release(self.book.incidents.values(), now,
                                            (self.book.person_mode_at, self.book.person_mode_seen))
        again += defense.rearm_after_expiry(self.book.incidents.values(), now, self._fw, again)
        lifted = self._lift_person_holds(now, again)
        lifted += self._lift_removed(channel, now, again + lifted)
        return synced or bool(again) or bool(lifted), again + lifted

    def _lift_removed(self, channel, now: float, skip=()) -> list:
        """A host taken off the testers (or protected) list whose evidence is newer than the round that saw the change
        is an ordinary host's case at once: the score does not grow from codes it already had, so nothing else would
        make it due. Once per incident."""
        out = []
        for inc in self.book.incidents.values():
            until = self._removal_dated(inc.tester_until if inc.tester_until is not None else inc.protected_until)
            if until is None or inc.until_lifted or not inc.is_open(now) or not (inc.was_spared or inc.tester
                                                                                 or inc.protected_src):
                continue
            if not incidents.judge_new(inc, until, until):
                continue
            owner = calibration.owner_of(self.model_state)
            if owner.spared(inc.host, None) is not None:         # declared again since (by address)
                continue
            # Or by MAC (the firewall's mark on its newer evidence, or the lease/neighbour tie): not lifted only to be
            # marked again by the next judgement.
            if any(isinstance(s.facts, dict) and s.host == inc.host and isinstance(s.at, (int, float)) and s.at >= until
                   and (s.facts.get("tester") is True or s.facts.get("protected_source") is True) for s in inc.signals):
                continue
            if owner.needs_leases() and owner.spared(inc.host, defense.host_tie(channel, inc.host)) is not None:
                continue
            inc.until_lifted = True
            inc.tester = inc.protected_src = False
            if inc in skip:
                continue
            if incidents.judge_new(inc, until, until, calibration.ATTACK_CODES):
                inc.protected_rule = False
            if incidents.judge_new(inc, until, until, defense.fallback_codes_of(inc)):
                inc.fallback = False
            inc.triaged_score, inc.defense_score = None, None
            inc.rearm_kind = "removal"
            inc.rearmed = "New evidence from this device after it was taken off the list of testers or protected hosts."
            inc.note(now, "new evidence after the host left the testers/protected list: looked at again")
            log.event("rearmed_after_removal", incident=inc.id)
            out.append(inc)
        return out

    def _resume_reports(self, channel, mode: str, now: float) -> None:
        """The final reports a restart cut off (handed to the worker, not yet written; the queue is in memory). At
        the first round after a start, when the firewall confirms its mode is below defense and the agent holds no
        defense, every incident handled in defense and not reported gets its report now. Asked until a confirmed
        answer comes (or nothing is owed)."""
        pending = [i for i in self.book.incidents.values() if i.defense and not i.reported]
        if not pending:
            self._resume = False
            return
        now_mode = self._mode_now(channel, mode)
        if not self._confirmed:
            return                                  # the next round asks again
        self._resume = False
        if now_mode == "defense" or self.defense.last_mode == "defense":
            return                                  # a defense goes on: its leave writes them
        log.event("incident_reports_resumed", incidents=len(pending))
        self._end_reports(channel, now, True)

    def _save_book(self) -> None:
        """The book to disk, also after every incident of a round: a verdict reached just before a restart must not
        be lost with the round that held it."""
        if not self.save:
            return
        try:
            self.book.save()
        except OSError as e:
            log.event("incidents_not_saved", error=type(e).__name__)

    def _left_outside(self, channel, mode: str, now: float) -> None:
        """The firewall's mode (a confirmed read) is below defense while the agent still holds the defense it last saw:
        a person lowered it, or the firewall's clock ended it. That is the end of this defense: the end reports go
        out and the clock stops, so a later raise is an entering (with its second look)."""
        d = self.defense
        if mode == "defense" or d.last_mode != "defense" or mode not in ("management", "monitoring"):
            return
        if not self._confirmed:                    # a stale heartbeat's mode never ends it
            return
        log.event("defense_left_outside", mode=mode)
        d.last_mode, d.entered_at, d.renewed_at = mode, None, None
        self._end_reports(channel, now, True)
        self.dirty = True

    def _mode_now(self, channel, mode: str) -> str:
        """The round's mode is the last heartbeat's (up to a beat old, older in a slow round). A person who lowered
        the mode meanwhile would make the rule "score 5 or more raises management to monitoring" see monitoring and
        skip the raise. With incidents to decide on, the firewall's own answer (`mode_get`) is used; the round's mode
        when it cannot say. `_confirmed` says whether the firewall answered; only then may the agent's own defense
        end on a mode below it (`_left_outside`, `_defense_round`)."""
        self._confirmed = False
        sent = self._seen_at(self._round[0]) if self._round else boxclock.CLOCK.now()
        try:
            out = channel.call("mode_get", {})
        except (ChannelDown, ToolRefused):
            return mode
        received = self._seen_at(self._round[0]) if self._round else boxclock.CLOCK.now()
        now = out.get("mode") if isinstance(out, dict) else None
        if now not in ("management", "monitoring", "defense"):
            return mode
        self._confirmed = True
        before = (self._mode_info or {}).get("mode") if isinstance(self._mode_info, dict) else None
        self._mode_info = out                       # who set it, and since when
        clock = out.get("clock")
        if isinstance(clock, (int, float)) and not isinstance(clock, bool):
            self.fwclock.observe(float(clock), sent, received, whole_seconds=False)
        else:
            self.fwclock.observe(parse_iso(out.get("now")), sent, received)
        self._note_decision(out, before)
        self._last_mode_read = self._fw(received)
        if now != mode:
            log.event("round_mode_stale", round=mode, firewall=now)
            return now
        return mode

    def _judge(self, channel, inc) -> Permit:
        """The incident's status, read again from the firewall and the lists (who its host is now), then its permit
        (`permit`, which has the rules in order). Every path runs it when it takes the incident up and again after a
        model call (a person may have lowered the mode, a list may have changed while the model answered); between
        those, the permit is asked at every effect.

        What it decides here is `tester` and `protected_src`: a declared tester or protected host by address, or by
        MAC through the firewall's mark or the lease/neighbour tie. A host taken off a list stays what it was for its
        evidence from before the change. "Newer" is incidents.judge_new everywhere."""
        if defense.device_releases(self.book.incidents.values(), self._round[0] if self._round else boxclock.CLOCK.now()) \
                and defense.norm_addr(inc.host):
            tie = defense.host_tie(channel, inc.host)
            inc.device_mac = defense.norm_mac(tie.get("mac")) if isinstance(tie, dict) else None
        elif defense.norm_mac(inc.host):
            inc.device_mac = defense.norm_mac(inc.host)
        owner = calibration.owner_of(self.model_state)
        # When both lists are empty now, a host taken off them is still judged by its removal.
        if (not (owner.testers or owner.protected or inc.tester or inc.protected_src or self.book.removed
                 or inc.fw_spared is not None)    # the firewall's mark is judged too (empty lists)
                or inc.host in ("box", incidents.NOISE_HOST) or defense.norm_target(inc.host) is None):
            inc.tester = inc.protected_src = False
            return self.permit(inc)

        def mark(key):
            return any(isinstance(s.facts, dict) and s.facts.get(key) is True and s.host == inc.host
                       for s in inc.signals)
        # The firewall's own marks first (it resolves a tester or a protected host listed by MAC in any mode; in
        # management the agent cannot read the leases), then the agent's own match.
        marked, kept = mark("tester"), mark("protected_source")
        tie = defense.host_tie(channel, inc.host) if owner.needs_leases() and not (marked or kept) else None
        why = owner.spared(inc.host, tie)
        # After a restart the signals are gone: what was known stays.
        # The firewall's refusal as a tester / protected host is kept (`fw_spared`): a later judgement that cannot tie the
        # address (management: no leases) never erases it, and it holds only while it is about this host (its target is the
        # host's tie or address).
        spared = None
        if inc.fw_spared is not None:
            now_tie = tie if tie is not None else defense.host_tie(channel, inc.host)
            spared = defense.spared_holds(inc, defense.norm_mac(now_tie.get("mac")) if isinstance(now_tie, dict)
                                          else None)
        tester = (marked or why == calibration.TESTER_WHY or (inc.tester and not inc.signals and spared is None
                                                              and inc.fw_spared is None)
                  or spared == "tester")
        protected = (kept or why == calibration.PROTECTED_WHY or (inc.protected_src and not inc.signals
                                                                   and spared is None and inc.fw_spared is None)
                     or spared == "protected")
        # A host taken off the list stays what it was for the evidence from before; only evidence newer than the change
        # (the round that saw it, `_owner_changed`) is acted on. A mark the firewall put on a signal from before the change
        # is no proof it still is one.
        def fresh_mark(key, since):
            return any(isinstance(s.facts, dict) and s.facts.get(key) is True and s.host == inc.host
                       and isinstance(s.at, (int, float)) and s.at >= since for s in inc.signals)
        # An incident first seen after its host left a list (no earlier judgement to keep): the removal's time stands for
        # `*_until`, when the host is the one removed (its address, or its MAC through the tie or the firewall's mark).
        if not tester and inc.tester_until is None:
            inc.tester_until = self._removed_at(inc, "tester", tie, "tester")
        if not protected and inc.protected_until is None:
            inc.protected_until = self._removed_at(inc, "protected", tie, "protected_source")
        if inc.tester_until is not None:
            if defense.spared_why(inc) == "tester":
                inc.fw_spared = None                    # a removal (dated): old evidence keeps the old status below
            until = self._removal_dated(inc.tester_until)
            tester = (why == calibration.TESTER_WHY or fresh_mark("tester", until)
                      or not incidents.judge_new(inc, until, until))
        if inc.protected_until is not None:
            if defense.spared_why(inc) == "protected":
                inc.fw_spared = None
            until = self._removal_dated(inc.protected_until)
            protected = (why == calibration.PROTECTED_WHY or fresh_mark("protected_source", until)
                         or not incidents.judge_new(inc, until, until))
        # The firewall's own word (its mark, its refusal) counts as listed too: a host only the firewall knew as protected
        # was never "taken off the list".
        inc.protected_listed = kept or why == calibration.PROTECTED_WHY or spared == "protected"
        if tester or protected:
            inc.was_spared = True
        if (tester, protected) != (inc.tester, inc.protected_src):
            inc.tester, inc.protected_src, self.dirty = tester, protected, True
            if tester:
                log.event("incident_of_tester", incident=inc.id)
            if protected:
                log.event("incident_of_protected_host", incident=inc.id)
        return self.permit(inc)

    def permit(self, inc, now: float | None = None) -> Permit:
        """THE answer to "what may be done for this incident now" (Permit, one field per effect), from what is known
        of it at this moment (no firewall call: `_judge` reads the status). Every effect asks it immediately before
        it happens. The rules, in this order:

        1. a declared tester: nothing is done, the mode is never changed, defense is not renewed for it, nothing is
           pushed to the owner (the report and the digest only);
        2. a protected host as the source: nothing is done against it, defense is never renewed on its account and
           raised only by a verdict that blocks an outside address it calls (`_peer_block`), the one action open
           here; monitoring may be raised for a closer look; the owner is told as for any incident (without "a
           person should isolate it");
        3. a person's mode change by hand below defense after all of its evidence (`_person_held`): nothing is done
           for it (no raise, no action, no renewal) and the owner gets one warn, no urgent; newer evidence lifts it
           at once (`_lift_person_holds`);
        4. a person's or the firewall's mode change after all of its evidence (`_old_evidence`: the latest decision
           in the book, never the latest `mode_get`): it raises the mode no further and renews no defense; an action
           in a defense it did not raise may still be carried out;
        5. else everything, except a device a person released for this incident with nothing newer since
           (defense.released_by_person, lifted by defense.rearm_after_release).
        "Newer" is incidents.judge_new everywhere; decision and evidence times are on the firewall's clock (fwclock)."""
        now = now if now is not None else (self._round[0] if self._round is not None else boxclock.CLOCK.now())
        if inc.tester:
            return Permit("tester", f"{inc.host} is a declared tester ([actions] testers)", False, False, False,
                          False, "none")
        if inc.protected_src:
            peers = frozenset(defense.peers_of(inc)) if inc.protected_listed else frozenset()
            return Permit("protected", f"{inc.host} is a protected host, never a target" if inc.protected_listed else
                                       f"{inc.host} was a protected host when this evidence came (taken off the list "
                                       "since)",
                          True, inc.id in self._peer_block, False, False, "all",
                          frozenset(self._released_for(inc, now)) if peers else frozenset(), peers)
        inc.person_hold = self._person_held(inc)
        if inc.person_hold:
            return Permit("person", f"a person set the mode to {self.book.person_mode or 'a lower mode'} after this "
                                    "incident's last evidence, and nothing new came from it since: that person's "
                                    "decision stands", False, False, False, False, "warn")
        released = frozenset(self._released_for(inc, now))
        old = self._old_evidence(inc)
        if old is not None:
            return Permit("old", old, False, False, False, True, "all", released)
        return Permit("ok", None, True, True, True, True, "all", released)

    _mark_tester = _judge

    def _released_for(self, inc, now: float) -> set:
        """The device names a person's release holds for this incident: the released device's MAC and addresses (both
        ways: a released block holds the isolate of its device, a released isolate the block of its address), from a
        release in any incident of the book of that device, unless this incident's evidence is newer than that
        release. An address is held only while it is still that device's: a device with another MAC that took the
        address later (`inc.device_mac`, read by `_judge`) does not inherit the release."""
        out: set = set()
        for other, a, names in defense.device_releases(self.book.incidents.values(), now):
            if other is not inc and incidents.judge_new(inc, a.get("released_at"), defense._release_seen(a)):
                continue
            if other is not inc and not (names & ({defense.norm_target(inc.host), inc.device_mac} - {None})):
                continue                                    # not this incident's device
            mac = a.get("device_mac")
            for name in names:
                if defense.norm_addr(name) and mac and inc.device_mac and inc.device_mac != mac:
                    continue                                # the address is another device's now
                if defense.norm_addr(name) and inc.device_mac is None and other is not inc and isinstance(
                        a.get("released_at"), (int, float)) and inc.opened_at > self.fwclock.to_agent(a["released_at"]):
                    # No MAC known for this incident (management: no leases): the address is held only for an incident already open
                    # when the release was made, not one opened under it later.
                    continue
                out.add(name)
        return out

    def _removed_at(self, inc, kind: str, tie, mark: str) -> float | None:
        """When the incident's host left the `kind` list (`book.removed`), or None."""
        import ipaddress
        mac = defense.norm_mac(tie.get("mac")) if isinstance(tie, dict) else None
        marked = any(isinstance(s.facts, dict) and s.facts.get(mark) is True and s.host == inc.host
                     for s in inc.signals)
        try:
            addr = ipaddress.ip_address(inc.host)
        except ValueError:
            addr = None
        for k, what, value, at in reversed(self.book.removed):
            if k != kind:
                continue
            if what == "addr" and addr is not None:
                try:
                    if addr in ipaddress.ip_network(value, strict=False):
                        return float(at)
                except ValueError:
                    continue
            if what == "mac" and (mac == value or marked):
                return float(at)
        return None

    def _removal_time(self, now: float, arrived: float | None = None) -> float:
        """When the round saw a host leave a list, on the firewall's clock; while a forward step is not followed yet,
        later by its size (at most FUTURE_S). Never rewritten afterwards: a stamp near a step is compared by the band
        rule (`_step_seen`)."""
        t = self._fw(now) + self.fwclock.uncertainty()
        gap = self.fwclock._gap()
        if not self.fwclock.settled() and abs(gap) > BAND_MAX_S:
            t = self._fw(now) + gap                       # a large step sensed: on the new clock
        incidents.note_arrival(t, self._seen_at(now if arrived is None else arrived))
        if not self.fwclock.settled():
            self.book.uncertain = (self.book.uncertain + [[now, t]])[-64:]
        return t

    def _step_seen(self, now: float, before: int, after: int) -> None:
        """The band rule for a step of the firewall's clock (the offset in use changed).

        Stored times are never rewritten (the firewall writes its stamps once: a re-read brings the original back).
        Instead the step is recorded (`Book.steps`: when, on the agent's clock, the offsets before and after) as a
        BAND of firewall times: the step's size on either side of the moment, from the round before the step was
        followed to this one, on both clocks.
        - A stamp inside a band cannot be ordered against another inside it: it is undatable, and the existing path
          applies (incidents.judge_new: a person's decision, a release or a removal stands against such evidence on
          the book; an incident first seen after the decision reached the agent is new). A stamp outside is compared
          as usual.
        - On a step the per-origin scan times are forgotten, so an ongoing scan is fresh again at its next moved
          time.
        - The first offset measured after a start without a kept one is no step; the offset in use and the steps are
          kept in the book.
        - Steps whose bands touch or are closer than their two widths together are one band (an oscillating offset
          never adds up, and a small spurious band never chains a real one).
        - A step is dropped STEP_KEEP_S after its band has passed.
        Every error this makes is toward the decision standing: a new attack is acted on once its stamps are past
        the band, at once for an incident first seen after the step."""
        b = self.book
        # The step began after the last round whose newest measure agreed with the offset in use (followed or not).
        prev = self._prev_round_agent if self._prev_round_agent is not None else now
        if after != before and self._first_measure:
            log.event("firewall_offset_first", offset_s=after)          # a start: no step
        elif after != before:
            # The step's moment on the lower clock to its moment on the higher one: a backward step's old stamps and new
            # stamps overlap exactly there (its size); the rounds around it add how late it was seen.
            sensed = self._sensed_at if self._pending and self._sensed_at is not None else now
            lo = min(prev + before, prev + after)
            hi = max(sensed + before, sensed + after)
            last = b.steps[-1] if b.steps else None
            if hi - lo > BAND_MAX_S:
                # The clock was badly wrong: no band; a decision from before the step holds only the evidence values already read
                # when it reached the agent (incidents.newer_than, by arrival).
                b.big = (b.big + [[sensed, after]])[-STEP_KEEP:]
                lo = hi = None
                self._last_mode_read = None               # the floor was read on the old clock
            elif last is not None and lo <= last[2] + (w := (hi - lo) + (last[2] - last[1])) \
                    and hi >= last[1] - w and max(hi, last[2]) - min(lo, last[1]) <= BAND_MAX_S:
                b.steps[-1] = [now, min(lo, last[1]), max(hi, last[2]), after]
            else:
                b.steps = b.steps + [[now, lo, hi, after]]
                while len(b.steps) > STEP_KEEP:         # the narrowest goes, never the real step's
                    b.steps.remove(min(b.steps[:-1], key=lambda x: x[2] - x[1]))
            self.state.scan_last = {}                     # the newest scan times: a scan is fresh again
            self.state.sev_last = {}
            self.state.cross_last = {}
            self.state.sev_run = {}                       # a run's two times would be either side of the step
            log.event("firewall_clock_step", delta_s=int(after - before),
                      **({"band_s": int(hi - lo)} if lo is not None else {"beyond_band": True}))
            self.dirty = True
        if self.fwclock._samples:
            self._first_measure = False
        if b.fw_offset != after:
            b.fw_offset, self.dirty = after, True
        pending_big: list = []
        kept = [x for x in b.steps if 0 <= now - x[0] <= STEP_KEEP_S + (x[2] - x[1])]
        if kept != b.steps:
            b.steps, self.dirty = kept, True
        big = [x for x in b.big if 0 <= now - x[0] <= BIG_KEEP_S]
        if big != b.big:
            b.big, self.dirty = big, True
        b.uncertain = [u for u in b.uncertain if 0 <= now - u[0] <= STEP_KEEP_S]
        bands = [(x[1], x[2]) for x in b.steps]
        if self.fwclock.settled():
            self._prev_round_agent, self._pending = now, False
        else:
            # A step sensed but not followed yet (the offset follows at three agreeing measures): its band holds from this
            # round on, so what the round learns (a release, a re-read) is compared by the rule already.
            gap = self.fwclock._gap()
            if not self._pending:
                self._pending, self._sensed_at = True, now
            lo, hi = (min(prev + after, prev + after + gap), max(self._sensed_at + after, self._sensed_at + after + gap))
            if hi - lo > BAND_MAX_S:
                pending_big = [self._sensed_at]           # by arrival from the round that sensed it
                self._last_mode_read = None               # the floor was read on the old clock
            else:
                bands.append((lo, hi))
        incidents.BANDS = bands
        incidents.BIG[:] = [x[0] for x in b.big] + (pending_big if not self.fwclock.settled() else [])

    def _removal_dated(self, t):
        """A removal stamped while a forward step was not followed yet (later by the gap, `_removal_time`) is dated
        exactly at comparison once a step after it was recorded: its agent time on that step's offset. The stored
        stamp is never rewritten."""
        if t is None:
            return t
        for at, stamp in self.book.uncertain:
            if stamp == t:
                step = next((x for x in self.book.steps if x[0] >= at), None)
                return t if step is None else min(t, at + step[3])
        return t

    def _owner_changed(self, now: float, channel=None, upto: float | None = None) -> None:
        """When an entry leaves `[actions] testers` (or `protected`), every incident that was a tester's (a protected
        host's) remembers when: its evidence from before stays spared. When an entry joins either list, every open
        incident is judged again now (`_judge`), so one that is not due (released, triaged) does not keep renewing
        defense or acting as an ordinary host's."""
        owner = calibration.owner_of(self.model_state)
        before, self._owner_seen = self._owner_seen, owner
        prev, self._owner_round = self._owner_round, now        # the round that saw `before`
        added = before is None or any(set(a.nets) - set(b.nets) or set(a.macs) - set(b.macs)
                                      for b, a in ((before.testers, owner.testers), (before.protected, owner.protected)))
        if added and channel is not None and (owner.testers or owner.protected):
            for inc in list(self.book.incidents.values()):
                if inc.is_open(now) and inc.host not in ("box", incidents.NOISE_HOST):
                    self._judge(channel, inc)
        if before is None:
            # The first round after a start: an incident the book holds as a tester's (a protected host's) whose host the lists
            # no longer name by address is taken as removed now. A list that still names MACs may name this host by its MAC: then
            # nothing is assumed.
            for inc in self.book.incidents.values():
                if (inc.tester and inc.tester_until is None and not owner.testers.macs
                        and owner.spared(inc.host, None) != calibration.TESTER_WHY):
                    inc.tester_until, self.dirty = self._removal_time(now), True
                if (inc.protected_src and inc.protected_until is None and not owner.protected.macs
                        and owner.spared(inc.host, None) != calibration.PROTECTED_WHY):
                    inc.protected_until, self.dirty = self._removal_time(now), True
            return
        # A removal is dated when the agent fetched the new lists (the model job, right after the heartbeat showed the
        # apply), not by this round, which may come after the host's first new evidence. That holds for evidence the firewall
        # time-stamps only; its arrival (what windowless evidence is compared with) stays this round: a read that spans the
        # apply is ambiguous and stays the old status.
        at = now
        learnt = getattr(self.model_state, "owner_since", None)
        # After the model call, `upto` is the time now: the lists fetched during the call date it.
        if isinstance(learnt, (int, float)) and not isinstance(learnt, bool) and prev is not None \
                and prev <= learnt and (learnt < now or (upto is not None and learnt <= upto)):
            at = learnt
        for kind, b, a in (("tester", before.testers, owner.testers), ("protected", before.protected, owner.protected)):
            gone = [("addr", str(n)) for n in set(b.nets) - set(a.nets)] + [("mac", m) for m in set(b.macs) - set(a.macs)]
            for what, value in gone:                       # a host first seen after it left the list
                self.book.removed = (self.book.removed + [[kind, what, value, self._removal_time(at, now)]])[-64:]
                self.dirty = True
        gone_t = set(before.testers.nets) - set(owner.testers.nets) or set(before.testers.macs) - set(owner.testers.macs)
        gone_p = (set(before.protected.nets) - set(owner.protected.nets)
                  or set(before.protected.macs) - set(owner.protected.macs))
        for inc in self.book.incidents.values():
            if gone_t and inc.tester and inc.tester_until is None:
                inc.tester_until, self.dirty = self._removal_time(at, now), True
                log.event("tester_removed_kept", incident=inc.id)
            if gone_p and inc.protected_src and inc.protected_until is None:
                inc.protected_until, self.dirty = self._removal_time(at, now), True

    def _note_decision(self, out: dict, before: str | None = None) -> None:
        """The book's record of the decisions evidence is compared with, from a `mode_get` answer. Not the brain's own
        change (`by` "brain:…"); the firewall's own (`by` "swirlgate": a lowered may_enter, "defense time is up", a
        pairing) and a person's are recorded apart, on the agent's clock. A new decision is one whose (by, since,
        mode) differs from the one recorded: it replaces it, also when its time is earlier. A time more than
        fwclock.FUTURE_S ahead of this round is not believed: the decision is dated at the round that saw it. A
        person who set defense holds nothing (they asked for what defense does)."""
        by, mode, raw = out.get("by"), out.get("mode"), out.get("since")
        since = parse_iso(raw)
        if not isinstance(by, str) or defense.by_brain(by) or since is None or mode not in defense.MODE_ORDER:
            return
        now = self._round[0] if self._round is not None else boxclock.CLOCK.now()
        seen = self._fw(now)                    # decisions and evidence on the firewall's clock
        at = since
        if at > seen + fwclock.FUTURE_S:
            log.event("decision_time_ahead", by="firewall" if defense.by_firewall(by) else "person", ahead_s=int(at - seen))
            at = seen
        key = [by, str(raw), mode]
        b = self.book
        known = b.fw_key if defense.by_firewall(by) else b.person_key
        if key != known and self._last_mode_read is not None and at < self._last_mode_read:
            # A decision the last read did not show yet was made after that read; a clock that was behind when the person
            # clicked would date it earlier and take evidence in between as new.
            log.event("decision_time_behind", by="firewall" if defense.by_firewall(by) else "person",
                      behind_s=int(self._last_mode_read - at))
            at = self._last_mode_read
        if defense.by_firewall(by):
            if key == b.fw_key:
                return
            b.fw_key, b.fw_mode, self.dirty = key, mode, True
            b.fw_mode_at, b.fw_mode_seen = (at, seen) if mode != "defense" else (None, None)
            incidents.note_arrival(seen, self._seen_at(now))  # its arrival, as a person's
            return
        if key == b.person_key:
            return
        if b.person_key is None and b.person_mode_at is not None and abs(b.person_mode_at - at) < 1 \
                and mode != "defense":
            b.person_key, b.person_mode, self.dirty = key, mode, True       # an older book: the same decision
            return
        b.person_key, b.person_mode, self.dirty = key, mode, True
        # Only a person's LOWERING holds the evidence before it. A raise by hand (management -> monitoring, or to defense)
        # asks for a closer look: it holds nothing and ends an earlier hold. Setting the mode that runs again holds nothing
        # new and an earlier hold stays. The direction is the firewall's `from`; an older firewall says none: then the mode
        # this agent last read, and when it never read one, the change is taken as a lowering (a person's decision is not
        # overruled on a guess).
        frm = out.get("from") if "from" in out else before
        frm = frm if frm in defense.MODE_ORDER else None
        order = defense.MODE_ORDER
        if mode == "defense" or (frm in order and order.index(mode) > order.index(frm)):
            if b.person_mode_at is not None:
                log.event("person_hold_ended", by="a raise by hand", mode=mode)
                self._end_holds(now, mode, at)
            b.person_mode_at = b.person_mode_seen = None
            return
        if frm == mode:
            return
        b.person_mode_at, b.person_mode_seen = at, seen
        incidents.note_arrival(seen, self._seen_at(now))  # when it was read, not the round's start
        for inc in b.incidents.values():
            if inc.is_open(now) and not incidents.judge_new(inc, at, arrived=seen):
                inc.held_since, inc.held_seen = at, seen

    def _end_holds(self, now: float, mode: str, at: float) -> None:
        """A person raised the mode by hand after an earlier lowering: what that lowering held is a case again, as
        when new evidence lifts it: the model looks again and a rule that was held may act."""
        for inc in self.book.incidents.values():
            if inc.held_since is None or not inc.is_open(now):
                continue
            inc.held_since = inc.held_seen = None
            inc.held_told = False
            inc.triaged_score, inc.defense_score = None, None
            inc.rearm_kind = "person"
            inc.rearmed = (f"A person raised the mode to {mode} by hand at {defense.when_text(at)}: what the earlier "
                           "lowering held for this incident is looked at again.")
            inc.note(now, "a person raised the mode by hand: held no longer")
            self.dirty = True

    def _decisions_in_bounds(self, now: float) -> None:
        """A decision time the book kept from a firewall clock far ahead is dated at the round that saw it, or this
        one."""
        b = self.book
        for at_key, seen_key in (("person_mode_at", "person_mode_seen"), ("fw_mode_at", "fw_mode_seen")):
            at = getattr(b, at_key)
            if at is not None and at > now + fwclock.FUTURE_S and not incidents.BIG \
                    and not any(at <= hi for _, hi in incidents.BANDS):
                # Not one the firewall's clock left ahead by stepping back since (its band: kept as is).
                seen = getattr(b, seen_key)
                setattr(b, at_key, min(seen, now) if seen is not None else now)
                self.dirty = True
                log.event("decision_time_ahead", kept=at_key, ahead_s=int(at - now))
                for inc in b.incidents.values():
                    if inc.held_since is not None and inc.held_since > now + fwclock.FUTURE_S:
                        inc.held_since = getattr(b, at_key)

    def _person_held(self, inc) -> bool:
        """Does a person's mode change by hand hold this incident's actions? Its evidence is not newer than that
        change (incidents.newer_than; undecidable holds). Every action for it waits (a late first verdict, a retry,
        a second look, a rule) until newer evidence lifts it (`_lift_person_holds`)."""
        at = self.book.person_mode_at
        if at is None:
            return False
        newer = incidents.newer_than(inc, at, self.book.person_mode_seen)
        if newer is None and incidents.judge_new(inc, at, self.book.person_mode_seen):
            return False                                   # it did not exist when the person decided
        if newer:
            return False
        inc.hold_unsure = newer is None
        if newer is None:
            self._say_unsure(inc, "held_by_person")
        if inc.held_since != at:
            inc.held_since, inc.held_seen, self.dirty = at, self.book.person_mode_seen, True
        return True

    def _lift_person_holds(self, now: float, skip=()) -> list:
        """A held incident whose host sends evidence newer than the person's change is a case again at once: the model
        looks again, and a rule that already acted for it may act again when the new evidence is its own kind (as
        after a release, defense.rearm_after_release). Returns the incidents lifted."""
        out = []
        for inc in self.book.incidents.values():
            if inc.held_since is None or not inc.is_open(now):
                continue
            if not incidents.judge_new(inc, inc.held_since, inc.held_seen):
                continue
            at, seen = inc.held_since, inc.held_seen
            inc.held_since = inc.held_seen = None
            if inc in skip:                                 # re-armed by its release already (one line, one look)
                continue
            if incidents.judge_new(inc, at, seen, calibration.ATTACK_CODES):
                inc.protected_rule = False
            if incidents.judge_new(inc, at, seen, defense.fallback_codes_of(inc)):
                inc.fallback = False
            inc.triaged_score, inc.defense_score = None, None
            when = defense.when_text(at)
            inc.rearm_kind = "person"
            inc.rearmed = (f"New evidence from this device after the mode was set at {when} (a person's or the "
                           "firewall's decision about what came before): acted on as usual.")
            inc.note(now, "new evidence after a person's mode change: looked at again")
            log.event("rearmed_after_person", incident=inc.id)
            out.append(inc)
        return out
    def _held_by_person(self, channel, inc, now: float) -> bool:
        """Defense entered later does not carry out what it owes an incident whose newest evidence is older than a
        person's last mode change by hand: that person decided about it. Its second look is skipped and the owner is
        told once what was not carried out. Evidence at or after the change (incidents.at_or_after) is a look as
        usual, and so is every incident when no person changed the mode since its evidence. True: skipped."""
        if not self._person_held(inc):
            return False
        inc.defense_score = inc.score                   # looked at in defense: not asked again at this score
        self.seen_in_defense.add(inc.id)
        if inc.tester or inc.protected_src:            # nothing would be done for it anyway; no message
            return True
        self._tell_held(channel, inc, now, "second_look_held_by_person")
        self.dirty = True
        return True

    def _offer_again(self, channel, now: float) -> bool:
        """An incident whose NOT-isolated outcome a person was told about (the hourly limit, an unknown MAC, the
        ceiling, a tool not granted, the shadow mode), whose device is free and which has evidence newer than that:
        when the firewall's actions ledger shows the device was isolated or blocked and then freed since (a person's
        own isolate and release, an action's end), the agent offers the message again, once per such change, and the
        firewall decides whether it is news (once an hour per device). Without an action in between nothing is
        offered. A refused offer is not told. A device the agent knows only by its address (no lease: the shadow
        mode) counts a change of any isolation. A person's release of their own isolate re-arms no rule: the message
        is what this adds. Returns whether the book changed."""
        cands = []
        for inc in self.book.incidents.values():
            if not inc.is_open(now) or inc.tester or inc.protected_src or inc.person_hold or inc.evidence_at is None:
                continue
            entries = [e for e in inc.not_done if (defense.person_should(e) or defense.mode_gated(e))
                       and e.get("kind") != "block_pair"]           # a path left open is not a device that is free again
            if not entries or defense.isolating(inc, now) or defense.still_running(inc, now):
                continue
            first = self._fw(inc.opened_at)             # the incident's start, on the firewall's clock
            ref = max([x for x in (inc.isolate_told_ev, inc.offered_change, first) if x is not None], default=None)
            if ref is not None and inc.evidence_at > ref:
                cands.append((inc, entries, ref))
        if not cands:
            return False
        try:
            out = channel.call("actions")
        except ToolRefused:
            return False                                # not granted in this mode: nothing to compare with
        rows = [r for r in (out.get("live") or []) + (out.get("recent") or []) if isinstance(r, dict)] \
            if isinstance(out, dict) else []
        fw_now = self._fw(now)
        changed = False
        for inc, entries, ref in cands:
            names = {defense.norm_target(inc.host)} | defense.incident_macs(inc) | \
                {defense.norm_target(e.get("target")) for e in entries} | ({inc.device_mac} if inc.device_mac else set())
            names.discard(None)
            any_mac = any(defense.norm_mac(n) for n in names)

            def mine(r):
                t = defense.norm_target(r.get("target"))
                return t in names or (not any_mac and r.get("kind") == "isolate_device")
            times, own = [], False
            for r in rows:
                if not mine(r):
                    continue
                named = defense.norm_target(r.get("target")) in names   # this device's own end
                rel, exp = r.get("released_at"), r.get("expires_at")
                ends = [rel] if isinstance(rel, (int, float)) else [exp] if isinstance(exp, (int, float)) \
                    and exp <= fw_now else []
                ok = [t for t in ends if isinstance(t, (int, float)) and not isinstance(t, bool)
                      and ref < t <= inc.evidence_at]
                times += ok
                own = own or (named and bool(ok))
            if not times:
                continue
            # Read only now: it costs a lease and a neighbour read on the firewall, and an incident without a change
            # offers nothing whether it is held or not.
            if defense.held_isolate(channel, inc, out) is not None:
                continue                                # truly held now (an isolation of its MAC): nothing to tell
            inc.offered_change, changed = float(max(times)), True
            entry = entries[-1]
            if str(entry.get("why") or "").startswith(defense.NO_MAC_WHY):
                # "Its MAC is not known" was the cause when the brain tried; once the address is tied to a device that sentence
                # would be untrue, so it says when it was so.
                tie = defense.host_tie(channel, inc.host)
                if isinstance(tie, dict) and defense.norm_mac(tie.get("mac")):
                    entry = {**entry, "why": defense.NO_MAC_THEN}
            head = defense.undone_headline(inc, entry, rule=bool(entry.get("rule")))
            # "Held and then freed" only when the end was this device's by a name the brain knows; else (its MAC unknown: some
            # isolation ended) the plain message, and the firewall's dedupe decides.
            text = (f"{head}. New evidence from {inc.host} after the device was isolated or blocked and then freed: "
                    "it is still not isolated." if own else
                    f"{head}. New evidence from {inc.host}: it is still not isolated.")
            sent = defense.notify(_Told(channel, self, inc), "urgent", f"Incident {inc.id}: {head}", text,
                                  about=defense.isolate_about(channel, inc.host), device=inc.host)
            log.event("not_isolated_offered", incident=inc.id, sent=bool(sent))
            if sent:
                defense.not_isolated_told(inc, entries)
                inc.urgent_told = True
        return changed

    def _tell_held(self, channel, inc, now: float, event: str) -> None:
        """Once per incident, what a person's mode change kept from being carried out."""
        at = self.book.person_mode_at
        owner = calibration.owner_of(self.model_state)
        held = self._owed(inc, now, owner)
        # A declared tester's or a protected host's OWN incident is never "a person should do it"; an attacker's
        # incident is always told (a listed device it names is the model's to answer for).
        own = inc.tester or inc.protected_src or owner.spared(inc.host, None) is not None
        host = defense.norm_target(inc.host)
        # When the agent cannot tie the host to a MAC (management, no lease, unmarked rows), a listed MAC the model named
        # may be the host's own: never "a person should do it" against it. An incident whose host has a known MAC of its
        # own, not listed, is an attacker's.
        untied = False
        if not own and any(owner.spared(e.get("target"), None) is not None for e in held) \
                and not (defense.device_names_of(inc) - {host}):
            tie = defense.host_tie(channel, inc.host) if host else None     # the lease or neighbour row, if granted
            mac = defense.norm_mac(tie.get("mac")) if isinstance(tie, dict) else None
            untied = mac is None
            own = mac is not None and owner.spared(mac, None) is not None
        # Untied, such a target is not dropped (the incident may be an attacker's, and would be left untold): it is named
        # as a declared tester, never "a person should do it".
        named = [e for e in held if untied and owner.spared(e.get("target"), None) is not None
                 and defense.norm_target(e.get("target")) != host]
        held = [e for e in held if not (owner.spared(e.get("target"), None) is not None
                                        and (own or untied or defense.norm_target(e.get("target")) == host))]
        hold = defense.held_isolate(channel, inc) if held else None
        if hold is not None:
            # The incident's device truly held now (an isolation of the MAC behind its address, a person's own say) is nobody's
            # job, neither under that MAC nor under its address.
            gone = {defense.norm_mac(hold.get("target")), host} - {None}
            held = [e for e in held if not defense.names_of(e.get("target")) & gone]
            defense.note_hold(inc, hold, now)
        log.event(event, incident=inc.id, held=len(held))
        if named and not held and not inc.held_told:
            inc.held_told = True
            macs = ", ".join(sorted({defense.norm_target(e["target"]) or "?" for e in named})[:3])
            inc.note(now, f"not carried out: the model named {macs}, a declared tester")
            defense.notify(channel, "warn", f"Incident {inc.id}: the model named a declared tester: {macs}",
                           f"The model's verdict for incident {inc.id} came now and named {macs}, a declared tester: "
                           f"nothing is done against it. A person changed the mode after this incident's evidence, so "
                           f"nothing else is carried out for it either. New evidence from {inc.host} is acted on as "
                           "usual.")
        if held and not inc.held_told:
            inc.held_told = True
            what = "; ".join(defense.asked(e["kind"], e["target"]) for e in held[:3])
            when = defense.when_text(at)       # with its date
            # Say what is true of this path and this mode; a time the brain cannot tell is never worded as "older".
            second_look = event == "second_look_held_by_person"
            head = (f"Defense is on now for another reason. What it held back for incident {inc.id} ({what}) is not "
                    "carried out: " if second_look else
                    f"The model's verdict for incident {inc.id} came now and wanted {what}; it is not carried out: ")
            why = ("the firewall gave its evidence no time the brain can compare with the mode a person set by hand at "
                   f"{when}, so" if inc.hold_unsure else
                   f"its newest evidence is older than the mode a person set by hand at {when}, so")
            inc.note(now, f"not carried out ({what}): a person changed the mode after its evidence")
            defense.notify(channel, "warn", f"Incident {inc.id}: not carried out"
                                            f"{' in defense' if second_look else ''}: {what}",
                           f"{head}{why} that person's decision stands. If it is still needed, a person should do it "
                           f"on the Actions page."
                           + (f" The model also named {', '.join(sorted({e['target'] for e in named})[:3])}, a "
                              "declared tester: nothing is done against it." if named else "")
                           + f" New evidence from {inc.host} is acted on as usual.",
                           # In the isolate budget, so the firewall refuses it while that device is truly held (where the agent cannot
                           # read the tie itself).
                           about=verdicts._isolate_about(held[:1]), plain_on_dup=True,
                           device=verdicts._device(inc, held[:1]))

    def _say_unsure(self, inc, where: str) -> None:
        """Once per incident, that a person's decision held because the evidence's time cannot be told."""
        if inc.id not in self._unsure_said:
            self._unsure_said.add(inc.id)
            log.event("evidence_time_unknown", incident=inc.id, held=where,
                      codes=",".join(sorted(getattr(inc, "code_unsure", []))))

    @staticmethod
    def _owed(inc, now: float, owner=None) -> list[dict]:
        """What defense would have owed this incident, whatever the reason it was not done before: its not-done
        entries a person or defense could act on (not a covered, spared or protected target), else the actions of its
        stored real verdict, else (a real, urgent verdict that named none) its own host. Not what runs already."""
        running = defense.still_running(inc, now)
        out = [e for e in inc.not_done if not defense.covered_or_spared(e) and e["target"] not in running]
        v = inc.verdict if isinstance(inc.verdict, dict) else {}
        if not out and v.get("verdict") == "real":
            out = [{"kind": a["kind"], "target": a["target"]} for a in v.get("actions") or []
                   if a["target"] not in running]
            if not out and v.get("severity") == "urgent" and defense.norm_target(inc.host) and inc.host not in running:
                out = [{"kind": "isolate_device", "target": inc.host}]
        # One device listed twice (its address and its MAC): the MAC entry stands for it. A MAC on the owner's list
        # that is another, listed device does not stand for this host.
        spared = (lambda t: owner.spared(t, None) is not None) if owner is not None else (lambda t: False)
        if any(e["kind"] == "isolate_device" and defense.norm_mac(e["target"]) and not spared(e["target"])
               for e in out):
            out = [e for e in out if not (e["kind"] == "isolate_device" and defense.norm_mac(e["target"]) is None
                                          and defense.norm_target(e["target"]) == defense.norm_target(inc.host))]
        seen, uniq = set(), []
        for e in out:
            key = (e["kind"], defense.norm_target(e["target"]) or e["target"])
            if key not in seen:
                seen.add(key)
                uniq.append(e)
        return uniq

    def _old_evidence(self, inc) -> str | None:
        """Why this incident may not raise the mode, or None. A person's (or the firewall's) mode change is a decision
        about the evidence before it: an incident with nothing new after it (its newest evidence, by the firewall's
        alert and scan times where it gives them, is not later than the change) raises nothing and repeats no urgent.
        After a pairing the change is the pairing (the firewall's `since` is then the pairing's time), so a new
        agent's first look at windowed evidence from before it acts on nothing. The decisions are the book's record
        (`_note_decision`), the latest of the person's and the firewall's own; a change the brain made since (it set
        monitoring when it left a defense, say) is no decision about evidence and does not end the hold."""
        b = self.book
        found = [(at, seen, mode, who) for at, seen, mode, who in
                 ((b.person_mode_at, b.person_mode_seen, b.person_mode, "a person"),
                  (b.fw_mode_at, b.fw_mode_seen, b.fw_mode, "the firewall")) if at is not None]
        if not found:
            return None
        since, seen, mode, who = max(found, key=lambda x: x[0])
        # The same second is new. With an older firewall (no alert times) only evidence that demonstrably grew after
        # this agent saw the change is new; undecidable holds (the person's decision wins).
        newer = incidents.newer_than(inc, since, arrived=seen)       # its arrival too
        if newer is None:
            if incidents.judge_new(inc, since, arrived=seen):    # opened after the change: new
                return None
            self._say_unsure(inc, "old_evidence")
        elif newer:
            return None
        if inc.held_since is None or inc.held_since < since:
            # This hold, too, is lifted by newer evidence at once (`_lift_person_holds`), whoever made the change (a
            # person, the firewall's own clock, a pairing).
            inc.held_since, inc.held_seen, self.dirty = since, seen, True
        return (f"{who} set the mode to {mode or 'a lower mode'} after this incident's last evidence, and nothing new "
                "came from it since: old evidence does not raise the mode again")

    def _held(self, inc, mode: str, channel=None):
        """Every change of the mode while this incident is handled asks at that moment (verdicts.hold_down), against
        the firewall's mode now (`mode_get` first, so a person's change just before is recorded before the brain's
        own replaces it; the round's mode when it cannot answer):
        - a raise asks the incident's permit;
        - a lowering (a verdict's wish for a lower mode, a rule's put-back) asks whether another open incident still
          counts for the mode that runs (`_still_needed`): one harmless incident's verdict must not end the defense
          or the closer look another needs."""
        def why(want: str) -> str | None:
            if want not in defense.MODE_ORDER:
                return None
            confirmed = self._confirmed
            now = self._mode_now(channel, mode) if channel is not None else None
            if channel is not None and not self._confirmed:
                # The firewall did not answer this one: what the round confirmed before still stands (a defense the firewall ended
                # stays ended); the change goes ahead on the last mode known.
                self._confirmed, now = confirmed, None
            if now not in defense.MODE_ORDER:
                info = self._mode_info if isinstance(self._mode_info, dict) else {}
                now = info.get("mode") if info.get("mode") in defense.MODE_ORDER else mode
            if now not in defense.MODE_ORDER or want == now:
                return None
            limit = (self._mode_info or {}).get("may_enter") if isinstance(self._mode_info, dict) else None
            up = defense.MODE_ORDER.index(want) > defense.MODE_ORDER.index(now)
            if up and limit in defense.MODE_ORDER and defense.MODE_ORDER.index(want) > defense.MODE_ORDER.index(limit):
                # The ceiling is known here (`mode_get` says it): held by the agent itself, with no call and no refusal row at the
                # firewall (an older firewall that does not say it refuses it). Only for a raise: above the running mode and
                # the ceiling.
                return f"{defense.CEILING_HELD}{limit}: the brain may not enter {want} on its own"
            if not up:
                by = (self._mode_info or {}).get("by") if isinstance(self._mode_info, dict) else None
                if defense.by_person(by):
                    # A verdict's wish for a lower mode never lowers a mode a person set by hand.
                    return f"{verdicts.LOWER_HELD}a person set {now} ({by or 'who is not said'})"
                other = self._still_needed(inc, now)
                why = (f"it had evidence in the last {round(defense.const('QUIET_S') / 60)} minutes" if now == "defense"
                       else "it is still open")
                return None if other is None else f"{verdicts.LOWER_HELD}incident {other.id} still needs {now} ({why})"
            permit = self.permit(inc)
            return None if permit.may_raise(want) else (permit.why or permit.status)
        return verdicts.hold_down(why)

    def _still_needed(self, inc, mode: str):
        """Another open incident that still counts for `mode` (the one that runs), or None. For defense: score 5 or
        more, new evidence within QUIET_S, and its permit lets it hold defense (as for the renewal); for monitoring:
        score 3 or more, open, and not a tester's or one a person's decision holds (as for the hour-long quiet
        clock)."""
        now = self._round[0] if self._round is not None else boxclock.CLOCK.now()
        for other in sorted(self.book.incidents.values(), key=lambda i: -i.last_at):
            if other is inc or other.host in (incidents.NOISE_HOST,) or not other.is_open(now):
                continue
            permit = self.permit(other, now)
            if mode == "defense":
                if other.score >= defense.DEFENSE_SCORE and now - other.last_at <= defense.const("QUIET_S") \
                        and permit.hold_defense:
                    return other
            elif mode == "monitoring":
                if other.score >= incidents.TRIAGE_SCORE and not other.tester and permit.status != "person":
                    return other
        return None

    def _refused(self, channel, inc, now: float) -> bool:
        """The brain's own `brain.refused` signal is not the model's to judge (the model is what may be steered, and
        it could call the refusals a false alarm). A fixed-text warning by rule, once per incident; an incident with
        nothing else is not triaged. True: nothing more to do."""
        if inc.host != "box" or "brain.refused" not in inc.codes:
            return False
        sig = next((x for x in inc.signals if x.code == "brain.refused" and isinstance(x.facts, dict)), None)
        count = sig.facts.get("count", 0) if sig is not None else 0
        told = self.refused_told.get(inc.id, 0)
        if isinstance(count, int) and count > 0 and not told:
            self.refused_told[inc.id] = count
            verdicts.refused(channel, inc, count, sig.facts.get("what") if sig is not None else None)
            inc.note(now, f"brain.refused ({count} in 10 minutes): a fixed warning, no model verdict")
        if set(inc.codes) == {"brain.refused"}:
            self.book.mark_triaged(inc.id, None, now, retry=False)
            return True
        return False

    def _same_client(self, channel, inc, now: float) -> dict | None:
        """A MAC-rotating device asked DHCP with the same client id on every new MAC. A fixed-rule fact for the packet
        and the report: this lease's client id was seen on N other MACs in the agent's incidents of the last hour.
        The id is device-chosen: a fact, never intent (it is compared, not shown to the model)."""
        row = triage.raw_lease(channel, inc.host)
        cid = client_key(row.get("client_id")) if isinstance(row, dict) else None
        mac = str(row.get("mac", "")).lower() if isinstance(row, dict) else ""
        if not cid or not mac:
            return None
        seen = self.client_ids.setdefault(cid, {})
        for m in [m for m, (t, _) in seen.items() if now - t > 3600]:
            del seen[m]
        others = sorted((m, i) for m, (_, i) in seen.items() if m != mac)
        seen[mac] = (now, inc.id)
        while len(self.client_ids) > 256:
            self.client_ids.pop(next(iter(self.client_ids)))
        if not others:
            return None
        return {"other_macs": len(others), "macs": [m for m, _ in others][:8],
                "incidents": sorted({i for _, i in others})[:8]}

    def _one(self, channel, inc, mode: str, now: float) -> str:
        """One incident's look (a first verdict, a retry, a second look): every effect in it asks the incident's
        permit at the moment it happens (raises: `_held`; messages: `_Told`; actions: defense.Defense._execute)."""
        if not (isinstance(channel, _Told) and channel.inc is inc):
            channel = _Told(channel, self, inc)
        inc.rule_seen = self._rule_view(inc)            # what the rules see at this look
        # A look that finds the device truly held only after the verdict (the engine's "already covers" refusal where the
        # tie could not be read) does not count as the incident's look: what decides "due" is put back, so the first
        # evidence after the hold's end is judged as on first sight.
        due = (inc.triaged_score, inc.defense_score, inc.told)
        acted, self.defense.covered_now, self.defense.quiet = len(inc.acted), False, False
        defense.REFUSED_HELD.pop(inc.id, None)
        self.defense.rule_device.pop(inc.id, None)
        latch = {"fallback": inc.fallback, "protected_rule": inc.protected_rule, "triaged_score": inc.triaged_score,
                 "told": inc.told, "failures": inc.failures, "failed_at": inc.failed_at,
                 "first_failed_at": inc.first_failed_at}
        had = len(inc.acted)
        cut = inc.verdict_owed if inc.id not in self._second_looking else None
        prior: list = []
        if cut is not None and cut.get("cut"):
            prior = [tuple(x) for x in cut.get("sent") or []]   # what the look before the drop already said
            channel.skip = list(prior)
            if cut["answer"] is None:
                latch, had = dict(cut["latch"]), cut["n"]       # a look begun again keeps the marks from before the first
        try:
            with self._held(inc, mode, channel):
                out = self._look(channel, inc, mode, now)
        except ChannelDown:
            sent = (prior + list(channel.went))[-incidents.OWED_SENT_MAX:]
            if inc.verdict_owed is not None:
                inc.verdict_owed["cut"] = True          # the drop cut it short: owed from here on, also across a restart
                inc.verdict_owed.pop("sent", None)
                if sent:
                    inc.verdict_owed["sent"] = [list(k) for k in sent]
            elif len(inc.acted) > had or any(getattr(inc, k) != v for k, v in latch.items()):
                # No verdict yet: a rule's effects, or the marks that say the incident was looked at, were already
                # written. What the rule did is told, and what it did not do is done, when the link is back.
                inc.verdict_owed = incidents.owed_of({"answer": None, "at": self._seen_at(now), "n": had, "cut": True,
                                                      "latch": latch, "sent": sent,
                                                      "cause": self._cause_of.get(inc.id),
                                                      "device": self.defense.rule_device.get(inc.id)})
            self._save_book()
            raise
        inc.verdict_owed = None                         # the look ended: what the verdict asked for was done or said
        if self.defense.covered_now and len(inc.acted) == acted \
                and not [e for e in self.defense.undone if defense.person_should(e) or defense.mode_gated(e)]:
            # (`told`, the no-verdict notice's once-per-incident, stays: else a held device below defense would get that
            # warn at every new alert.)
            inc.triaged_score, inc.defense_score = due[0], due[1]
            held = self.defense.covered_now
            if isinstance(held, dict) and isinstance(held.get("id"), int):
                self._held_seen[inc.id] = (inc.evidence_at, held["id"])
            log.event("held_look_not_counted", incident=inc.id, after="verdict")
        return out

    def _held_look(self, channel, inc, now: float) -> bool:
        """The device is truly held now (a running isolation of the one MAC behind its address, read before the model
        is asked): no model call, no rule, no message; the report line only. The look is not the incident's: nothing
        that decides "due" is changed. A held device is read once per evidence (`_held_seen`): with no newer evidence
        the incident costs nothing more while it stays held."""
        if inc.tester or inc.protected_src or inc.host == "box" or defense.norm_target(inc.host) is None:
            return False
        seen = self._held_seen.get(inc.id)
        if seen is not None and seen[0] == inc.evidence_at:
            return True                                 # nothing newer than the held look: nothing new to judge
        if "actions" not in defense.listed_to_act(channel):
            return False
        try:
            ledger = channel.call("actions")
        except ToolRefused:
            return False
        held = defense.held_isolate(channel, inc, ledger)
        if held is not None:
            self._held_seen[inc.id] = (inc.evidence_at, held.get("id"))
            defense.note_hold(inc, held, now)
            log.event("held_look", incident=inc.id, action=held.get("id"))
            return True
        if seen is not None and isinstance(ledger, dict) and any(
                isinstance(r, dict) and r.get("id") == seen[1] for r in ledger.get("live") or []):
            # The isolation found holding it still runs, but the brain cannot tell now whether the device on the address is
            # still the one it holds (a device that changed its MAC): judged as any look below defense.
            return False
        if seen is not None:
            # The isolation that held it has ended (its release, or its own end): only evidence newer than that end is acted
            # on or told, as after the brain's own actions; older evidence never is.
            row = next((r for r in (ledger.get("recent") or []) if isinstance(r, dict) and r.get("id") == seen[1]),
                       None) if isinstance(ledger, dict) else None
            end = (row.get("released_at") or row.get("expires_at")) if row else None
            if isinstance(end, (int, float)) and not isinstance(end, bool) and not incidents.judge_new(inc, end, None):
                return True
            self._held_seen.pop(inc.id, None)
        return False

    def _look(self, channel, inc, mode: str, now: float) -> str:
        self.defense.undone = []                        # what this incident's verdict or rule did not do
        self._judge(channel, inc)
        if self._refused(channel, inc, now):
            return mode
        owed = inc.verdict_owed if inc.verdict_owed is not None and inc.verdict_owed.get("cut") \
            and inc.id not in self._second_looking else None      # (a second look asks the model: the record is the first's)
        if owed is not None and owed["answer"] is None:
            ended = self._resume_rule(channel, inc, owed, mode, now)
            if ended is not None:
                return ended
            owed = None
        if owed is not None:
            self._adopt_lost(channel, inc, owed, now)
            moved = self._moved_on(channel, inc, owed)
            if moved is not None or (self._owed_lapsed(inc, owed, now) and self._had_work(owed, mode)):
                return self._tell_lapsed(channel, inc, owed, mode, now, moved)
        elif inc.id in self._rule_resumed:
            self._rule_resumed.discard(inc.id)          # held by the rule's own isolation: the model is still asked
        elif ruleshold.undecided(inc, now) is None and self._held_look(channel, inc, now):
            return mode                                 # (a rule's own hold is what the model is asked about)
        model = self._usable_model()
        started = len(inc.acted)
        if owed is None:
            mode = self._hold_first(channel, inc, mode, now)
        if owed is not None:
            pass                                        # carried out from the record: no model, no guard
        elif model is not None and not self.guard.allow(now):
            self.book.mark_triaged(inc.id, None, now)
            before = started
            mode, _ = self._rules(channel, inc, mode, now, verdicts.OVER_LIMIT)     # no verdict is no verdict
            # An incident a rule acted on (or tried to) keeps a report of its own: the firewall's reserve takes it; the
            # rest are folded.
            acted = len(inc.acted) > before or bool(self.defense.undone) or ruleshold.running(inc, now) is not None
            verdicts.over_limit(channel, inc, self.guard.busy_notice(now), acted=acted)
            return mode
        if model is None and owed is None:
            configured = getattr(self.model_state, "model", None) is not None
            return self._no_verdict(channel, inc, mode, now, verdicts.NO_PROBE if configured else verdicts.NO_MODEL_SET,
                                    called=False)
        owner = calibration.owner_of(self.model_state)              # protected hosts, declared testers
        relook = inc.id in self._relooking
        self._relooking.discard(inc.id)
        if owed is not None:
            # The verdict was given before the link dropped: what it asked for is carried out now, from the record
            same, seen_score, grew = None, inc.triaged_score, False
            before = {id(a) for a in inc.acted[:owed["n"]]}
            self._before_round.pop(inc.id, None)
            out = loop.Outcome(True, answer=owed["answer"])
            self._round_mode = mode
            asked_after = set()
        else:
            same = self._same_client(channel, inc, now)
            before = self._before_round.pop(inc.id) if inc.id in self._before_round else {id(a) for a in inc.acted}
            mode = self._protected_rule_at_once(channel, inc, mode, now, owner)
            self._round_mode = mode
            asked_after = {id(a) for a in inc.acted}            # what ran already when the model was asked
            out, seen_score, grew = self._triage_watched(channel, inc, model, mode, owner, same)
            if out.ok:
                out.answer = defense.as_contained(inc, out.answer)
        # What a rule did while the model was answering (its reads are older than that).
        # (A hold is not among them: its own line says how this verdict ends it.)
        meanwhile = [a for a in inc.acted if id(a) not in before and a["by"] in ("rule", "calibration") and not a.get("hold")]
        ruled_first = list(meanwhile)          # the rule's own urgent already went out for these
        # A rule that acted since the incident's last verdict (in the watch, while the model answered another incident)
        # sent the incident's urgent; a verdict that adds nothing of its own is the report's, not a second urgent (one
        # message per look).
        ruled_first += [a for a in inc.acted if a["by"] in ("rule", "calibration") and not a.get("looked")
                        and not a.get("rearmed") and not a.get("released") and a not in ruled_first]
        if owed is not None and owed.get("ruled"):
            ruled_first = ruled_first or [True]  # the rule's own urgent went before the drop
        for a in inc.acted:
            a["looked"] = True                  # a verdict followed it
        mode = self._round_mode or mode                             # a rule may have raised it meanwhile
        # And a person may have lowered it while the model answered: the verdict acts on the mode the firewall holds now,
        # never on the one the round started with.
        mode = self._mode_now(channel, mode)
        self._left_outside(channel, mode, now)
        self._round_mode = mode
        # Who the host is and what holds it are judged again now, with the lists as they are now (a removal during the call
        # is recorded first).
        self._owner_changed(now, channel, upto=max(self._seen_at(now), boxclock.CLOCK.now()))     # the time now
        owner = calibration.owner_of(self.model_state)
        permit = self._judge(channel, inc)
        if not out.ok:
            log.event("triage_failed", why=out.why)
            return self._no_verdict(channel, inc, mode, now, verdicts.cause_of(out.why))
        if owed is None:
            inc.saw_peers(out.peers)
            self.book.mark_triaged(inc.id, out.answer, now)        # the verdict is stored before anything is done
            inc.judged = self._shown.pop(inc.id, {})               # what it was given its verdict on
            timing.mark(inc, "verdict_at", self._fw(self._seen_at(now)))
            # Triaged at the score the model saw; signals that came during the call count towards the next triage.
            inc.triaged_score = min(inc.triaged_score, seen_score)
            # Owed until the look ends: a link that drops from here on leaves this record for the next round to carry
            # out, as the verdict is stored and the incident is not looked at again for the same evidence.
            try:
                device = self._tie_mac(channel, inc)    # who holds the address now: the drop may change that
            except ChannelDown:
                device = None
            inc.verdict_owed = incidents.owed_of({"answer": out.answer, "at": self._seen_at(now), "n": len(inc.acted),
                                                  "ruled": bool(ruled_first), "device": device})
        grew_line = None
        if grew:
            # Its evidence grew (or a release, a person's change or a removal re-armed it) while the model answered on an
            # earlier copy: this verdict never saw it. It does what its permit allows, says it saw none of the new evidence,
            # and the incident is looked at again at the next round.
            self._look_again[inc.id] = (inc.rearmed or "New evidence from this device came while the model was "
                                        "answering: looked at again.", inc.rearm_kind)
            inc.rearmed = None
            grew_line = ("New evidence came from this device while the model was answering; this verdict did not see "
                         "it: the brain looks at it again at its next poll.")
            log.event("evidence_during_triage", incident=inc.id)
            inc.triaged_score = None                    # due again, also after a restart before the next round
        answer = defense.keep_rule(inc, out.answer, mode)
        # The model's level lets its verdict start nothing: its words are kept and the rules decide, as without a model
        words_only = powers.why_not(self.defense.level(), powers.START) is not None
        if words_only:
            answer = {**answer, "mode": "stay"}
        released = permit.released                      # the device's release, from any incident
        released_only = bool(released) and bool(defense.proposals(answer)) and all(
            (defense.names_of(p.target) or {p.target}) & (released | {defense.norm_target(inc.host)})
            for p in defense.proposals(answer))
        if released_only:
            # Every action it wants is on the device a person released for this incident, and nothing newer came (else the
            # release would have re-armed it): the person's decision stands: no raise, no action, no "NOT isolated"; the
            # verdict's words go to its report. Its actions stay in the answer: the permit (`_execute`) is what holds the
            # released device, the one guard.
            answer = {**answer, "mode": "stay"}
            log.event("verdict_held_by_release", incident=inc.id)
        if defense.proposals(answer) and not permit.act:
            if permit.status == "person":
                # A late verdict (the triage limit) on evidence a person's mode change already decided about: its actions are not
                # carried out and the owner is told once, as for the second look. Its wish for defense is the permit's to refuse
                # too (`_held`).
                self._tell_held(channel, inc, now, "verdict_held_by_person")
                answer = {**answer, "actions": []}
            elif inc.tester_until is not None or inc.protected_until is not None:
                # A host that left the testers/protected list since, for its evidence from before: no verdict acts against it,
                # although the firewall would no longer refuse it (one still listed: the gate and the firewall refuse it, and the
                # report says so).
                answer = {**answer, "actions": []}
        # A real, urgent verdict that asks for defense and proposes actions raises the mode before they are checked, so
        # they are carried out now. Otherwise the gate drops them ("the mode is monitoring") and only a second look under
        # defense could act, which a stale defense record skips.
        seq = defense.mode_seq(channel)
        mode, raised, refusal = self._raise_for(channel, inc, answer, mode, now)
        put_back = defense.put_back_of(channel, seq) if raised else None
        if put_back is not None:
            # This raise let the agent read the host's tie: a declared tester's / protected host's device. Nothing is done
            # against it (`decide` holds its actions) and no second look is owed to it. The verdict goes on in the mode that
            # really stands (put back, or defense kept / not lowered); a protected source's urgent is a warn, unless the raise
            # could not be put back (then the owner must hear it).
            mode, raised = put_back.mode, None
            if put_back.kind == "protected" and put_back.outcome != "failed" and answer.get("severity") == "urgent":
                answer = {**answer, "severity": "warn"}
        if mode == "defense" and put_back is None:
            inc.defense = True
        spared_before = inc.fw_spared
        # The device a rule holds: the verdict decides how that ends, and its own isolation of it is the lengthening.
        answer, hold_lines = ruleshold.settle(self.defense, channel, inc, answer, mode, self._seen_at(now), owner, grew)
        acted = {id(a) for a in inc.acted}
        lines = hold_lines + self.defense.act_on_verdict(channel, inc, answer, mode, now, owner)
        # A protected source: the address it calls was blocked by this verdict
        blocked = inc.protected_src and any(id(a) not in acted for a in inc.acted)
        if raised and inc.fw_spared and inc.fw_spared != spared_before:
            # This verdict raised the mode and the firewall refused its isolate as a tester's / a protected host's: the
            # mode goes back, as the rule's does; its message then goes through the permit (a tester: not sent; a
            # protected source: a warn).
            kind = defense.spared_why(inc)
            got: list = []
            mode = backstop._put_back(channel, inc, raised, now, kind, got, whose="the verdict's")
            if kind == "protected" and raised == "management" and mode == "management" \
                    and defense.person_mode_now(channel) is None:       # a person's mode stands
                if verdicts._mode_set(channel, "monitoring", f"{inc.id}: a protected host as the source, monitoring "
                                      "for a closer look") is None:
                    mode = "monitoring"
            # One mode line, the four outcomes said as on the agent's own put-back.
            fw_rec = defense.PutBack(kind, got[0] if got else "failed", mode, 0)
            fw_put_back = defense.put_back_line(fw_rec, inc.host, "the firewall refused its isolate")
            raised = None
        else:
            fw_put_back = None
        failed = (put_back is not None and put_back.outcome == "failed") or (fw_put_back is not None and fw_rec.outcome
                                                                             == "failed")
        hit = calibration.protected_targets(inc, owner) if inc.protected_src and not inc.tester else []
        if hit and answer.get("verdict") in ("real", "unclear"):
            # A protected source attacking a protected target is told as an urgent, once per incident (later looks a warn),
            # with one cause and what a person should do. Only for severe IDS alerts at the protected target, or a real verdict
            # of warn or more; else the model's own severity (a warn at most) with the same cause line.
            if defense.severe_at(inc, hit) or (answer.get("verdict") == "real"
                                               and answer.get("severity") in ("warn", "urgent")):
                answer = {**answer, "severity": "warn" if inc.urgent_told and not failed else "urgent"}
            elif answer.get("severity") == "urgent" and not failed:
                answer = {**answer, "severity": "warn"}
            lines = lines + [defense.protected_attack_line(inc, hit, owner)]
        elif inc.protected_src and not inc.tester and answer.get("severity") == "urgent" and not failed and not blocked:
            # A protected source is told as any incident, a warn (nothing is done against it); a raise on its account
            # that could not be put back stays urgent, and so does a verdict that blocked the address it calls.
            answer = {**answer, "severity": "warn"}
        if grew_line:
            lines = lines + [grew_line]
        if owed is not None:
            lines = lines + [f"The connection to the firewall dropped while this verdict was being carried out: it was carried "
                             f"out {max(1, round((now - owed['at']) / 60))} min later, when the connection was back."]
        # (What the level held back stays held in a second look.)
        mine = [e for e in self.defense.undone if not e.get("rule") and not defense.covered_or_spared(e)
                and not powers.held(e)]
        if mode == "defense" and not (raised and mine):
            self.seen_in_defense.add(inc.id)                       # looked at in defense (unless something is left)
        if put_back is not None:
            lines = [defense.put_back_line(put_back, inc.host)] + lines
        elif fw_put_back is not None:
            lines = [fw_put_back] + lines
        elif raised:
            lines = [f"Mode changed: {raised} -> defense."] + lines
        held = self._held_verdict.pop(inc.id, None)
        if held is not None:                                       # this is the second look
            lines = list(held[1]) + lines
        over = None if words_only else \
            backstop.run(self.defense, channel, inc, answer, mode, now, owner)      # attacks on protected hosts
        ruled_now = False
        if words_only:
            did, told = len(inc.acted), inc.urgent_told
            mode, _ = self._rules(channel, inc, mode, now, WORDS_ONLY, defense.said_of({**answer, "actions": []}))
            mode = verdicts.closer_look(channel, inc, mode, WORDS_ONLY)
            ruled_now = len(inc.acted) > did or inc.urgent_told is not told      # the rule's own message went out
            lines = [f"The rules decide alone: {WORDS_ONLY} ({powers.WHERE})."] + lines
        elif over is not None:
            mode, answer, rule_lines = over
            lines = rule_lines + lines
        else:
            mode, lines, answer = self._insurance(channel, inc, answer, mode, now, owner, lines)
        if mode == "defense" and (over is not None or inc.fallback or words_only and inc.protected_rule):
            self.seen_in_defense.add(inc.id)                       # the model has looked: no second triage for it
        # What the second look's message says of this look (not its own suggestions: the second look answers those).
        carry = [x for x in lines if not x.startswith("Suggested, not done:")]
        if same:
            lines = lines + [triage.same_client_line(same)]
        if meanwhile:
            lines = [self._meanwhile_line(a, id(a) in asked_after) for a in meanwhile] + lines
        # A real, urgent verdict of which nothing was done (no action of its own, no rule's) says so first, whatever
        # the reason: its own "isolate it" must never read as a deed.
        acted_now = any(id(a) not in before for a in inc.acted)
        plain = [] if acted_now or not (answer.get("verdict") == "real" and answer.get("severity") == "urgent") \
            else [e for e in self.defense.undone if not e.get("rule") and not defense.person_should(e)
                  and not defense.mode_gated(e) and not defense.covered_or_spared(e)]
        # The mode gate's entries too; with_verdict keeps them when the mode does not reach defense. Nothing is
        # implied for a host that something already holds (an action of its own runs).
        implied = None if acted_now or defense.still_running(inc, now) else self._implied(inc, owner)
        if implied is not None and answer.get("verdict") == "real" and answer.get("severity") == "urgent":
            held = defense.held_isolate(channel, inc)
            if held is not None:                # truly held now (an isolation of its MAC)
                lines = lines + [defense.note_hold(inc, held, now)]
                self.defense.covered_now = held
                implied = None
        undone = [e for e in self.defense.undone if defense.person_should(e) or defense.mode_gated(e)] + plain
        quiet_retry = quiet_cause = None
        # A verdict whose raise or actions a passing cause held (the ceiling, the permit): a new look once newer
        # evidence comes and the cause is gone (`_retry_rules`).
        gated = any(defense.mode_gated(e) for e in self.defense.undone)
        limit = (self._mode_info or {}).get("may_enter") if isinstance(self._mode_info, dict) else None
        cause = defense.raise_cause(refusal) if refusal is not None else (
            "ceiling" if gated and limit in defense.MODE_ORDER and limit != "defense" else None)
        if answer.get("verdict") == "real" and cause in ("ceiling", "hold") and (refusal is not None or gated):
            stamps = [t for t in inc.code_at.values()]
            inc.verdict_pending = {"cause": cause, "at": (max(stamps) if stamps else self._fw(now)) + 1,
                                   "seen": self._fw(now), "agent": now}
        elif released_only and answer.get("verdict") == "real":
            # A verdict a person's release held (a second address of the released device, its evidence from before the
            # release): a new look once this incident has newer evidence (the release then no longer holds it: `_released_for`).
            # The rule did not run for it (the verdict answered first).
            stamps = [t for t in inc.code_at.values()]
            inc.verdict_pending = {"cause": "release", "at": (max(stamps) if stamps else self._fw(now)) + 1,
                                   "seen": self._fw(now), "agent": now}
        elif answer.get("verdict") == "real" and not acted_now and (
                vc := defense.undone_cause(self.defense.undone, inc.device_mac or self._tie_mac(channel, inc))):
            # (A new look that fails again for the same cause sends no second urgent; the report keeps it.)
            quiet_retry = self._verdict_retried.get(inc.id) == vc
            quiet_cause = vc
            # The same for verdicts: not granted, its MAC not known, another refusal: a new look once newer evidence comes
            # and the cause is gone (`agent`: the hourly test of `refused`).
            stamps = [t for t in inc.code_at.values()]
            inc.verdict_pending = {"cause": vc, "at": (max(stamps) if stamps else self._fw(now)) + 1,
                                   "seen": self._fw(now), "agent": now}
        elif acted_now:
            inc.verdict_pending = None
        if not quiet_retry and not acted_now and self._verdict_retried.get(inc.id) == "limit" and \
                defense.undone_cause(self.defense.undone, limit=True) == "limit":
            quiet_retry, quiet_cause = True, "limit"    # the stale relook refused for the limit again
        held = {defense.norm_target(t) for i in self.book.incidents.values()
                for t in defense.still_running(i, now, blocks=False)}
        blocked = {defense.norm_target(t) for i in self.book.incidents.values() for t in defense.still_running(i, now)}
        if any(defense.norm_mac(e.get("target")) for e in undone):
            # A MAC a running isolation in the firewall's ledger holds (anyone's) is not "NOT isolated" either; the
            # other devices the verdict named are still told.
            held |= {t for t in defense.running_targets(channel, defense.listed_to_act(channel), blocks=False)
                     if defense.norm_mac(t)}
        # A block of an address is no isolation of its device: an isolation that was not done is still told while it runs.
        undone = [e for e in undone if defense.norm_target(e.get("target")) not in
                  (held if e.get("kind") == "isolate_device" else held | blocked)]
        if undone and implied is not None and all(e.get("kind") == "isolate_device" and not e.get("rule")
                                                 and str(e.get("why") or "").startswith(defense.NOT_SEEN)
                                                 for e in undone):
            # Every device the verdict named is one this incident never saw: the line that asks a person to isolate
            # something is about the incident's own host (the model's targets stay in the suggested lines), never
            # about a device the incident has nothing to do with.
            undone = [{"kind": "isolate_device", "target": implied, "minutes": undone[0].get("minutes") or 30,
                       "why": defense.NOT_SEEN_ANY}]
        old_evidence = self._old_evidence(inc) if mode != "defense" else None
        tell = not released_only
        if inc.rearm_kind == "expiry" and acted_now:
            # The action started again after an expiry: the firewall's own message is the signal.
            tell = False
            inc.note(now, "acted again after its action ended by itself")
            log.event("expiry_rearm_acted", incident=inc.id, by="verdict")
        if quiet_retry:
            tell = False
            log.event("verdict_still_not_done", incident=inc.id, cause=quiet_cause)
        self._verdict_retried.pop(inc.id, None)
        if released_only:
            undone, implied = [], None
        if permit.status == "person":
            # What is held was told once (_tell_held): no "NOT isolated … a person should" for it, and not the model's
            # words as an urgent beside that warn (the report keeps them).
            undone, implied, tell = [], None, False
        if permit.status == "protected":
            undone, implied = [], None
        if relook and not acted_now and not undone and defense.still_running(inc, now):
            # The look again after evidence during the call adds no action of its own (what it asks for runs already, said
            # by the first look's message): its words go to its report, not a second urgent.
            tell = False
        held_said = [ln for ln in lines if ln.endswith(defense.HELD_TAIL)]
        if held_said and not acted_now and not undone:
            # Its device is truly held now (another's running isolation): nothing to act on and nothing for the phone; the
            # report keeps the verdict and the line who holds it.
            tell = False
        if ruled_first and not undone and not [a for a in inc.acted if id(a) not in before and a["by"] == "model"]:
            # At most one message per incident and look: a rule acted for this look and its own urgent said what was done;
            # the verdict adds no action of its own, so its words go to its report (the message after the rule is the
            # report's first line now).
            tell = False

        if ruled_now:
            undone = [e for e in undone if not powers.held(e)]
            tell = tell and bool(undone)
        if hold_lines and not undone and not [a for a in inc.acted if id(a) not in before and a["by"] == "model"]:
            # The hold and its lengthening are the firewall's messages; what a verdict lets run out was just told.
            tell = False

        spared = [e for e in self.defense.undone if defense.spared_kind(e) and not e.get("rule")]

        def send(mode=mode, lines=lines, undone=undone, implied=implied, tell=tell):
            return verdicts.with_verdict(channel, inc, answer, mode, lines, undone=undone, implied=implied,
                                         mode_refusal=refusal, old_evidence=old_evidence, tell=tell,
                                         put_back_done=put_back is not None or fw_put_back is not None,
                                         spared=spared)
        if raised and mine and self._second_look_due(inc, now) and self._usable_model() is not None:
            # The verdict raised the mode and its own action was still left undone (a target the agent could not tie to the
            # incident's device before the defense tools: "not a device this incident saw"). The second look under defense, which
            # entering defense owes it anyway, runs now, and its message is the only one: otherwise "NOT isolated" would go out
            # first and the second look would isolate the device a second later.
            if not self._link_up(channel):
                # What could not be tied was lost with the link, not undone for a reason of the verdict's own: the verdict
                # is still owed in full (its actions, its message), from its own record and its own clock, and no look
                # of any kind runs for it until the link is back.
                raise ChannelDown("the connection to the firewall dropped before the second look")
            log.event("second_look_at_once", incident=inc.id)
            self._held_verdict[inc.id] = (send, [self._meanwhile_line(a, id(a) in asked_after) for a in meanwhile] + carry)
            record = inc.verdict_owed
            self._second_looking.add(inc.id)
            try:
                mode = self._one(channel, inc, "defense", now)
            except ChannelDown:
                self._held_verdict.pop(inc.id, None)           # its record (marked by the look) carries it out later
                raise
            finally:
                self._second_looking.discard(inc.id)
                self.seen_in_defense.add(inc.id)
            first = self._held_verdict.pop(inc.id, None)
            if first is not None:                              # the second look gave no verdict: this one goes
                try:
                    first[0]()
                except ChannelDown:
                    # The channel dropped during the second look: the verdict is still owed, from its own record
                    # (the look that just ended cleared whatever it found there).
                    inc.verdict_owed = record
                    log.event("held_verdict_kept", incident=inc.id)
                    raise
            return mode
        if (mode != "defense" and answer.get("verdict") == "real" and answer.get("mode") == "defense"
                and self._usable_model() is not None):
            # This verdict may raise defense, and entering defense looks at the incident again in this same round: its "NOT
            # isolated …" urgent waits for the round's end and is dropped when that look isolated the same device.
            hold = _HoldNotIsolated(channel, inc, self._not_isolated_held, now)
            return verdicts.with_verdict(hold, inc, answer, mode, lines, undone=undone, implied=implied,
                                         mode_refusal=refusal, old_evidence=old_evidence, tell=tell,
                                         put_back_done=put_back is not None or fw_put_back is not None,
                                         spared=spared)
        return send()

    @staticmethod
    def _link_up(channel) -> bool:
        """Does the firewall answer now (its tool list, which every look reads first)?"""
        try:
            channel.tools()
        except ChannelDown:
            return False
        return True

    def _owed_due(self, now: float) -> list:
        """The incidents whose verdict a dropped link cut short: looked at again (from the record, no model) until
        what it asked for is done or said."""
        return [i for i in self.book.incidents.values() if i.verdict_owed is not None and i.verdict_owed.get("cut")]

    @staticmethod
    def _owed_lapsed(inc, owed: dict, now: float) -> bool:
        """Is the verdict too old to act on: more than OWED_ACT_S since it was given (a clock that jumped back counts
        the same), or its incident has ended. Its evidence is then not the present's, and nothing is done for it."""
        return abs(now - owed["at"]) > OWED_ACT_S or not inc.is_open(now)

    def _moved_on(self, channel, inc, owed: dict) -> str | None:
        """The MAC that holds the incident's address now when it is not the device the verdict was given about (the
        address changed hands while the link was down): its evidence is the earlier device's, so nothing is done
        against the new one. None: the same device, or either tie unknown."""
        was = owed.get("device")
        now_ = self._tie_mac(channel, inc) if was else None
        return now_ if was and now_ and was != now_ else None

    @staticmethod
    def _had_work(owed: dict, mode: str) -> bool:
        """Did the owed verdict ask for anything to be done (an action, a change of the mode)? One that did not has
        nothing to lapse: its words go out as they are."""
        answer = owed["answer"]
        return bool(answer is not None and (defense.proposals(answer) or verdicts.wanted_mode(answer, mode)))

    def _adopt_lost(self, channel, inc, owed: dict, now: float) -> None:
        """An action of the owed look that reached the firewall although its answer was lost: found in the firewall's
        ledger by the reason the agent gave it (the incident's id; for a verdict also its fixed phrase and a kind it
        proposed) and recorded as done, so it is neither asked for again nor told as not done."""
        answer = owed["answer"]
        props = defense.proposals(answer) if answer is not None else []
        if (answer is not None and not props) or "actions" not in defense.listed_to_act(channel):
            return
        try:
            ledger = channel.call("actions")
        except ToolRefused:
            return
        known = {a.get("id") for a in inc.acted}
        for row in ledger.get("live") or [] if isinstance(ledger, dict) else []:
            if not isinstance(row, dict) or row.get("id") in known or not isinstance(row.get("id"), int) \
                    or isinstance(row.get("id"), bool) or not str(row.get("reason") or "").startswith(f"{inc.id}:") \
                    or (defense.MODEL_REASON in str(row.get("reason"))) != (answer is not None):
                continue
            kind = row.get("kind")
            mine = [p for p in props if p.kind == kind]
            target = defense.norm_as(kind, row.get("target"))
            if (answer is not None and not mine) or kind not in defense.ACT_KINDS or target is None:
                continue
            made, ends = row.get("created_at"), row.get("expires_at")
            at = float(made) if isinstance(made, (int, float)) and not isinstance(made, bool) else \
                float(self.defense.seen(now))
            minutes = mine[0].minutes if mine else (
                max(1, round((ends - made) / 60)) if all(isinstance(x, (int, float)) and not isinstance(x, bool)
                                                         for x in (made, ends)) else defense.rule_minutes(self.defense.ceiling))
            hold = answer is None and defense.HOLD_HEAD in str(row.get("reason"))
            by = "model" if answer is not None else "calibration" if inc.protected_rule and not hold else "rule"
            inc.did({"id": row["id"], "kind": kind, "target": target, "minutes": minutes, "at": at, "by": by,
                     "released": False, **({"hold": "open"} if hold else {})})
            timing.acted(inc, by, kind, made)
            inc.defense = True
            inc.note(at, f"{defense.VERB[kind]} {defense.shown(target)} for {minutes} min (action {row['id']}), found in the "
                         "firewall's list after the answer was lost")
            log.event("owed_action_adopted", incident=inc.id, action=row["id"])

    def _resume_rule(self, channel, inc, owed: dict, mode: str, now: float) -> str | None:
        """A look with no verdict whose rule the link's drop cut short. What the rule did is told when its own message
        did not go (the mode it raised and the action it started stand); a rule that did nothing yet acts again,
        its once-per-incident marks put back, on the incident's new look (None is returned: the look goes on as a
        first one), or is told as not done when the evidence is too old by now. Returns the mode when the look ends here."""
        self._adopt_lost(channel, inc, owed, now)       # (a drop here leaves the record for the next round)
        inc.verdict_owed = None
        did = [a for a in inc.acted[owed["n"]:] if a["by"] in ("rule", "calibration")]
        if did:
            # The rule's own urgent is told once: not again when it went before the drop.
            if not any(sev == "urgent" for sev, _ in owed.get("sent") or []) and not all(a.get("hold") for a in did):
                self._tell_rule_done(channel, inc, did, now)
            mode = self._mode_now(channel, mode)
            if self._usable_model() is None:
                return self._tell_no_model_owed(channel, inc, owed, mode, now)
            # The look the drop cut short went on to the model after the rule: it does now. The rule's own isolation
            # holds the device, which is no reason to skip the verdict the first look would have asked for.
            self._rule_resumed.add(inc.id)
            return None
        moved = self._moved_on(channel, inc, owed)
        if moved is not None or ((inc.fallback or inc.protected_rule) and self._owed_lapsed(inc, owed, now)):
            return self._tell_lapsed(channel, inc, owed, mode, now, moved)     # its marks stay: it is not tried again
        for key, value in owed["latch"].items():
            setattr(inc, key, value)                    # the marks before the look: the rule acts again
        return None

    def _tell_no_model_owed(self, channel, inc, owed: dict, mode: str, now: float) -> str:
        """The notice that no model looked, which the look the drop cut short would have sent after its rule's message:
        sent now unless it went, or the incident was told already or ruled on before that look (then the look would not
        have sent it), with the report that follows it."""
        cause, latch = owed.get("cause"), owed.get("latch") or {}
        if not cause or latch.get("told") or latch.get("fallback") or latch.get("protected_rule"):
            return mode
        title = verdicts._title(inc, f"no model verdict, {inc.host}")
        if any(t == title for _, t in owed.get("sent") or []):
            return mode
        owner = calibration.owner_of(self.model_state)
        found, _ = backstop.protected_hit(channel, inc, owner)
        if not found and inc.protected_src and not inc.tester:
            found = calibration.protected_targets(inc, owner)
        permit = self.permit(inc, now)
        inc.told = True
        return verdicts.without_model(channel, inc, mode, notify=True, cause=cause, protected=found,
                                      owner=owner, held=permit.why if permit.status == "person" else None)

    def _tell_rule_done(self, channel, inc, did: list, now: float) -> None:
        """The rule acted and the link dropped before its own message went: one message, in fixed words, of what was
        done."""
        done = "; ".join(f"{defense.VERB.get(a['kind'], a['kind'])} {defense.shown(a['target'])} for {a['minutes']} min"
                         + (f" (action {a['id']})" if a.get("id") else "") for a in did)
        text = (f"Rule {defense.rule_name(inc)} acted for {inc.host}: {done}. The connection to the firewall dropped while it "
                f"was acting, so this message came when the connection was back. {verdicts._signals_text(inc)}. "
                f"Score {inc.score}. {defense.RELEASE_HINT}")
        log.event("owed_rule_told", incident=inc.id)
        if verdicts._notify(channel, "urgent", verdicts._title(inc, f"rule {defense.rule_name(inc)} acted, {inc.host}"),
                            text, device=defense.norm_target(inc.host)):
            inc.urgent_told = True

    def _tell_lapsed(self, channel, inc, owed: dict, mode: str, now: float, moved: str | None = None) -> str:
        """The verdict is too old to be acted on (or its incident ended) and the link dropped before it was: nothing is
        done now, and the owner is told what was not, and why, as for any other action that is not carried out."""
        answer = owed["answer"]
        mode = self._mode_now(channel, mode)
        age = max(1, round(abs(now - owed["at"]) / 60))
        if answer is None:
            return self._tell_rule_lapsed(channel, inc, owed, mode, now, age, moved)
        why = (f"the connection to the firewall dropped, and the verdict is {age} min old now" if inc.is_open(now) else
               f"the connection to the firewall dropped, and the incident ended since ({age} min after the verdict)")
        if moved is not None:
            why = (f"the connection to the firewall dropped, and {moved} holds the address {inc.host} now, not the device "
                   f"{owed.get('device')} the verdict was about")
        running = defense.still_running(inc, now)
        did = [a for a in inc.acted[owed["n"]:] if a["by"] == "model"]
        lines = [f"Done: {defense.VERB.get(a['kind'], a['kind'])} {defense.shown(a['target'])} for {a['minutes']} min"
                 + (f" (action {a['id']})" if a.get("id") else "") for a in did]
        undone = []
        for p in defense.proposals(answer):
            target = defense.norm_target(p.target) or "(not an address or a MAC)"
            if target in running:
                continue
            entry = {"kind": p.kind, "target": target, "minutes": p.minutes, "why": why}
            self.defense.not_doing(inc, entry)
            undone.append(entry)
        lines.append(f"This verdict was given {age} min ago; the connection to the firewall dropped before its actions and "
                     "message were done, and it was not acted on after it returned.")
        log.event("owed_verdict_lapsed", incident=inc.id, age_s=round(now - owed["at"]), open=inc.is_open(now))
        verdicts.with_verdict(channel, inc, {**answer, "mode": "stay"}, mode, lines, undone=undone)
        return mode

    def _tell_rule_lapsed(self, channel, inc, owed: dict, mode: str, now: float, age: int,
                          moved: str | None = None) -> str:
        """The rule's look was cut short and is too old to be redone: the owner is told that the host was not isolated,
        and why."""
        target = defense.norm_target(inc.host) or inc.host
        why = (f"the connection to the firewall dropped while the rule was acting, and its evidence is {age} min old now"
               if inc.is_open(now) else
               f"the connection to the firewall dropped while the rule was acting, and the incident ended since "
               f"({age} min ago)")
        if moved is not None:
            why = (f"the connection to the firewall dropped while the rule was acting, and {moved} holds the address "
                   f"{inc.host} now, not the device {owed.get('device')} the rule's evidence was about")
        entry = {"kind": "isolate_device", "target": target, "minutes": defense.rule_minutes(self.defense.ceiling),
                 "why": why}
        self.defense.not_doing(inc, entry, rule=True)
        head = defense.undone_headline(inc, entry, rule=True)
        log.event("owed_rule_lapsed", incident=inc.id, age_s=round(now - owed["at"]))
        if verdicts._notify(channel, "urgent", verdicts._title(inc, head),
                            f"{head}. {verdicts._signals_text(inc)}. Score {inc.score}.", device=defense.norm_target(inc.host)):
            inc.urgent_told = True
        return mode

    def _send_unsent(self) -> None:
        """A held verdict message the channel's drop kept back, sent now, once."""
        while self._unsent:
            send, at, inc_id = self._unsent[0]
            if self._too_old(at, inc_id):
                self._unsent.pop(0)
                continue
            send()                                      # ChannelDown: still kept (the round fails as it would anyway)
            self._unsent.pop(0)

    def _too_old(self, at: float, inc_id: str) -> bool:
        """A kept urgent older than KEPT_MAX_S (agent clock) is dropped, not sent late (the
        incident's report and the Brain page keep what it said); one journal line."""
        if self._round is None or self._round[0] - at <= KEPT_MAX_S:
            return False                                # (no round yet: kept as it is)
        now = self._round[0]
        log.event("kept_urgent_dropped", incident=inc_id, age_s=round(now - at))
        if (inc := self.book.incidents.get(inc_id)) is not None:
            inc.untold = True                           # the digest says that the owner has not heard of it
        return True

    def _flush_not_isolated(self) -> None:
        """The held "NOT isolated" urgents of this round: dropped for a device this round then isolated or
        blocked for the same incident (the fact at the round's end wins), sent otherwise."""
        held, self._not_isolated_held = self._not_isolated_held, []
        for k, (channel, inc, args, before, at, *more) in enumerate(held):
            was = more[0] if more else inc.urgent_told          # its urgent_told before the message
            if self._too_old(at, inc.id):
                continue
            target = defense.norm_target((args.get("about") or {}).get("isolate") or args.get("device") or "")
            # the incident's own host is isolated by its MAC (a NOT-isolated message names its address): any
            # isolate this round for the incident covers it; another target only by itself
            own = target is None or target == defense.norm_target(inc.host)
            done = [a for a in inc.acted[before:] if not a.get("released")
                    and ((own and a["kind"] == "isolate_device") or defense.norm_target(a["target"]) == target)]
            if done:
                log.event("not_isolated_superseded", incident=inc.id, target=target or "-")
                continue
            try:
                channel.call("notify", args)
            except ChannelDown:
                # The channel dropped (an apply restarting the server, the link): this one and
                # the rest are kept for the next round, not lost
                self._not_isolated_held = held[k:] + self._not_isolated_held
                log.event("not_isolated_kept", incident=inc.id, kept=len(held) - k)
                raise
            except ToolRefused as e:
                log.event("incident_notify_refused", error=str(e)[:100])
                # One device it names is held now: the free ones it names are still told
                entries = [x for x in inc.not_done if defense.person_should(x) or defense.mode_gated(x)]
                rest = verdicts.tell_rest(channel, inc, str(e), entries)
                if rest:
                    inc.urgent_told = True
                    defense.not_isolated_told(inc, rest)
                elif verdicts.HELD_RE.search(str(e)):
                    inc.urgent_told = was       # the queued urgent was refused as held: it was not sent
                elif notices.lost(str(e)):
                    inc.urgent_told, inc.untold = was, True

    def _second_look_due(self, inc, now: float) -> bool:
        """Does entering defense owe this incident a second look (`_defense_round`'s test)?"""
        return (inc.is_open(now) and (inc.score >= defense.DEFENSE_SCORE
                                      or any(defense.mode_gated(e) for e in inc.not_done))
                and inc.id not in self.seen_in_defense
                and (inc.defense_score is None or inc.score > inc.defense_score))

    def _raise_for(self, channel, inc, answer: dict, mode: str, now: float) -> tuple[str, str | None, str | None]:
        """The mode for a verdict's actions. A real, urgent verdict that wants defense and proposes an
        action, below defense: defense is raised first (up to `may_enter`, the firewall decides). Returns the mode,
        the mode it was raised from (None: not raised) and the firewall's refusal (None: none asked, or taken)."""
        if (mode == "defense" or answer.get("verdict") != "real" or answer.get("severity") != "urgent"
                or answer.get("mode") != "defense" or not defense.proposals(answer) or inc.tester
                # Never defense on a protected source's account, unless the address it calls can be blocked there
                or (inc.protected_src and not self._blocks_a_peer(inc, answer))):
            return mode, None, None
        released = defense.released_by_person(inc, now)
        if released and all(defense.norm_target(p.target) in released or p.target in released
                            for p in defense.proposals(answer)):
            # Every action it wants is on a device a person released for this incident (nothing newer since): it would be
            # refused after the raise, so defense is not raised for it either.
            return mode, None, None
        if inc.protected_src:
            self._peer_block.add(inc.id)
        try:
            refusal = verdicts._mode_set(channel, "defense", verdicts.verdict_reason(inc, answer))     # injection
        finally:
            self._peer_block.discard(inc.id)
        if refusal is not None:
            return mode, None, refusal
        inc.note(now, f"mode raised to defense for this verdict's actions (was {mode})")
        log.event("mode_raised_for_verdict", incident=inc.id, was=mode)
        return "defense", mode, None

    def _blocks_a_peer(self, inc, answer: dict) -> bool:
        """Does this verdict of a protected source ask for the one thing that can be done there: a `block_ip` of an
        outside address the evidence shows the host calling, from a model whose level may close a path, while the host
        is still on the list?"""
        return (inc.protected_listed and powers.why_not(self.defense.level(), powers.PAIR) is None
                and bool(defense.peer_blocks(inc, answer, calibration.owner_of(self.model_state))))

    def _rules_first(self, channel, due, mode: str, now: float) -> str | None:
        """The rule for attacks on protected hosts acts at once for every incident of the round before the round's
        first model call: otherwise a new incident's rule would wait behind the call that triages an older one and
        act from the watch, late. Only with a usable model and two incidents or more (without a model `_one` runs
        the rules at once anyway; a single incident's own `_one` does it first). Returns the mode afterwards (None:
        nothing ran)."""
        if len(due) < 2 or self._usable_model() is None:
            return None
        owner = calibration.owner_of(self.model_state)
        for inc in due:
            if inc.host == "box":
                continue
            self.defense.undone = []
            permit = self._judge(channel, inc)          # a tester known by MAC before the rule acts
            with self._held(inc, mode, channel):
                mode = self._hold_first(_Told(channel, self, inc), inc, mode, now)
            self._before_round[inc.id] = {id(a) for a in inc.acted}    # its verdict still says what the rule did
            if not permit.act:                          # nothing a rule could do for it now
                continue
            with self._held(inc, mode, channel):
                mode = self._protected_rule_at_once(_Told(channel, self, inc), inc, mode, now, owner)
        self.defense.undone = []
        return mode

    def _hold_first(self, channel, inc, mode: str, now: float) -> str:
        """The rule's hold (ruleshold.py), before the model is asked: where the fallback rule or the rule for attacks on
        protected hosts applies to the incident, `[brain] fallback` is "act" and the firewall can lengthen an action
        (`ruleshold.possible`). Below defense the rule raises the mode first, as it always does. Anywhere else nothing
        happens here, and the rules act when they always did. Returns the mode afterwards."""
        if inc.host == "box" or inc.verdict_owed is not None:
            return mode
        ruleshold.reopen(inc, now)
        if getattr(self.model_state, "fallback", None) == "notify" or not self._rule_may_act(inc, self.permit(inc, now)) \
                or defense.tried_now(inc, now) \
                or not ruleshold.possible(defense.listed_to_act(channel), self.defense.ceiling, mode,
                                          getattr(self.model_state, "extends", False) is True,
                                          defense.contain_kind(inc.host)):
            return mode
        mode = ruleshold.start(self.defense, channel, inc, mode, now, calibration.owner_of(self.model_state),
                               self._usable_model() is not None)
        self.dirty = True
        return mode

    def _poll_every(self, mode: str) -> int:
        """The seconds to the next round in `mode`."""
        from .monitor import interval                   # here, not at the top: `monitor` builds this class
        return interval(mode, getattr(self.model_state, "poll_cfg", None))

    def _holds_end(self, channel, now: float, every: float) -> bool:
        """Every hold that has no verdict and is about to end is lengthened, by the rule that made it. `every`: the seconds
        until this is asked again. True when there was one."""
        found = False
        now = self._seen_at(now)
        for inc in list(self.book.incidents.values()):
            if ruleshold.about_to_end(inc, now, every) is None or inc.verdict_owed is not None:
                continue                                # (an owed verdict decides it once the link is back)
            self._judge(channel, inc)
            ruleshold.without_verdict(self.defense, _Told(channel, self, inc), inc, now, calibration.owner_of(self.model_state))
            found = self.dirty = True
        return found

    def _protected_rule_at_once(self, channel, inc, mode: str, now: float, owner) -> str:
        """Where the model's verdict cannot isolate (the mode grants no `isolate`: management, and monitoring with the
        default grants), waiting RULE_WAIT_S for it only delays the rule for attacks on protected hosts: the rule acts
        at once, before the model is asked, as with no verdict; the model still triages, and its verdict starts with
        what the rule did. Returns the mode afterwards."""
        if (inc.protected_rule or inc.fallback or defense.rule_took(inc)
                or not owner.protected or defense.norm_target(inc.host) is None
                or not any(c in inc.codes for c in calibration.ATTACK_CODES) or inc.host == "box"):
            return mode
        if "isolate_device" in defense.listed_to_act(channel) and not inc.rearmed:
            # The model's verdict can act here: it gets RULE_WAIT_S. Not for a device a person released that attacks again: the
            # rule already judged this incident once; it acts at once, the model still looks.
            return mode
        setting = getattr(self.model_state, "fallback", None)
        setting = setting if setting in ("act", "notify") else "act"
        cause = (f"the mode is {mode}, where a model verdict cannot isolate, so the rule did not wait for it"
                 if not inc.rearmed or "isolate_device" not in defense.listed_to_act(channel) else
                 {"release": "a person had released this device and it attacked again",
                  "person": "it attacked again after the mode a person set",
                  "removal": "it attacked again after it was taken off the testers or protected hosts",
                  "expiry": "its isolation ended by itself while it went on attacking",
                  "joined": "a protected host joined the incident after its first look"}.get(
                      inc.rearm_kind, "it attacked again") + ", so the rule did not wait for the model")
        found, _ = backstop.protected_hit(channel, inc, owner)
        if not found:
            return mode
        log.event("protected_rule_at_once", incident=inc.id, mode=mode)
        mode, _ = backstop.without_verdict(self.defense, channel, inc, mode, now, owner, setting, cause)
        self.dirty = True
        return mode

    @staticmethod
    def _meanwhile_line(a: dict, before_call: bool) -> str:
        """What the rule did in this look, ahead of what the verdict adds. The model's words can contradict it: they were
        written from reads before the rule acted, unless it acted `before_call`. Where they stand is not said: a
        report has them first and a message last."""
        verb = defense.VERB.get(a["kind"], a["kind"])
        return (f"Done: {verb} {defense.shown(a['target'])} for {a['minutes']} min" + (f" (action {a['id']})" if a.get("id") else "")
                + (", by the rule before the model was asked; where the model's words" if before_call else
                   ", by the rule while the model was answering; the model read the firewall before that, so where its words")
                + " say otherwise, this line is what happened.")

    @staticmethod
    def _implied(inc, owner) -> str | None:
        """The device a real, urgent verdict that wanted defense is about when it named none: the incident's own inside
        host, unless it is a tester or protected (nothing is ever done against those)."""
        target = defense.norm_target(inc.host)
        if target is None or inc.host == "box" or owner.spared(inc.host, None) is not None:
            return None
        return target

    def _triage_watched(self, channel, inc, model, mode: str, owner, same):
        """triage.run, with the round's thread watching meanwhile (see the module text). Returns the outcome, the score
        the model saw, and whether a release, a person's decision or a removal was lifted for the incident by new
        evidence during the call (the model answered on a copy from before that)."""
        # What the model is shown, kept for the verdict (the incident may grow while it answers): a later repeat of this
        # evidence is judged against it (incidents.Incident.judged)
        self._shown[inc.id] = incidents.judged_of(inc.signals)
        if self.watch is None:
            return triage.run(inc, channel, model, mode, owner, self.defense.ceiling, same,
                              on_slot=lambda: self._mark_triage(inc, self.clock())), inc.score, False
        box: list = []
        snap = copy.deepcopy(inc)              # the watch's book.add changes `inc`, never this copy
        slot: list = []                        # when the model slot became this triage's

        def work():
            try:
                box.append(triage.run(snap, channel, model, mode, owner, self.defense.ceiling, same,
                                      on_slot=lambda: slot.append(self.clock())))
            except BaseException as e:         # noqa: BLE001 — handed back to the round's thread below
                box.append(e)
        started = self.clock()
        t = threading.Thread(target=work, name="swirlagent-triage", daemon=True)
        t.start()
        while True:
            t.join(WATCH_EVERY)
            if not t.is_alive():
                break
            try:
                now = self.clock()
                # Its own call's age; None while another task's call holds the model slot (before the triage asks for the slot,
                # while it builds its packet, the time counts as its own).
                own = (now - slot[0]) if slot else (None if loop.slot_busy() else now - started)
                self._interim(channel, inc, now - started, own)
            except Exception as e:             # noqa: BLE001 — the watch must never abandon the running call
                log.event("watch_failed", error=f"{type(e).__name__}: {str(e)[:100]}")
        if slot:
            self._mark_triage(inc, slot[0])
        if box and isinstance(box[0], BaseException):
            raise box[0]
        return box[0], snap.score, bool(inc.rearmed) and inc.rearmed != snap.rearmed

    def _mark_triage(self, inc, got: float) -> None:
        """The incident's triage got the model slot at `got` (the round's own clock)."""
        if self._round is not None:
            timing.mark(inc, "triage_at", self._fw(self._round[0] + max(0.0, got - self._round[1])))

    def _rule_may_act(self, inc, permit: Permit) -> bool:
        """Could the fallback rule or the rule for attacks on protected hosts act on it (and has neither yet)? Its
        permit (read by the watch's `_judge`) must allow an action."""
        if inc.fallback or inc.protected_rule or defense.rule_took(inc) or not permit.act:
            return False
        if defense.fallback_applies(inc):
            return True
        owner = calibration.owner_of(self.model_state)
        return bool(owner.protected) and defense.norm_target(inc.host) is not None \
            and any(c in inc.codes for c in calibration.ATTACK_CODES)

    def _look_rank(self, inc, now: float) -> int:
        """Which incidents the model looks at first (lower first). 0: one the model has not judged yet whose signals are
        an attack (`calibration.ATTACK_CODES`), and any incident that has waited LOOK_WAIT_S; 1: any other that has no
        verdict, and a look again at one whose verdict was real or unclear; 2: a look again at one whose stored verdict
        was a false alarm or info. The rank only orders the looks of one round: nothing is skipped."""
        since = self._due_since.get(inc.id)
        if since is not None and now - since >= LOOK_WAIT_S:
            return 0
        v = inc.verdict if isinstance(inc.verdict, dict) else {}
        if v.get("verdict") is None:
            return 0 if any(c in inc.codes for c in calibration.ATTACK_CODES) else 1
        return 2 if v.get("verdict") == "false_alarm" or v.get("severity") == "info" else 1

    def _in_look_order(self, due: list, now: float) -> list:
        """`due` in the order of `_look_rank`, the round's own order inside a rank. An incident that stays due keeps
        its first time (`_due_since`), so a look again is held back by fresh attacks for LOOK_WAIT_S at most."""
        ids = {i.id for i in due}
        self._due_since = {k: v for k, v in self._due_since.items() if k in ids}
        for inc in due:
            self._due_since.setdefault(inc.id, now)
        ranked = sorted(due, key=lambda i: self._look_rank(i, now))
        if ranked != due:
            log.event("look_order", first=ranked[0].id, was_first=due[0].id)
        return ranked

    def _repeat_reports(self, channel) -> None:
        """The owner reads about a repeat: the closed incident's report, again, with the count, at its first repeat and
        each time the count doubles (a steady repeat is not one report each). Fixed words only."""
        for iid in self.book.repeated:
            inc = self.book.incidents.get(iid)
            if inc is None:
                continue
            self.dirty = True
            log.event("incident_repeat", incident=iid, repeats=inc.repeats)
            if inc.repeats & (inc.repeats - 1):         # 1, 2, 4, 8
                continue
            v = (inc.verdict or {}).get("verdict", "unclear")
            reports.send(channel, {"kind": "incident", "severity": "info", "incident": inc.id,
                                   "title": loop.shorten(f"Incident {inc.id}: repeated {inc.repeats} times, {inc.host}",
                                                         verdicts.TITLE_MAX),
                                   "body": f"The same evidence from {inc.host} came {inc.repeats} time"
                                           f"{'s' if inc.repeats != 1 else ''} after this incident closed, last at "
                                           f"{incident_report.stamp(inc.repeat_at)}. Nothing new was in it, so the model "
                                           f"was not asked again: the verdict ({v}) stands."})

    def _interim(self, channel, current, waited: float, own: float | None = None) -> None:
        """While a model call runs: one poll, its signals into the book, and the rules for what they cover. The
        incidents found stay due: the model triages them in the next round (a verdict after a rule does not take the
        rule again). The incident under triage waits for its own verdict up to RULE_WAIT_S of its own call (`own`:
        since the model slot became its triage's; None: it is still waiting behind another task's call, and that
        wait is no verdict of its own). The rules decide on the firewall's mode now (a person may have lowered it
        since the round began; the rule then raises defense itself, as it may)."""
        try:
            prev, cur = self.watch(channel)
        except (ChannelDown, ToolRefused) as e:
            log.event("watch_failed", error=str(e)[:100])
            return
        self.state.th = getattr(self.model_state, "thresholds", None) or signals.DEFAULT_THRESHOLDS
        found = self._evaluate(prev, cur, cur.at)
        due = self.book.add(found, cur.at, self._fw(cur.at))
        self._repeat_reports(channel)
        # A release and the device's new attack while a (hung) model call runs: the rules act now, not when the call
        # returns or times out.
        synced, again = self._releases(channel, cur.at)
        if synced:
            self.dirty = True
        due = due + [inc for inc in again if inc not in due]
        # A list change the model job fetched during the call is recorded (dated by the fetch) before any rule judges
        # what the watch read.
        start = self._round[0] if self._round is not None else cur.at
        self._owner_changed(start, channel, upto=max(self._seen_at(start), boxclock.CLOCK.now()))
        permits = {inc.id: self._judge(channel, inc) for inc in due}     # before any rule may act for it
        if current in due and own is not None and own < RULE_WAIT_S:
            # What the rule needs joined the incident while its own call runs: a hold does not wait for that verdict.
            with self._held(current, self._round_mode or cur.mode, channel):
                self._round_mode = self._hold_first(_Told(channel, self, current), current, self._round_mode or cur.mode,
                                                    cur.at)
        todo = [inc for inc in due
                if not (inc is current and own is not None and own < RULE_WAIT_S and not inc.rearmed)
                and self._rule_may_act(inc, permits[inc.id]) and inc.host != "box"]
        if todo:
            self._round_mode = self._mode_now(channel, self._round_mode or cur.mode)
            self._left_outside(channel, self._round_mode, cur.at)
        self._interim_hold(channel, cur)
        saved, self.defense.undone = self.defense.undone, []        # the current incident's message keeps its own
        try:
            for inc in todo:
                if inc is not current:
                    cause = f"the model was busy with incident {current.id} for {int(waited)} s"
                elif own is None:
                    cause = f"the model was busy with another task for {int(waited)} s"
                else:
                    cause = f"the model had not answered after {int(own)} s"
                log.event("rules_while_model_busy", incident=inc.id, waiting_on=current.id, waited=int(waited),
                          own=None if own is None else int(own))
                with self._held(inc, self._round_mode or cur.mode, channel):
                    self._round_mode = self._hold_first(_Told(channel, self, inc), inc, self._round_mode or cur.mode, cur.at)
                    self._round_mode, _ = self._rules(_Told(channel, self, inc), inc, self._round_mode or cur.mode,
                                                      cur.at, cause)
                self.dirty = True
            # A rule's action refused for a passing reason is tried again here too, not only when the round's model call
            # returned.
            retried = self.defense.retry_rules(channel, self.book, cur.at)
            if retried:
                self.dirty = True
            ended = self._holds_end(channel, cur.at, WATCH_EVERY)
            if todo or retried or ended:
                self._save_book()                   # what a rule did outlives a restart too
        finally:
            self.defense.undone = saved

    def _interim_hold(self, channel, cur) -> None:
        """The defense clock while a model call runs: renewed while an incident is active (a long triage must not let
        defense run out), left after the quiet time. Only when defense is already held and was entered by an earlier
        round: entering, and the reports of a leave, stay the round's."""
        mode = self._round_mode or cur.mode
        d = self.defense
        if mode != "defense" or d.last_mode != "defense" or d.entered_at is None:
            return
        after = d.hold(channel, self.book, mode, cur.at)
        if after != mode:
            log.event("defense_left_during_model_call", mode=after)
            self._round_mode = after
            self.dirty = True

    def _insurance(self, channel, inc, answer: dict, mode: str, now: float, owner, lines: list[str]):
        """The fallback rule on top of a model verdict that does nothing. When the incident holds ids.severe and
        breadth, a run or a target in another network (ids.spread, zeek.scan, ids.sustained or ids.crossing), or a scan
        alone, for one inside host and the model said `real` or `unclear` without an action the brain carries
        out, the fallback rule (`[brain] fallback`) acts as it would without a model and says what the model said.
        A false alarm is the model's call."""
        if inc.fallback or answer.get("verdict") not in ("real", "unclear") or not defense.fallback_applies(inc):
            return mode, lines, answer
        if backstop._model_acts(inc, answer, mode, defense.host_tie(channel, inc.host)):
            return mode, lines, answer
        said = defense.said_of(answer)
        setting = getattr(self.model_state, "fallback", None)
        before = mode
        had = {id(a) for a in inc.acted}
        mode = self.defense.fallback(channel, inc, mode, setting if setting in ("act", "notify") else "act", now,
                                     owner, said=said)
        if not inc.fallback:                                       # a tester or a protected host: the rule did not act
            return mode, lines, answer
        log.event("fallback_on_verdict", incident=inc.id, verdict=answer["verdict"], severity=answer["severity"])
        # Only a rule action this call started and that still runs is "done" (not the newest rule action ever, which may be
        # one a person released or that expired: "Done: … Release it" about a free device).
        did = [a for a in inc.acted if id(a) not in had and a["by"] == "rule" and not a["released"]
               and now < a["at"] + a["minutes"] * 60]
        # Not "did not act": the rule may still have raised the mode to defense.
        line = (f"The rule {defense.rule_name(inc)} {'acted' if did else 'isolated nothing'}; the model said {said}."
                + ((" Mode raised to defense by the rule." if did else " It raised the mode to defense.")
                   if mode == "defense" and before != "defense" else "")
                + (f" Done: isolate_device {did[-1]['target']} for {did[-1]['minutes']} min, by the rule. "
                   f"{defense.RELEASE_HINT}" if did else ""))
        if mode == "defense":
            answer = {**answer, "mode": "stay"}                    # the verdict must not lower what the rule raised
        return mode, [line] + lines, answer

    def _seen_at(self, now: float) -> float:
        """The time a failure is seen: the poll's time plus how long the round has run (a hung call takes minutes)."""
        if self._round is None or self._round[0] != now:
            return now
        return now + max(0.0, self.clock() - self._round[1])

    def _no_verdict(self, channel, inc, mode: str, now: float, cause: str, *, called: bool = True) -> str:
        """No model verdict: the fallback rule first (it may raise defense and isolate), then the report. It is tried
        again later only when a model is configured, and only the first one is notified (a retry that gets no verdict
        either updates the report). `cause`: what happened, in the agent's words; `called` False: no model call was
        made (the probe said it is down), so a retry is not counted and no new report is sent."""
        configured = getattr(self.model_state, "model", None) is not None
        retrying = inc.failures > 0
        self._cause_of[inc.id] = cause
        self.book.mark_triaged(inc.id, None, self._seen_at(now), retry=configured, counted=called)
        ruled = inc.protected_rule or inc.fallback      # a rule already took it while the model was busy
        ruled = ruled or defense.tried_now(inc, now)    # or tried it, held by a passing cause
        pending = inc.rule_pending
        if mode == "defense" and ruleshold.undecided(inc, now) is not None:
            # The hold raised the mode before this look: entering defense owes no second look on top of the one that just
            # failed (the retry has its own time).
            self.seen_in_defense.add(inc.id)
        mode, protected = self._rules(channel, inc, mode, now, cause)
        if not protected and inc.protected_src and not inc.tester:
            # The rules never act for a protected source; the message still names the protected hosts it attacked (and is
            # then an urgent, once).
            protected = calibration.protected_targets(inc, calibration.owner_of(self.model_state))
        # A rule that acted already said "No model looked at this" in its urgent; the "no model verdict" warn must not say
        # it again (the report still goes). The same for a rule that took the incident just now and could do nothing (shadow
        # mode, the model off): its "NOT isolated …, a person should …" urgent already says no model looked.
        undone = (inc.protected_rule or inc.fallback or inc.rule_pending is not pending) and not ruled and \
            not defense.rule_took(inc)
        permit = self.permit(inc, now)
        held = permit.why if permit.status == "person" else None
        if self.defense.quiet or inc.id in defense.REFUSED_HELD:
            # A rule found the device held (read after its raise), or the firewall refused its message as held: nothing was
            # said, nothing is now, and the incident is not "told".
            return verdicts.without_model(channel, inc, mode, notify=False, cause=cause, protected=protected,
                                          report=called or not retrying or not configured,
                                          owner=calibration.owner_of(self.model_state), held=held)
        tell, inc.told = not inc.told and not ruled and not undone, True
        return verdicts.without_model(channel, inc, mode, notify=tell, cause=cause, protected=protected,
                                      report=called or not retrying or not configured,
                                      owner=calibration.owner_of(self.model_state), held=held)

    def _rules(self, channel, inc, mode: str, now: float, cause: str, said: str | None = None) -> tuple[str, list[str]]:
        """The rules that act without a verdict: the fallback (ids.severe + breadth or a run, or a scan), then the rule for attacks on
        protected hosts, not both for one incident: when the fallback took it, it already did what the protected rule
        would. Returns the mode and the protected targets the incident's host attacked. `said`: the verdict there is, of
        a model whose level lets it decide nothing."""
        setting = getattr(self.model_state, "fallback", None)
        setting = setting if setting in ("act", "notify") else "act"
        owner = calibration.owner_of(self.model_state)
        mode = self.defense.fallback(channel, inc, mode, setting, now, owner, cause=cause, said=said)
        if inc.fallback:
            found, _ = backstop.protected_hit(channel, inc, owner)
            return mode, found
        return backstop.without_verdict(self.defense, channel, inc, mode, now, owner, setting, cause)

    def _defense_round(self, channel, mode: str, now: float) -> str:
        """Entering defense triages every open incident at score 5 or more again, once, under the defense tools (with a
        model only: without one there is nothing new to learn); then renew or leave. Not one whose score has not
        grown since it was last looked at in defense."""
        d = self.defense
        if d.last_mode == "defense" and mode != "defense" and not self._confirmed:
            # The round's mode is the last heartbeat's (older than the agent's own raise) and the firewall could not confirm it:
            # defense goes on here until the firewall says otherwise; no end reports, the clock kept.
            log.event("defense_end_unconfirmed", mode=mode)
            return "defense"
        if d.entering(mode):
            d.enter(now)
            if self._usable_model() is not None:
                # And one whose verdict wanted an action the mode held back, whatever its score.
                again = sorted((i for i in self.book.incidents.values() if self._second_look_due(i, now)),
                               key=lambda i: (self._look_rank(i, now), i.opened_at))
                for inc in again:
                    if self.permit(inc, now).status in ("tester", "protected"):
                        # Nothing can be done for a tester's or a protected source's incident in defense either: no second look.
                        inc.defense_score = inc.score
                        self.seen_in_defense.add(inc.id)
                        continue
                    if self._held_by_person(channel, inc, now):
                        continue
                    if inc.verdict_owed is not None and inc.verdict_owed.get("cut"):
                        continue                    # its verdict is still owed: that is carried out first, from its record
                    mode = self._one(channel, inc, mode, now)
        mode = d.hold(channel, self.book, mode, now)
        left = d.last_mode == "defense" and mode != "defense"
        d.last_mode = mode
        self._end_reports(channel, now, left)
        return mode

    def _end_reports(self, channel, now: float, left: bool) -> None:
        """The end report of every incident handled in defense, when defense is left or the incident has had
        no new signal for an hour (once each). Handed to the report worker (with a watch), and at most
        REPORTS_BY_MODEL of them, and REPORTS_BY_MODEL_PER_HOUR in an hour, asked of the model: those that acted
        first, then the highest scores."""
        idle = defense.const("REPORT_IDLE_S")
        todo = [inc for inc in self.book.incidents.values()
                if inc.defense and not inc.reported and inc.id not in self._report_queued
                and (left or now - inc.last_at >= idle)]
        if not todo:
            return
        ranked = sorted(todo, key=lambda i: (not i.acted, -i.score, i.opened_at))
        by_model = {i.id for i in ranked[:REPORTS_BY_MODEL] if self.report_guard.allow(now)}
        if len(todo) > len(by_model):
            log.event("incident_reports_from_record", by_model=len(by_model), from_record=len(todo) - len(by_model))
        for inc in sorted(todo, key=lambda i: (i.id in by_model, i.opened_at)):
            if self.watch is None:              # no poller beside the round: written here
                incident_report.run(channel, self._usable_model() if inc.id in by_model else None, inc, now)
                inc.reported = True
                ledger_add(self.ledger, inc.id, inc.opened_at)
            else:
                self._report_queued.add(inc.id)
                self.reports.put(channel, copy.deepcopy(inc), now, inc.id in by_model)
            self.dirty = True

    def _reports_done(self) -> bool:
        """The reports the worker wrote since the last round: marked `reported` here, by the round."""
        changed = False
        for iid, written in self.reports.done():
            self._report_queued.discard(iid)
            inc = self.book.incidents.get(iid)
            if written and inc is not None and not inc.reported:
                inc.reported, changed = True, True
        return changed

    def _quiet(self, channel, mode: str, now: float) -> None:
        if mode != "monitoring":
            self.mode_since = None
            return
        if self.mode_since is None or self.mode_since[0] != mode:
            self.mode_since = (mode, now)
        # An incident counts towards staying in monitoring as its permit says: not a tester's, not one a person's
        # decision holds (a protected source's does: monitoring may be raised for it).
        last = self.book.quiet_since(now, lambda i: not i.tester and self.permit(i, now).status != "person")
        reference = max(self.mode_since[1], last or 0)
        if now - reference >= verdicts.QUIET_S:
            # The brain's own change asks the firewall first, so a person's decision it would overwrite is in the book
            # (`_note_decision`) before the brain's `by` replaces it at the firewall.
            if self._mode_now(channel, mode) == "monitoring":
                verdicts.quiet(channel)
            self.mode_since = (mode, now)               # taken or not, ask again no sooner than an hour on
