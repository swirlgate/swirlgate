"""The daemon: one thread, one loop.

Every `BEAT` seconds it calls the firewall's `heartbeat`. When the channel is down it backs off 15 → 30 → 60 s and
keeps trying forever (a console that restarts, or that is stopped for a while). After each beat it writes `state.json`
(atomically) for `swirlagent status`. `jobs` is a list of `Job(name, interval, run)`; a job that raises is logged
and does not stop the loop or the heartbeat. A job with `after_beat` waits for the first heartbeat the firewall
answered in this online period; one with `retry` runs again that many seconds after it raised, not a whole
`interval` later. An interval that is a callable is read again on every pass: when it shrinks (the monitor when the
mode goes up), a run scheduled with the longer one comes forward to its last run plus the new interval.
`default_jobs()` is the list `swirlagent run` starts with. SIGTERM ends the loop within two seconds, even in the
middle of a call to the firewall.

A background job with a `wait` spends the time between two runs in it, in a thread of its own: `wait(channel, seconds)`
blocks for that long at most and says whether the next run is worth making now. True brings the run forward, at most once
in EARLY_EVERY seconds; False asks again until the run is due; None sleeps until then. It is asked only while the job may
run and after a run that worked, and one that raises counts as a run that failed (`retry`). The heartbeat and the loop
never wait for it, and a run that is due does not either.

Online and offline: the heartbeat's answer says whether the owner has switched the brain online (`state`,
`online_since`, `offline_at`; a firewall that does not say counts as online). Offline, no job starts (one already
running in the background is left to end: the firewall refuses its next tool) and the heartbeat slows to
`BEAT_OFFLINE`. An online period is an `online_since` the agent has not started on yet (kept in memory, so a
restart of the agent starts a new one): at its start the jobs marked `start` run once each, in list order, each
after the previous one ended (ok or not). A start step with `settle` (the model poll: a probe that answers) runs
again every SETTLE_EVERY seconds until it is settled or the period is SETTLE_S old; meanwhile the later steps wait,
and the jobs that are not start steps (the monitor) may run. Those wait only for the `gate` step (the model poll)
to have run once, not for the checkup and the catch-up digest after it: those are model calls of minutes, and the
monitor must watch meanwhile.

Refused: when the console refuses the token (`Unauthorized`: the pairing ended there, or `[brain]` left its running
config), and while the unit has no token to give (`TokenUnreadable`), no job starts either; the heartbeat usually meets it first (most jobs catch
ChannelDown themselves), a job that lets it through sets the same state: every job waits behind the heartbeat's
back-off (15, 30, 60 s, then every 60 s). The log has one line when it begins (`refused kind=token`) and one
when it ends (`heartbeat_back`), not one per try. The agent does not exit: `[brain]` applied
again heals by itself (a new pairing, the other remedy, restarts the agent anyway).

systemd (sdnotify.py): the loop says once that it is ready, before its first pass (a console that does not answer yet
must not make the start of the unit fail), and after each pass that it is alive. A pass that never ends says nothing,
so an agent stuck in a call is started again. A heartbeat that fails is a pass like any other: a restart would not
bring the console back. The background jobs are not covered: each has its own timeouts, and the loop goes on."""
from __future__ import annotations

import json
import queue
import signal
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from . import __version__, checkup, digest, log, sdnotify, words
from .channel import Channel, ChannelDown, TokenUnreadable, ToolRefused, Unauthorized
from .loop import shorten
from . import paths
from .paths import state_file

BEAT = 15
BEAT_OFFLINE = 60                 # switched offline on the firewall: only a slow "the box is on"
BACKOFF = (15, 30, 60)
SETTLE_S = 240                    # how long a start step waits to settle (the model loading)
SETTLE_EVERY = 15
EARLY_EVERY = 5                   # a run brought forward by its job's `wait` starts at most this often
EARLY_SAID_EVERY = 60             # ... and the log says so at most this often: a flood of alerts is no flood of lines


@dataclass
class Job:
    name: str
    interval: float | Callable[[], float]      # a callable is read each time the job is scheduled (monitor: follows the mode)
    run: Callable[[Channel], object]
    after_beat: bool = False
    retry: float | None = None
    background: bool = False          # run in its own thread (a model call lasts minutes; the heartbeat must not wait)
    start: bool = False               # a step of an online period's start (model poll -> checkup -> catch-up digest)
    settle: Callable[[], bool] | None = None    # as a start step, run again until this is true (at most SETTLE_S)
    gate: bool = False                # a start step the jobs that are not start steps wait for (the model poll)
    # A start step that does not wait for the head step to settle (the checkup: its findings need no model, only its
    # words do): it runs once the head step has had its first try, and `again` (when given) says whether it is to run
    # once more after the head step settled (its words were missing)
    eager: bool = False
    again: Callable[[], bool] | None = None
    wait: Callable[[Channel, float], bool | None] | None = None     # between two runs of a background job (above)


def every(job: Job) -> float:
    return float(job.interval() if callable(job.interval) else job.interval)


def checkup_job(model=None) -> Job:
    """The first-contact health check. Runs at the start of each online period (so right after pairing, after every
    restart and every time the owner switches the brain online), then every 6 hours; a run that could not reach the
    firewall is tried again in 5 minutes. `swirlagent checkup` runs the same `checkup.cycle`."""
    owes = {"words": False}

    def run(ch):
        # (the run that adds the owed words is never coalesced with the plain one before it)
        out = checkup.cycle(ch, words=words.provider(model) if model is not None else None, coalesce=not owes["words"])
        # A run while the model is known down leaves the plain checkup: its words are owed once the model answers
        owes["words"] = model is not None and model.model is not None and model.model_ok is False and any(
            checkup.RANK[f.severity] >= checkup.RANK["warn"] for f in out[0].findings)
        return out
    return Job("checkup", checkup.INTERVAL, run, after_beat=True, retry=checkup.RETRY, background=model is not None,
               start=True, eager=model is not None, again=lambda: owes["words"] if model is not None else False)


def default_jobs(model=None, mode: Callable[[], str | None] | None = None,
                 period: Callable[[], dict] | None = None,
                 own_refused: Callable[[], list] | None = None) -> list[Job]:
    """The agent's jobs. `model` (modelcfg.ModelState) adds the poll that fetches brain_config and probes the model,
    the digest and the monitor; `mode()` is the firewall's mode from the last heartbeat (the Daemon's
    `state["mode"]`; None means management). The order is the start of an online period: the model poll (so the
    checkup can use words), the checkup, the digest (its catch-up), and only then the monitor. `period()` is the
    Daemon's `state` (online, online_since, offline_at, incident_seq): with it the digest catches up once per online
    period, and the monitor's incident ids continue from the firewall's."""
    if model is None:
        return [checkup_job()]
    from . import monitor, score, silence
    away = digest.Away(period) if period is not None else None
    # After a cold boot the model server is still loading when the agent starts; the start
    # waits for a probe that answers (or SETTLE_S), so the checkup gets its words and the catch-up its model
    settled = lambda: model.model is None or model.model_ok is not False      # noqa: E731
    return [Job("model", 60, model.poll, background=True, start=True, settle=settled, gate=True), checkup_job(model),
            Job("digest", 60, lambda ch: digest.run(ch, model, away=away), after_beat=True, background=True, start=True),
            monitor.monitor_job(model, mode or (lambda: None),
                                seq=(lambda: (period() or {}).get("incident_seq")) if period is not None else None,
                                own_refused=own_refused,
                                # A kept "not granted" refusal is forgotten with a new online period or apply
                                stamp=(lambda: tuple((period() or {}).get(k) for k in ("online", "online_since", "config")))
                                if period is not None else None),
            silence.silence_job(model, lambda: (period() or {}).get("silence_request") if period is not None else None,
                                mode or (lambda: None)),
            score.job(model, period)]


_NO_PERIOD = object()             # before the first online heartbeat of this start


class Terminated(BaseException):
    """Raised from the SIGTERM handler while a call to the firewall is in flight, so it ends at once."""


def write_state(path: Path, state: dict) -> None:
    """state.json, replaced atomically; readable by the group `swirlagent` (the directory decides who gets in)."""
    try:
        paths.write_atomic(path, json.dumps(state), 0o640, sync=True)
    except OSError:
        pass
        raise


def _kept_periods(path: Path) -> list[list]:
    """The refused periods of the last process (state.json), so a restart while the token is still refused
    does not turn the firewall's earlier rows into news. Only well-formed entries; at most 8."""
    try:
        raw = json.loads(path.read_text()).get("refused_periods")
    except (OSError, ValueError, AttributeError):
        return []
    ok = lambda v: isinstance(v, (int, float)) and not isinstance(v, bool)       # noqa: E731
    return [[float(a), None if b is None else float(b)] for a, b in
            (e for e in raw if isinstance(e, list) and len(e) == 2) if ok(a) and (b is None or ok(b))][-8:] \
        if isinstance(raw, list) else []


class Daemon:
    def __init__(self, channel: Channel, *, jobs: list[Job] | None = None, state_path: Path | None = None,
                 clock: Callable[[], float] = time.monotonic, wall: Callable[[], float] = time.time,
                 wait: Callable[[float], None] | None = None, signals: bool = True,
                 beat_args: Callable[[], dict] | None = None, on_config: Callable[[], None] | None = None,
                 on_period: Callable[[], None] | None = None) -> None:
        self.channel = channel
        self.beat_args = beat_args or (lambda: {})        # extra heartbeat arguments (model_ok)
        # Called when the heartbeat's `config` stamp changed (an apply): the model state fetches
        # brain_config again, and the model poll runs at the next pass instead of up to 10 minutes later
        self.on_config = on_config
        self.on_period = on_period                         # called when a new online period begins, before its jobs
        self._kick: set[str] = set()
        self.jobs = list(jobs or [])
        self.state_path = state_path or state_file()
        self.clock, self.wall = clock, wall
        self._stop = threading.Event()
        # What ends the loop's sleep early: a stop, or the answer of a job's `wait`. A SimpleQueue and not an Event, because
        # the signal handler puts into it while the same thread may be inside it
        self._wake: queue.SimpleQueue = queue.SimpleQueue()
        self._wait = wait or self._sleep
        self._signals = signals
        self._in_call = False
        self._bg: dict[str, tuple[threading.Thread, list, int]] = {}  # background jobs running now (+ their period)
        self.failures = 0
        self._beat_ok = False                         # a heartbeat was answered in this online period
        self._period: object = _NO_PERIOD             # the online_since the agent has started on
        self._epoch = 0                               # counts the online periods since this start
        self._steps: list[str] = []                   # the start steps of this period still to run, in order
        self._period_at = 0.0                         # when this period began (the clock), for SETTLE_S
        self._waiting = False                         # the head step is waiting to settle
        self._owed: list[str] = []                    # eager steps that ran while the head waited, to run again if they owe words
        self._fresh = False                           # a period began at the last beat: the loop reschedules
        self._ran: dict[str, tuple[float, bool]] = {}  # job -> (when its last run ended, ok): a callable interval follows
        self._asked: dict[str, list] = {}              # job -> the answer of its `wait`, [] while it still waits
        self._early: set[str] = set()                  # jobs whose next run was brought forward
        self._early_at: dict[str, float] = {}          # job -> when its last such run started
        self._early_said: dict[str, float] = {}        # job -> when the log last said so
        self._quiet: set[str] = set()                  # jobs whose `wait` is not asked again before their next run
        self.refused: tuple[str, str] | None = None    # (kind, message) while the token is refused
        self.refused_periods: list[list] = _kept_periods(self.state_path)   # [start, end|None], wall clock
        self.state: dict = {"agent_version": __version__, "last_ok": None, "last_error": None,
                            "last_error_at": None, "mode": None, "updated": None,
                            "online": None, "online_since": None, "offline_at": None,
                            "refused_periods": self.refused_periods}

    def stop(self) -> None:
        self._stop.set()
        self._wake.put(None)

    def _sleep(self, seconds: float) -> None:
        try:
            self._wake.get(timeout=seconds)
        except queue.Empty:
            pass

    def _on_term(self, signum, frame) -> None:
        self.stop()
        if self._in_call:                            # blocked on the network: leave it now
            raise Terminated()

    def beat(self) -> bool:
        """One heartbeat; True when the firewall answered. Updates and writes the state."""
        now = self.wall()
        args = dict(self.beat_args())
        self.state["model_ok"] = args.get("model_ok")     # the agent's own last probe, for `swirlagent status`
        self.state["model_unlisted"] = args.pop("model_unlisted", None)   # the same; not sent
        try:
            out = self.channel.call("heartbeat", {**args, "agent_version": __version__})
        except Unauthorized as e:
            self._failed(now, "token", str(e))
        except TokenUnreadable as e:
            self._failed(now, "token", str(e))
        except ChannelDown as e:
            self._failed(now, "down", str(e))
        except ToolRefused as e:
            self._failed(now, "refused", str(e))
        else:
            if self.failures or self.refused is not None:
                log.event("heartbeat_back", after_failures=self.failures)
            if self.refused_periods and self.refused_periods[-1][1] is None:
                self.refused_periods[-1][1] = now
                self.state["refused_periods"] = self.refused_periods
            self.failures = 0
            self.refused = None
            self._beat_ok = True
            mode = out.get("mode")
            seq = out.get("incident_seq")                      # the firewall's incident counters (a dict)
            self._config_stamp(out.get("config"))
            self.state.update(last_ok=int(now), mode=mode if isinstance(mode, str) else None, last_error=None,
                              incident_seq=seq if isinstance(seq, dict) else None)
            wanted = out.get("silence_request")                # a person waits for the brain's proposals (silence.py)
            wanted = wanted if isinstance(wanted, str) and len(wanted) <= 64 else None
            if wanted is not None and wanted != self.state.get("silence_request"):
                self._kick.add("silence")
            self.state["silence_request"] = wanted
            self._online(out)
            self._save(now)
            return True
        self._save(now)
        return False

    def _config_stamp(self, stamp) -> None:
        """An apply changes the running configuration's stamp; the brain's settings (the poll
        intervals, the protected hosts, the model) are fetched again now, not at the 10-minute refresh. The first
        stamp of a start is only remembered (the start fetches anyway); a firewall that sends none changes nothing."""
        if not isinstance(stamp, str):
            return
        before, self.state["config"] = self.state.get("config"), stamp
        if before is None or before == stamp:
            return
        log.event("config_changed")
        if self.on_config is not None:
            try:
                self.on_config()
            except Exception as e:                       # noqa: BLE001 — never costs the heartbeat
                log.event("config_change_failed", error=type(e).__name__)
        self._kick.add("model")

    def _online(self, out: dict) -> None:
        """The online state from a heartbeat's answer; a new `online_since` starts a new period."""
        def stamp(key):
            v = out.get(key)
            return v if isinstance(v, str) else None
        online = out.get("state") != "offline"           # missing or unknown: online
        since = stamp("online_since") if online else None
        was = self.state.get("online")
        self.state.update(online=online, online_since=since, offline_at=stamp("offline_at"))
        if not online:                                   # no job starts (`_ready`); the period is kept
            if was is not False:                         # one line per change, not one per beat
                log.event("offline", offline_at=self.state["offline_at"] or "unknown")
            return
        if self._period is _NO_PERIOD or since != self._period:
            log.event("online", online_since=since or "unknown")
            if self.on_period is not None:
                self.on_period()
            self._period = since
            self._epoch += 1
            self._steps = [j.name for j in self.jobs if j.start]
            self._period_at = self.clock()
            self._waiting = False
            self._owed = []
            self._beat_ok = True
            self._fresh = True

    @property
    def offline(self) -> bool:
        return self.state.get("online") is False

    def _failed(self, now: float, kind: str, message: str) -> None:
        self.failures += 1
        self.state.update(last_error=shorten(message, 300), last_error_at=int(now))
        if self._refuse(kind, message) is None:
            log.event("heartbeat_failed", kind=kind, error=message, failures=self.failures)

    def _refuse(self, kind: str, message: str) -> bool | None:
        """A refused token pauses every job; True when this began a refused state or
        changed it (one log line), False while it goes on (none), None for any other failure (the caller logs it)."""
        if kind != "token":
            return None
        if self.refused == (kind, message):
            return False
        if self.refused is None and not (self.refused_periods and self.refused_periods[-1][1] is None):
            # the firewall's matching rows are this brain's own (signals.py); a period still open from before a
            # restart (state.json) goes on
            self.refused_periods = (self.refused_periods + [[self.wall(), None]])[-8:]
            self.state["refused_periods"] = self.refused_periods
        self.refused = (kind, message)
        log.event("refused", kind=kind, error=message)
        return True

    def _save(self, now: float) -> None:
        self.state["updated"] = int(now)
        try:
            write_state(self.state_path, self.state)
        except OSError as e:
            log.event("state_not_written", error=type(e).__name__)

    def delay(self) -> float:
        """Seconds until the next heartbeat: BEAT when the last one worked (BEAT_OFFLINE while switched offline),
        else 15, 30, 60, 60…"""
        if not self.failures:
            return BEAT_OFFLINE if self.offline else BEAT
        return BACKOFF[min(self.failures, len(BACKOFF)) - 1]

    def _run_job(self, job: Job) -> bool:
        try:
            job.run(self.channel)
        except Unauthorized as e:                     # the heartbeat's back-off holds the jobs from now on
            self._refuse("token", str(e))
            return False
        except Exception as e:                        # a job must not stop the heartbeat
            log.event("job_failed", job=job.name, error=f"{type(e).__name__}: {e}")
            return False
        return True

    def _background(self, job: Job, due: dict) -> bool:
        """Run a background job in a thread, one at a time; True when this pass has dealt with the job."""
        running = self._bg.get(job.name)
        if running is not None:
            thread, result, epoch = running
            if thread.is_alive():
                due[job.name] = self.clock() + 1                      # look again in a second
            elif epoch != self._epoch and job.name in self._steps:
                del self._bg[job.name]                               # began before this period: run it again for it
                due[job.name] = self.clock()
            else:
                del self._bg[job.name]
                due[job.name] = self.clock() + self._after(job, bool(result and result[0]))
                self._ended(job)
                self._between(job, due)
            return True
        self._between(job, due)
        if self.clock() < due[job.name] or not self._ready(job):
            return True
        if job.name in self._early:
            self._early.discard(job.name)
            self._early_at[job.name] = now = self.clock()
            if now - self._early_said.get(job.name, float("-inf")) >= EARLY_SAID_EVERY:
                self._early_said[job.name] = now
                log.event("early_run", job=job.name)
        self._quiet.discard(job.name)
        result: list = []
        thread = threading.Thread(target=lambda: result.append(self._run_job(job)), daemon=True)
        self._bg[job.name] = (thread, result, self._epoch)
        due[job.name] = self.clock() + 1
        thread.start()
        return True

    def _between(self, job: Job, due: dict) -> None:
        """No run of the job is going on: take the answer of its `wait` if there is one, and ask again while there is time.
        There is one question at a time: one that is still open when a run starts goes on, and is heard after it."""
        if job.wait is None:
            return
        name, answer = job.name, self._asked.get(job.name)
        if answer is not None:
            if not answer:
                return
            del self._asked[name]
            self._heard(job, answer[0], due)
        left = due[name] - self.clock()
        if left < 1 or name in self._quiet or not self._ready(job) or not self._ran.get(name, (0.0, False))[1]:
            return
        answer = self._asked[name] = []

        def ask() -> None:
            try:
                said = job.wait(self.channel, left)
            except Exception as e:                    # noqa: BLE001 — `_heard` says it, as `_run_job` does for a run
                said = e
            answer.append(said)                       # before the wake: the loop finds it when it looks
            self._wake.put(None)
        threading.Thread(target=ask, daemon=True).start()

    def _heard(self, job: Job, said, due: dict) -> None:
        name, now = job.name, self.clock()
        if said is False:
            return
        self._quiet.add(name)
        if said is True:
            self._early.add(name)
            due[name] = min(due[name], max(now, self._early_at.get(name, float("-inf")) + EARLY_EVERY))
        elif isinstance(said, Unauthorized):
            self._refuse("token", str(said))
        elif isinstance(said, Exception):
            log.event("job_failed", job=name, error=f"{type(said).__name__}: {said}")
            self._ran[name] = (now, False)
            due[name] = min(due[name], now + self._wait_for(job, False))

    def _wait_for(self, job: Job, ok: bool) -> float:
        return every(job) if ok or job.retry is None else min(job.retry, every(job))

    def _after(self, job: Job, ok: bool) -> float:
        """Seconds until the job's next run, now that a run of it ended; remembered for `_follow`."""
        self._ran[job.name] = (self.clock(), ok)
        return SETTLE_EVERY if self._settling(job) else self._wait_for(job, ok)

    def _settling(self, job: Job) -> bool:
        """The period's head step has a `settle` that is not true yet, and the period is younger than SETTLE_S."""
        return (job.settle is not None and bool(self._steps) and self._steps[0] == job.name
                and self.clock() - self._period_at < SETTLE_S and not job.settle())

    def _follow(self, due: dict) -> None:
        """A job whose interval is a callable (the monitor: it follows the firewall's mode) runs no later than its
        interval *now* allows after its last run: when the mode goes from management (300 s) to monitoring (30 s)
        the next round is 30 s after the last one, not the 300 s it was scheduled with. A longer interval
        never pushes a run back."""
        for job in self.jobs:
            ran = self._ran.get(job.name)
            if callable(job.interval) and ran is not None and job.name not in self._bg:
                due[job.name] = min(due[job.name], ran[0] + self._wait_for(job, ran[1]))

    def _ready(self, job: Job) -> bool:
        """May the job start now? Never offline or while the token is refused; at the start of a period
        only the next step."""
        if self.offline or self.refused is not None:
            return False
        if self._steps:
            # While the head step waits to settle, what is not a start step (the monitor) need not wait too.
            # Nor while the checkup and the catch-up digest run (model calls of minutes): only the
            # model poll (`gate`) is waited for, so the monitor knows whether there is a model
            gated = any(j.gate and j.name in self._steps for j in self.jobs)
            eager = job.eager and self._waiting and len(self._steps) > 1 and self._steps[1] == job.name
            return job.name == self._steps[0] or (eager and (self._beat_ok or not job.after_beat)) or (
                job.name not in self._steps and (self._waiting or not gated) and (self._beat_ok or not job.after_beat))
        return self._beat_ok or not job.after_beat

    def _ended(self, job: Job) -> None:
        """A run of the job ended (ok or not): when it was the period's next step, the step after it may start
        (unless it waits to settle: then it runs again in SETTLE_EVERY, and the step after it waits)."""
        if self._steps and self._steps[0] == job.name:
            if self._settling(job):
                if not self._waiting:
                    log.event("start_waits", step=job.name, at_most=SETTLE_S)
                self._waiting = True
                return
            settled = bool(job.settle is None or job.settle())
            if self._waiting:
                log.event("start_goes_on", step=job.name, settled=settled)
            self._waiting = False
            self._steps.pop(0)
            if settled:
                for name in self._owed:                 # the model answers now: the plain run gets its words
                    owner = next((j for j in self.jobs if j.name == name), None)
                    if owner is not None and owner.again is not None and owner.again():
                        self._kick.add(name)
                        log.event("start_again", step=name)
            self._owed = []
        elif job.eager and self._waiting and len(self._steps) > 1 and self._steps[1] == job.name:
            self._steps.pop(1)                          # ran while the head step waited: it does not hold the steps behind it
            self._owed.append(job.name)
            log.event("start_did_not_wait", step=job.name)

    def run(self) -> int:
        old = {}
        if self._signals:
            old[signal.SIGTERM] = signal.signal(signal.SIGTERM, self._on_term)
            old[signal.SIGINT] = signal.signal(signal.SIGINT, self._on_term)
        log.event("started", version=__version__, jobs=len(self.jobs))
        try:
            self._loop()
        except Terminated:
            pass
        finally:
            for sig, handler in old.items():
                signal.signal(sig, handler)
        log.event("stopped")
        return 0

    def _loop(self) -> None:
        start = self.clock()
        next_beat = start
        due = {job.name: start for job in self.jobs}
        sdnotify.send(sdnotify.READY)
        while not self._stop.is_set():
            now = self.clock()
            if now >= next_beat:
                self._in_call = True
                try:
                    self.beat()
                finally:
                    self._in_call = False
                next_beat = self.clock() + self.delay()
            if self._fresh:                                # a new online period: everything is due again
                self._fresh = False
                due = {job.name: self.clock() for job in self.jobs}
            for name in [n for n in self._kick if n in due]:   # the model poll at once
                due[name] = min(due[name], self.clock())
            self._kick.clear()
            self._follow(due)
            for job in self.jobs:
                if self._stop.is_set():
                    return
                if job.background and self._background(job, due):
                    continue
                if self.clock() >= due[job.name] and self._ready(job):
                    self._in_call = True
                    try:
                        ok = self._run_job(job)
                    finally:
                        self._in_call = False
                    due[job.name] = self.clock() + self._after(job, ok)
                    self._ended(job)
            if self._stop.is_set():
                return
            sdnotify.send(sdnotify.ALIVE)
            self._follow(due)                              # a job of this pass may have shortened one
            soonest = min([next_beat, *(due[j.name] for j in self.jobs if self._ready(j))])
            self._wait(max(0.0, soonest - self.clock()))
