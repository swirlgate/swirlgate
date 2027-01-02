"""Monitoring's poll: one round of reads per tick, and the daemon job that runs it.

`Poller.poll_once(channel, mode, now)` makes the reads of the current mode and returns a `signals.Poll`; the poller
keeps the previous round's `Poll` and the audit trail's `since_id` between rounds. The signal rules (signals.py)
take two consecutive polls; `on_poll(prev, cur)` below is the one place where signals -> incidents -> triage plug
in. Nothing here asks a model anything.

What each round reads (argument names are the firewall's, swirlgate/mcp.py):
  every mode      alerts(minutes=W), events(since_id=N), uplink, scans (when the firewall lists it), doctor
                  (at most once in DOCTOR_EVERY seconds)
  monitoring and defense, also   counters, and dns_queries(minutes=W) when the firewall lists it for this brain
W is the window: the mode's interval in whole minutes, rounded up, at least 1 (300 s -> 5, 30 s -> 1, 10 s -> 1),
so two rounds never leave a gap; rounds in monitoring/defense overlap, and the rules diff the two polls rather than
trusting the window to be exact. When the previous round is longer ago than that (the mode went up from management
between two rounds), W covers the time since the previous round instead, up to IDS_WINDOW (10 minutes; a longer
window turns the windowed ids rules off): a 1-minute window right after a 300-second wait would never see what
happened in the first four minutes.

Rules of the round:
- A tool the firewall refuses goes into `Poll.refused` and is absent from `results`. Only a refusal that says the
  mode or the grants do not allow the tool (`ToolRefused.reason` "not_granted" or "unknown_tool") is kept in mind,
  so that tool is not asked again in every round (each refusal is an audit row, and the `brain.refused` signal
  counts them). It is kept only when the mode the refusal names is the round's (a refusal in another mode means the
  round's mode is stale: never kept), and only while nothing that could change it happened: it is forgotten when
  the round's mode changes, when the online period or the firewall's configuration stamp changes (`stamp`, the
  heartbeat's `online_since` and `config`), when the brain was found offline, and after REFUSED_KEEP_S in any case
  (one tool per EXPIRE_EVERY_S: each re-ask is an audit row). A refusal because the brain is offline, or any other
  (the tool failed, a cap, a firewall that gave no reason) is never kept: the next round asks again.
- `ChannelDown` propagates; nothing is kept from a round that did not finish (the next one starts from the same
  previous poll and the same `since_id`).
- `doctor` is read at most every 5 minutes; in the rounds between, the last answer is carried over in
  `results["doctor"]`, so the rule that diffs doctor checks always has both sides.
- The first round only sets the mark for `events`: it asks without `since_id` (the newest rows), keeps `last_id`,
  and empties `events` in the poll (history is not news).
"""
from __future__ import annotations

import math
import time
from collections.abc import Callable

from . import boxclock, log
from .channel import Channel, ChannelDown, ToolRefused
from .daemon import Job
from .signals import IDS_WINDOW, Poll

DEFAULTS = {"management": 30, "monitoring": 30, "defense": 10}
MIN_INTERVAL, MAX_INTERVAL = 5, 3600
WAIT_S = 25                   # one `wait` asks for at most this long: the firewall's own limit
WAIT_READ_S = 5               # ... and its answer may take this much longer
WAIT_PAUSE_S = 60             # a `wait` that is not there, refused or failed is not asked for again before this
DOCTOR_EVERY = 300
REFUSED_KEEP_S = 3600         # a "not granted" refusal is kept in mind at most this long
EXPIRE_EVERY_S = 310          # ... and at most one expires per this time: each re-ask is an audit row, and
                              # `brain.refused` fires at 3 rows in 10 minutes (signals.py)
# "feature_off" is kept too (`dns_queries` with `[dns] log_queries = false`); a configuration change (the stamp)
# forgets it like the others.
KEPT_REASONS = frozenset({"not_granted", "unknown_tool", "feature_off"})


def interval(mode: str | None, poll_cfg: dict | None) -> int:
    """Seconds between rounds in `mode`: brain_config's `poll_<mode>` when valid (int, 5-3600), else the default
    (30 / 30 / 10). An unknown mode polls like management."""
    mode = mode if mode in DEFAULTS else "management"
    value = (poll_cfg or {}).get(f"poll_{mode}")
    if isinstance(value, int) and not isinstance(value, bool) and MIN_INTERVAL <= value <= MAX_INTERVAL:
        return value
    return DEFAULTS[mode]


def window_minutes(seconds: float) -> int:
    return max(1, math.ceil(seconds / 60))


class Poller:
    def __init__(self, poll_cfg: dict | None = None) -> None:
        self.poll_cfg = poll_cfg or {}            # brain_config's `poll`; the job keeps it current
        self.prev: Poll | None = None             # the round before the last one returned (None at the start)
        self.last: Poll | None = None
        self.since_id: int | None = None
        self._doctor: tuple[float, object] | None = None      # (when, the answer)
        # Tools the firewall refused as not granted, with when: kept only for `_kept_for` (the mode and
        # the stamp they were refused under) and at most REFUSED_KEEP_S
        self._refused: dict[str, float] = {}
        self._kept_for: tuple | None = None
        self._expired_at = float("-inf")
        self._reason: str | None = None           # the last refusal's reason (doctor's pace)
        self._answered: list[str] = []            # this round's tools that answered
        self._stale: set[str] = set()             # refused as not granted in another mode than the round's
        self._reads_said: tuple | None = None     # the (mode, tools read) last journalled

    def forget_refusals(self, why: str) -> None:
        """What the firewall refused is asked again from the next read on."""
        if self._refused:
            log.event("poll_refusals_forgotten", why=why, tools=",".join(sorted(self._refused)))
        self._refused = {}
        if self._doctor is not None and self._doctor[1] is None:
            self._doctor = None                    # a refused doctor is asked again too, not five minutes later

    def _keep_for(self, mode: str, stamp, now: float) -> None:
        """Forget the kept refusals when the round's mode or the stamp changed since they were kept, and the ones
        older than REFUSED_KEEP_S (or from a clock that went back)."""
        key = (mode, stamp)
        if self._kept_for is not None and key != self._kept_for:
            self.forget_refusals("mode" if self._kept_for[0] != mode else "stamp")
        self._kept_for = key
        for tool, at in list(self._refused.items()):
            if now < at:                               # a clock that went back
                del self._refused[tool]
        old = [t for t, at in sorted(self._refused.items(), key=lambda kv: kv[1]) if now - at >= REFUSED_KEEP_S]
        if old and not 0 <= now - self._expired_at < EXPIRE_EVERY_S:
            del self._refused[old[0]]                  # the oldest one only: the others wait their turn
            self._expired_at = now

    def _read(self, channel: Channel, tool: str, args: dict | None, mode: str, results: dict, refused: set,
              now: float = 0.0) -> bool:
        """One tool; True when it answered. A "not granted" refusal is kept in mind (see the module's rules), any
        other is not; ChannelDown goes up."""
        if tool in self._refused:
            refused.add(tool)
            return False
        try:
            results[tool] = channel.call(tool, args) if args else channel.call(tool)
            self._answered.append(tool)
        except ToolRefused as e:
            reason = getattr(e, "reason", None)
            self._reason = reason
            refused.add(tool)
            said = getattr(e, "mode", None)
            if reason in KEPT_REASONS and (said is None or said == mode):
                self._refused[tool] = now
            elif reason in KEPT_REASONS:
                # A refusal right after a person lowered the mode (e.g. `counters` after monitoring -> management): the firewall
                # refused it in another mode than the round's (the round's is the last heartbeat's, older than the change, or the
                # mode changed between the request and the reply). Kept under the round's mode it would hold for that mode when the
                # firewall is back in it: not kept.
                log.event("poll_refusal_not_kept", tool=tool, mode=mode, firewall_mode=said)
                self._stale.add(tool)
            elif reason == "offline":
                self.forget_refusals("offline")    # whatever comes back online may be granted otherwise
            log.event("poll_tool_refused", tool=tool, reason=reason or "other", error=str(e)[:100])
            return False
        return True

    def poll_once(self, channel: Channel, mode: str, now: float, stamp=None) -> Poll:
        """One round. `stamp`: what a kept refusal depends on besides the mode (the daemon's online
        period and configuration stamp); a change forgets them."""
        self._keep_for(mode, stamp, now)
        started = time.monotonic()                 # the round's reads begin now (Poll.started)
        self._answered, self._stale = [], set()
        results: dict = {}
        refused: set[str] = set()
        minutes = window_minutes(interval(mode, self.poll_cfg))
        if self.last is not None and now > self.last.at:          # cover the gap since the last round (10 min at most)
            minutes = max(minutes, min(window_minutes(now - self.last.at), IDS_WINDOW // 60))
        self._read(channel, "alerts", {"minutes": minutes}, mode, results, refused, now)
        since = self.since_id
        new_since = since
        if self._read(channel, "events", {"since_id": since} if since is not None else None, mode, results, refused,
                      now):
            last = results["events"].get("last_id")
            if isinstance(last, int) and not isinstance(last, bool):
                new_since = last
            if since is None:                      # the first round sets the mark only
                results["events"] = {**results["events"], "events": []}
        self._read(channel, "uplink", None, mode, results, refused, now)
        if self._listed(channel, "scans"):                 # not listed: the mode or the grants do not allow it
            self._read(channel, "scans", None, mode, results, refused, now)
        doctor = self._doctor
        if "doctor" in self._refused:
            refused.add("doctor")
        elif doctor is None or now - doctor[0] >= DOCTOR_EVERY or now < doctor[0]:
            if self._read(channel, "doctor", None, mode, results, refused, now):
                doctor = (now, results["doctor"])
            elif self._reason == "offline":
                doctor = None                      # asked again at the first round back online
            else:
                doctor = (now, None)               # refused: not asked again at once
        if doctor is not None and doctor[1] is not None:
            results["doctor"] = doctor[1]
        if mode in ("monitoring", "defense"):
            self._read(channel, "counters", None, mode, results, refused, now)
            if self._listed(channel, "dns_queries"):
                self._read(channel, "dns_queries", {"minutes": minutes}, mode, results, refused, now)
        poll = Poll(at=now, mode=mode, results=results, refused=frozenset(refused), started=started,
                    stale=frozenset(self._stale))
        self._doctor, self.since_id = doctor, new_since            # only now: a round that raised kept nothing
        # One journal line whenever what a round read
        # changes (a new mode, a tool granted, refused or kept back), never one per round; doctor's five-minute pace
        # does not count
        reads = (mode, tuple(sorted(set(self._answered) - {"doctor"})))
        if reads != self._reads_said:
            self._reads_said = reads
            log.event("poll_reads", mode=mode, read=",".join(reads[1]) or "-",
                      refused=",".join(sorted(refused - {"doctor"})) or "-")
        self.prev, self.last = self.last, poll
        return poll

    @staticmethod
    def _listed(channel: Channel, tool: str) -> bool:
        """Is the tool in what the firewall lists for this brain now (the grant of the current mode)?"""
        return any(t.get("name") == tool for t in channel.tools())


def on_poll(channel: Channel, prev: Poll | None, cur: Poll) -> None:
    """The hook's default: nothing. The daemon's job uses `pipeline.Pipeline(...).on_poll` (signals -> incidents ->
    triage -> verdict); it takes the same (channel, prev, cur), `prev` being None at the start."""
    return None


def run_once(channel: Channel, poller: Poller, mode: str | None, now: float, hook: Callable | None = None,
             stamp=None) -> Poll:
    """One tick of the job: a round, then the hook with (channel, previous round, this round). A `ToolRefused` that
    reaches this far is logged and the job carries on (reports never raise: swirlagent/reports.py); ChannelDown
    propagates (the job tries again in 15 s). `stamp`: Poller.poll_once's."""
    cur = poller.poll_once(channel, mode if mode in DEFAULTS else "management", now, stamp)
    try:
        (hook or on_poll)(channel, poller.prev, cur)
    except ToolRefused as e:                          # one refused tool never fails the watching: the next round goes on
        log.event("monitor_round_refused", error=" ".join(str(e).split())[:100])
    return cur


class LongPoll:
    """The time between two rounds, spent asking the firewall to say when something changed (its `wait` tool) instead of
    sleeping. Called with the seconds left to the next round; one call asks once, for WAIT_S at most. True: something
    changed, a round is worth it now. False: nothing did, ask again. None: there is nothing to ask, sleep.

    A firewall that does not list the tool, or refuses it, or answers something else is not asked again for WAIT_PAUSE_S.
    ChannelDown goes up, with the same pause. The counter starts at 0, which is seldom the firewall's: the first call then
    says "changed", and one round more follows the first, which misses nothing that came in between."""

    def __init__(self, clock: Callable[[], float] = time.monotonic, sleep: Callable[[float], None] = time.sleep) -> None:
        self.clock, self.sleep = clock, sleep
        self.counter = 0
        self._listed = False
        self._paused_until = float("-inf")

    def _pause(self) -> None:
        self._listed = False                          # what the firewall lists may be another by then
        self._paused_until = self.clock() + WAIT_PAUSE_S

    def __call__(self, channel: Channel, left: float) -> bool | None:
        seconds = min(WAIT_S, int(left))
        if seconds < 1 or self.clock() < self._paused_until:
            return None
        try:
            if not self._listed and not Poller._listed(channel, "wait"):
                self._pause()
                return None
            self._listed = True
            began = self.clock()
            out = channel.call("wait", {"seconds": seconds, "after": self.counter}, read_timeout=seconds + WAIT_READ_S)
        except ToolRefused as e:
            log.event("wait_refused", reason=getattr(e, "reason", None) or "other", error=" ".join(str(e).split())[:100])
            self._pause()
            return None
        except ChannelDown:
            self._pause()
            raise
        counter = out.get("counter")
        if not isinstance(counter, int) or isinstance(counter, bool) or counter < 0:
            log.event("wait_refused", reason="other", error="no counter in the answer")
            self._pause()
            return None
        self.counter = counter
        if out.get("changed") is True:
            return True
        if self.clock() - began < seconds - 1:
            # Ended early: the console is stopping, or the brain was switched offline. The next call meets that; it must
            # not come at once, over and over
            self.sleep(1)
        return False


def monitor_job(model, mode: Callable[[], str | None], *, poller: Poller | None = None,
                wall: Callable[[], float] | None = None, hook: Callable | None = None,
                seq: Callable[[], object] | None = None, own_refused: Callable[[], list] | None = None,
                stamp: Callable[[], object] | None = None) -> Job:
    """The daemon job. `model` is the modelcfg.ModelState (its `poll_cfg` holds brain_config's `poll`); `mode()` is the
    firewall's mode as the last heartbeat told it; `seq()` its `incident_seq`; `stamp()` what the
    poller's kept refusals depend on besides the mode: the online period and the configuration stamp of the last
    heartbeat. Runs after the first answered heartbeat, in its own thread,
    every `interval(mode)` seconds (read each time; a shorter one moves a pending round forward, daemon `_follow`); a round
    that could not reach the firewall is tried again in 15 s. Between two rounds it waits for the firewall's word that
    something changed (LongPoll), and the next round then comes at once. The rounds run on the agent's own clock (boxclock.py),
    which a step of the box's clock does not move; `wall` replaces it (tests)."""
    poller = poller or Poller()
    clock = wall or boxclock.CLOCK.now
    pipe: list = []                                   # built at the first round (it reads the incident store)

    def now_stamp():
        return stamp() if stamp is not None else None

    def every() -> float:
        return interval(mode(), model.poll_cfg)

    def periods() -> list:
        """The daemon's refused periods, which are on the box's clock, on the rounds' clock."""
        if wall is not None:
            return own_refused()
        return [[None if t is None else boxclock.CLOCK.from_wall(t) for t in p] for p in own_refused()]

    def run(channel: Channel) -> None:
        poller.poll_cfg = model.poll_cfg
        if hook is None and not pipe:
            from .pipeline import Pipeline
            pipe.append(Pipeline(model, seq=seq, own_refused=periods if own_refused is not None else None,
                                 fw_offset=boxclock.CLOCK.offset if wall is None else None))
            pipe[0].watch = lambda ch: (lambda cur: (poller.prev, cur))(
                poller.poll_once(ch, mode() if mode() in DEFAULTS else "management", clock(), now_stamp()))
        run_once(channel, poller, mode(), clock(), hook or pipe[0].on_poll, now_stamp())

    return Job("monitor", every, run, after_beat=True, retry=15, background=True, wait=LongPoll())
