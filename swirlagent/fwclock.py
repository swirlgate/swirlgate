"""The clocks.

There are two scales on one box: the box's clock, on which the firewall stamps (here: the firewall's clock) and which can
be set, and the agent's own, which never steps (boxclock.py). They differ by nothing until the box's clock is set.

The firewall stamps what it gives the brain on its own clock: an alert's or a scan's newest second, a scan's
per-minute counts, a person's mode change (`mode_get`'s `since`), a release (`actions`' `released_at`), when defense
runs out. These stay on the firewall's clock in the agent's book, as the firewall gave them, and are compared with
each other as they are (converting each with that round's offset would let an offset that flips between 0 and -2 s
store one firewall minute under two keys and date an alert a second before a person's decision it came after).

What the agent itself stamps and compares with them is put on the firewall's clock when it is stamped (`fw`): the
poll that read a signal (`code_seen`, `code_after`, the scan's poll history), the round that saw a host leave
`[actions] testers` (`tester_until`, `book.removed`), the round before an incident opened (`prior_round`,
`book.last_round`), when the agent learnt a decision or a release (`*_seen`). What stays on the agent's clock: an
incident's life (opened, last signal, open or closed), the actions' own lifetimes and the defense clock (renewal,
quiet), the retries and the hourly guards: they are measured against the agent's own `now` only. The two meet in two
places, each converted once with `to_agent`: when defense runs out (`mode_get`'s `defense_ends_at`) and when the
firewall began a defense the agent did not see begin (`_seed_defense`).

The offset (firewall minus agent) is measured at each round (boxclock `offset`) and from each answer of `mode_get`
(`now`, and `clock` with the fraction) against the midpoint of the agent's clock before the call and after the reply; a
whole-second time is taken as its middle (+0.5 s). The samples are
smoothed (the median of the last SAMPLES) and the offset in use changes only once per round (`begin_round`), by
whole seconds, and only when the median moved by HYSTERESIS or more: a clock that NTP slews measures 0 and stays 0.

What a wrong clock can still do is bounded: a firewall time more than FUTURE_S ahead of the firewall's own `now` (as
the agent reckons it) is not believed (an evidence time is then no time, `incidents.Book.add`; a decision's time is
the round that saw it, pipeline `_note_decision`); a decision's time is never earlier than the last `mode_get` read
that did not show it yet (a clock that was behind when the person clicked)."""
from __future__ import annotations

import math
import statistics

SKEW_IGNORED = 2        # seconds: a median offset below this is none
RTT_MAX = 3.0           # a sample with a longer round trip is none (its error under 2 - 0.5 s)
HYSTERESIS = 1.5        # seconds: the offset in use changes only when the median moved this far from it
SAMPLES = 7
FUTURE_S = 300          # a time this far ahead of the firewall's now is not believed (as incidents.Book.add's bound)
FRESH_S = 30            # a measure older than this says nothing about the clock of now


def sample(fw_time, sent: float, received: float, whole_seconds: bool = True):
    """One measure of (firewall - agent): the firewall's time at its answer against the middle of the agent's call."""
    if isinstance(fw_time, bool) or not isinstance(fw_time, (int, float)) \
            or not isinstance(sent, (int, float)) or not isinstance(received, (int, float)) \
            or not all(math.isfinite(x) for x in (fw_time, sent, received)):
        return None                                 # a NaN or an infinity is no measure
    if received - sent > RTT_MAX:
        return None                                 # a slow call's error (half its round trip) is too large
    out = fw_time + (0.5 if whole_seconds else 0.0) - (sent + received) / 2
    return out if math.isfinite(out) else None


class FwClock:
    def __init__(self) -> None:
        self.offset = 0                         # firewall minus agent, whole seconds, the one in use this round
        self._samples: list[float] = []
        self._times: list[float | None] = []    # the agent's time of each sample (None: not known), as long as _samples

    def add(self, value, at: float | None = None) -> None:
        """A measured sample (seconds, a float) taken at the agent's time `at`; the offset in use changes only at
        `begin_round`."""
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
            return
        stamp = float(at) if isinstance(at, (int, float)) and not isinstance(at, bool) and math.isfinite(at) else None
        self._samples = (self._samples + [float(value)])[-SAMPLES:]
        self._times = (self._times + [stamp])[-SAMPLES:]

    def observe(self, fw_time, sent, received=None, whole_seconds: bool = True) -> None:
        received = sent if received is None else received
        self.add(sample(fw_time, sent, received, whole_seconds), at=received)

    def begin_round(self) -> int:
        """The offset for this round (one per round, never changed inside it)."""
        if self._samples:
            # the middle sample; of an even number, the one of the middle two nearer to the offset in use: their mean, half
            # old and half new right after a step, is an offset the clock never had
            med = min(statistics.median_low(self._samples), statistics.median_high(self._samples),
                      key=lambda x: abs(x - self.offset))
            last = self._samples[-3:]
            if len(last) == 3 and max(last) - min(last) < 1.0:
                # Three samples in a row that agree are a step of the firewall's clock: followed now,
                # not after the median of seven turns (jitter of equal clocks never makes three agree on a new value)
                med = statistics.mean(last)
                self._samples, self._times = list(last), self._times[-3:]
            # From 0, an offset is taken only at |median| >= SKEW_IGNORED + 0.5 (a constant 1-2 s offset with loaded jitter
            # would flip 0 <-> +-2); back to 0 below 1 s.
            leave = SKEW_IGNORED + 0.5 if self.offset == 0 else SKEW_IGNORED
            target = 0 if abs(med) < leave else int(round(med))
            if target != self.offset and (abs(med - self.offset) >= HYSTERESIS or target == 0 and abs(med) < 1):
                self.offset = target
        return self.offset

    def _gap(self) -> float:
        return self._samples[-1] - self.offset if self._samples else 0.0

    def settled(self) -> bool:
        """The newest sample agrees with the offset in use (within the dead band)."""
        return abs(self._gap()) < SKEW_IGNORED

    def uncertainty(self) -> float:
        """How much later an agent-stamped decision is dated while a FORWARD step is not
        followed yet (the stale offset dates it too early), at most FUTURE_S. A backward step's stale offset already dates
        it late: nothing is added (adding the gap either way would double the error). Either way the pipeline dates it
        again once the offset has settled, at comparison (`Pipeline._removal_dated`)."""
        gap = self._gap()
        return min(gap, FUTURE_S) if gap >= SKEW_IGNORED else 0.0

    def reading(self, agent_time) -> float | None:
        """The firewall's clock at an agent-clock time as the newest two measures agree on it, or None while they do not
        (a step is under way, or there is no measure yet) or the newest is not fresh (no older than FRESH_S, and its
        time known): a clock that stepped since a measure is not what that measure says. Then nothing is concluded
        about the firewall's clock."""
        if (isinstance(agent_time, bool) or not isinstance(agent_time, (int, float)) or len(self._samples) < 2
                or abs(self._samples[-1] - self._samples[-2]) >= SKEW_IGNORED):
            return None
        newest = self._times[-1] if self._times else None
        if newest is None or abs(agent_time - newest) > FRESH_S:
            return None
        return agent_time + (self._samples[-1] + self._samples[-2]) / 2

    def set_offset(self, offset) -> None:
        """Tests and callers that know the offset exactly: it is the offset in use at once."""
        if isinstance(offset, bool) or not isinstance(offset, (int, float)):
            return
        off = int(round(offset))
        self.offset = off if abs(off) >= SKEW_IGNORED else 0
        self._samples, self._times = [float(self.offset)], [None]

    def fw(self, agent_time):
        """An agent-clock time on the firewall's clock."""
        if isinstance(agent_time, bool) or not isinstance(agent_time, (int, float)):
            return agent_time
        return agent_time + self.offset

    def to_agent(self, fw_time):
        """A firewall time on the agent's clock (None and anything not a number as they are)."""
        if isinstance(fw_time, bool) or not isinstance(fw_time, (int, float)):
            return fw_time
        return fw_time - self.offset
