"""The agent's own clock: one that runs on when somebody sets the box's clock.

The agent runs on the firewall, so both read the same clock, and that clock can step: a box whose hardware clock was wrong
is put right by NTP minutes after boot, or later when the uplink comes, and a person can set the date. The firewall's
stamps (alerts, scans, mode changes, releases) then lie on two scales. What was stamped before a step back looks newer
than everything after it: a decision made just before would hold off a new attack, and an old alert would overrule a
decision made after. No reading of the box's clock alone can tell; a clock that did not step can.

`now()` is that clock: the kernel's boot time (it runs through a suspend, NTP slews it as it slews the box's clock, and
nobody can set it) from a fixed start. `offset()` is the box's clock minus it: constant but for a step. The monitor's
rounds run on `now()` and measure `offset()` each time, and the band rule for steps (fwclock.py, pipeline `_step_seen`)
does the rest.

The offset outlives the process: the book keeps it, and `resume` starts the clock where the kept times left off. So after
a step the agent's times differ from the box's by its size. They stay inside the agent; what a person or the model reads
goes through `to_wall`. A step while the agent does not run is not seen."""
from __future__ import annotations

import time
from collections.abc import Callable


def _boottime() -> float:
    try:
        return time.clock_gettime(time.CLOCK_BOOTTIME)
    except (AttributeError, OSError):
        return time.monotonic()


class BoxClock:
    def __init__(self, wall: Callable[[], float] | None = None, steady: Callable[[], float] = _boottime) -> None:
        self._wall, self._steady = wall or (lambda: time.time()), steady
        self.resume(0)

    def resume(self, offset: float | None) -> None:
        """Start again with the box's clock `offset` seconds ahead of this one."""
        self._start = self._wall() - self._steady() - (offset or 0)

    def now(self) -> float:
        return self._start + self._steady()

    def offset(self) -> float:
        return self._wall() - self.now()

    # Whole seconds: the two readings of one offset are a few microseconds apart, and a time must not fall into the
    # second before for that.
    def to_wall(self, at: float) -> float:
        """A time of `now()` on the box's clock as it is set now."""
        return at + round(self.offset())

    def from_wall(self, at: float) -> float:
        return at - round(self.offset())


CLOCK = BoxClock()
