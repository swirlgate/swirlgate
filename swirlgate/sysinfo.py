"""System figures for the status page: memory, load, uptime, CPU busy, temperatures, fans, disk space and the
connections the firewall tracks.

Read without root from /proc and /sys through a `root` prefix (normally "/"), the way status.py does,
so tests use a fake tree. A missing or unreadable file is never an error: the reader returns None (or
skips the entry) and the page shows "—". Standard library only — no lm-sensors, no psutil.
"""
from __future__ import annotations

import logging
import math
import os
import threading
import time
from collections import deque
from dataclasses import dataclass
from itertools import pairwise
from pathlib import Path

CPU_SENSORS = ("coretemp", "k10temp")


@dataclass(frozen=True)
class Mem:
    total: int
    available: int

    @property
    def used(self) -> int:
        return self.total - self.available


@dataclass(frozen=True)
class CpuTimes:
    busy: int
    total: int


@dataclass(frozen=True)
class Temp:
    sensor: str
    label: str
    celsius: float


@dataclass(frozen=True)
class Fan:
    sensor: str
    label: str
    rpm: int


@dataclass(frozen=True)
class Disk:
    total: int                  # bytes, as `df` counts them: what is used plus what an ordinary user may still write
    used: int

    @property
    def percent(self) -> float | None:
        return 100.0 * self.used / self.total if self.total > 0 else None


@dataclass(frozen=True)
class Tracked:
    count: int
    limit: int

    @property
    def percent(self) -> float | None:
        return 100.0 * self.count / self.limit if self.limit > 0 else None


# The figures that make the page colour a card: warn, then crit. They live here so the template
# carries no numbers of its own.
THRESHOLDS = {"cpu": (80.0, 95.0), "cpu_temp": (80.0, 90.0), "nvme": (65.0, 75.0),
              "memory": (80.0, 95.0), "disk": (85.0, 95.0), "tracked": (80.0, 95.0)}


def level(key: str, value: float | None) -> str:
    """The CSS class one figure deserves: "", "warn" or "crit". A missing figure has no colour."""
    if value is None:
        return ""
    warn, crit = THRESHOLDS[key]
    if value >= crit:
        return "crit"
    return "warn" if value >= warn else ""


def used_percent(mem: Mem | None) -> float | None:
    if mem is None or not mem.total:
        return None
    return 100.0 * mem.used / mem.total


def _read(path: Path) -> str | None:
    try:
        return path.read_text().strip()
    except (OSError, UnicodeDecodeError):   # missing, a directory where a value should be, or not text
        return None


def meminfo(root: Path) -> Mem | None:
    text = _read(root / "proc/meminfo")
    if text is None:
        return None
    values: dict[str, int] = {}
    for line in text.splitlines():
        name, _, rest = line.partition(":")
        fields = rest.split()
        if name in ("MemTotal", "MemAvailable") and fields:
            try:
                values[name] = int(fields[0]) * 1024        # the file is in kB
            except ValueError:
                values.pop(name, None)
    if set(values) != {"MemTotal", "MemAvailable"}:
        return None
    return Mem(total=values["MemTotal"], available=values["MemAvailable"])


def loadavg(root: Path) -> tuple[float, float, float] | None:
    fields = (_read(root / "proc/loadavg") or "").split()
    try:
        one, five, fifteen = (float(f) for f in fields[:3])
    except ValueError:
        return None
    return one, five, fifteen


def uptime(root: Path) -> int | None:
    fields = (_read(root / "proc/uptime") or "").split()
    try:
        return int(float(fields[0]))
    except (ValueError, IndexError):
        return None


def cpu_times(root: Path) -> CpuTimes | None:
    """The aggregate `cpu ` line of /proc/stat: idle is idle + iowait, busy is the rest.

    Only the first eight fields are summed: guest and guest_nice (9 and 10) are already counted
    inside user and nice, so adding them would count the same ticks twice.
    """
    text = _read(root / "proc/stat")
    if text is None:
        return None
    for line in text.splitlines():
        if not line.startswith("cpu "):
            continue                                        # cpu0, cpu1 … are the per-core lines
        fields = line.split()[1:]
        try:
            ticks = [int(f) for f in fields[:8]]
        except ValueError:
            return None
        if len(ticks) < 5:
            return None
        total = sum(ticks)
        return CpuTimes(busy=total - ticks[3] - ticks[4], total=total)
    return None


def cpu_percent(prev: CpuTimes | None, cur: CpuTimes | None) -> float | None:
    if prev is None or cur is None:
        return None
    total = cur.total - prev.total
    if total <= 0:
        return None
    return round(100.0 * (cur.busy - prev.busy) / total, 1)


def _hwmon_number(name: str, kind: str = "temp") -> int | None:
    """temp7_input -> 7; anything that is not tempN_input -> None. The same for `fan`."""
    stem = name[len(kind):-len("_input")]
    return int(stem) if stem.isdigit() else None


def temperatures(root: Path) -> list[Temp]:
    """Every sys/class/hwmon/*/tempN_input, by sensor name (never by hwmon number)."""
    base = root / "sys/class/hwmon"
    try:
        hwmons = sorted(base.iterdir(), key=lambda p: p.name)
    except OSError:
        return []
    found: list[tuple[tuple[str, int], Temp]] = []
    for hw in hwmons:
        sensor = _read(hw / "name")
        if sensor is None:
            continue
        for entry in hw.glob("temp*_input"):
            number = _hwmon_number(entry.name)
            if number is None:
                continue
            raw = _read(entry)
            if raw is None:
                continue
            try:
                celsius = round(int(raw) / 1000.0, 1)       # the file is in millidegrees
            except ValueError:
                continue
            label = _read(hw / f"temp{number}_label") or f"temp{number}"
            found.append(((sensor, number),
                          Temp(sensor=sensor, label=label, celsius=celsius)))
    return [temp for _, temp in sorted(found, key=lambda item: item[0])]


def fans(root: Path) -> list[Fan]:
    """Every sys/class/hwmon/*/fanN_input, by sensor name, in revolutions per minute. A fan that stands still reads 0
    and is kept: the header is there, and a stopped fan is worth seeing."""
    base = root / "sys/class/hwmon"
    try:
        hwmons = sorted(base.iterdir(), key=lambda p: p.name)
    except OSError:
        return []
    found: list[tuple[tuple[str, int], Fan]] = []
    for hw in hwmons:
        sensor = _read(hw / "name")
        if sensor is None:
            continue
        for entry in hw.glob("fan*_input"):
            number = _hwmon_number(entry.name, "fan")
            raw = _read(entry) if number is not None else None
            if raw is None:
                continue
            try:
                rpm = int(raw)
            except ValueError:
                continue
            if rpm < 0:
                continue
            found.append(((sensor, number), Fan(sensor=sensor, label=_read(hw / f"fan{number}_label") or f"fan{number}",
                                                rpm=rpm)))
    return [fan for _, fan in sorted(found, key=lambda item: item[0])]


def disk(path: Path) -> Disk | None:
    """The space of the filesystem `path` is on, counted as `df` does: the blocks kept for root are in neither figure,
    so the share is of what the box's own services can use."""
    try:
        st = os.statvfs(path)
    except OSError:
        return None
    used = (st.f_blocks - st.f_bfree) * st.f_frsize
    total = used + st.f_bavail * st.f_frsize
    return Disk(total=total, used=used) if total > 0 and used >= 0 else None


def tracked(root: Path) -> Tracked | None:
    """The connections the firewall tracks and the most it can; nothing while the kernel does not track any."""
    count = _read_int(root / "proc/sys/net/netfilter/nf_conntrack_count")
    limit = _read_int(root / "proc/sys/net/netfilter/nf_conntrack_max")
    if count is None or limit is None or count < 0 or limit <= 0:
        return None
    return Tracked(count=count, limit=limit)


def summary_temps(temps: list[Temp]) -> dict[str, float]:
    """The three figures the page shows. A figure with no sensor behind it is absent, not None."""
    out: dict[str, float] = {}
    cpu_sensors = [t for t in temps if t.sensor in CPU_SENSORS]
    package = next((t for t in cpu_sensors if t.label == "Package id 0"), None)
    cpu = package or (max(cpu_sensors, key=lambda t: t.celsius) if cpu_sensors else None)
    cores = [t.celsius for t in temps if t.label.startswith("Core ")]
    nvme = [t.celsius for t in temps if t.sensor == "nvme"]
    if cpu is not None:
        out["cpu"] = cpu.celsius
    if cores:
        out["cpu_core_max"] = max(cores)
    if nvme:
        out["nvme"] = max(nvme)
    return out


@dataclass(frozen=True)
class Sample:
    t: float
    cpu: CpuTimes | None
    net: dict[str, tuple[int, int]]          # interface -> (rx_bytes, tx_bytes)


def _read_int(path: Path) -> int | None:
    try:
        return int(_read(path) or "")
    except ValueError:
        return None


def net_counters(root: Path) -> dict[str, tuple[int, int]]:
    """rx/tx byte counters of every interface in sysfs, `lo` left out."""
    base = root / "sys/class/net"
    try:
        entries = sorted(base.iterdir(), key=lambda p: p.name)
    except OSError:
        return {}
    out: dict[str, tuple[int, int]] = {}
    for d in entries:
        if d.name == "lo":
            continue
        rx, tx = _read_int(d / "statistics/rx_bytes"), _read_int(d / "statistics/tx_bytes")
        if rx is not None and tx is not None:
            out[d.name] = (rx, tx)
    return out


class Sampler:
    """A rate needs two readings, so something has to take them while nobody is looking.

    One daemon thread in the web process appends a Sample every `interval` seconds to a ring buffer;
    the page reads the buffer. Tests call sample(now) themselves and never start the thread. Sample.t
    is a monotonic clock reading: good for spacing and deltas, never for printing a time of day.
    """

    def __init__(self, root: Path, interval: float = 5.0, keep: int = 120):
        self.root = root
        self.interval = interval
        self._samples: deque[Sample] = deque(maxlen=keep)
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._last_error: str | None = None

    def sample(self, now: float) -> None:
        entry = Sample(t=now, cpu=cpu_times(self.root), net=net_counters(self.root))
        with self._lock:
            self._samples.append(entry)

    def start(self) -> None:
        with self._lock:
            if self._thread is not None:
                return
            self._thread = threading.Thread(target=self._run, name="swirlgate-sampler", daemon=True)
        self._thread.start()

    def _run(self) -> None:
        while True:
            self._tick()
            time.sleep(self.interval)

    def _tick(self) -> None:
        """One reading. A failure is one log line, never a dead thread: the page would then keep
        showing the last good figures as if they were current. The same message is not repeated
        every interval; a different one, or a failure after a good sample, is."""
        try:
            self.sample(time.monotonic())
        except Exception as exc:
            message = f"{type(exc).__name__}: {exc}"
            if message != self._last_error:
                self._last_error = message
                logging.getLogger("swirlgate.sampler").exception("sampling %s failed", self.root)
        else:
            self._last_error = None

    def snapshot(self) -> list[Sample]:
        with self._lock:
            return list(self._samples)

    def cpu_now(self) -> float | None:
        seen = self.snapshot()
        if len(seen) < 2:
            return None
        return cpu_percent(seen[-2].cpu, seen[-1].cpu)

    def rates(self, name: str) -> list[tuple[float, float, float]]:
        """(t, rx bits/s, tx bits/s) for each pair of samples that both saw the interface.

        A counter that went down (the interface was recreated: a PPPoE redial) or an interface that
        is missing from one of the two samples gives no rate for that pair.
        """
        out = []
        for prev, cur in pairwise(self.snapshot()):
            before, after = prev.net.get(name), cur.net.get(name)
            if before is None or after is None or cur.t <= prev.t:
                continue
            if after[0] < before[0] or after[1] < before[1]:
                continue
            seconds = cur.t - prev.t
            out.append((cur.t, (after[0] - before[0]) * 8 / seconds, (after[1] - before[1]) * 8 / seconds))
        return out

    def rate_now(self, name: str) -> tuple[float, float, float] | None:
        pairs = self.rates(name)
        return pairs[-1] if pairs else None

    def cpu_series(self) -> list[float]:
        """The busy percent of every sample pair that had one, oldest first."""
        out = []
        for prev, cur in pairwise(self.snapshot()):
            busy = cpu_percent(prev.cpu, cur.cpu)
            if busy is not None:
                out.append(busy)
        return out

    def rx_series(self, name: str) -> list[float]:
        return [pair[1] for pair in self.rates(name)]

    def tx_series(self, name: str) -> list[float]:
        return [pair[2] for pair in self.rates(name)]


SPARK_W, SPARK_H = 120, 24


def rate_top(*series: list[float]) -> float:
    """One scale for several rate sparklines, so two of them can be compared by eye."""
    values = [1000.0]
    for one in series:
        values += one
    return max(values)


def sparkline(values: list[float], width: int = SPARK_W, height: int = SPARK_H,
              top: float | None = None) -> str:
    """The `points` of a sparkline of `values`: x across the window, 0 at the bottom, the highest
    value of the window at the top. `top` fixes the scale instead (CPU: 100). A rate scale never
    falls below 1 kb/s: a quiet link is a flat line, not the noise of a scale fitted to it.

    Fewer than two points is no shape: the caller gets "" and draws no svg. x is the position in
    the window, not the time: a sample pair that gave no rate is not in the series, so a stretch
    of missing samples squeezes what is left rather than leaving a gap.
    """
    values = [v for v in values if math.isfinite(v)]
    if len(values) < 2:
        return ""
    highest = max(values)
    if top is None:
        scale = max(highest, 1000.0)      # a rate: the window decides, never below 1 kb/s
    else:
        # a caller that fixes the scale at 0 and shows nothing but 0 still needs a number to divide by
        scale = max(top, highest) or 1.0
    step = width / (len(values) - 1)
    points = []
    for at, value in enumerate(values):
        x = round(at * step, 1)
        y = round(height - height * min(max(value, 0.0), scale) / scale, 1)
        points.append(f"{x},{y}")
    return " ".join(points)
