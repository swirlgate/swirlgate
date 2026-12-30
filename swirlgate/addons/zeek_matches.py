"""How often each [[zeek.intel]] feed matched in the last day, for the Zeek page (via `swirlgate-priv zeek-intel`).

Zeek writes a line to intel.log for each match, with the feeds that hold the indicator under `sources`; one in two feeds
counts for both. The log rotates every hour, so the current file and the rotated ones of the last day are read, the
newest first (their names: zeek_conns.py). The lines hold what devices sent and the directories are Zeek's own user's:
everything is opened through safefs, any line may hold anything, and only counts under the names of the configured feeds
leave here. READ_BUDGET (uncompressed bytes) and READ_SECONDS bound the read; `complete` says whether they were enough."""
from __future__ import annotations

import gzip
import os
import time
import zlib
from collections.abc import Callable
from pathlib import Path
from typing import BinaryIO

from swirlgate import blockfeed, config, safefs, zeek_intel
from swirlgate.addon_summary import ZEEK_LOGS, event
from swirlgate.addons import zeek_conns, zeek_status

HOURS = 24
READ_BUDGET = 32 * 1024 * 1024
READ_SECONDS = 2.0
LINE_MAX = 64 * 1024
SLACK_S = 120                # how far ahead of now a line may be dated


class _Count:
    def __init__(self, names: list[str], since: float, until: float, budget: int, late: Callable[[], bool]):
        self.found = dict.fromkeys(names, 0)
        self.since, self.until, self.left, self.late = since, until, budget, late

    def read(self, f: BinaryIO) -> bool:
        """Count one file's lines; False when the budget ended before the file did."""
        while raw := f.readline(LINE_MAX):
            self.left -= len(raw)
            if self.left < 0 or self.late():
                return False
            ev = event(raw)
            ts, sources = (ev.get("ts"), ev.get("sources")) if ev is not None else (None, None)
            if not isinstance(ts, (int, float)) or not self.since <= ts <= self.until or not isinstance(sources, list):
                continue
            for name in {s for s in sources if isinstance(s, str) and s in self.found}:
                self.found[name] += 1
        return True


def _begun(text: str) -> float | None:
    try:
        return time.mktime(time.strptime(text, "%Y-%m-%d-%H-%M-%S"))
    except (ValueError, OverflowError):
        return None


def matches(names: list[str], logs: Path = ZEEK_LOGS, now: float | None = None, budget: int = READ_BUDGET,
            clock: Callable[[], float] = time.monotonic) -> dict:
    """{"available", "complete", "matches": {feed: count}}. `available` is false when Zeek has no directory of current
    logs; no intel.log in it means that nothing matched since the rotation."""
    now = time.time() if now is None else now
    deadline = clock() + READ_SECONDS
    count = _Count(names, now - HOURS * 3600, now + SLACK_S, budget, lambda: clock() >= deadline)
    try:
        current, _ = zeek_status.open_current(logs / "current")
    except OSError:
        return {"available": False}
    complete, seen = True, set()
    try:
        files = [("intel.log", (), None)] + [(name, parts, begun) for begun, _plain, parts, name
                                             in zeek_conns._rotated_names(logs, current, "intel")]
        for name, parts, begun in files:
            # Of one hour both the plain file and its archive may be there: the plain one is listed first.
            if begun is not None and begun in seen:
                continue
            try:
                fd = safefs.descend(logs, parts) if parts else os.dup(current)
                try:
                    f = safefs.open_regular(name, fd)
                finally:
                    os.close(fd)
            except OSError:
                continue                            # no match since the rotation, or archived since it was listed
            with f:
                st = os.fstat(f.fileno())
                if (st.st_dev, st.st_ino) in seen:  # rotated between the listing and the open
                    continue
                seen |= {(st.st_dev, st.st_ino), begun}
                try:
                    if name.endswith(".gz"):
                        with gzip.GzipFile(fileobj=f) as z:
                            whole = count.read(z)
                    else:
                        whole = count.read(f)
                except (OSError, EOFError, zlib.error):
                    whole = True                    # a damaged archive: what was read of it counts
                    complete = False
            at = _begun(begun) if begun is not None else None
            if not whole:
                complete = False
                break
            if at is not None and at < count.since:
                break                               # what lies before it was over when the day began
    finally:
        os.close(current)
    return {"available": True, "complete": complete, "matches": count.found}


def status(cfg: config.Config, root: Path = Path("/"), now: float | None = None) -> dict:
    """`matches` for the feeds of `cfg`, with how many lines of each feed's last list held no indicator."""
    feeds = config.zeek_intel(cfg)
    out = matches([f.name for f in feeds], root / ZEEK_LOGS.relative_to("/"), now) if feeds else {"available": False}
    state = blockfeed.read_state(root / zeek_intel.STATE.relative_to("/"))
    skipped = {}
    for f in feeds:
        rec = state.get(f.name)
        if isinstance(rec, dict) and rec.get("url") == f.url and isinstance(rec.get("dropped"), int):
            skipped[f.name] = rec["dropped"]
    return {"hours": HOURS, "skipped": skipped, **out}
