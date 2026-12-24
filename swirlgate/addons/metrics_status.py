"""The Prometheus exporters' state for the console and the doctor (via `swirlgate-priv metrics-status`): which units
run, where the two ports are answered, how old the figures are and when the last scrape was. Never who scraped."""
from __future__ import annotations

import json
import subprocess
import time
from collections.abc import Callable
from pathlib import Path

from swirlgate import metrics
from swirlgate.modules.metrics import LISTEN, NODE_UNIT, PORTS, UNIT

Run = Callable[[list[str]], subprocess.CompletedProcess]


def listen(root: Path) -> dict | None:
    """What the applied configuration tells the exporters: None when [metrics] is not applied."""
    try:
        doc = json.loads((root / LISTEN.relative_to("/")).read_text())
    except (OSError, ValueError):
        return None
    return doc if isinstance(doc, dict) and isinstance(doc.get("addresses"), list) else None


def _state(run: Run, unit: str) -> str:
    try:
        return run(["systemctl", "is-active", unit]).stdout.strip() or "unknown"
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def sockets(run: Run) -> list[tuple[str, int]] | None:
    """(address, port) of every TCP listener on one of the two ports, whoever it is; None when ss did not answer."""
    from swirlgate.doctor import parse_ss
    try:
        r = run(["ss", "-H", "-lntu"])
    except (OSError, subprocess.SubprocessError):
        return None
    if r.returncode != 0:
        return None
    return [(addr.strip("[]"), port) for proto, addr, port, _ in parse_ss(r.stdout) if proto == "tcp" and port in PORTS]


def snapshot_age(root: Path, now: float | None = None) -> int | None:
    try:
        with (root / metrics.SNAPSHOT.relative_to("/")).open("rb") as f:
            at = float(json.loads(f.read(metrics.SNAPSHOT_LIMIT))["at"])
    except (OSError, ValueError, KeyError, TypeError):
        return None
    return max(0, round((metrics.uptime() if now is None else now) - at))


def status(root: Path, run: Run) -> dict:
    doc = listen(root)
    if doc is None:
        return {"configured": False, "units": {}, "missing": [], "elsewhere": [], "snapshot_age": None, "last_scrape": None}
    want = {(a, p) for a in doc["addresses"] for p in PORTS}
    have = sockets(run)
    try:
        scraped = int((root / metrics.LAST_SCRAPE.relative_to("/")).stat().st_mtime)
    except OSError:
        scraped = None

    def where(rows) -> list[str]:
        return [f"{a}:{p}" for a, p in sorted(rows)]
    return {"configured": True, "units": {u: _state(run, u) for u in (NODE_UNIT, UNIT)},
            "missing": where(want - set(have)) if have is not None else [],
            "elsewhere": where(set(have) - want) if have is not None else [],
            "snapshot_age": snapshot_age(root), "last_scrape": min(scraped, int(time.time())) if scraped else None}
