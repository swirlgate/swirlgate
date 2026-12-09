"""Zeek's state for the console (via `swirlgate-priv zeek-status`): node states from `zeekctl status`
and the current log files with their sizes. Log contents never leave the box this way."""
from __future__ import annotations

import subprocess
from collections.abc import Callable
from pathlib import Path

ZEEKCTL = "/opt/zeek/bin/zeekctl"
CURRENT = Path("/opt/zeek/logs/current")


def parse_status(text: str) -> list[dict]:
    """`zeekctl status` table → [{name, type, status, pid}]."""
    out = []
    for line in text.splitlines():
        f = line.split()
        if len(f) >= 4 and f[0] != "Name" and f[1] in ("logger", "manager", "proxy", "worker", "standalone"):
            out.append({"name": f[0], "type": f[1], "status": f[3],
                        "pid": int(f[4]) if len(f) > 4 and f[4].isdigit() else None})
    return out


def status(run: Callable[[list[str]], subprocess.CompletedProcess], current: Path = CURRENT) -> dict:
    try:
        r = run([ZEEKCTL, "status"])
        nodes = parse_status(r.stdout)
    except FileNotFoundError:
        nodes = []
    logs = []
    if current.is_dir():
        for p in sorted(current.glob("*.log")):
            try:
                logs.append({"name": p.stem, "bytes": p.stat().st_size})
            except OSError:
                continue
    return {"nodes": nodes, "logs": logs}
