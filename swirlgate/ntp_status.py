"""chrony's state for the console (via `swirlgate-priv ntp-status`): `chronyc -n -c tracking` and
`chronyc -n -c sources`, reduced to fixed fields."""
from __future__ import annotations

import subprocess
from collections.abc import Callable

STATES = {"*": "selected", "+": "combined", "-": "not combined", "?": "unreachable",
          "x": "falseticker", "~": "too variable"}


def _float(s: str) -> float | None:
    try:
        return float(s)
    except ValueError:
        return None


def parse_tracking(text: str) -> dict:
    f = text.strip().splitlines()[0].split(",") if text.strip() else []
    if len(f) < 14:
        return {"synced": False, "stratum": None, "offset": None, "reference": None, "leap": None}
    stratum = int(f[2]) if f[2].isdigit() else None
    leap = f[13]
    return {"synced": leap != "Not synchronised" and stratum is not None and 0 < stratum < 16,
            "stratum": stratum, "offset": _float(f[4]), "reference": f[1] or None, "leap": leap}


def parse_sources(text: str) -> list[dict]:
    out = []
    for line in text.splitlines():
        f = line.split(",")
        if len(f) < 7 or f[0] not in ("^", "=", "#"):
            continue
        out.append({"name": f[2], "state": STATES.get(f[1], f[1]),
                    "stratum": int(f[3]) if f[3].isdigit() else None,
                    "reach": int(f[5], 8) if f[5].isdigit() else 0})
    return out


def status(run: Callable[[list[str]], subprocess.CompletedProcess]) -> dict:
    try:
        t = run(["chronyc", "-n", "-c", "tracking"])
        s = run(["chronyc", "-n", "-c", "sources"])
    except (OSError, subprocess.SubprocessError):
        return {"running": False, "tracking": parse_tracking(""), "sources": []}
    if t.returncode != 0:
        return {"running": False, "tracking": parse_tracking(""), "sources": []}
    return {"running": True, "tracking": parse_tracking(t.stdout),
            "sources": parse_sources(s.stdout) if s.returncode == 0 else []}
