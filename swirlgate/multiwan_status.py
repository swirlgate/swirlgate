"""What the uplinks are doing, for the console, the CLI and the doctor: swirlgate-multiwan.service's state file
(/run/swirlgate/multiwan.json) plus whether the unit runs and whether the file is current. Read only."""
from __future__ import annotations

import json
import time
from collections.abc import Callable
from pathlib import Path

from swirlgate import multiwan

Run = Callable[[list[str]], object]
FRESH_MIN = 30                      # seconds: a state file this young is current whatever the probe interval


def status(root: Path = Path("/"), run: Run | None = None, now: float | None = None) -> dict:
    """{"enabled", "running", "stale", "age", ...the state file's own keys}. `enabled`: a [multiwan] section is
    applied (the settings file exists). `stale`: the file is older than five probe intervals (or 30 s), which means the
    unit is not writing it."""
    t = time.time() if now is None else now
    settings = root / multiwan.SETTINGS.relative_to("/")
    out: dict = {"enabled": settings.exists(), "running": None, "stale": False, "age": None, "uplinks": [],
                 "mode": None, "all_down": False, "errors": []}
    if not out["enabled"]:
        return out
    interval = 3
    try:
        interval = int(json.loads(settings.read_text())["probe"]["interval"])
    except (OSError, ValueError, KeyError, TypeError):
        pass
    try:
        doc = json.loads((root / multiwan.STATE.relative_to("/")).read_text())
        if isinstance(doc, dict):
            out.update({k: doc[k] for k in ("mode", "all_down", "errors", "uplinks", "updated", "resolver", "rules",
                                                       "restricted_only", "restricted_rules") if k in doc})
    except (OSError, ValueError):
        out["errors"] = ["the service has not written its state"]
        out["stale"] = True
    if out.get("updated") is not None:
        out["age"] = max(0, round(t - float(out["updated"])))
        out["stale"] = out["age"] > max(FRESH_MIN, 5 * interval)
    if run is not None:
        r = run(["systemctl", "is-active", multiwan.UNIT])
        out["running"] = getattr(r, "stdout", "").strip() == "active"
    return out


def ago(seconds: float) -> str:
    s = int(max(0, seconds))
    if s < 90:
        return f"{s} s"
    if s < 5400:
        return f"{s // 60} min"
    if s < 172800:
        return f"{s // 3600} h"
    return f"{s // 86400} d"


def human(n: int | float) -> str:
    n = float(n)
    for unit in ("B", "kB", "MB", "GB", "TB"):
        if n < 1000 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1000
    return f"{n:.1f} TB"


def table(st: dict, now: float | None = None) -> str:
    """The same table everywhere: one line per uplink."""
    t = time.time() if now is None else now
    if not st.get("enabled"):
        return "multi-uplink routing is not on: no [multiwan] section is applied"
    lines = []
    if st.get("running") is False or st.get("stale"):
        lines.append("WARNING: swirlgate-multiwan.service is not running or its state is old; the figures below may be out of date")
    if st.get("restricted_only"):
        lines.append(f"ON THE RESTRICTED UPLINK: only the traffic of {st.get('restricted_rules', 0)} rule(s) passes, everything "
                     "else is refused at once. This is not an outage of the firewall; an ordinary uplink is down.")
    if st.get("all_down"):
        lines.append("WARNING: every uplink is down; the last routing stays until one answers")
    age = st.get("age")
    head = f"mode: {st.get('mode') or '?'}" + (f" (the figures are those of the last pass, {ago(age)} ago: the service writes them every "
                                               "probe interval, so a count can be a few seconds behind)" if age is not None else "")
    lines.append(head)
    rows = [("UPLINK", "STATE", "SINCE", "ADDRESS", "SHARE", "PROBE", "CONNECTIONS", "DOWNLOADED", "UPLOADED")]
    for u in st.get("uplinks", []):
        p = u.get("probe") or {}
        probe = ((u.get("reason") or "-") if u.get("state") != "up" else "-") if not p else (
            f"{p.get('target')} {p.get('method')} {p.get('rtt_ms')} ms" if p.get("ok") else "no answer")
        rows.append((u["name"], u["state"], ago(t - u["since"]) if u.get("since") else "-", u.get("address") or "-",
                     f"{u.get('share', 0)}%", probe, str(u.get("connections", 0)),
                     human(u.get("rx_bytes", 0)), human(u.get("tx_bytes", 0))))
        if u.get("reason") and u["state"] == "up":
            rows.append(("", f"  why: {u['reason']}", "", "", "", "", "", "", ""))
        elif u["state"] != "up":
            rows.append(("", f"  {u.get('reason', '')}", "", "", "", "", "", "", ""))
    widths = [max(len(r[i]) for r in rows) for i in range(len(rows[0]))]
    lines += ["  ".join(c.ljust(widths[i]) for i, c in enumerate(r)).rstrip() for r in rows]
    rules = st.get("rules") or []
    if rules:
        lines.append("")
        lines.append("RULES (the first that matches decides; the rest are shared by weight)")
        head = ("RULE", "UPLINK", "STATE", "SINCE", "CONNECTIONS", "ADDRESSES")
        body = [(r["name"], r["uplink"], {"active": "active", "fallback": "in fallback: others decide",
                                          "blocking": "BLOCKING: refused at once"}.get(r["state"], r["state"]),
                 ago(t - r["since"]) if r.get("since") else "-", str(r.get("connections", 0)),
                 "-" if r.get("addresses") is None else str(r["addresses"])) for r in rules]
        w = [max(len(x[i]) for x in [head, *body]) for i in range(len(head))]
        lines += ["  ".join(c.ljust(w[i]) for i, c in enumerate(r)).rstrip() for r in [head, *body]]
    for e in st.get("errors", []):
        lines.append(f"error: {e}")
    return "\n".join(lines)
