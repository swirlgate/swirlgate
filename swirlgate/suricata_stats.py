"""`swirlgate suricata-stats`: what Suricata's statistics records say about the packets it passed and dropped.

A box as shipped has no `jq`, and the console's numbers lag by up to a minute, so this reads the end of
eve.json itself: the newest statistics records with their inline counters, the reasons for the drops of the
newest one that are not zero, and how many alerts a rule blocked in the part of the log read."""
from __future__ import annotations

from pathlib import Path

from swirlgate import addon_summary, safefs, textclean

EVE = addon_summary.EVE
TAIL_BYTES = 8 * 1024 * 1024        # the end of eve.json that is read: a minute's records are a few kilobytes
RECORDS = 3                         # how many of the newest records are shown


def _tail_lines(path: Path, size: int) -> list[bytes]:
    with safefs.open_log(path) as f:
        end = f.seek(0, 2)
        f.seek(max(end - size, 0))
        data = f.read(size)
        cut = end > size
    lines = data.splitlines()
    return lines[1:] if cut else lines          # the first line of a cut read is probably a piece


def report(path: Path = EVE, tail_bytes: int = TAIL_BYTES) -> list[str]:
    """The lines to print. Never raises for a missing or unreadable log: it says that there is nothing to show."""
    nothing = [f"no inline counters found in the end of {path} (ids mode, Suricata not running, or no statistics "
               "record written yet)"]
    try:
        lines = _tail_lines(path, tail_bytes)
    except OSError:
        return nothing
    recs: list[tuple[str, dict, dict]] = []
    blocked_alerts = 0
    for raw in lines:
        if b'"stats"' not in raw and b'"alert"' not in raw:
            continue
        ev = addon_summary.event(raw)
        if ev is None:
            continue
        if ev.get("event_type") == "alert":
            a = ev.get("alert")
            blocked_alerts += isinstance(a, dict) and a.get("action") == "blocked"
        elif ev.get("event_type") == "stats":
            s = ev.get("stats") or {}
            ips = s.get("ips") if isinstance(s, dict) else None
            if isinstance(ips, dict) and addon_summary._whole(ips.get("accepted")) is not None:
                recs.append((textclean.clean(ev.get("timestamp")) or "?", s, ips))
    if not recs:
        return nothing
    out = [f"{'time':<31}{'uptime_s':>9}{'passed':>12}{'dropped':>10}{'rejected':>9}{'replaced':>9}"]
    for ts, s, ips in recs[-RECORDS:]:
        up = s.get("uptime")
        n = {k: "?" if addon_summary._whole(ips.get(k)) is None else ips[k]
             for k in ("accepted", "blocked", "rejected", "replaced")}
        out.append(f"{ts:<31}{up if isinstance(up, (int, float)) else '?':>9}{n['accepted']:>12}"
                   f"{n['blocked']:>10}{n['rejected']:>9}{n['replaced']:>9}")
    reasons = addon_summary._reasons(recs[-1][2])
    if reasons is None:
        out.append("this Suricata does not report why it drops packets (no drop_reason in its statistics)")
    else:
        why = ", ".join(f"{k} {v}" for k, v in reasons.items() if v) or "none"
        out.append(f"dropped by reason, newest record, since Suricata started: {why}")
    n = blocked_alerts
    out.append(f"{n} alert{'' if n == 1 else 's'} blocked by a rule in the part of the log read")
    return out
