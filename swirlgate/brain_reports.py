"""The brain's reports: what its `report` tool stores and the Brain page lists.

A report is model output: its body may carry anything a device managed to put in front of the model, so
it is stored as plain text, shown escaped in a `<pre>`, and never read by anything that acts. The
newest KEEP are kept; at most PER_HOUR an hour are taken (counted from the table, so a restart does not
reset it)."""
from __future__ import annotations

import json
import re
import sqlite3
import time

from swirlgate import audit, db

KINDS = ("checkup", "incident", "digest", "note")
SEVERITIES = ("info", "warn", "urgent")
TITLE_MAX = 120
BODY_MAX = 8000
INCIDENT_MAX = 32
INCIDENT_RE = re.compile(r"^[A-Za-z0-9-]{1,32}$")
KEEP = 200
PER_HOUR = 30
RESERVE = 10                 # beyond PER_HOUR, for an incident whose action ran or was refused
RESERVE_PER_INCIDENT = 3     # reports of one incident in an hour beyond which it gets no reserve
SHOWN = 20
ACT_INCIDENTS_KEY = "brain_act_incidents"     # `settings`: {incident id: when the brain last asked to act for it}
ACT_INCIDENTS_MAX = 64
ACT_INCIDENTS_S = 86400

_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")          # everything but \t and \n
_CTRL_LINE = re.compile(r"[\x00-\x1f\x7f-\x9f]")


class ReportError(ValueError):
    pass


class ReportLimit(ReportError):
    """Refused only because the hourly cap (and its reserve) is full."""


SEQ_MARGIN = 100        # an id is noted only this far above the stored reports' counter (a brain cannot
#                         push the day's sequence to 999999, nor write a settings row per made-up id)


def _plausible(conn: sqlite3.Connection, incident: str, now: float) -> bool:
    m = SEQ_RE.match(incident)
    if not m:
        return False
    days = [time.strftime("%Y%m%d", time.gmtime(now - d * 86400)) for d in (0, 1)]
    if m.group(1) not in days:
        return False
    stored = _stored_seq(conn, days).get(m.group(1), 0)
    return int(m.group(2)) <= stored + SEQ_MARGIN


def note_act(conn: sqlite3.Connection, incident: str, now: float | None = None) -> None:
    """The brain asked to act (started or refused) for this incident: its report may use the
    reserve. Kept in `settings`, the newest ACT_INCIDENTS_MAX of the last day; a bad id is ignored."""
    if not isinstance(incident, str) or not INCIDENT_RE.match(incident):
        return
    now = int(time.time() if now is None else now)
    if not _plausible(conn, incident, now):
        return
    try:
        seen = json.loads(db.get_setting(conn, ACT_INCIDENTS_KEY) or "{}")
    except ValueError:
        seen = {}
    seen = {k: v for k, v in seen.items() if isinstance(v, int) and now - v < ACT_INCIDENTS_S} if isinstance(seen, dict) else {}
    if 0 <= now - seen.get(incident, -10**9) < 60:
        return                                   # a request loop writes no row a call
    seen[incident] = now
    keep = sorted(seen.items(), key=lambda kv: kv[1])[-ACT_INCIDENTS_MAX:]
    db.set_setting(conn, ACT_INCIDENTS_KEY, json.dumps(dict(keep)))


def _acted_for(conn: sqlite3.Connection, incident: str, actor: str, now: int) -> bool:
    """Did this brain act for the incident, or ask to and get refused (note_act), in the last day?"""
    if not incident:
        return False
    try:
        seen = json.loads(db.get_setting(conn, ACT_INCIDENTS_KEY) or "{}")
    except ValueError:
        seen = {}
    if isinstance(seen, dict) and isinstance(seen.get(incident), int) and now - seen[incident] < ACT_INCIDENTS_S:
        return True
    return conn.execute("SELECT 1 FROM actions WHERE actor = ? AND created_at > ? AND substr(reason, 1, ?) = ?",
                        (actor, now - ACT_INCIDENTS_S, len(incident) + 1, incident + ":")).fetchone() is not None


def add(conn: sqlite3.Connection, *, kind, severity, title, body, incident=None, actor: str,
        now: float | None = None) -> int:
    """Store one report and audit it (`brain.report`: kind, severity and title). Returns its id."""
    now = int(time.time() if now is None else now)
    if kind not in KINDS:
        raise ReportError(f"kind: one of {', '.join(KINDS)}")
    if severity not in SEVERITIES:
        raise ReportError(f"severity: one of {', '.join(SEVERITIES)}")
    if not isinstance(title, str) or not isinstance(body, str):
        raise ReportError("title and body: text")
    title = _CTRL_LINE.sub(" ", title).strip()
    body = _CTRL.sub("", body).strip()
    if not 1 <= len(title) <= TITLE_MAX:
        raise ReportError(f"title: 1-{TITLE_MAX} characters")
    if not 1 <= len(body) <= BODY_MAX:
        raise ReportError(f"body: 1-{BODY_MAX} characters of plain text")
    if incident is None:
        incident = ""
    elif not isinstance(incident, str) or (incident and not INCIDENT_RE.match(incident)):
        raise ReportError(f"incident: up to {INCIDENT_MAX} of A-Z a-z 0-9 and -")
    used = conn.execute("SELECT COUNT(*) FROM brain_reports WHERE at > ?", (now - 3600,)).fetchone()[0]
    if used >= PER_HOUR and not (
            used < PER_HOUR + RESERVE and kind == "incident" and _acted_for(conn, incident, actor, now)
            and conn.execute("SELECT COUNT(*) FROM brain_reports WHERE at > ? AND incident = ?",
                             (now - 3600, incident)).fetchone()[0] < RESERVE_PER_INCIDENT):
        raise ReportLimit(f"at most {PER_HOUR} reports an hour: this one was not taken; fold what you have "
                          "into one report and try again later")
    cur = conn.execute("INSERT INTO brain_reports (at, actor, kind, severity, title, body, incident) "
                       "VALUES (?, ?, ?, ?, ?, ?, ?)", (now, actor, kind, severity, title, body, incident))
    conn.execute("DELETE FROM brain_reports WHERE id NOT IN (SELECT id FROM brain_reports ORDER BY id DESC LIMIT ?)",
                 (KEEP,))
    audit.record(conn, actor, "brain.report", f"{kind} {severity}: {title}"[:200])
    return cur.lastrowid


SEQ_KEY = "brain_incident_seq"         # `settings`: {"YYYYMMDD": the highest counter seen}
SEQ_RE = re.compile(r"^\s*(\d{8})-(\d{1,6})(?:\D|$)")


def note_seq(conn: sqlite3.Connection, text, now: float | None = None) -> None:
    """An incident id the brain used (a report's `incident`, stored or refused, an act request's
    or a mode change's reason that starts with one): the day's counter on the firewall, whether a report was stored
    or not. Only today and yesterday (UTC) are kept; a write only when the counter grows."""
    m = SEQ_RE.match(text) if isinstance(text, str) else None
    if not m:
        return
    now = time.time() if now is None else now
    days = [time.strftime("%Y%m%d", time.gmtime(now - d * 86400)) for d in (0, 1)]
    day, n = m.group(1), int(m.group(2))
    if day not in days or not _plausible(conn, m.group(0).rstrip(":").strip(), now):
        return
    seen = _seq_seen(conn)
    if seen.get(day, 0) >= n:
        return
    seen[day] = n
    db.set_setting(conn, SEQ_KEY, json.dumps({k: v for k, v in seen.items() if k in days}))


def _seq_seen(conn: sqlite3.Connection) -> dict:
    try:
        seen = json.loads(db.get_setting(conn, SEQ_KEY) or "{}")
    except ValueError:
        return {}
    return {k: v for k, v in seen.items() if isinstance(k, str) and isinstance(v, int)} if isinstance(seen, dict) else {}


def incident_seq(conn: sqlite3.Connection, now: float | None = None) -> dict:
    """The highest incident counter of the stored reports (and of every id the brain used, note_seq) for
    today and yesterday (UTC), as {"YYYYMMDD": n}. The brain's ids are YYYYMMDD-NNN; a brain whose incident
    book is new (state cleared, a reinstall) continues from here instead of handing out -001 again."""
    now = time.time() if now is None else now
    days = [time.strftime("%Y%m%d", time.gmtime(now - d * 86400)) for d in (0, 1)]
    out = _stored_seq(conn, days)
    for day, n in _seq_seen(conn).items():          # the ids the brain used whose reports were refused too
        if day in days:
            out[day] = max(out.get(day, 0), n)
    return out


def _stored_seq(conn: sqlite3.Connection, days: list[str]) -> dict:
    out: dict = {}
    for day in days:
        for (incident,) in conn.execute("SELECT DISTINCT incident FROM brain_reports WHERE incident LIKE ?",
                                        (day + "-%",)):
            tail = incident[len(day) + 1:]
            if tail.isdigit() and len(tail) <= 6:
                out[day] = max(out.get(day, 0), int(tail))
    return out


def newest(conn: sqlite3.Connection, limit: int = SHOWN) -> list[sqlite3.Row]:
    return conn.execute("SELECT * FROM brain_reports ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
