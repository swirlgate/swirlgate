"""The daily digest: once a day, in the hour the owner chose (`[brain] digest_hour`, on the box's local
clock), when a model is configured and not known to be down.

The model reads through the firewall's tools of the brain's current mode (loop.run, task `digest`) and answers
{title, body, severity}; that becomes `report(kind="digest")`, and a `notify` when the severity is warn or above
(the notification first: the report goes through reports.send, and when the firewall's hourly report limit refused
one it waits there for the hour to turn). The day is marked done once the model has been asked, answered or not (a
model that cannot manage it in one try is not asked again within the hour); a channel that is down while the model
reads leaves it for the next try.

The catch-up digest: once per online period, when the firewall says when the brain last went offline
(`offline_at`), the same task looks at the time the brain was away: the packet's `window` is "since <offline_at,
local time> (N hours away)" plus `away_hours`, and a note when the gap is longer than the 24 hours the alerts can
be read back. It reports and notifies like the daily one.

A catch-up takes the day's digest only when it comes in the `digest_hour` itself and its message went out; one
before that hour (an agent start or an online switch after midnight) leaves the day to the daily digest. A digest
whose notification the firewall refused (its hourly cap) is kept (`held`) and sent again at most every
HELD_RETRY_S, for up to HELD_MAX_S, with no second model call.

A catch-up is told to the owner only when the firewall holds something since the brain went offline that the owner
has not heard of (`away_news`: a severity-1/2 rule, a CrowdSec ban of its own, a scan over the signal's
thresholds, involving an inside host that is not the host of an incident already told); otherwise it is a report
only. Its packet names the incidents already told (`already_told`) and says `quiet` when nothing new was found."""
from __future__ import annotations

import calendar
import json
import time
from collections.abc import Callable

from . import boxclock, log, loop, notices, paths, reports
from .channel import ChannelDown, ToolRefused
from .defense import ACT_KINDS, by_brain, shown

NOTIFY_TEXT_MAX = 1000          # the firewall's own limit for a notification's text (swirlgate/mcp.py)
REST_POINTER = "… the rest is on Brain → Reports"     # fixed text, never the model's words
FIRST_SECTIONS = ("WAITING FOR YOU", "HEALTH")       # what the owner must act on, first
LINE_MAX = 300                                        # a line's room in the notification, at most


def _heading(line: str) -> str | None:
    """A section heading the model wrote ("WAITING FOR YOU (standing findings …)"): its capitals before any "(";
    else None."""
    head = line.split("(", 1)[0].strip().strip(":").strip()
    return head if head and any(c.isalpha() for c in head) and head == head.upper() and len(head) <= 60 else None


def notification_text(title_line: str, lines: list[str], limit: int = NOTIFY_TEXT_MAX) -> str:
    """The digest's notification within the firewall's `limit`: the model's sections WAITING FOR YOU
    and then HEALTH first (whole when they fit), then the rest in the model's order; when it does not all fit, whole
    lines up to the room and a last fixed line `REST_POINTER`. A digest that fits is the report's text unchanged.
    `lines` are the body's lines, each already quoted."""
    whole = "\n".join([title_line] + lines)
    if len(whole) <= limit:
        return whole
    sections: list[tuple[str | None, list[str]]] = [(None, [])]
    # No line takes more than LINE_MAX ahead (a quoted line stays quoted)
    for ln in [f"- {loop.quoted(x[3:-1], LINE_MAX - 4)}" if x.startswith('- "') and x.endswith('"') and len(x) > LINE_MAX
               else x for x in lines]:
        raw = ln[3:-1] if ln.startswith('- "') and ln.endswith('"') else ln
        head = _heading(raw)
        if head is not None:
            sections.append((head, [ln]))
        else:
            sections[-1][1].append(ln)
    # Every section of each heading leads, in the model's order (each line at most LINE_MAX): a forged
    # copy ahead of the real section takes at most LINE_MAX before it (three such copies would push it out again; a
    # steered model can fill its real section anyway, so this is no new channel)
    first = [s for h in FIRST_SECTIONS for s in sections if s[0] is not None and s[0].startswith(h)]
    first = [s for k, s in enumerate(first) if all(s is not x for x in first[:k])]   # (by identity)
    ordered = [ln for s in first for ln in s[1]] + [ln for s in sections if all(s is not x for x in first)
                                                       for ln in s[1]]
    room = limit - len(REST_POINTER) - 1
    out = [title_line]
    for ln in ordered:
        if len("\n".join(out + [ln])) > room:
            break
        out.append(ln)
    return "\n".join(out + [REST_POINTER])


COALESCE_S = 600                          # a catch-up with nothing new, this soon after the last one, is not made again
HELD_RETRY_S = 600                        # a refused digest message is tried again this often
HELD_MAX_S = 6 * 3600                     # ... and dropped once it is this old (the next digest says it better)
LOOK_BACK_HOURS = 24                      # how far back the firewall's alerts tool reads
AWAY_NOTE = "alerts can only be read 24 hours back"


def marker():
    return paths.state_dir() / "digest.json"


def _stored() -> dict:
    try:
        data = json.loads(marker().read_text())
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def last_day() -> str | None:
    day = _stored().get("day")
    return day if isinstance(day, str) else None


def _write(**changes) -> None:
    path = marker()
    body = {k: v for k, v in _stored().items() if k in ("day", "period", "held", "caught_at")}
    body.update(changes)
    body = {k: v for k, v in body.items() if v is not None}
    try:
        paths.write_atomic(path, json.dumps(body), 0o640)
    except OSError as e:
        log.event("digest_marker_not_written", error=type(e).__name__)


def mark(day: str) -> None:
    _write(day=day)


def stored_period() -> object:
    """The online period (`online_since`) the catch-up has been dealt with for, from the last
    process; _NOT_YET when none is stored. A string, or None for a period the firewall gave no start for."""
    data = _stored()
    if "period" not in data:
        # A day mark with no period at all is an agent from before the day mark file existed
        return _OLDER if isinstance(data.get("day"), str) else _NOT_YET
    value = data["period"]
    return value if value is None or isinstance(value, str) else _NOT_YET


def _usable(state) -> bool:
    return state.model is not None and state.model_ok is not False


def _today(now: float) -> str:
    return time.strftime("%Y-%m-%d", time.localtime(now))


def due(state, now: float) -> str | None:
    """Today's date when the digest should run now, else None."""
    if not _usable(state):
        return None
    day = _today(now)
    return day if time.localtime(now).tm_hour == state.digest_hour and last_day() != day else None


MODEL_WAIT_S = 3600     # how long a catch-up waits for the model: the most [brain] start_minutes can be
_NOT_YET = object()
_OLDER = object()       # digest.json was written by an agent that kept the period in memory only


class Away:
    """The catch-up's memory: the online period (its `online_since`) it has been dealt with for, kept in
    digest.json, so an agent restart within the same online period (an upgrade, a plain restart) does not send the
    catch-up again; the daemon's start steps still run for the new process. `period()` answers the daemon's state
    (`online`, `online_since`, `offline_at` from the last heartbeat). A digest.json with a day mark but no period
    comes from an agent that kept the period in memory only: the online period that began before this process
    started was that agent's and is not caught up again; a period that begins later is."""

    def __init__(self, period: Callable[[], dict], started_at: float | None = None) -> None:
        self.period = period
        self.done: object = stored_period()
        self.started_at = time.time() if started_at is None else started_at

    def dealt(self, key) -> None:
        self.done = key
        if key is not None:                 # a firewall that gives no start: in memory only
            _write(period=key)


def parse_iso(value) -> float | None:
    """The firewall's ISO UTC stamp (`YYYY-MM-DDTHH:MM:SSZ`) as a timestamp; None when absent or malformed."""
    if not isinstance(value, str):
        return None
    try:
        return float(calendar.timegm(time.strptime(value, "%Y-%m-%dT%H:%M:%SZ")))
    except ValueError:
        return None


def _local(ts: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(ts))


def _span(seconds: float) -> str:
    minutes = round(max(0.0, seconds) / 60)
    if minutes < 120:
        return f"{minutes} {'minute' if minutes == 1 else 'minutes'}"
    hours = round(seconds / 3600, 1)
    return f"{hours:g} {'hour' if hours == 1 else 'hours'}"


def timed_actions(channel) -> list[dict]:
    """The timed actions with their times (the box's local time), for the catch-up's packet:
    kind, target, who started it (the brain or a person: the account's name stays on the firewall), when it started,
    when it ends or ended and how. No reason (device-chosen text can be in it). [] when `actions` is not readable."""
    try:
        out = channel.call("actions")
    except (ToolRefused, ChannelDown):
        return []
    rows = []
    for state, items in (("running", out.get("live")), ("ended", out.get("recent"))) if isinstance(out, dict) else ():
        for a in items if isinstance(items, list) else []:
            if not isinstance(a, dict) or not all(isinstance(a.get(k), (int, float)) and not isinstance(a.get(k), bool)
                                                  for k in ("created_at", "expires_at")):
                continue
            actor, released = a.get("actor"), a.get("released_at")
            row = {"kind": a.get("kind") if a.get("kind") in ACT_KINDS else "other",
                   "target": loop.shorten(shown(str(a.get("target"))), 128),
                   "by": "the brain" if by_brain(actor) else "a person",
                   "started": _local(a["created_at"]), "state": state}
            if state == "running":
                row["ends"] = _local(a["expires_at"])
            elif isinstance(released, (int, float)) and not isinstance(released, bool):
                by = a.get("released_by")
                row["ended"] = _local(released)
                row["how"] = "released by the brain" if by_brain(by) \
                    else "released by a person"
            else:
                row["ended"], row["how"] = _local(a["expires_at"]), "its time ran out"
            rows.append(row)
    return rows[:20]


def catch_up_packet(offline_at: float, back_at: float, now: float, actions: list[dict] | None = None) -> dict:
    """The packet of a catch-up: the window from going offline (the box's local time), how long the brain was away
    (until `back_at`, the start of this online period), and the note when that is beyond the alerts' reach; the
    away period exactly (`away`: from, until, minutes) and the timed actions with their times, so the digest does
    not guess either."""
    hours = max(0.0, back_at - offline_at) / 3600
    away = round(hours, 1)
    since = _local(offline_at)
    packet = {"task": "digest", "catch_up": True,
              "window": f"since {since} ({_span(back_at - offline_at)} away)",
              "away_hours": away, "local_time": _local(now),
              "away": {"from": since, "until": _local(back_at), "minutes": round(max(0.0, back_at - offline_at) / 60)},
              "actions": list(actions or [])}
    if hours > LOOK_BACK_HOURS:
        packet["note"] = AWAY_NOTE
    return packet


TOLD_MAX = 20                             # incidents named in the packet as already told
TOLD_WITHIN_S = 24 * 3600


def told_incidents(now: float, book=None) -> list[dict]:
    """The incidents of the last day the owner has already heard of (a verdict that was told, the
    no-verdict notice, a rule's message, an action), newest first: {incident, host}; one with `held` or `not_told` had no
    message (`with_told` keeps those apart). `now`: the box's clock, as in all of
    this module; the book's times are on the agent's (boxclock.py)."""
    from . import incidents
    book, now = incidents.Book.load() if book is None else book, boxclock.CLOCK.from_wall(now)
    out = []
    for inc in sorted(book.incidents.values(), key=lambda i: -i.last_at):
        if now - inc.last_at > TOLD_WITHIN_S:
            continue
        v = inc.verdict if isinstance(inc.verdict, dict) else {}
        heard = (v.get("verdict") in ("real", "unclear") and v.get("severity") in ("warn", "urgent")) \
            or inc.told or bool(inc.acted) or inc.protected_rule or inc.fallback
        from .defense import HELD_TAIL           # the one definition (verdicts writes it too)
        said = [e["what"] for e in inc.log if str(e.get("what", "")).endswith(HELD_TAIL)]
        # An incident whose device a running isolation held may have had no message at all: it still gets its row
        # (marked held), or the digest would not know a person's isolation had it covered
        if heard or said:
            row = {"incident": inc.id, "host": inc.host}
            from .defense import evidence_of
            if (e := evidence_of(inc)) is not None:
                row["evidence_of"] = e              # whose the evidence is (the ruling)
            if said and not (inc.urgent_told or inc.told or inc.acted):
                # Its messages were held back because another's isolation held the device: not "heard", held (its timeline says
                # who held it). A held refusal puts `urgent_told` back and sets no `told`, so the latches say what was delivered.
                row["held"] = said[-1].removesuffix(HELD_TAIL)
            elif inc.untold and not (inc.urgent_told or inc.told or inc.acted):
                row["not_told"] = True
            out.append(row)
    return out[:TOLD_MAX]


def tester_lines(now: float, book=None) -> list[dict]:
    """The owner: the declared testers' incidents of the last day ({host, incidents}), for the digest's one
    line about them (a tester's incident sends no message of its own)."""
    from . import incidents
    book, now = incidents.Book.load() if book is None else book, boxclock.CLOCK.from_wall(now)
    count: dict[str, int] = {}
    for inc in book.incidents.values():
        if getattr(inc, "tester", False) and now - inc.last_at <= TOLD_WITHIN_S:
            count[inc.host] = count.get(inc.host, 0) + 1
    return [{"host": h, "incidents": n} for h, n in sorted(count.items())][:TOLD_MAX]


def repeat_lines(now: float, book=None) -> list[dict]:
    """The incidents of the last day whose evidence came again after they closed ({incident, host, verdict, repeats,
    last_seen}, local time), newest first: the verdict stood and the model was not asked again."""
    from . import incidents
    book, now = incidents.Book.load() if book is None else book, boxclock.CLOCK.from_wall(now)
    rows = [i for i in book.incidents.values() if i.repeats and i.repeat_at is not None
            and 0 <= now - i.repeat_at <= TOLD_WITHIN_S]
    return [{"incident": i.id, "host": i.host, "verdict": (i.verdict or {}).get("verdict"), "repeats": i.repeats,
             "last_seen": _local(boxclock.CLOCK.to_wall(i.repeat_at))} for i in sorted(rows, key=lambda i: -i.repeat_at)][:TOLD_MAX]


def _scan_over(r: dict, th=None) -> bool:
    from . import signals
    conns, failed = r.get("conns"), r.get("failed")
    if not isinstance(conns, int) or not isinstance(failed, int) or conns <= 0:
        return False
    return signals.scan_over(r.get("responders") or 0, r.get("max_responder_ports") or 0, conns, failed,
                             th or signals.DEFAULT_THRESHOLDS)


def away_news(channel, since: float, now: float, told: list[dict], th=None) -> bool | None:
    """Does the firewall hold anything since `since` the owner has not been told? A severity-1 or 2
    Suricata rule involving an inside host that is not the host of an incident already told (a severe rule with no
    inside address at all is news), a CrowdSec ban of its own made since then, or a Zeek scan over the signal's
    thresholds from an origin that is not such a host (Zeek's origins are local by its own networks). Errs on the
    side of telling. True / False; None when the firewall could not be read (then the catch-up may tell)."""
    from . import signals
    hosts = {str(t.get("host")).lower() for t in told}
    minutes = max(1, min(1440, int((now - since) // 60) + 1))
    try:
        out = channel.call("alerts", {"minutes": minutes})
    except (ToolRefused, ChannelDown):
        return None
    if not isinstance(out, dict):
        return None
    suri, cs = out.get("suricata"), out.get("crowdsec")
    try:
        scans = channel.call("scans")
    except (ToolRefused, ChannelDown):
        scans = None
    seen_any = any(isinstance(x, dict) and x.get("available") is True for x in (suri, cs, scans))
    if not seen_any:
        return None                            # nothing the firewall could show: no ground to stay quiet
    if isinstance(suri, dict) and suri.get("available") is True:
        for r in suri.get("by_sid") or []:
            if not isinstance(r, dict) or r.get("severity") not in (1, 2) or signals.informational(r):
                continue
            src, dst = signals._row_addrs(r, "top_src"), signals._row_addrs(r, "top_dst")
            # The hosts the row is about as the signals key them: when every source is inside,
            # the inside destinations are its victims (a told attacker's victims are not news of their own)
            seen = {a.lower() for a in signals._keyed(src, dst)}
            if not seen or seen - hosts:
                return True
    if isinstance(cs, dict) and cs.get("available") is True:
        for b in cs.get("newest") or []:
            created = parse_iso(b.get("created_at")) if isinstance(b, dict) else None
            if created is not None and created >= since and b.get("origin") in signals.LOCAL_ORIGINS:
                return True
    rows = scans.get("origins") if isinstance(scans, dict) else None
    for r in rows if isinstance(rows, list) else []:
        if isinstance(r, dict) and str(r.get("origin")).lower() not in hosts and _scan_over(r, th):
            return True
    return False


def accepted_warnings(channel) -> list[dict]:
    """The doctor warnings the owner accepted ({check, by, since, reason}, the box's local time), for the daily
    digest's one line about them: they are known states, not news and not something to act on. [] when the doctor
    is not readable or the firewall does not say which are accepted (an older one)."""
    from .checkup import accepted_of
    try:
        out = channel.call("doctor")
    except (ToolRefused, ChannelDown):
        return []
    rows = []
    for c in out.get("checks") if isinstance(out, dict) and isinstance(out.get("checks"), list) else []:
        if not isinstance(c, dict) or c.get("level") != "warn" or not isinstance(c.get("name"), str):
            continue
        a = accepted_of(c)
        if a is None:
            continue
        row = {"check": loop.shorten(c["name"], 40), "by": a["by"], "since": _local(a["at"])}
        if a["reason"]:
            row["reason"] = loop.shorten(a["reason"], 120)
        rows.append(row)
    return rows[:TOLD_MAX]


def with_told(packet: dict, now: float) -> list[dict]:
    """The incidents of the last day the owner has heard of, in the packet: `already_told` (a message went out),
    `held` (a running isolation held the device and nothing went out) and `not_told` (the firewall did not take the
    message), each row with the ruling's `evidence_of` when there is one. Returns the rows of the first two (the
    catch-up's news check reads the hosts: one nobody was told of is news). A book that cannot be read leaves the packet
    as it was."""
    try:
        told = told_incidents(now)
    except Exception as e:                  # noqa: BLE001 — the digest goes without the rows
        log.event("digest_told_unread", error=type(e).__name__)
        return []
    lost_rows, told = [r for r in told if "not_told" in r], [r for r in told if "not_told" not in r]
    sent_rows, held_rows = [r for r in told if "held" not in r], [r for r in told if "held" in r]
    if sent_rows:
        packet["already_told"] = sent_rows
    if held_rows:
        packet["held"] = held_rows
    if lost_rows:
        packet["not_told"] = [{k: v for k, v in r.items() if k != "not_told"} for r in lost_rows]
    return told


def _with_repeats(packet: dict, now: float) -> None:
    try:
        rows = repeat_lines(now)
    except Exception as e:                  # noqa: BLE001 — the digest goes without the lines
        log.event("digest_repeats_unread", error=type(e).__name__)
        return
    if rows:
        packet["repeats"] = rows


def catch_up(channel, state, away: Away, now: float) -> bool:
    """The catch-up when this online period has not had it yet; True when the model was asked now."""
    p = away.period() or {}
    if p.get("online") is False:
        return False
    key = p.get("online_since")
    if away.done is _OLDER:
        # Upgraded from an agent that kept the period in memory: a period that began before this process
        # started was the older agent's, which ran its catch-up then; one that began later is new
        began = parse_iso(key)
        if began is not None and began < away.started_at:
            away.dealt(key)
            log.event("digest_catch_up_kept", reason="the older agent's online period")
            return False
        away.done = _NOT_YET
    if away.done is not _NOT_YET and away.done == key:
        return False
    offline_at = parse_iso(p.get("offline_at"))
    if offline_at is None or state.model is None:
        away.dealt(key)                    # nothing to catch up on, or no model to ask: not later in this period
        return False
    back_at = parse_iso(key) or now
    if state.model_ok is False:            # its machine may still be starting; later than this it is no catch-up
        if not 0 <= now - back_at < MODEL_WAIT_S:
            away.dealt(key)
        return False
    # The catch-up takes the day's digest only in the digest hour itself (before it, the daily digest
    # still comes; after it the day's slot has passed anyway), and only when its message went out
    in_slot = time.localtime(now).tm_hour == state.digest_hour
    packet = catch_up_packet(offline_at, back_at, now, timed_actions(channel))
    # What the owner has already been told is not news, and a quiet break is no message
    told = with_told(packet, now)
    try:
        testers = tester_lines(now)
    except Exception:                       # noqa: BLE001 — the catch-up goes without them
        testers = []
    if testers:                             # the owner: a declared tester's activity is not news
        packet["testers"] = testers
    _with_repeats(packet, now)
    news = away_news(channel, offline_at, now, told + [{"incident": None, "host": t["host"]} for t in testers],
                     getattr(state, "thresholds", None))
    if news is False:
        packet["quiet"] = True
        last = _stored().get("caught_at")
        if isinstance(last, (int, float)) and not isinstance(last, bool) and 0 <= now - last < COALESCE_S:
            # A brain switched offline and online again and again: each switch would spend a model call and one of the
            # hour's reports on the same "nothing new"
            away.dealt(key)
            log.event("digest_catch_up_coalesced", since_last_s=int(now - last))
            return False
    # a quiet catch-up never takes the day: the daily digest still brings what stands (backup, hardening)
    made = _ask(channel, state, packet, _today(now), "digest_catch_up_failed", mark_day=in_slot and news is not False,
                now=now, tell=news is not False)
    away.dealt(key)
    if made:
        _write(caught_at=now)           # a failed one made no digest: the next quiet catch-up is not "the same again"
    return True


def _ask(channel, state, packet: dict, day: str, failed: str, *, mark_day: bool = True,
         now: float | None = None, tell: bool = True) -> bool:
    """`mark_day` False (a catch-up outside the digest hour): the day stays the daily digest's. A catch-up in the
    hour marks it only when its message went out (a refused one would leave the owner with none that day). `tell`
    False (a catch-up with nothing the owner was not told): the report only, whatever severity the model gave.
    True when the model answered and the digest was made."""
    out = loop.run("digest", packet, channel=channel, model=state.model)
    if not out.ok:
        log.event(failed, why=out.why)
        if mark_day and not packet.get("catch_up"):
            mark(day)
        return False
    a = out.answer
    # The title is the agent's (the model's may quote what a device chose); the model's
    # title and text go in the body, introduced as its words
    title = f"Digest {day}" + (" (catch-up)" if packet.get("catch_up") else "")
    head = f"The model's words: {loop.quoted(a['title'], 200)}"
    lines = [f"- {loop.quoted(ln, 900)}" for ln in str(a["body"]).splitlines() if ln.strip()][:40]
    body = "\n".join([head] + lines)
    sent = True
    if not tell:
        log.event("digest_catch_up_quiet", severity=a["severity"])
    if tell and a["severity"] in ("warn", "urgent"):
        # An urgent push is for incidents: a routine summary goes out at most as a warn, whatever
        # severity the model gave it (a steered model cannot raise a digest to an urgent); the report keeps it
        msg = {"severity": "warn", "title": title,
               "text": notification_text(head, lines)}
        sent = notices.send(channel, msg, "digest_notify_refused", routine=True)   # routine
        if sent and isinstance(_stored().get("held"), dict):
            _write(held=None)                   # a newer digest went out; the older held one is stale
        if not sent:
            t = time.time() if now is None else now
            _write(held={**msg, "since": t, "tried": t})
    reports.send(channel, {"kind": "digest", "severity": a["severity"], "title": title, "body": body})
    if mark_day and (sent or not packet.get("catch_up")):
        mark(day)
    return True


def send_held(channel, now: float) -> None:
    """The digest message the firewall refused, sent again (no model call) every HELD_RETRY_S."""
    held = _stored().get("held")
    if not isinstance(held, dict):
        return
    since, tried = held.get("since"), held.get("tried")
    if not isinstance(since, (int, float)) or now - since > HELD_MAX_S or now < since:
        _write(held=None)
        log.event("digest_held_dropped")
        return
    if isinstance(tried, (int, float)) and 0 <= now - tried < HELD_RETRY_S:
        return
    msg = {k: held.get(k) for k in ("severity", "title", "text")}
    if not all(isinstance(v, str) for v in msg.values()):
        _write(held=None)
        return
    if notices.send(channel, msg, "digest_notify_refused", routine=True):
        _write(held=None)
        log.event("digest_held_sent", waited=int(now - since))
    else:
        _write(held={**held, "tried": now})


def run(channel, state, *, now: Callable[[], float] = time.time, away: Away | None = None) -> bool:
    """One pass of the job; True when it did nothing wrong (including when it was not due). With `away`, the
    catch-up comes first (once per online period); it takes the day's digest only in the digest hour. A held
    message (refused by the firewall's cap) is tried again first."""
    send_held(channel, now())
    if away is not None and catch_up(channel, state, away, now()):
        return True
    day = due(state, now())
    if day is None:
        return True
    # The window in the box's own words and times, from the last daily digest's hour to now: "the last 24 hours" at
    # 07:00 reads as "yesterday", and a model names the night by edges of its own.
    t = now()
    packet = {"task": "digest", "window": f"from {_local(t - 86400)} to {_local(t)} (since the last daily digest; "
                                          "the night is its last hours)",
              "local_time": time.strftime("%Y-%m-%d %H:%M", time.localtime(t))}
    try:
        testers = tester_lines(now())
    except Exception as e:                  # noqa: BLE001 — the digest goes without the line
        log.event("digest_testers_unread", error=type(e).__name__)
        testers = []
    if testers:
        packet["testers"] = testers
    _with_repeats(packet, now())
    with_told(packet, now())
    try:
        accepted = accepted_warnings(channel)
    except Exception as e:                  # noqa: BLE001 — the digest goes without the line
        log.event("digest_accepted_unread", error=type(e).__name__)
        accepted = []
    if accepted:
        packet["accepted_warnings"] = accepted
    _ask(channel, state, packet, day, "digest_failed", now=now())
    return True
