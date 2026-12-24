"""Notifications: a spool and a sender.

  emit    drop one message into the spool (never raises, never blocks)
  send    drain the spool to the configured `[[notify]]` channels (`python3 -m swirlgate.notify send`)
  status  what the sender last did, per channel (the `notify-status` verb prints it)

The credential never leaves the firewall and never reaches a log: a Telegram bot token (or a webhook's
optional bearer token) is read from /etc/swirlgate/notify/<name>.secret by the sender alone. A message
leaves the spool when every channel that wants it has taken it, or when it is 24 hours old."""
from __future__ import annotations

import json
import re
import secrets
import socket
import sys
import time
import tomllib
import urllib.parse
import urllib.request
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path

import tomli_w

from swirlgate import bootclock, config, fsio

SPOOL_DIR = Path("/var/lib/swirlgate/notify/spool")
STATE_PATH = Path("/var/lib/swirlgate/notify/state.json")
SECRET_DIR = Path("/etc/swirlgate/notify")

SPOOL_MAX = 200                    # files; a full spool drops the new message
BOX_RESERVE = 40                   # the last 40 places are the box's own (the brain's held messages cannot
#                                    fill the spool against an action's message)
TITLE_MAX = 120
TEXT_MAX = 2000
TIMEOUT = 10                       # seconds, per request
EXPIRY = 24 * 3600                 # a message nobody took in a day is dropped
LATE_S = 600                       # a message older than this says it is sent late
HOURLY_CAP = 30                    # non-urgent messages per channel per clock hour; past it: suppressed, summarised
# Urgent messages are never suppressed. They have a ceiling of their own per channel and clock hour,
# outside the 30; past it one is HELD in the spool and goes first when the hour turns (never dropped).
# Of that ceiling the brain's own urgent messages (`source` brain:...) may take BRAIN_URGENT_CAP, so the
# box's own (an action, a refusal, a silent brain) always have room: they are bounded upstream
# (actions_per_hour, once-an-hour notices). The brain's share is 45 (its urgent classes can sum to 41);
# the box keeps 35.
URGENT_CAP = 80
BRAIN_URGENT_CAP = 45
SUMMARY_TITLES = 5                 # suppressed titles named in the hour's summary
ERROR_MAX = 200
# A box that has just started may hand its management address to the kernel a moment after the sender was started:
# for this long after boot a send that failed only because there is no route yet is tried again a few times, so
# the message does not wait for the next timer run.
RETRY_BOOT_WINDOW = 180            # seconds of uptime
RETRY_TRIES = 4
RETRY_GAP = 5                      # seconds between tries

# What a problem message and the message that closes it have in common, and how long a channel's record of having been
# told of the problem waits for the second one (a box can be off for a while after a power cut).
KEY_RE = re.compile(r"[a-z0-9][a-z0-9:._-]{0,63}")
TOLD_S = 30 * 86400
TOLD_MAX = 100                     # keys per channel; past it the oldest go

_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")     # everything but \t and \n
_CTRL_LINE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_URL = re.compile(r"https?://[^\s'\"<>]+")



def shorten(text: str, limit: int) -> str:
    """`text` in at most `limit` characters: when it is longer, cut at the last word boundary that fits and end in
    "…" (a reason cut mid-address would read "192.0.2.1" for 192.0.2.131, a different, real host).
    A single word longer than half the room is cut where it must be, still ending in "…"."""
    text = str(text)
    if len(text) <= limit:
        return text
    if limit < 2:
        return text[:limit]
    room = text[:limit - 1]
    if not text[limit - 1].isspace():
        space = max(room.rfind(" "), room.rfind("\n"), room.rfind("\t"))
        if space >= (limit - 1) // 2:
            room = room[:space]
    return room.rstrip() + "…"


def _iso(t: float) -> str:
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso(s) -> float | None:
    try:
        return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
    except (TypeError, ValueError):
        return None


def _write(path: Path, data: dict, mode: int) -> None:
    """Atomic JSON write: a dot-file in the same directory, then rename (the spool lists `*.json` only)."""
    fsio.atomic_write(path, json.dumps(data), mode=mode)


def _blank_channel() -> dict:
    return {"last_success": None, "last_error": None, "last_error_at": None,
            "sent": 0, "dropped": 0, "suppressed": 0}


def read_state(state: Path = STATE_PATH) -> dict:
    try:
        data = json.loads(state.read_text())
    except (OSError, ValueError):
        data = {}
    if not isinstance(data, dict):
        data = {}
    chans = data.get("channels") if isinstance(data.get("channels"), dict) else {}
    data["channels"] = {k: v for k, v in chans.items() if isinstance(v, dict)}
    if not isinstance(data.get("spool_dropped"), int):
        data["spool_dropped"] = 0
    return data


def _spool_files(spool: Path) -> list[Path]:
    try:
        return sorted(p for p in spool.iterdir() if p.suffix == ".json" and not p.name.startswith("."))
    except OSError:
        return []


def _next_stamp(files: list[Path], t: float) -> int:
    """The number a new spool file starts with, and so its place: the time in milliseconds, or one more than the last
    waiting file's when that is not later (two messages in one millisecond, a clock that was set back). The spool is
    sent in the order of the names, and the end of a problem must not come before the problem."""
    last = max((int(p.name[:15]) for p in files if re.match(r"[0-9]{15}-", p.name)), default=-1)
    return max(int(t * 1000), last + 1)


def emit(event: str, severity: str, title: str, text: str, *, source: str = "swirlgate",
         only: str | None = None, spool: Path = SPOOL_DIR, state: Path = STATE_PATH,
         now: float | None = None, also: tuple[str, ...] = (), keep: bool = False,
         mono: float | None = None, boot: str | None = None,
         opens: str | None = None, answers: str | None = None) -> bool:
    """Queue one message. Returns True when it is in the spool; never raises and never blocks.

    `event` is one of config.NOTIFY_EVENTS, `severity` one of config.NOTIFY_SEVERITIES (anything else:
    nothing is queued). Control characters are stripped (a text keeps its newlines and tabs, a title is
    one line); a title is cut to 120 characters, a text to 2000. A spool of 200 files drops the message
    and counts it in state.json (`spool_dropped`).

    `also`: more event classes the message belongs to; a channel that wants any of them gets it, once (an
    action the brain started is `actions` and `brain`).

    `keep`: a message of a class the firewall itself bounds (the held-back notice, the brain's "kept busy"
    notice, its messages about an action or a host to isolate) is never suppressed, whatever its severity: it is
    counted and held like an urgent one.

    `mono` and `boot`: the reading of `bootclock.boottime` (it runs while the box is suspended: a message waits through
    a suspend) and the boot id the message's age is counted by while the box stays in this boot (`_age`); by default
    the box's own, and none when the caller gives `now` without them.

    `opens` and `answers`: a problem and its end, tied by a key of the caller's (KEY_RE), such as "ups-power". The
    sender records which channels it told of the problem; the message that `answers` the key goes to those channels
    whatever their min_severity (and is not suppressed), and to the others as any message of its severity does. So an
    end can be the `info` it is and still reach whoever was alarmed. Several messages may open one key.

    `only`: a channel name. The message goes to that channel alone and skips its event class and
    min_severity filters, and its `enabled` flag too: `notify-test` must work on a disabled channel."""
    try:
        if event not in config.NOTIFY_EVENTS or severity not in config.NOTIFY_SEVERITIES:
            return False
        title = shorten(_CTRL_LINE.sub(" ", str(title)).strip(), TITLE_MAX)
        text = shorten(_CTRL.sub("", str(text)).strip(), TEXT_MAX)
        source = _CTRL_LINE.sub(" ", str(source)).strip()[:64] or "swirlgate"
        if not title:
            return False
        t = time.time() if now is None else now
        top = SPOOL_MAX - (BOX_RESERVE if source.startswith("brain:") else 0)
        waiting = _spool_files(spool)
        if len(waiting) >= top:
            st = read_state(state)
            st["spool_dropped"] += 1
            _write(state, st, 0o640)
            return False
        msg = {"event": event, "severity": severity, "title": title, "text": text,
               "source": source, "at": _iso(t), "only": only if isinstance(only, str) else None,
               "done": []}
        extra = [e for e in also if e in config.NOTIFY_EVENTS and e != event]
        if extra:
            msg["also"] = extra
        if keep:
            msg["keep"] = True
        for name, key in (("opens", opens), ("answers", answers)):
            if isinstance(key, str) and KEY_RE.fullmatch(key):
                msg[name] = key
        if now is None or mono is not None:       # the age within this boot is the boot clock's, not the date's
            msg["boot"], msg["mono"] = boot if boot is not None else bootclock.boot_id(), \
                round(bootclock.boottime() if mono is None else mono, 3)
        _write(spool / f"{_next_stamp(waiting, t):015d}-{secrets.token_hex(4)}.json", msg, 0o660)
        return True
    except Exception:                                  # noqa: BLE001 — a notification never breaks its caller
        return False


def _secret(name: str, secrets_dir: Path) -> str | None:
    try:
        lines = (secrets_dir / f"{name}.secret").read_text().splitlines()
    except OSError:
        return None
    return (lines[0].strip() or None) if lines else None


def _scrub(text: str, hide: list[str]) -> str:
    """An error line for state.json: no secret, and no URL query (a webhook URL may carry a key there)."""
    for h in hide:
        if h:
            text = text.replace(h, "***")

    def bare(m: re.Match) -> str:
        u = urllib.parse.urlsplit(m.group(0))
        return urllib.parse.urlunsplit((u.scheme, u.netloc, u.path, "", ""))
    text = _URL.sub(bare, text)
    return _CTRL_LINE.sub(" ", text)[:ERROR_MAX]


def _request(ch: config.Notify, msg: dict, token: str | None, host: str) -> urllib.request.Request:
    if ch.kind == "telegram":
        body = {"chat_id": ch.chat, "text": f"{msg['title']}\n\n{msg['text']}".strip()}
        return urllib.request.Request(f"https://api.telegram.org/bot{token}/sendMessage",
                                      data=json.dumps(body).encode(), method="POST",
                                      headers={"Content-Type": "application/json"})
    body = {"title": msg["title"], "text": msg["text"], "severity": msg["severity"],
            "event": msg["event"], "source": msg["source"], "at": msg["at"], "host": host}
    headers = {"Content-Type": "application/json", "User-Agent": "swirlgate-notify"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return urllib.request.Request(ch.url, data=json.dumps(body).encode(), method="POST", headers=headers)


def _post(ch, msg, secrets_dir, opener, host) -> None:
    """Raises on any failure; the caller scrubs the exception's text."""
    token = _secret(ch.name, secrets_dir)
    if ch.kind == "telegram" and not token:
        raise RuntimeError("no secret set for this channel")
    req = _request(ch, msg, token, host)
    with opener(req, timeout=TIMEOUT) as resp:
        code = getattr(resp, "status", 200)
        if not 200 <= int(code) < 300:
            raise RuntimeError(f"HTTP {code}")


def still_open(told, t: float, boot: str) -> dict[str, list]:
    """Of a record `key -> [when, boot id]` what counts at `t` in the boot `boot`: all that this boot made, whatever became
    of the date since (a box that starts with an old one is set right by NTP), and of other boots what is younger than
    TOLD_S. A time ahead of `t` counts: a box without a battery clock comes back from a power cut with an old date."""
    out = {}
    for key, entry in told.items() if isinstance(told, dict) else ():
        at, made = entry if isinstance(entry, list) and len(entry) == 2 else (entry, "")
        if isinstance(at, (int, float)) and (t - at < TOLD_S or made and made == boot):
            out[key] = [at, made]
    return out


def _told(r: dict, t: float, boot: str) -> dict:
    """The problems this channel was told of and not yet of their end: key -> [when, boot id]."""
    return still_open(r.get("_told"), t, boot)


def _answers(r: dict, msg: dict, t: float, boot: str) -> bool:
    """Does the message close a problem this channel was told of?"""
    return msg.get("answers") in _told(r, t, boot)


def _note_told(r: dict, msg: dict, t: float, boot: str) -> bool:
    """After a delivery: remember a problem the channel now knows of, forget one it now knows is over. True when the
    record changed."""
    old, told = r.get("_told", {}), _told(r, t, boot)
    told.pop(msg.get("answers"), None)
    if msg.get("opens"):
        told[msg["opens"]] = [int(t), boot]
    r["_told"] = dict(sorted(told.items(), key=lambda x: x[1][0])[-TOLD_MAX:])
    return r["_told"] != old


def _wants(ch: config.Notify, msg: dict, answers: bool = False) -> bool:
    """`answers`: the message closes a problem the channel was told of, so its severity does not count."""
    if msg.get("only"):
        return ch.name == msg["only"]                  # a test message: no filters, not even `enabled`
    sev = config.NOTIFY_SEVERITIES
    events = [msg["event"], *(e for e in msg.get("also") or [] if isinstance(e, str))]
    return ch.enabled and any(e in ch.events for e in events) and (
        answers or sev.index(msg["severity"]) >= sev.index(ch.min_severity))


def _valid(msg) -> bool:
    return (isinstance(msg, dict) and msg.get("event") in config.NOTIFY_EVENTS
            and msg.get("severity") in config.NOTIFY_SEVERITIES
            and isinstance(msg.get("title"), str) and isinstance(msg.get("text"), str)
            and all(msg.get(k) is None or isinstance(msg[k], str) for k in ("opens", "answers")))


def _new_hour(r: dict, hour: int) -> None:
    r["_hour"], r["_count"], r["_urgent"], r["_burgent"], r["_heldany"] = hour, 0, 0, 0, False


def _held_urgent(spool: Path, ch: config.Notify, r: dict, t: float, boot: str) -> int:
    """Messages under the urgent ceiling waiting in the spool for this channel (held past its urgent ceiling, or not yet tried)."""
    n = 0
    for path in _spool_files(spool):
        try:
            msg = json.loads(path.read_text())
        except (OSError, ValueError):
            continue
        if _valid(msg) and (msg["severity"] == "urgent" or msg.get("keep") is True or _answers(r, msg, t, boot)) \
                and not msg.get("only") and _wants(ch, msg, _answers(r, msg, t, boot)) \
                and ch.name not in (msg.get("done") or []):
            n += 1
    return n


def _summary(r: dict, held: int, t: float) -> dict:
    """The hour's summary names what was suppressed, and says what was held and follows now."""
    parts = []
    pending = r.get("_pending", 0)
    if pending:
        titles = [str(x) for x in r.get("_titles") or []]
        named = ", ".join(f"\u201c{x}\u201d" for x in titles)
        rest = pending - len(titles)
        parts.append(f"{pending} more suppressed" + (f": {named}" if named else "")
                     + (f" and {rest} more" if named and rest > 0 else "") + ".")
    if held:
        parts.append(f"{held} urgent message{'s were' if held != 1 else ' was'} held past this channel's hourly "
                     "ceiling and follow now.")
    severity = "warn" if held or r.get("_pwarn") else "info"
    return {"event": "system", "severity": severity, "title": "swirlgate: messages held back",
            "text": shorten(" ".join(parts), TEXT_MAX), "source": "swirlgate", "at": _iso(t)}


LATE_AGO_MAX_S = 48 * 3600       # a longer wait than the spool holds a message: the clock stepped, the figure is not believed


def _late(msg: dict, age: float) -> dict:
    """A message that waited in the spool (a channel down for hours) says so, and how long ago it was queued, so an
    owner does not read an old state as now. A duration, never a clock time: a box whose clock was set wrong
    would print a date of the wrong year."""
    if age < LATE_S or msg.get("only"):
        return msg
    if age >= LATE_AGO_MAX_S:
        ago = "earlier"
    elif age < 2 * 3600:
        ago = f"{max(1, round(age / 60))} min ago"
    else:
        ago = f"{round(age / 3600)} h ago"
    return {**msg, "text": shorten(f"(Sent late: queued {ago}; the channel could not be reached until now.) "
                                   + str(msg.get("text", "")), TEXT_MAX)}


def _age(msg: dict, path: Path, t: float, now_given: bool, mono: float | None, boot: str | None) -> float:
    """How long a message has waited. In the boot that queued it, on the boot clock: a date set a year back or ahead
    (and corrected) neither expires it nor makes it wait for years. Across boots, by the dates it was stamped with."""
    queued, at = msg.get("mono"), msg.get("boot")
    if not now_given or mono is not None:
        here = bootclock.boot_id() if boot is None else boot
        mono = bootclock.boottime() if mono is None else mono
        if (isinstance(queued, (int, float)) and not isinstance(queued, bool) and isinstance(at, str) and at
                and at == here and 0 <= mono - queued):
            return mono - queued
    return t - (_parse_iso(msg.get("at")) or path.stat().st_mtime)


def _fold_silent_back(spool: Path, t: float) -> None:
    """"The brain is silent since ..." (urgent) and its "The brain is back" (info) both still in the
    spool, neither delivered anywhere (a channel was down through both): one info that says it happened and is over,
    instead of an urgent about a state that ended hours ago, beside its all-clear in the same second."""
    msgs = []
    for path in _spool_files(spool):
        try:
            m = json.loads(path.read_text())
        except (OSError, ValueError):
            continue
        if _valid(m) and not m.get("done") and m.get("event") == "brain":
            msgs.append((path, m))
    for i, (path, m) in enumerate(msgs):
        if not str(m.get("title", "")).startswith("The brain is silent since "):
            continue
        back = next(((p, b) for p, b in msgs[i + 1:] if str(b.get("title", "")).startswith("The brain is back")),
                    None)
        if back is None:
            continue
        start = str(m["title"]).removeprefix("The brain is silent since ").strip()
        end_at = _parse_iso(back[1].get("at"))
        end = time.strftime("%H:%M", time.localtime(end_at)) if end_at else "later"
        folded = {**m, "severity": "info", "title": f"The brain was silent from {start} to {end}",
                  "text": shorten(f"{m.get('text', '')} It is back since {end}: {back[1].get('text', '')}", TEXT_MAX)}
        folded.pop("keep", None)
        _write(path, folded, 0o660)
        back[0].unlink(missing_ok=True)
        return


def send(cfg: config.Config, opener: Callable = urllib.request.urlopen, now: float | None = None,
         spool: Path = SPOOL_DIR, state: Path = STATE_PATH, secrets_dir: Path = SECRET_DIR,
         host: str | None = None, mono: float | None = None, boot: str | None = None) -> dict:
    """Drain the spool once; returns the new state. `opener(request, timeout=…)` is a context manager
    giving a response with `.status` — urllib.request.urlopen, or a fake in tests."""
    t = time.time() if now is None else now
    now_given = now is not None
    here = boot if boot is not None else "" if now_given else bootclock.boot_id()      # as in emit: none with a given time
    host = host or socket.gethostname()
    st = read_state(state)
    chans = {c.name: c for c in cfg.notify}
    rec = {n: {**_blank_channel(), **st["channels"].get(n, {})} for n in chans}
    st["channels"] = rec
    hour = int(t // 3600)
    unsaid: set[tuple[str, str]] = set()               # (channel, key) of a problem that still waits in the spool
    failed: set[str] = set()                           # a channel that failed is left alone for this run

    def attempt(ch, msg) -> bool:
        r = rec[ch.name]
        try:
            _post(ch, msg, secrets_dir, opener, host)
        except Exception as e:                         # noqa: BLE001 — any failure keeps the message
            hide = [_secret(ch.name, secrets_dir) or "", ch.url or ""]
            r["last_error"] = _scrub(f"{type(e).__name__}: {e}", hide)
            r["last_error_at"] = _iso(t)
            failed.add(ch.name)
            return False
        r["last_success"] = _iso(t)
        r["sent"] += 1
        return True

    # The hour turned: tell each channel what the cap held back (the titles, not only a count).
    for n, ch in chans.items():
        r = rec[n]
        if r.get("_hour") == hour:
            continue
        held = _held_urgent(spool, ch, r, t, here) if ch.enabled and r.get("_heldany") else 0
        if (r.get("_pending", 0) > 0 or held) and ch.enabled:
            if not attempt(ch, _summary(r, held, t)):
                continue                               # still owed; tried again next run
            r["_pending"], r["_titles"], r["_pwarn"] = 0, [], False
            _new_hour(r, hour)
            r["_count"] = 1
        else:
            _new_hour(r, hour)

    _fold_silent_back(spool, t)
    for path in _spool_files(spool):
        try:
            msg = json.loads(path.read_text())
        except (OSError, ValueError):
            msg = None
        if not _valid(msg):
            path.unlink(missing_ok=True)
            continue
        done = [d for d in msg.get("done", []) if isinstance(d, str)]
        age = _age(msg, path, t, now_given, mono, boot)
        # The end of a problem waits behind its beginning: whether a channel is told of it depends on that delivery.
        behind = {n for n in chans if (n, msg.get("answers")) in unsaid}
        left = [c for n, c in chans.items()
                if _wants(c, msg, _answers(rec[n], msg, t, here) or n in behind) and n not in done]
        for ch in left[:]:
            r = rec[ch.name]
            if ch.name in failed or ch.name in behind:
                continue
            if r.get("_hour") != hour:
                _new_hour(r, hour)
            urgent = msg.get("severity") == "urgent" or msg.get("keep") is True or _answers(r, msg, t, here)
            brain = str(msg.get("source", "")).startswith("brain:")
            if not msg.get("only"):
                if urgent and (r.get("_urgent", 0) >= URGENT_CAP
                               or (brain and r.get("_burgent", 0) >= BRAIN_URGENT_CAP)):
                    r["_heldany"] = True
                    continue                           # held, not dropped: it goes first when the hour turns
                if not urgent and r["_count"] >= HOURLY_CAP:
                    r["_pending"] = r.get("_pending", 0) + 1
                    r["suppressed"] += 1
                    titles = r.setdefault("_titles", [])
                    if len(titles) < SUMMARY_TITLES:
                        titles.append(shorten(msg["title"], 60))
                    if msg.get("severity") != "info":
                        r["_pwarn"] = True
                    left.remove(ch)
                    continue
            if attempt(ch, _late(msg, age)):
                if msg.get("only"):
                    pass
                elif urgent:
                    r["_urgent"] = r.get("_urgent", 0) + 1
                    if brain:
                        r["_burgent"] = r.get("_burgent", 0) + 1
                else:
                    r["_count"] += 1
                done.append(ch.name)
                left.remove(ch)
                if (msg.get("opens") or msg.get("answers")) and _note_told(r, msg, t, here):
                    try:
                        _write(state, st, 0o640)       # at once: the next channel may hang while the power goes
                    except OSError:                    # a full disk: the message is delivered and must leave the spool
                        pass
        if msg.get("opens") and age < EXPIRY:
            unsaid |= {(c.name, msg["opens"]) for c in left}
        if not left:
            path.unlink(missing_ok=True)
        elif age >= EXPIRY:
            for ch in left:
                rec[ch.name]["dropped"] += 1
            path.unlink(missing_ok=True)
        elif done != msg.get("done", []):
            msg["done"] = done
            _write(path, msg, 0o660)
    _write(state, st, 0o640)
    return st


def status(cfg: config.Config, state: Path = STATE_PATH, spool: Path = SPOOL_DIR,
           secrets_dir: Path = SECRET_DIR) -> dict:
    """The sender's state with one entry per configured channel (zeros and nulls when never used),
    `"secret": bool` per channel (is there a secret file with a line in it) and `"spool"`: files waiting."""
    st = read_state(state)
    out = {}
    for c in cfg.notify:
        rec = {**_blank_channel(), **{k: v for k, v in st["channels"].get(c.name, {}).items()
                                       if not k.startswith("_")}}
        rec["secret"] = _secret(c.name, secrets_dir) is not None
        out[c.name] = rec
    return {"channels": out, "spool_dropped": st["spool_dropped"], "spool": len(_spool_files(spool))}


def sender_config(root: Path = Path("/")) -> tuple[config.Config | None, str]:
    """The configuration whose `[[notify]]` channels the sender uses, and where it came from. The moment the owner
    most needs a message (the box could not read its own config) must not be the moment the sender refuses to run,
    so, in this order:

      1. the file in /etc, when this version reads it;
      2. the config the box actually runs: the history entry a boot fell back to, else the newest confirmed entry
         of the history that this version reads;
      3. only when there is no such entry, the channels of the file in /etc read as plain TOML, each channel kept
         when it is valid on its own.

    A channel that is in none of these is never sent to. `(None, why)` when there is nothing to send with."""
    from swirlgate import apply
    paths = apply.Paths(root)
    try:
        text = paths.running.read_text()
    except OSError:
        text = ""
    blank = not text.strip()               # a missing or empty file loads as a config with no channels: not an answer
    if not blank:
        try:
            cfg, errors = config.loads(text)
            if not errors:
                return cfg, "the configuration"
        except (ValueError, TypeError):
            pass
    used = (apply.read_state(paths).get("boot_fallback") or {}).get("used")
    names = list(reversed(apply.history_names(paths)))
    if isinstance(used, str) and used in names:
        names.remove(used)
        names.insert(0, used)
    for name in names:
        try:
            cfg, errors = config.loads((paths.history / name).read_text())
        except (OSError, ValueError, TypeError):
            continue
        if not errors:
            return cfg, f"the confirmed configuration {name}"
    if blank:                              # nothing was ever confirmed either: a box with no configuration yet
        return config.loads("")[0], "the configuration"
    return _lenient_channels(text)


def _lenient_channels(text: str) -> tuple[config.Config | None, str]:
    try:
        raw = tomllib.loads(text).get("notify", [])
    except (ValueError, TypeError):
        return None, "no configuration can be read"
    kept = []
    for entry in raw if isinstance(raw, list) else []:
        if not isinstance(entry, dict):
            continue
        try:
            cfg, errors = config.loads(tomli_w.dumps({"notify": kept + [entry]}))
        except (ValueError, TypeError):
            continue
        if not errors:
            kept.append(entry)
    if not kept:
        return None, "no notification channel can be read"
    cfg, _ = config.loads(tomli_w.dumps({"notify": kept}))
    return cfg, "the notification channels in the configuration file"


def _uptime() -> float:
    try:
        return float(Path("/proc/uptime").read_text().split()[0])
    except (OSError, ValueError, IndexError):
        return float("inf")


def _network_missing(st: dict, since: float) -> bool:
    """Did a channel fail in the run that began at `since` because the host has no route at all yet?"""
    for rec in ((st or {}).get("channels") or {}).values():
        at, ok = _parse_iso(rec.get("last_error_at")), _parse_iso(rec.get("last_success"))
        if (at is not None and at >= int(since) and (ok is None or ok < at)
                and "Network is unreachable" in (rec.get("last_error") or "")):
            return True
    return False


def send_after_boot(cfg: config.Config, sleep: Callable[[float], None] = time.sleep,
                    uptime: Callable[[], float] = _uptime) -> dict:
    """`send`, and in the first minutes of a boot a few more tries while the network is not there yet. Bounded
    (RETRY_TRIES x RETRY_GAP) and silent but for one line at the end; the timer stays the retry after that."""
    for attempt in range(RETRY_TRIES + 1):
        began = time.time()
        st = send(cfg)
        if not _network_missing(st, began) or uptime() > RETRY_BOOT_WINDOW:
            return st
        if attempt < RETRY_TRIES:
            sleep(RETRY_GAP)
    print("the network is not reachable yet; the queued messages stay and are tried again every minute",
          file=sys.stderr)
    return st


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv != ["send"]:
        print("usage: python3 -m swirlgate.notify send", file=sys.stderr)
        return 2
    cfg, source = sender_config()
    if cfg is None:
        print(f"{source}; nothing sent", file=sys.stderr)
        return 0                          # not a failure of this unit: the unit that could not read it is the red one
    if source != "the configuration":
        print(f"the configuration in /etc cannot be read; sending with {source}", file=sys.stderr)
    send_after_boot(cfg)
    return 0


if __name__ == "__main__":
    sys.exit(main())
