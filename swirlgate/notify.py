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
import urllib.parse
import urllib.request
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path

from swirlgate import config, fsio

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


def emit(event: str, severity: str, title: str, text: str, *, source: str = "swirlgate",
         only: str | None = None, spool: Path = SPOOL_DIR, state: Path = STATE_PATH,
         now: float | None = None, also: tuple[str, ...] = (), keep: bool = False) -> bool:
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
        if len(_spool_files(spool)) >= top:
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
        _write(spool / f"{int(t * 1000):015d}-{secrets.token_hex(4)}.json", msg, 0o660)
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


def _wants(ch: config.Notify, msg: dict) -> bool:
    if msg.get("only"):
        return ch.name == msg["only"]                  # a test message: no filters, not even `enabled`
    sev = config.NOTIFY_SEVERITIES
    events = [msg["event"], *(e for e in msg.get("also") or [] if isinstance(e, str))]
    return ch.enabled and any(e in ch.events for e in events) and sev.index(msg["severity"]) >= sev.index(ch.min_severity)


def _valid(msg) -> bool:
    return (isinstance(msg, dict) and msg.get("event") in config.NOTIFY_EVENTS
            and msg.get("severity") in config.NOTIFY_SEVERITIES
            and isinstance(msg.get("title"), str) and isinstance(msg.get("text"), str))


def _new_hour(r: dict, hour: int) -> None:
    r["_hour"], r["_count"], r["_urgent"], r["_burgent"], r["_heldany"] = hour, 0, 0, 0, False


def _held_urgent(spool: Path, ch: config.Notify) -> int:
    """Urgent messages waiting in the spool for this channel (held past its urgent ceiling, or not yet tried)."""
    n = 0
    for path in _spool_files(spool):
        try:
            msg = json.loads(path.read_text())
        except (OSError, ValueError):
            continue
        if _valid(msg) and (msg["severity"] == "urgent" or msg.get("keep") is True) and not msg.get("only") \
                and _wants(ch, msg) \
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


def _late(msg: dict, age: float) -> dict:
    """A message that waited in the spool (a channel down for hours) says so, and when it was
    queued, so an owner does not read an old state as now."""
    if age < LATE_S or msg.get("only"):
        return msg
    at = _parse_iso(msg.get("at"))
    when = time.strftime("%Y-%m-%d %H:%M", time.localtime(at)) if at else "earlier"
    return {**msg, "text": shorten(f"(Sent late: queued at {when}; the channel could not be reached until now.) "
                                   + str(msg.get("text", "")), TEXT_MAX)}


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
         host: str | None = None) -> dict:
    """Drain the spool once; returns the new state. `opener(request, timeout=…)` is a context manager
    giving a response with `.status` — urllib.request.urlopen, or a fake in tests."""
    t = time.time() if now is None else now
    host = host or socket.gethostname()
    st = read_state(state)
    chans = {c.name: c for c in cfg.notify}
    rec = {n: {**_blank_channel(), **st["channels"].get(n, {})} for n in chans}
    st["channels"] = rec
    hour = int(t // 3600)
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
        held = _held_urgent(spool, ch) if ch.enabled and r.get("_heldany") else 0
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
        age = t - (_parse_iso(msg.get("at")) or path.stat().st_mtime)
        left = [c for n, c in chans.items() if _wants(c, msg) and n not in done]
        for ch in left[:]:
            r = rec[ch.name]
            if ch.name in failed:
                continue
            if r.get("_hour") != hour:
                _new_hour(r, hour)
            urgent = msg.get("severity") == "urgent" or msg.get("keep") is True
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


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv != ["send"]:
        print("usage: python3 -m swirlgate.notify send", file=sys.stderr)
        return 2
    cfg, errors = config.load()
    if errors:
        print("config has errors; nothing sent", file=sys.stderr)
        return 2
    send(cfg)
    return 0


if __name__ == "__main__":
    sys.exit(main())
