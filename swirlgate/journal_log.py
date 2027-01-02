"""The journal for the console's Status → Logs page (via `swirlgate-priv journal`, read-only helper).

The console's user is not in systemd-journal and never reads the journal itself; this verb does, like
`dns-queries`: journalctl with `-o json`, parsed here, no shell. Every argument is checked against a
closed list:

  boot      `this` (the running boot) or `previous` (the one before). The console's socket refuses an
            argument that starts with `-`, so `-1` cannot cross it; the page's `0` / `-1` map to these.
  priority  `warning` (warning and worse, the default), `info` (info and worse), `all` (debug too)
  source    `swirlgate` (units swirlgate-*), `uplink`, `kernel` (journalctl -k), `all`

`uplink` is the PPPoE sessions only: swirlgate-pppoe.service, or swirlgate-pppoe@<network>.service for each when
there are several (pppd's own lines are in the unit's cgroup). systemd-networkd's
lines for the uplink cannot be selected cleanly by unit: networkd is one unit for every link, and the
interface is only a prefix inside the message text. The answer says so (`includes`).

At most 2000 entries, the newest first; `cut` says there were more. Each message is untrusted text (DHCP
host names, peer data): control characters go, it is cut at 2000 characters, and anything that could be a
secret is blanked first (`redact`). The console's template escapes it; the MCP never gets this verb."""
from __future__ import annotations

import json
import re
import subprocess
import unicodedata
from collections.abc import Callable
from datetime import datetime

BOOTS = {"this": "0", "previous": "-1"}
PRIORITIES = {"warning": "warning", "info": "info", "all": None}
SOURCES = ("swirlgate", "uplink", "kernel", "all")
MAX_ENTRIES = 2000
MAX_MESSAGE = 2000
MAX_BYTES = 3_000_000          # of JSON: the socket's answer is capped (8 MB) after it is escaped again
NAMES = ("emerg", "alert", "crit", "err", "warning", "notice", "info", "debug")
FIELDS = "MESSAGE,PRIORITY,SYSLOG_IDENTIFIER,_SYSTEMD_UNIT,_PID"
UPLINK_UNITS = ("swirlgate-pppoe.service", "swirlgate-pppoe@*.service")
UPLINK_INCLUDES = ["swirlgate-pppoe"]       # systemd-networkd's lines cannot be selected by unit alone
HIDDEN = "[hidden]"

# What could carry a secret, whichever program wrote it. Covers what swirlgate logs
# (pppd with `hide-password`, swirlgate-notify's scrubbed errors, the sender and brain's URLs and
# tokens, the console's login lines), and kept broad because the journal also holds add-ons' and
# the OS's lines.
_AUTH_LINE = re.compile(r"\b(PAP|CHAP)\b.*\b(AuthReq|Response|Challenge|password|secret)\b|"
                        r"\bpassword\b.*\b(PAP|CHAP)\b|PRIVATE KEY", re.I)
_PAIR = re.compile(r"(?i)\b(pass(?:word|wd|phrase)?|secret|token|psk|pre-?shared[- ]?key|api[-_ ]?key|"
                   r"authorization|credentials?|private[-_ ]?key)\b(\s*[=:]\s*)"
                   r"(\"[^\"]*\"|'[^']*'|[^\s&]+)")
_QUOTED = re.compile(r"(?i)\b(password|passwd|secret)(\s+)(\"[^\"]*\"|'[^']*')")      # pppoe.secret's own form
_URL_USER = re.compile(r"(?i)(\b[a-z][a-z0-9+.-]*://)[^/\s:@]*:[^/\s@]*@")
_URL_QUERY = re.compile(r"(?i)([?&](?:token|key|apikey|api_key|secret|password|pass|auth|access_token|sig|signature)=)[^&\s#]*")
_BOT = re.compile(r"(?i)\bbot\d{5,}:[A-Za-z0-9_-]{20,}")
_BEARER = re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}")
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*")


def redact(text: str) -> str:
    """The message with whatever could be a secret blanked. A pppd authentication exchange or a private
    key is blanked as a whole; key=value pairs, URL credentials, tokens and bearer headers in place."""
    if _AUTH_LINE.search(text):
        return "[hidden: authentication or key material]"
    text = _URL_USER.sub(lambda m: m[1] + HIDDEN + "@", text)
    text = _URL_QUERY.sub(lambda m: m[1] + HIDDEN, text)
    text = _BOT.sub("bot" + HIDDEN, text)
    text = _BEARER.sub(lambda m: m[1] + " " + HIDDEN, text)
    text = _JWT.sub(HIDDEN, text)
    text = _QUOTED.sub(lambda m: m[1] + m[2] + HIDDEN, text)
    return _PAIR.sub(lambda m: m[1] + m[2] + HIDDEN, text)


def clean(text: str, limit: int) -> str:
    """No control characters (a newline or tab becomes a space), at most `limit` characters."""
    out = "".join(" " if c in "\n\r\t" else c for c in text
                  if c in "\n\r\t" or unicodedata.category(c) not in ("Cc", "Cf", "Cs", "Zl", "Zp"))
    return out[:limit]


def text_of(value) -> str:
    """A journal field: a string, or (binary / not UTF-8) an array of byte values."""
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        if value and isinstance(value[0], list):          # a field that appeared more than once
            value = value[0]
        try:
            return bytes(value).decode("utf-8", errors="replace")
        except (TypeError, ValueError):
            return ""
    return "" if value is None else str(value)


def entry(doc: dict) -> dict | None:
    try:
        stamp = int(text_of(doc.get("__REALTIME_TIMESTAMP")))
        when = datetime.fromtimestamp(stamp / 1_000_000).astimezone().isoformat(timespec="seconds")
    except (ValueError, OverflowError, OSError):
        return None
    pri = text_of(doc.get("PRIORITY"))
    unit = text_of(doc.get("_SYSTEMD_UNIT")) or text_of(doc.get("SYSLOG_IDENTIFIER"))
    pid = text_of(doc.get("_PID"))
    return {"time": when,
            "priority": NAMES[int(pri)] if pri.isdigit() and int(pri) < 8 else "info",
            "unit": clean(unit, 100),
            "pid": int(pid) if pid.isdigit() else None,
            "message": clean(redact(clean(text_of(doc.get("MESSAGE")), 10 * MAX_MESSAGE)), MAX_MESSAGE)}


def command(boot: str, priority: str, source: str) -> list[str]:
    cmd = ["journalctl", "--no-pager", "-q", "-o", "json", f"--output-fields={FIELDS}", "-r",
           "-n", str(MAX_ENTRIES + 1), f"--boot={BOOTS[boot]}"]
    if PRIORITIES[priority]:
        cmd += ["-p", PRIORITIES[priority]]
    if source == "swirlgate":
        cmd += ["-u", "swirlgate-*"]
    elif source == "uplink":
        for u in UPLINK_UNITS:
            cmd += ["-u", u]
    elif source == "kernel":
        cmd += ["-k"]
    return cmd


def status(run: Callable[[list[str]], subprocess.CompletedProcess], boot: str = "this",
           priority: str = "warning", source: str = "swirlgate") -> dict:
    out = {"boot": boot, "priority": priority, "source": source, "limit": MAX_ENTRIES, "available": True,
           "count": 0, "cut": False, "entries": [], "untrusted": ["entries[].unit", "entries[].message"]}
    if source == "uplink":
        out["includes"] = UPLINK_INCLUDES
    try:
        if boot == "previous":
            boots = run(["journalctl", "--no-pager", "-q", "--list-boots"])
            if boots.returncode != 0:
                return {**out, "error": "journalctl failed"}
            if len([ln for ln in boots.stdout.splitlines() if ln.strip()]) < 2:
                return {**out, "available": False}      # volatile logs, or a journal that is new
        r = run(command(boot, priority, source))
    except (OSError, subprocess.SubprocessError, ValueError):
        return {**out, "error": "journalctl did not run"}
    if r.returncode != 0:
        return {**out, "error": "journalctl failed"}
    size = 0
    for line in r.stdout.splitlines():
        try:
            doc = json.loads(line)
        except ValueError:
            continue
        e = entry(doc) if isinstance(doc, dict) else None
        if e is None:
            continue
        size += len(json.dumps(e))
        if len(out["entries"]) >= MAX_ENTRIES or size > MAX_BYTES:
            out["cut"] = True
            break
        out["entries"].append(e)
    out["count"] = len(out["entries"])
    return out


def main_args(args: list[str]) -> tuple[str, str, str] | None:
    """`journal BOOT PRIORITY SOURCE` for swirlgate-priv: None when an argument is not on its list."""
    if len(args) != 3 or args[0] not in BOOTS or args[1] not in PRIORITIES or args[2] not in SOURCES:
        return None
    return args[0], args[1], args[2]


def to_text(doc: dict) -> str:
    """The same selection as plain text for the download: a header, then one line per entry."""
    head = (f"# swirlgate journal: boot={doc.get('boot')} priority={doc.get('priority')} "
            f"source={doc.get('source')} entries={doc.get('count', 0)}"
            + (f" (cut at {doc.get('limit')}, newest first)" if doc.get("cut") else " (newest first)"))
    rows = [f"{e['time']} {e['priority']:<7} {e['unit']}" + (f"[{e['pid']}]" if e.get("pid") else "")
            + f": {e['message']}" for e in doc.get("entries", [])]
    return "\n".join([head, *rows]) + "\n"
