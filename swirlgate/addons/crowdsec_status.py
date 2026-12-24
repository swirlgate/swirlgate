"""CrowdSec's state for the console (via `swirlgate-priv crowdsec-status`), and the one thing an admin
may change there: lifting a ban (`swirlgate-priv crowdsec-unban <ip>`).

Every number comes from `cscli … -o json`, run through `run(argv)` so the calls and the parsing are
testable without CrowdSec, root or a network. cscli's JSON is not swirlgate's format: field names have
moved between versions and a key can be absent. So only the fixed fields listed here are kept, a missing
one becomes None (the page shows an em dash), and nothing in this file raises at the caller: a part that
fails turns into one error line and the rest of the status still comes back.

Counts, not lists. With `community = "share"` CrowdSec holds tens of thousands of community decisions, far
too many for the console's socket: the helper keeps the box's own decisions, up to LOCAL_LIMIT of them, and
returns the community ones as a count. The per-list counts are read out of `cscli metrics` (its `decisions`
section), because asking for every community decision to count them costs ~835 ms and 6.7 MB of JSON. The
box's own bans come from `cscli decisions list` without `-a`, which is small.
"""
from __future__ import annotations

import json
import subprocess
import time
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from swirlgate import fsio, netparse

CSCLI = "cscli"
# A banned address is one row on the page; a thousand of them is a box under attack, so the list stops there
# and says how many there really are.
LOCAL_LIMIT = 200
# The origin CrowdSec gives a decision that came from the Central API (the community blocklist).
# Anything else ("crowdsec": this box's scenarios, "cscli": a decision an admin added) is local.
COMMUNITY_ORIGINS = frozenset({"capi", "blocklist", "lists"})
# The origin of a decision the Console pushed into this box through the Polling API. It is neither a
# community decision nor one of this box's own scenarios, so it is counted on its own.
CONSOLE_ORIGINS = frozenset({"console"})

# (part name, the cscli call). One call per part, so one failing call costs one error line.
# No -a/--all: with it cscli sends every community decision (see the module's text).
PARTS = (("decisions", [CSCLI, "decisions", "list", "-o", "json"]),
         ("alerts", [CSCLI, "alerts", "list", "-o", "json"]),
         ("metrics", [CSCLI, "metrics", "-o", "json"]),
         ("bouncers", [CSCLI, "bouncers", "list", "-o", "json"]))
SERVICE_ARGV = ["systemctl", "is-active", "crowdsec.service"]
CAPI_ARGV = [CSCLI, "capi", "status", "-o", "json"]
CONSOLE_ARGV = [CSCLI, "console", "status", "-o", "json"]

# Where the capi/console answers are kept. Those two calls ask CrowdSec's servers (~450 ms each) and the
# answer only changes when this box enrolls or reloads. The root helper answers one request and exits, so
# the cache is a file, not a process; root 0600 is enough. crowdsec-enroll and crowdsec-reload delete it.
CAPI_CACHE = "/run/swirlgate/crowdsec-capi.json"
CAPI_TTL = 300.0                                       # 5 minutes, for an OK answer
# An error answer is kept longer. `cscli capi status` is a Central API login, and the Central API can answer
# 403 to boxes behind one public address: each page view while it says no would be one more login. The page
# says when the answer was read; an admin's "check now" (`crowdsec-capi-check`) asks again, at most once a
# minute.
CAPI_ERROR_TTL = 600.0                                 # 10 minutes
CHECK_NOW_EVERY = 60.0                                 # "check now" bypasses the cache at most this often
# `cscli decisions delete` wants one address; --ip (not --scope) is what an Unban button means.
UNBAN_ARGV = [CSCLI, "--error", "decisions", "delete", "--ip"]

# cscli's metrics sections and their row keys, as best we know them: matched case-insensitively,
# exact first then as a substring, because the wording has changed between releases.
SOURCE_SECTIONS = ("datasources", "datasource")
READ_KEYS = ("lines read", "lines", "read", "total lines")
PARSED_KEYS = ("lines parsed", "parsed", "lines passed to the hub", "processed")
# Where a list can hide in cscli's answer: some calls answer a bare list, others an object.
LIST_KEYS = ("items", "data", "results", "decisions", "alerts", "bouncers")

Run = Callable[[list[str]], subprocess.CompletedProcess]


class BadAddress(ValueError):
    """The address an unban was asked for is not an address. Raised before cscli is reached."""


def _json(text: str) -> Any:
    try:
        return json.loads(text or "")
    except ValueError:
        return None


def _first_line(text: str) -> str:
    return next((line.strip() for line in (text or "").splitlines() if line.strip()), "")


def _rows(data: Any) -> list[dict]:
    """The answer's list of objects, wherever cscli put it. Not a list = no rows."""
    if isinstance(data, list):
        return [row for row in data if isinstance(row, dict)]
    if isinstance(data, dict):
        for key in LIST_KEYS:
            for name in (key, key.capitalize(), key.upper()):
                if isinstance(data.get(name), list):
                    return [row for row in data[name] if isinstance(row, dict)]
    return []


def _text(row: dict, *keys: str) -> str | None:
    for key in keys:
        value = row.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def _count(row: dict, *keys: str) -> int | None:
    """A number in a row, also when cscli sends it as a string ("42")."""
    for key in keys:
        value = row.get(key)
        if isinstance(value, bool):
            continue
        if isinstance(value, int):
            return value
        if isinstance(value, str):
            try:
                return int(value.strip())
            except ValueError:
                continue
    return None


def _pick(row: dict, keys: Iterable[str]) -> int | None:
    """A number from a metrics row by a key we half-know: exact (case-insensitive) first, then a key
    that contains it. Two tries, no wildcards: a wrong number is worse than a blank cell."""
    lower = {str(k).strip().lower(): v for k, v in row.items()}
    for want in keys:
        if want in lower:
            got = _count({want: lower[want]}, want)
            if got is not None:
                return got
    for want in keys:
        for key, value in lower.items():
            if want in key:
                got = _count({key: value}, key)
                if got is not None:
                    return got
    return None


def decisions(data: Any) -> list[dict]:
    """Decision rows, fixed fields only. cscli answers either the decisions themselves or one object
    per alert with its decisions inside; both are flattened, and a row with no address is dropped.

    `created_at` comes from the alert wrapper — each pull of a blocklist is one alert, so it is that
    list's arrival time. A bare decision row has none: None."""
    out = []
    for row in _rows(data):
        inside = row.get("decisions")
        if isinstance(inside, list):
            parts = [d for d in inside if isinstance(d, dict)]
            created = _text(row, "created_at")
        else:
            parts, created = [row], None
        for d in parts:
            value = _text(d, "value", "ip", "scope_value")
            if not value:
                continue
            out.append({"value": value,
                        "scope": _text(d, "scope"),
                        "origin": _text(d, "origin"),
                        "scenario": _text(d, "scenario"),
                        "type": _text(d, "type", "action"),
                        "duration": _text(d, "duration"),
                        "until": _text(d, "until", "expiration"),
                        "created_at": created})
    return out


def is_community(row: dict) -> bool:
    origin = (row.get("origin") or "").strip().lower()
    return origin in COMMUNITY_ORIGINS or origin.startswith("lists:")


def is_console(row: dict) -> bool:
    """A decision the CrowdSec Console pushed into this box. `is_community` says False for it —
    it is not a community decision — so the two counts have to be kept apart here."""
    return (row.get("origin") or "").strip().lower() in CONSOLE_ORIGINS


# The metrics `decisions` section's origins: `lists` is a blocklist the engine pulled, and the reason is
# the list's own name; `CAPI` is the community blocklist, which arrives under many reasons
# (ssh:bruteforce, tcp:scan, …) and is one row. Anything else (`crowdsec`, `cscli`) is this box's own
# decision, not a list.
LIST_ORIGIN = "lists"
CAPI_ORIGIN = "capi"


def metric_lists(data: Any) -> list[dict]:
    """The lists the page shows, from `cscli metrics`' `decisions` section:
    {"<reason>": {"<origin>": {"<action>": <count>}}}, e.g.

        {"firehol_greensnow": {"lists": {"ban": 1805}},
         "ssh:bruteforce":    {"CAPI":   {"ban": 12608}}}

    One row per list: a `lists` reason is that list; every CAPI reason adds to the one `community`
    row; other origins (this box's own scenarios) are not lists at all. `last` is always None here —
    metrics carries no time. community first, then by name. Numbers only: a reason whose
    count is not a number is skipped rather than guessed."""
    section = data.get("decisions") if isinstance(data, dict) else None
    if not isinstance(section, dict):
        return []
    totals: dict[str, int] = {}
    for reason, by_origin in section.items():
        if not isinstance(by_origin, dict):
            continue
        name = str(reason)
        for origin, by_action in by_origin.items():
            count = 0
            if isinstance(by_action, dict):
                for value in by_action.values():
                    if isinstance(value, bool) or not isinstance(value, int):
                        continue
                    count += value
            elif isinstance(by_action, int) and not isinstance(by_action, bool):
                count = by_action                  # an older cscli without the action level
            if not count:
                continue
            low = str(origin).strip().lower()
            if low == CAPI_ORIGIN:
                totals["community"] = totals.get("community", 0) + count
            elif low == LIST_ORIGIN:
                totals[name] = totals.get(name, 0) + count
    return [{"name": name, "count": count, "last": None}
            for name, count in sorted(totals.items(), key=lambda kv: (kv[0] != "community", kv[0]))]


def alert_counts(data: Any) -> list[dict]:
    """Alerts as one line per scenario: [{scenario, count}]. An alert without a scenario is not
    counted; its events_count is the number of log lines behind it (1 when cscli omits it)."""
    tally: dict[str, int] = {}
    for row in _rows(data):
        scenario = _text(row, "scenario", "scenario_hash")
        if not scenario:
            continue
        tally[scenario] = tally.get(scenario, 0) + (_count(row, "events_count", "count") or 1)
    return [{"scenario": s, "count": n} for s, n in sorted(tally.items(), key=lambda kv: (-kv[1], kv[0]))]


def sources(data: Any) -> list[dict]:
    """One line per acquisition source: lines read and lines parsed. The section and the row keys are
    matched loosely (see SOURCE_SECTIONS): a source we cannot read numbers for still gets a line."""
    if not isinstance(data, dict):
        return []
    out = []
    for key, section in data.items():
        if not isinstance(section, dict) or str(key).strip().lower() not in SOURCE_SECTIONS:
            continue
        for name, row in section.items():
            if isinstance(row, dict):
                out.append({"source": str(name), "read": _pick(row, READ_KEYS), "parsed": _pick(row, PARSED_KEYS)})
            else:
                out.append({"source": str(name), "read": _count({"v": row}, "v"), "parsed": None})
    return sorted(out, key=lambda s: s["source"])


def bouncers(data: Any) -> list[dict]:
    out = []
    for row in _rows(data):
        name = _text(row, "name", "custom_name", "bouncer")
        if not name:
            continue
        out.append({"name": name, "version": _text(row, "version", "apil_version"),
                    "last_pull": _text(row, "last_pull", "lastpull")})
    return sorted(out, key=lambda b: b["name"])


def enrolled(r: subprocess.CompletedProcess) -> bool | None:
    """`cscli console status -o json` → its `console.enrolled`, None when cscli did not answer that.

    `cscli capi status` never mentions the Console, while `cscli console status -o json` answers
    {"console": {"enrolled": …, "registered": …, "decision_management": …}, "sharing_options": {…}}.
    Enrolled turns true once the owner accepted the box at app.crowdsec.net (and crowdsec reloaded).
    `authenticated: false` means cscli could not log in to the Central API, and its `enrolled: false` then
    says nothing: that is None too."""
    if r.returncode != 0:
        return None
    data = _json(r.stdout)
    console = data.get("console") if isinstance(data, dict) else None
    if not isinstance(console, dict):
        return None
    # cscli learns the enrollment from its Central API login: when that login was refused (a 403 for the
    # box's public address) it answers authenticated false AND enrolled false, so an enrolled box would
    # read "not enrolled". Without the login it cannot know, so: unknown.
    if console.get("authenticated") is False:
        return None
    value = console.get("enrolled")
    return value if isinstance(value, bool) else None


def capi(r: subprocess.CompletedProcess) -> dict:
    """`cscli capi status`: {state, detail, enrolled}. state is "ok" or "error" — with community off
    in swirlgate's config the Central API is not registered, and that is what the page says, from the
    config. enrolled is None here; `status` fills it in from `cscli console status` (see `enrolled`)."""
    if r.returncode == 0:
        data = _json(r.stdout)
        detail = ""
        if isinstance(data, dict):
            detail = _text(data, "message", "status", "detail") or ""
        else:
            detail = _first_line(r.stdout)
        return {"state": "ok", "detail": detail, "enrolled": None}
    return {"state": "error",
            "detail": _first_line(r.stderr) or _first_line(r.stdout) or f"cscli exited {r.returncode}",
            "enrolled": None}


def refused(capi_state: dict | None) -> bool:
    """The Central API answered 403 Forbidden — it refused this box, usually for a while after too
    many logins from one public address. cscli words it as "403", "Forbidden" or both."""
    if not isinstance(capi_state, dict) or capi_state.get("state") != "error":
        return False
    detail = str(capi_state.get("detail") or "")
    return "403" in detail or "forbidden" in detail.lower()


def _attempt(run: Run, argv: list[str]) -> tuple[str, Any]:
    """One cscli call, turned into (kind, value): "done" with the answer itself (a CompletedProcess,
    whatever its exit code — what it means is the caller's business), "missing" when cscli is not on
    the box at all, "error" with the reason it could not run at all. Never raises: the calls run in
    threads, where an exception would only surface when the result is read."""
    try:
        return "done", run(argv)
    except FileNotFoundError:
        return "missing", None
    except subprocess.TimeoutExpired:
        return "error", "cscli gave no answer in time"
    except OSError as e:
        return "error", f"cscli could not run ({e.strerror or e})"


def read_cache(cache: Path, now: Callable[[], float] = time.time) -> dict | None:
    """The kept capi/console answer as {capi, enrolled, at}, when the file holds one that is still fresh:
    an OK answer for CAPI_TTL, an error answer for CAPI_ERROR_TTL. Anything unreadable, half-written or
    older is no answer."""
    entry = _entry(cache)
    if entry is None:
        return None
    ttl = CAPI_TTL if entry["capi"].get("state") == "ok" else CAPI_ERROR_TTL
    if now() - entry["at"] >= ttl:
        return None
    return entry


def _entry(cache: Path) -> dict | None:
    """The cache file as {capi, enrolled, at}, whatever its age; None when it holds no answer."""
    try:
        entry = json.loads(Path(cache).read_text())
    except (OSError, ValueError):
        return None
    if not isinstance(entry, dict) or not isinstance(entry.get("capi"), dict):
        return None
    at = entry.get("at")
    if isinstance(at, bool) or not isinstance(at, (int, float)):
        return None
    return {"capi": entry["capi"], "enrolled": entry.get("enrolled"), "at": float(at)}


def write_cache(cache: Path, state: dict, enrolled_state: Any, at: float) -> None:
    """Keep the two answers for the next page load, at root 0600. Best effort: a cache that cannot be
    written (a read-only /run, the disk full) only means the next status() asks again."""
    cache = Path(cache)
    try:
        fsio.atomic_write(cache, json.dumps({"at": at, "capi": state, "enrolled": enrolled_state}), mode=0o600)
    except OSError:
        pass


def clear_cache(cache: Path | str = CAPI_CACHE) -> None:
    """Forget the kept answer — what crowdsec-enroll and crowdsec-reload do, so the page shows the
    new state right after them instead of the one from before the change."""
    try:
        Path(cache).unlink(missing_ok=True)
    except OSError:
        pass


def service_state(run: Run) -> str:
    """crowdsec.service's state as `systemctl is-active` prints it ("active", "inactive", "failed", …),
    or "unknown" when systemctl said nothing or could not run. Never raises."""
    try:
        r = run(SERVICE_ARGV)
    except (OSError, subprocess.TimeoutExpired):       # FileNotFoundError is an OSError
        return "unknown"
    return (r.stdout or "").strip() or "unknown"


def status(run: Run, cache: Path | str | None = None, now: Callable[[], float] = time.time,
           fresh: bool = False) -> dict:
    """CrowdSec's state for the console. Never raises: whatever cannot be had is missing or an error
    line in `errors`.

    The service is asked first: with crowdsec installed but not running, every cscli call retries its
    connection to the Local API for minutes, all in parallel, and the root helper's socket cuts the request
    at 120 s. So anything but "active" answers at once with `running: False` and one error line, without a
    cscli call and without touching the capi cache.

    Every cscli call goes out at once: one after another they add up to ~2.5 s, and the two that ask
    CrowdSec's servers are the slow ones. `cache` is where the capi/console answer is kept (the caller
    passes paths.real(CAPI_CACHE), so a test's root keeps it in a tmp dir); `now` is the clock the cache age
    is read against (the tests fake it).

    `capi_checked` is when the Central API answer shown was read (epoch seconds, None before any), and
    `fresh` is the admin's "check now": it skips the kept answer, unless that one was read less than
    CHECK_NOW_EVERY ago, so the button costs at most one Central API login a minute."""
    out: dict = {"errors": [], "bans": [], "local_count": 0, "community_count": 0, "console_count": 0,
                 "lists": [], "alerts": [], "sources": [], "bouncers": [], "capi": {}, "running": False,
                 "capi_checked": None}
    state = service_state(run)
    if state != "active":
        out["errors"].append(f"CrowdSec is not running (crowdsec.service is {state})")
        return out
    out["running"] = True
    cache = Path(CAPI_CACHE) if cache is None else Path(cache)
    kept = read_cache(cache, now)
    if fresh:
        last = _entry(cache)
        if last is None or now() - last["at"] >= CHECK_NOW_EVERY:
            kept = None
        elif kept is None:
            kept = last                 # pressed again within the minute: the answer read just now
    with ThreadPoolExecutor(max_workers=len(PARTS) + 2) as pool:
        local = [(name, pool.submit(_attempt, run, argv)) for name, argv in PARTS]
        capi_f = console_f = None
        if kept is None:
            capi_f = pool.submit(_attempt, run, CAPI_ARGV)
            console_f = pool.submit(_attempt, run, CONSOLE_ARGV)

        for name, future in local:
            kind, value = future.result()
            if kind == "missing":
                out["errors"].append("cscli is not here: CrowdSec is not installed, or its CLI is not on PATH")
                return out
            if kind == "error":
                out["errors"].append(f"{name}: {value}")
                continue
            if value.returncode:
                out["errors"].append(f"{name}: {_first_line(value.stderr) or f'cscli exited {value.returncode}'}")
                continue
            data = _json(value.stdout)
            if data is None:
                # cscli prints nothing at all when there is nothing to list; anything that is neither
                # JSON nor blank is its own error.
                if value.stdout.strip():
                    out["errors"].append(f"{name}: cscli's answer is not JSON")
                data = []
            if name == "decisions":
                # Without -a this is the box's own decisions only: small, and what the Bans table shows.
                # A Console decision is one of these rows too (not a community decision): it is listed
                # and counted with the box's own, and counted again on its own below.
                rows = decisions(data)
                out["console_count"] = sum(1 for row in rows if is_console(row))
                out["local_count"] = sum(1 for row in rows if not is_community(row))
                out["bans"] = [row for row in rows if not is_community(row)][:LOCAL_LIMIT]
            elif name == "alerts":
                out["alerts"] = alert_counts(data)
            elif name == "metrics":
                out["sources"] = sources(data)
                out["lists"] = metric_lists(data)
                # The community total is the sum of those rows.
                out["community_count"] = sum(entry["count"] or 0 for entry in out["lists"])
            else:
                out["bouncers"] = bouncers(data)

        if kept is not None:
            out["capi"] = dict(kept["capi"], enrolled=kept["enrolled"])
            out["capi_checked"] = kept["at"]
        else:
            capi_kind, capi_r = capi_f.result()
            if capi_kind == "missing":
                out["errors"].append("cscli is not here: CrowdSec is not installed, or its CLI is not on PATH")
                return out
            if capi_kind == "error":
                # cscli itself could not run or timed out: no answer to keep, the next call asks again
                out["capi"] = {"state": "error", "detail": capi_r, "enrolled": None}
            else:
                state = capi(capi_r)
                console_kind, console_r = console_f.result()
                # a console call that could not run at all says nothing about enrollment: None
                got = None if console_kind != "done" else enrolled(console_r)
                out["capi"] = dict(state, enrolled=got)
                # Every answer the Central API gave is kept: an OK for 5 minutes, an error (a 403,
                # expired credentials) for 10, since asking on every page view while it says no is a login
                # each time. crowdsec-enroll, crowdsec-reload and an Apply that restarts the engine
                # clear the file.
                at = now()
                write_cache(Path(cache), state, got, at)
                out["capi_checked"] = at
    return out


def unban(addr: str, run: Run) -> dict:
    """Lift every decision for one address. The address is parsed first (netparse.parse_addr): nothing
    that is not an address ever reaches cscli, so the argument cannot become an option or a pattern.

    {ok, ip, family} with `detail` (what cscli said) or, when it failed, `error`. Raises BadAddress for a value
    that is not an address."""
    text = (addr or "").strip()
    try:
        ip = netparse.parse_addr(text)           # plain text only: no zone id into cscli's argument
    except ValueError:
        raise BadAddress(f"not an IP address: {text!r}") from None
    argv = [*UNBAN_ARGV, str(ip)]
    try:
        r = run(argv)
    except FileNotFoundError:
        return {"ok": False, "ip": str(ip), "family": ip.version,
                "error": "cscli is not here: CrowdSec is not installed, or its CLI is not on PATH"}
    except subprocess.TimeoutExpired:
        return {"ok": False, "ip": str(ip), "family": ip.version, "error": "cscli gave no answer in time"}
    except OSError as e:
        return {"ok": False, "ip": str(ip), "family": ip.version,
                "error": f"cscli could not run ({e.strerror or e})"}
    detail = _first_line(r.stdout)
    if r.returncode:
        return {"ok": False, "ip": str(ip), "family": ip.version,
                "error": _first_line(r.stderr) or detail or f"cscli exited {r.returncode}"}
    return {"ok": True, "ip": str(ip), "family": ip.version, "detail": detail}
