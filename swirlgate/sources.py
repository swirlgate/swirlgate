"""Every source the box downloads on a schedule, as rows of one shape.

A source is what the box fetches from a URL on a timer: the DNS block list feeds, the `[[block_feed]]` lists, the GeoIP
database, the Suricata rule sources, the `[[zeek.intel]]` feeds. Each kind fetches in its own way and keeps its own state; a reader here turns that
state into rows. `swirlgate-priv sources-status` prints them, templates/_sources.html shows them and the doctor's
`sources` check judges them, so a new kind is a reader in READERS and a line in PLACES.

A row (`row` makes it; it says nothing about what a source holds):
  kind       one of READERS
  name       the source's name within its kind
  url        where it comes from, without user info, query and fragment; null when that is not known
  on         does the box fetch it
  interval   seconds between two fetches; null for a list that comes with the package and is never fetched
  updated    when it last arrived, or was last found unchanged (epoch seconds); null for never
  entries    how many entries it has; null where the kind has no such number
  error      why the last fetch failed; null when it did not. Never holds a URL's query or a credential
  error_at   when that was (epoch seconds); null when not known
  secret     true: its credential is stored; false: it needs one and none is stored; null: it takes none

Root reads this: the state files name the sources' addresses, and some are closed to other users."""
from __future__ import annotations

import hashlib
import json
import re
import subprocess
import urllib.parse
from collections.abc import Callable
from pathlib import Path

from swirlgate import blockfeed, blocklist, config, geoip, journal_log, source_secret, suricata_prep, urltext, zeek_intel
from swirlgate.modules import suricata

Run = Callable[[list[str]], subprocess.CompletedProcess]
DAY = 86400
# A source fetched every minute is late after more than two: one run may itself take this long (TimeoutStartSec= of the
# units that fetch).
LATE_FLOOR = 900
ERROR_LEN = 200
GEOIP_NAME = "DB-IP Lite"


def shown(url: str | None) -> str | None:
    """A URL as a row carries it. One so malformed that its parts cannot be told apart is not shown."""
    if url is None or blocklist.is_builtin(url):
        return url
    try:
        u = urllib.parse.urlsplit(url)
        host = u.netloc.rpartition("@")[2]
    except ValueError:
        return urltext.HIDDEN
    if not u.scheme or not host or "@" in u.path + u.query + u.fragment:
        return urltext.HIDDEN
    return f"{u.scheme}://{host}{u.path}"


def _number(value) -> int | None:
    return int(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def row(kind: str, name: str, *, url: str | None = None, on: bool = True, interval: int | None = DAY, updated=None,
        entries=None, error: str | None = None, error_at=None, secret: bool | None = None) -> dict:
    return {"kind": kind, "name": name, "url": shown(url), "on": on, "interval": interval, "updated": _number(updated),
            "entries": _number(entries), "error": str(error)[:ERROR_LEN] if error else None,
            "error_at": _number(error_at) if error else None, "secret": secret}


def from_record(kind: str, name: str, rec, **kw) -> dict:
    """A row from the record blockfeed.py and geoip.py keep per source: `ok`, `tried`, `entries`, `error`."""
    rec = rec if isinstance(rec, dict) else {}
    return row(kind, name, updated=rec.get("ok"), entries=rec.get("entries"), error=rec.get("error"),
               error_at=rec.get("tried"), **kw)


def _mtime(path: Path) -> float | None:
    try:
        return path.stat().st_mtime
    except OSError:
        return None


def _feeds(kind: str, feeds: list, state_file: Path, root: Path) -> list[dict]:
    state = blockfeed.read_state(root / state_file.relative_to("/")) if feeds else {}
    out = []
    for f in feeds:
        rec = state.get(f.name) if isinstance(state.get(f.name), dict) else {}
        if rec.get("url", f.url) != f.url:         # what the address before an edit gave says nothing about this one
            rec = {}
        secret = None if f.auth is None else source_secret.stored_at(root, kind, f.name) is not None
        out.append(from_record(kind, f.name, rec, url=f.url, on=getattr(f, "enabled", True),
                               interval=config.every_seconds(f.every), secret=secret))
    return out


def _block_feeds(cfg: config.Config, root: Path, run: Run) -> list[dict]:
    return _feeds(source_secret.BLOCK_FEED, cfg.block_feeds, blockfeed.STATE, root)


def _zeek_intel(cfg: config.Config, root: Path, run: Run) -> list[dict]:
    return _feeds(source_secret.ZEEK_INTEL, config.zeek_intel(cfg), zeek_intel.STATE, root)


def _dns_feeds(cfg: config.Config, root: Path, run: Run) -> list[dict]:
    if not cfg.dns.feed:
        return []
    records = blocklist.read_state(root).get("feeds")
    records = records if isinstance(records, dict) else {}
    written = _mtime(root / blocklist.STATE.relative_to("/"))
    in_policy = {name for p in cfg.dns.policy for name in p.feeds}
    out = []
    for f in cfg.dns.feed:
        rec = records.get(f.name) if isinstance(records.get(f.name), dict) else {}
        if rec.get("url", f.url) != f.url:
            rec = {}
        updated, error = rec.get("fetched_at"), rec.get("error")
        if error == blocklist.NOT_YET:
            error = None
        if not f.enabled:
            # Fetched for a policy, it is in no record: its cache says when it last arrived.
            updated, error, rec = None, None, {}
            if f.name in in_policy:
                updated = _mtime(root / blocklist.CACHE_DIR.relative_to("/") / f"{f.name}.names")
        out.append(row("dns_feed", f.name, url=f.url, on=f.enabled or f.name in in_policy,
                       interval=None if blocklist.is_builtin(f.url) else DAY, updated=updated,
                       entries=rec.get("entries") if updated else None, error=error, error_at=written))
    return out


def _geoip(cfg: config.Config, root: Path, run: Run) -> list[dict]:
    if cfg.geoip is None:
        return []
    rec = blockfeed.read_state(root / geoip.STATE.relative_to("/")).get(geoip.NAME)
    rec = rec if isinstance(rec, dict) else {}
    return [from_record("geoip", GEOIP_NAME, rec, url=rec.get("source") or geoip.BASE,
                        interval=config.every_seconds(cfg.geoip.every))]


# suricata-update keeps no record of a download. What it leaves: the file of each source in its cache, whose time it
# sets at a download and when the vendor's checksum says nothing changed; the unit's result; its lines in the journal
# (a download that fails is one line there, and the job goes on with the cached file and succeeds).
_UPDATE = Path(suricata_prep.UPDATE_DIR)
_CACHED = re.compile(r"[0-9a-f]{32}-(?P<base>.+)")
_PARAM = re.compile(r"%\([^)]*\)s")
_FAILED = re.compile(r"Failed to fetch (?P<url>\S+?)(?:, will use latest cached version)?: (?P<why>.*)")
# The index the tool brings along is inside its Python package; without a downloaded one, this is the address known here.
_ET_OPEN = "https://rules.emergingthreats.net/open/suricata-%(__version__)s/emerging.rules.tar.gz"
_FAIL_LINES = 100


def _read(path: Path) -> str:
    try:
        return path.read_text(errors="replace")
    except OSError:
        return ""


def _yaml_value(text: str, key: str) -> str | None:
    """A `key: value` line of the plain YAML suricata-update writes. Its parser is that package's dependency, not ours."""
    m = re.search(rf"^ *{re.escape(key)}: *['\"]?([^'\"\s]+)['\"]? *$", text, re.M)
    return m[1] if m else None


def _enabled_by_hand(root: Path) -> dict[str, str | None]:
    """name -> its own url, if it has one, of every source enabled in suricata-update itself."""
    out = {}
    for p in sorted((root / _UPDATE / "sources").glob("*.yaml")):
        text = _read(p)
        if (name := _yaml_value(text, "source")) and suricata.SOURCE_NAME.match(name):
            out[name] = _yaml_value(text, "url")
    return out


def _index_url(index: str, name: str) -> str | None:
    m = re.search(rf"^  ['\"]?{re.escape(name)}['\"]?: *\n(?P<body>(?:(?:    .*)?\n)*)", index, re.M)
    return (_yaml_value(m["body"], "url") if m else None) or (_ET_OPEN if name == "et/open" else None)


def _pattern(template: str) -> re.Pattern:
    """What matches an address made from `template`, whose `%(name)s` places hold a version or a vendor's code."""
    return re.compile(r"\S*".join(re.escape(part) for part in _PARAM.split(template)))


def _arrived(cached: dict[str, float], template: str | None) -> float | None:
    if template is None:                 # which file is this source's is not known: that the job reached any is
        return max(cached.values(), default=None)
    base = template.rpartition("/")[2].partition("?")[0]
    if "%(" not in template:
        digest = hashlib.md5(template.encode(), usedforsecurity=False).hexdigest()
        return cached.get(f"{digest}-{base}")
    want = _pattern(base)
    return max((at for name, at in cached.items() if want.fullmatch(_CACHED.fullmatch(name)["base"])), default=None)


def _ask(run: Run, argv: list[str]) -> str:
    try:
        r = run(argv)
    except (OSError, subprocess.SubprocessError):
        return ""
    return r.stdout or "" if r.returncode == 0 else ""


def _job_error(run: Run) -> tuple[str, int | None] | None:
    props = dict(line.split("=", 1) for line in _ask(run, [
        "systemctl", "show", suricata.UPDATE_UNIT, "-p", "Result,ExecMainExitTimestamp", "--timestamp=unix"]).splitlines()
        if "=" in line)
    result = props.get("Result", "")
    if result in ("", "success"):
        return None
    at = props.get("ExecMainExitTimestamp", "").removeprefix("@")
    return f"the update job failed ({result})", int(at) if at.isdigit() else None


def _failed_downloads(run: Run) -> list[tuple[int, str, str]]:
    """(when, address, why) of the failed downloads in the journal, the newest first."""
    out = []
    for line in _ask(run, ["journalctl", "-u", suricata.UPDATE_UNIT, "-q", "--no-pager", "-r", "-o", "json",
                           "--output-fields=MESSAGE", "--since=-14d", "-n", str(_FAIL_LINES),
                           "--grep=Failed to fetch"]).splitlines():
        try:
            doc = json.loads(line)
            at = int(doc["__REALTIME_TIMESTAMP"]) // 1_000_000
        except (ValueError, KeyError, TypeError):
            continue
        if m := _FAILED.search(journal_log.text_of(doc.get("MESSAGE"))):
            out.append((at, m["url"], journal_log.clean(urltext.scrub(m["why"], m["url"]), ERROR_LEN)))
    return out


def _suricata(cfg: config.Config, root: Path, run: Run) -> list[dict]:
    section = cfg.extra.get("suricata")
    if not isinstance(section, dict):
        return []
    on = section.get("enabled") is True
    own = _enabled_by_hand(root) if on else {}
    # Without `sources` the enabled set is whatever the owner made it; with none enabled the tool fetches ET Open.
    names = suricata.sources(cfg) if "sources" in section else sorted(own)
    names = names or ["et/open"]
    index = _read(root / _UPDATE / "cache/index.yaml") if on else ""
    cached = {p.name: at for p in (root / _UPDATE / "cache").glob("*") if _CACHED.fullmatch(p.name)
              and (at := _mtime(p)) is not None} if on else {}
    job, failed = (_job_error(run), _failed_downloads(run)) if on else (None, [])
    out = []
    for name in names:
        template = own.get(name) or _index_url(index, name)
        updated, error, error_at = _arrived(cached, template), None, None
        want = _pattern(template) if template is not None else None
        for at, url, why in failed:
            if want is not None and want.fullmatch(url) and (updated is None or at > updated):
                error, error_at = why, at
                break
        if error is None and job is not None:
            error, error_at = job
        secret = suricata.secret_path(name, root).is_file() if suricata.needs_secret(name) else None
        out.append(row("suricata", name, url=template, on=on, updated=updated, error=error, error_at=error_at,
                       secret=secret))
    return out


# kind -> its reader (configuration, root of the box, command runner) -> rows
READERS: dict[str, Callable[[config.Config, Path, Run], list[dict]]] = {
    "dns_feed": _dns_feeds, "block_feed": _block_feeds, "geoip": _geoip, "suricata": _suricata,
    "zeek_intel": _zeek_intel}
# kind -> (what a message calls a source of it, where it is edited)
PLACES = {"dns_feed": ("DNS feed", "Network → Names → Adblock"),
          "block_feed": ("block feed", "Firewall → Blocking → Block feeds"),
          "geoip": ("country database", "Firewall → Blocking → Block countries"),
          "suricata": ("Suricata rule source", "`sources` under [suricata] in swirlgate.toml"),
          "zeek_intel": ("Zeek intel feed", "[[zeek.intel]] in swirlgate.toml")}


def rows(cfg: config.Config, root: Path, run: Run) -> list[dict]:
    """Every source `cfg` names, kind by kind, in the order the configuration lists them."""
    return [r for reader in READERS.values() for r in reader(cfg, root, run)]


def late(r: dict, now: float, since: float | None = None) -> bool:
    """Has a source that is on not updated for longer than twice its interval? One that never did is late as soon as a
    fetch failed, or when the configuration has stood unchanged (`since`) for that long."""
    if not r["on"] or r["interval"] is None:
        return False
    limit = max(2 * r["interval"], LATE_FLOOR)
    if r["updated"] is None:
        return r["error"] is not None or (since is not None and now - since > limit)
    return now - r["updated"] > limit


def listed(rows: list[dict] | None, kind: str, names: list[str], now: float) -> list[dict]:
    """The rows of `kind` for a page, one per name it lists, with `late`. A name without a row gets one that says
    nothing: `on` is None, and `staged` tells a source that waits for Apply from a helper that did not answer (`rows`
    is None)."""
    have = {r["name"]: r for r in rows or [] if r.get("kind") == kind}
    return [{**have[n], "late": late(have[n], now)} if n in have
            else {**row(kind, n), "on": None, "late": False, "staged": rows is not None} for n in names]
