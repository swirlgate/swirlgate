"""The web console: setup, sign-in, users, audit — and the network pages.

Server-rendered HTML with no JavaScript but one small same-origin file (static/updates-watch.js, loaded on the
Updates page while an upgrade runs: the upgrade restarts the console and only a script can retry; see
pages_updates.py): easy to audit, no inline script, strict Content-Security-Policy. Every POST
carries the session's CSRF token (setup and sign-in, which have no session yet, are covered by the
Origin check and the SameSite cookie).

Network edits never touch the running system: they change the staged copy (staging.py). The
Changes page shows the diff, and Apply hands it to the root helper, which arms the rollback timer;
the Pending page asks for Confirm before the timer runs out.
"""
import contextlib
import gettext
import hmac
import json
import math
import os
import re
import socket
import sqlite3
import sys
import threading
import time
from collections.abc import Iterator
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import quote, urlencode, urlsplit

from swirlgate.web.rowid import RowId
from fastapi import Depends, FastAPI, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from jinja2.environment import create_cache
from starlette.concurrency import run_in_threadpool

from swirlgate import (__version__, actions, addon_summary, alert_stamp, audit, bootmark, brain, brain_local, config, db, setup_code, snapshots,
                       status, storage, sysinfo, users)
from swirlgate.modules import ups
from swirlgate.web.bodyguard import BodyGuard
from swirlgate.web import login_rows, pages_health, search, signin_wait
from swirlgate.web.hostcheck import HostCheck
from swirlgate.web.staging import MOVED_UNDER_STAGED, NO_PORT_MATCHES, NOTHING_TO_ROLL_BACK, REBASE_REFUSED, SWEEP_FAILED, SWEEP_REMOVED, Staging, apply_audit_detail, apply_failed

HERE = Path(__file__).parent
TEMPLATES = Jinja2Templates(directory=HERE / "templates")

# Jinja's i18n extension gives the templates {% trans %}; the standard library's gettext supplies the
# words. The catalog is chosen per request from the signed-in user's `language`; the default (source
# language, msgid unchanged) serves pages with no session: /setup and /login stay English.
TEMPLATES.env.add_extension("jinja2.ext.i18n")
TEMPLATES.env.install_null_translations()
LOCALE_DIR = HERE / "locale"
_catalogs: dict[str, gettext.NullTranslations] = {}


def catalog(language: str) -> gettext.NullTranslations:
    """The words for one console language.

    'en' is the source language: the templates are written in it, so there is no catalog and
    NullTranslations hands back the msgid. Every other language reads the .mo next to its .po,
    compiled by tools/msgfmt.py at package build time (the .mo is not in the repo). A box whose
    catalog is missing or unreadable serves English instead of failing.
    """
    # the folder's name is taken from the list of languages, never from what was asked for: a cookie can ask
    language = next((code for code in users.LANGUAGES if code == language), "en")
    if language == "en":
        return gettext.NullTranslations()
    if language not in _catalogs:
        mo = LOCALE_DIR / language / "LC_MESSAGES" / "swirlgate.mo"
        try:
            with mo.open("rb") as f:
                _catalogs[language] = gettext.GNUTranslations(f)
        except (OSError, ValueError):
            _catalogs[language] = gettext.NullTranslations()
    return _catalogs[language]


def translate_as(language: str) -> None:
    """Point the templates at one language's catalog, for the request that is about to render.

    The install reaches the whole template environment, so it and the render that follows it belong
    together: see render(), which holds the two under one lock. The console runs as one uvicorn
    process whose sync endpoints run in Starlette's thread pool, so two requests can be in that
    section at once.
    """
    t = catalog(language)
    TEMPLATES.env.install_gettext_callables(t.gettext, t.ngettext)


RENDER_LOCK = threading.Lock()


def fmt_ts(t: int | None) -> str:
    """A console timestamp in the box's current zone, with the zone's offset after it.

    time.tzset() re-reads /etc/localtime (and $TZ) on every call, so a zone changed on System → General
    shows on the next page load without restarting swirlgate-web.service. The offset ("+03", "-05",
    "+0530") makes the time unambiguous on the page.
    """
    if not t or isinstance(t, bool):
        return "—"
    time.tzset()
    try:
        stamp = time.strftime("%Y-%m-%d %H:%M:%S %z", time.localtime(t))
    except (TypeError, ValueError, OverflowError, OSError):     # a value from a file: never a reason for a 500
        return "—"
    date, clock, offset = stamp.split()
    if offset.endswith("00"):                               # "+0300" -> "+03", "+0000" -> "+00";
        offset = offset[:-2]                                # a non-zero part stays: "+0530"
    return f"{date} {clock} {offset}"


from swirlgate.web.pages import fingerprint  # noqa: E402

TEMPLATES.env.filters["was"] = fingerprint      # the digest an edit form carries (see pages.check_unchanged)
TEMPLATES.env.filters["ts"] = fmt_ts


def tr_reason(text: str) -> str:
    """A refusal or a reason built around a value (a feed's or a VLAN's name, minutes, a unit), in the user's language:
    the catalog holds the sentence with a placeholder, so the value stays out of it. Any other text is looked up whole."""
    say = TEMPLATES.env.globals["gettext"]
    wait = re.fullmatch(r"Too many failed attempts\. Wait (\d+) min and try again\.", text)
    if wait:
        return say(signin_wait.WAIT_SAYING) % {"minutes": wait.group(1)}
    used = re.fullmatch(r"feed '(\S+)' is used by policy (.+): untick it there before renaming it", text)
    if used:
        return say("feed '%(feed)s' is used by policy %(policies)s: untick it there before renaming it") % {
            "feed": used.group(1), "policies": used.group(2)}
    vlan = re.fullmatch(r"VLAN '(\S+)' is used by network (.+): take it out of the network before renaming it", text)
    if vlan:
        return say("VLAN '%(vlan)s' is used by network %(networks)s: take it out of the network before renaming it") % {
            "vlan": vlan.group(1), "networks": vlan.group(2)}
    unit = re.fullmatch(r"(\S+) is running", text)
    return say("%(unit)s is running") % {"unit": unit.group(1)} if unit else say(text)


TEMPLATES.env.filters["reason"] = tr_reason


def fmt_hhmm(t: float | None) -> str:
    """A time of day in the box's current zone ("14:05"), for a line that says when something was read."""
    if not t:
        return "—"
    time.tzset()
    return time.strftime("%H:%M", time.localtime(t))


TEMPLATES.env.filters["hhmm"] = fmt_hhmm
TEMPLATES.env.filters["bytes"] = lambda n: next((f"{n:.0f} {u}" if i == 0 else f"{n / 1024 ** i:.1f} {u}") for i, u in
                                                 reversed(list(enumerate(["B", "KiB", "MiB", "GiB", "TiB"])))
                                                 if n >= 1024 ** i or i == 0)


def fmt_bps(n: float | None) -> str:
    """A rate in bits per second, decimal units: network figures are never powers of 1024."""
    if n is None:
        return "—"
    if not n:
        return "0 b/s"
    for limit, unit in ((1_000_000_000, "Gb/s"), (1_000_000, "Mb/s"), (1_000, "kb/s")):
        if n >= limit:
            return f"{n / limit:.1f} {unit}"
    if n >= 999.5:                                    # "1000 b/s" would be a unit behind
        return f"{n / 1000:.1f} kb/s"
    return f"{n:.0f} b/s"


def fmt_pct(value: float | None) -> str:
    return "—" if value is None else f"{value:.0f}%"


def fmt_dur(seconds: int | None) -> str:
    if seconds is None:
        return "—"
    days, rem = divmod(seconds, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, secs = divmod(rem, 60)
    if days:
        return f"{days}d {hours}h"
    if hours:
        return f"{hours}h {minutes}m"
    return f"{minutes}m {secs}s" if minutes else f"{secs}s"


TEMPLATES.env.filters["bps"] = fmt_bps
TEMPLATES.env.filters["pct"] = fmt_pct
TEMPLATES.env.filters["dur"] = fmt_dur
# The piped value is the figure, the argument is which threshold to use.
TEMPLATES.env.filters["level"] = lambda value, key: sysinfo.level(key, value)
SESSION_COOKIE = "swirlgate_session"
# The look the last user of this browser had, as "theme.mode": the pages before sign-in have no user to ask, so they
# read it here. It names a look and nothing else, and it outlives the session: signing out keeps it.
LOOK_COOKIE = "swirlgate_look"
LOOK_COOKIE_AGE = 365 * 24 * 3600


def look_of(value: str | None) -> tuple[str, str, str]:
    """The theme, the mode and the language a look cookie names; the defaults for anything that is not words of the
    three lists. A cookie of two words, as an earlier version wrote it, names no language: the first of the list."""
    words = (value or "").split(".")
    if len(words) in (2, 3) and words[0] in users.THEMES and words[1] in users.MODES \
            and (len(words) == 2 or words[2] in users.LANGUAGES):
        return words[0], words[1], words[2] if len(words) == 3 else users.LANGUAGES[0]
    return users.THEMES[0], users.MODES[0], users.LANGUAGES[0]
FAIL_LIMIT = 5
FAIL_WINDOW = 60
# Sources whose tries are kept in memory, the one longest without a try forgotten first. Each new source costs a
# password check, so the ones a flood pushes out are older than FAIL_WINDOW or gain nothing the flood does not have.
FAIL_SOURCES = 4096
LIMITED_ROWS = 60              # `login.limited` audit rows a minute, all addresses together
_LOG_USER = re.compile(r"[^A-Za-z0-9._-]")


def log_login(outcome: str, ip: str, username: str = "") -> None:
    """One line per failed or throttled login on stderr, which systemd puts in the journal under
    swirlgate-web.service. CrowdSec parses it (packaging/crowdsec/), so the format is fixed and the name
    is cut to the characters a username may have: a name with spaces or `src=` in it must not be able
    to make the line say something else."""
    user = _LOG_USER.sub("", username)[:64]
    line = f"login {outcome} src={ip}" + (f" user={user}" if user else "")
    print(line, file=sys.stderr, flush=True)

# The nav's seven groups; the first matching prefix decides which group a page belongs to.
# The sub-nav for each group lives in base.html. URLs stay flat: grouping is a menu concern only.
GROUP_OF = (("/ports", "network"), ("/networks", "network"), ("/dns", "network"), ("/dhcp", "network"),
            ("/ntp", "network"), ("/ddns", "network"), ("/mdns", "network"), ("/upnp", "network"), ("/multiwan", "network"), ("/adblock", "network"), ("/wireguard", "network"),
            ("/firewall", "firewall"), ("/addons", "addons"),
            ("/suricata", "addons"), ("/zeek", "addons"), ("/crowdsec", "addons"), ("/openvpn", "network"),
            ("/ipsec", "network"), ("/ups", "addons"),
            ("/mcp-tokens", "addons"), ("/brain", "brain"),
            ("/changes", "changes"),
            ("/general", "system"),
            ("/history", "system"), ("/export", "system"), ("/metrics", "system"), ("/security", "system"), ("/updates", "system"),
            ("/snapshots", "system"),
            ("/users", "system"), ("/audit", "status"), ("/backup", "system"),
            ("/notifications", "system"),
            ("/certificate", "system"),
            ("/health", "status"),
            ("/devices", "status"),
            ("/traffic", "status"),
            ("/logs", "status"),             # Status → Logs (admin only)
            ("/search", ""))                 # in no group: the header marks none and there is no sub-menu


# MCP and the brain belong to the AI add-on. With it off their pages go back to Add-ons, like the page of
# any add-on that is not installed, and the two routes a client calls without a session answer 404 before
# a token is looked at (no brain.refused row either). The Brain menu is there without the add-on, so its pages
# answer and say what is missing; their forms do not.
AI_PAGES = ("/mcp-tokens", "/brain")
BRAIN_PAGES = ("/brain", "/brain/model", "/brain/permissions", "/brain/schedule", "/brain/reports")
AI_ENDPOINTS = ("/mcp",)


def ai_route(path: str) -> bool:
    return path in AI_ENDPOINTS or any(path == p or path.startswith(p + "/") for p in AI_PAGES)


def group_of(path: str) -> str:
    for prefix, group in GROUP_OF:
        if path.startswith(prefix):
            return group
    return "status"


# How long the Apply POST waits for the helper before showing the progress page.
APPLY_WAIT = 2.0

# The header's Docs link opens the guide for the page it is clicked on; the first matching prefix
# decides, so the narrower prefixes come first. A page with no guide of its own gets the docs' home.
# Every target is a page in zensical.toml's nav: tests/test_web_nav.py checks each one exists.
DOCS_OF = (("/networks/ipv6", "guides/ipv6/"), ("/networks", "guides/networks/"), ("/ports", "guides/uplink/"),
           ("/dns", "guides/dns/"), ("/ddns", "guides/ddns/"), ("/adblock", "guides/dns/"), ("/wireguard", "guides/wireguard/"), ("/upnp", "guides/upnp/"), ("/multiwan", "guides/multiwan/"),
           ("/firewall/countries", "guides/geoip/"), ("/firewall/canary", "guides/canary/"), ("/firewall", "guides/firewall/"), ("/addons", "guides/addons/"), ("/suricata", "guides/suricata/"), ("/zeek", "guides/zeek/"),
           ("/crowdsec", "guides/crowdsec/"), ("/openvpn", "guides/openvpn/"), ("/ipsec", "guides/ipsec/"), ("/ups", "guides/ups/"),
           ("/changes", "explanation/how-it-works/"),
           ("/health", "reference/doctor/"), ("/security", "explanation/hardening/"),
           ("/updates", "guides/updates/"), ("/snapshots", "guides/snapshots/"), ("/backup", "guides/backup/"), ("/notifications", "guides/notifications/"), ("/certificate", "guides/certificate/"),
           ("/mcp-tokens", "guides/mcp/"),
           ("/brain/model", "guides/brain-model/"), ("/brain/permissions", "guides/brain-permissions/"), ("/brain/schedule", "guides/brain-running/"),
           ("/brain/reports", "guides/brain-messages/"), ("/brain", "guides/brain/"),
           ("/devices", "guides/devices/"),
           ("/logs", "guides/logs/"), ("/metrics", "guides/metrics/"))


def docs_of(path: str) -> str:
    for prefix, page in DOCS_OF:
        if path == prefix or path.startswith(prefix + "/"):
            return "/docs/" + page
    return "/docs/"

# How long an `priv("addons")` answer may sit in the per-app cache (the menu is on every page).
ADDONS_CACHE_SECS = 10

SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; "
                               "form-action 'self'; base-uri 'none'",
    "X-Content-Type-Options": "nosniff",
    # Not `no-referrer`: Chromium then sends `Origin: null` on our own form posts.
    "Referrer-Policy": "same-origin",
    "X-Frame-Options": "DENY",
}


# The documentation site (Zensical, built by `make docs`, shipped in the .deb). Served at /docs to a signed-in
# console user of any role (a viewer too) and to nobody else: the release notes name the exact version, and
# a console that anyone on the LAN can read the manual of is one that tells a stranger what to look up.
# `[console] docs_public = true` takes the sign-in away again. An MCP or brain token is not a console
# session and opens nothing here. Before the first account exists nobody can sign in, so the setup and
# sign-in pages link to the public copy of the same pages (PUBLIC_DOCS). The theme puts a few small scripts inline and draws its search dialog with an inline stylesheet;
# tools/docs_csp.py lists their hashes at build time, so the docs get `script-src` and `style-src` with
# exactly those and nothing else becomes allowed. The console pages keep their own policy, which allows
# no inline script or style at all.
DOCS_DIR = Path(os.environ.get("SWIRLGATE_DOCS_DIR", "/usr/share/swirlgate/docs"))
PUBLIC_DOCS = "https://swirlgate.org"       # the site's /docs/... paths are the console's own
DOCS_HASHES = "csp-hashes.txt"
DOCS_STYLE_HASHES = "csp-style-hashes.txt"


def _hashes(path: Path) -> str:
    try:
        found = [h for h in path.read_text().split() if h.startswith("sha256-")]
    except OSError:
        found = []
    return " ".join(["'self'"] + [f"'{h}'" for h in found])


def is_docs_path(path: str) -> bool:
    return path == "/docs" or path.startswith("/docs/")


def safe_next(value: str | None) -> str:
    """Where the sign-in may send a user afterwards: a path of the documentation on this console, or "".
    Only the docs gate hands a `next` out, so nothing else is accepted: an absolute URL, a `//host` or
    `/\\host` form (a browser reads both as another site), a backslash, a control character or a path
    outside /docs would make the sign-in an open redirect."""
    if not value or len(value) > 1024 or not is_docs_path(value.split("?", 1)[0]):
        return ""
    if "\\" in value or any(ord(c) < 32 or ord(c) == 127 for c in value):
        return ""
    parts = urlsplit(value)
    return "" if parts.scheme or parts.netloc or not parts.path.startswith("/docs") else value


def docs_csp(docs_dir: Path) -> str:
    return (f"default-src 'self'; script-src {_hashes(docs_dir / DOCS_HASHES)}; "
            f"style-src {_hashes(docs_dir / DOCS_STYLE_HASHES)}; img-src 'self' data:; "
            "frame-ancestors 'none'; form-action 'self'; base-uri 'none'")


class Redirect(Exception):
    def __init__(self, url: str):
        self.url = url


class Forbidden(Exception):
    pass


_preloaded = False


def preload_templates() -> None:
    """Compile every template once and stop looking at the disk. The package replaces these files while the console
    that was started from the old version is still answering: a page that reads the new file with the old code lacks
    the variables the new one needs (a traceback page on the Updates page, the one people watch during an upgrade).
    Compiled at start (and the catalogues read), a process keeps rendering the pages it started with until it is restarted."""
    global _preloaded
    if _preloaded:
        return
    env = TEMPLATES.env
    env.cache = create_cache(-1)
    env.auto_reload = False
    for name in env.list_templates():
        env.get_template(name)
    for language in users.LANGUAGES:      # the words too: a catalogue read late would be the new version's
        catalog(language)
    search.index(env)
    _preloaded = True


def create_app(state_dir: Path | None = None, staging: Staging | None = None,
               sys_root: Path = Path("/"), sampler: sysinfo.Sampler | None = None,
               docs_dir: Path | None = None) -> FastAPI:
    state = state_dir or db.state_dir()
    stage = staging or Staging(state)
    # Rates need two readings, so the process keeps its own sampler. uvicorn runs a single process
    # (swirlgate-web.service), so one thread is enough. An injected sampler is the caller's to start
    # (the tests drive it without a thread).
    own_sampler = sampler or sysinfo.Sampler(sys_root)

    def count_failed(detail: str) -> None:          # from a timer's thread too: a connection of its own
        c = db.connect(state)
        try:
            audit.record(c, audit.NOT_SIGNED_IN, login_rows.MORE, detail)
        finally:
            c.close()
    failed_rows = login_rows.FailedSignins(count_failed)

    def failed_sign_in_row(conn: sqlite3.Connection, action: str, ip: str, username: str) -> None:
        """The audit row, and the word to a waiting brain that there is one (swirlgate/alert_stamp.py). A stamp that cannot
        be written costs the sign-in nothing: the brain finds the row in its next round."""
        audit.record(conn, audit.NOT_SIGNED_IN, action, audit.login_detail(ip, username))
        with contextlib.suppress(OSError):
            alert_stamp.bump(sys_root / alert_stamp.SIGN_INS.relative_to("/"))

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        # a lifespan, not add_event_handler("startup"): Starlette 1.x removed the event handlers
        if sampler is None:
            own_sampler.start()
        # One connection stays open for as long as the console runs. The database is in WAL mode, and a reader that may
        # not write (the read-only root helper, in its sandbox) can open it only while some connection holds it open:
        # between two requests there was none, and whatever the helper read then failed with "unable to open
        # database file". It holds no transaction, so it keeps no checkpoint back.
        keeper = db.connect(state)
        _app.state.db_keeper = keeper
        yield
        keeper.close()
        flush = getattr(_app.state, "mcp_flush", None)      # the brain's counted read calls, written when the process stops
        if flush is not None:
            flush()
        failed_rows.flush()

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")
    docs = docs_dir or DOCS_DIR
    has_docs = (docs / "index.html").is_file()
    if has_docs:
        app.mount("/docs", StaticFiles(directory=docs, html=True), name="docs")
    else:
        # A source tree or a box built without them: say so instead of a bare 404.
        @app.get("/docs", response_class=HTMLResponse)
        @app.get("/docs/{rest:path}", response_class=HTMLResponse)
        def no_docs(rest: str = ""):
            return HTMLResponse("<!doctype html><title>Documentation</title><p>The documentation is "
                                "not installed on this box (build it with <code>make docs</code>).</p>",
                                status_code=404)
    docs_policy = docs_csp(docs)
    app.state.staging = stage
    app.state.checks = pages_health.Checks(stage)
    app.state.sys_root = sys_root
    app.state.sampler = own_sampler
    app.state.state_dir = state
    app.state.failed_rows = failed_rows
    app.state.brain_throttle = brain.Throttle()      # brain.refused's rhythm
    failures: dict[str, list[tuple[float, str]]] = {}      # key -> (slot, account name) of the tries in the window
    app.state.signin_failures = failures
    failures_lock = threading.Lock()
    ladder = signin_wait.Ladder(state)                      # the wait that grows (database; a restart keeps it)
    app.state.signin_ladder = ladder

    def key_of(ip: str, kind: str) -> str:
        """The limit's key: the source (an IPv6 address counts as its /64) and the form, never the account name."""
        return f"{signin_wait.source_of(ip)}|{kind}"

    def reserve(key: str, name: str) -> float | None:
        """One password check's slot under `key`, or None when this source is waiting or FAIL_LIMIT are already in
        the window. The slot is taken BEFORE the (slow, GIL-releasing) hash check, under a lock: checking the list
        first and appending after would let a burst of parallel requests all pass the limit. Handlers run in a
        thread pool, so this is the one place the list is read and written. The slot carries the account
        name the try was for."""
        now = time.monotonic()
        source, kind = key.rsplit("|", 1)
        with failures_lock:
            if ladder.remaining(source, kind) > 0:
                return None
            recent = [e for e in failures.pop(key, []) if now - e[0] < FAIL_WINDOW]
            failures[key] = recent                 # taken out above: the dict stays in the order of the last try
            if len(failures) > FAIL_SOURCES:
                del failures[next(iter(failures))]
            if len(recent) >= FAIL_LIMIT:
                return None
            recent.append((now, name))
            return now

    def wait_for(key: str) -> int:
        """Seconds until `key` may try again, after `reserve` said no (never less than 1)."""
        source, kind = key.rsplit("|", 1)
        with failures_lock:
            left = ladder.remaining(source, kind)
            if left <= 0 and failures.get(key):
                left = math.ceil(FAIL_WINDOW - (time.monotonic() - min(e[0] for e in failures[key])))
        return min(max(left, 1), signin_wait.LADDER[-1])

    def settle(key: str, slot: float, outcome: str, name: str) -> None:
        """"wrong": the slot stays, and the try that fills the burst starts the next, longer wait. "ok": the tries
        recorded for this account name under `key` are cleared and nobody else's: a success of one account must not
        wipe the guesses made at another one from the same address. "free": the slot goes back (a request that never
        reached the password check)."""
        source, kind = key.rsplit("|", 1)
        with failures_lock:
            lst = failures.get(key, [])
            if outcome == "ok":
                lst[:] = [e for e in lst if e[1] != name]
                if not lst:
                    failures.pop(key, None)
                ladder.signed_in(source, kind, name.lower())
            elif outcome == "wrong" and len(lst) >= FAIL_LIMIT:
                ladder.round_filled(source, kind, {e[1].lower() for e in lst})
                failures.pop(key, None)         # the wait takes the window's place
            elif outcome == "free" and (slot, name) in lst:
                lst.remove((slot, name))

    conn = db.connect(state)
    try:
        if users.count(conn) == 0:
            setup_code.ensure(state)
    finally:
        conn.close()

    def get_conn() -> Iterator[sqlite3.Connection]:
        conn = db.connect(state)
        try:
            yield conn
        finally:
            conn.close()

    def current(request: Request, conn: sqlite3.Connection = Depends(get_conn)) -> users.Session:
        if users.count(conn) == 0:
            raise Redirect("/setup")
        # the Status page reloads itself through /?auto=1: that is the browser, not the user
        auto = request.url.path == "/" and request.query_params.get("auto") == "1"
        session = users.session_for(conn, request.cookies.get(SESSION_COOKIE), touch=not auto)
        if session is None:
            raise Redirect("/login")
        return session

    def admin(session: users.Session = Depends(current)) -> users.Session:
        if not session.user.is_admin:
            raise Forbidden()
        return session

    def check_origin(request: Request) -> None:
        origin = request.headers.get("origin")
        if origin and urlsplit(origin).netloc != request.headers.get("host"):
            raise Forbidden()

    def check_csrf(session: users.Session, token: str) -> None:
        if not hmac.compare_digest(session.csrf.encode(), token.encode()):
            raise Forbidden()

    docs_open_cache: dict = {"key": None, "value": False}

    def docs_open() -> bool:
        """`[console] docs_public` of the running config. The file is parsed again only when it changed:
        every file of a docs page asks."""
        try:
            st = stage.running.stat()
        except OSError:
            return False
        key = (st.st_mtime_ns, st.st_size)
        if docs_open_cache["key"] != key:
            try:
                cfg, _ = stage.load_running()
                docs_open_cache.update(key=key, value=bool(cfg.console and cfg.console.docs_public is True))
            except Exception:
                return False
        return docs_open_cache["value"]

    def render(request: Request, template: str, status_code: int = 200, language: str = "en",
               **context) -> HTMLResponse:
        # The templates keep their gettext callables on the environment, so installing the catalog and
        # rendering are one critical section.
        if "theme" not in context:      # nobody is signed in: the look and the language this browser last had
            context["theme"], context["mode"], language = look_of(request.cookies.get(LOOK_COOKIE))
            context["page_language"] = language
        with RENDER_LOCK:
            translate_as(language)
            return TEMPLATES.TemplateResponse(request, template,
                                              {"version": __version__,
                                               # the page's own Documentation link: signed in (or docs open)
                                               # the console's copy, else the public site's
                                               "docs_home": "/docs/" if context.get("me") or docs_open()
                                                            else PUBLIC_DOCS + "/docs/",
                                               **context},
                                              status_code=status_code)

    def priv_state() -> dict:
        # the console's group may read state.json and every page needs it for the banner: read it here instead of
        # starting a root unit per page load. The helper is the fallback where the file is not readable.
        try:
            data = json.loads((sys_root / "var/lib/swirlgate/state.json").read_text())
            if isinstance(data, dict) and "state" in data:
                return data
        except (OSError, ValueError):
            pass
        _, out = stage.priv("state")
        return out

    # The sub-menu hides the pages of add-ons that are not installed. The helper is a root unit per call and
    # the menu is on every page, so the answer is cached for ADDONS_CACHE_SECS; install/remove busts it.
    addons_cache = {"at": 0.0, "names": set()}

    def installed_addons(force: bool = False) -> set[str]:
        now = time.monotonic()
        if force or now - addons_cache["at"] > ADDONS_CACHE_SECS:
            code, out = stage.priv("addons")
            addons_cache["at"] = now
            if code == 0:
                addons_cache["names"] = {a["name"] for a in out.get("addons", []) if a.get("installed")}
            # A helper error keeps the last answer rather than hiding every installed add-on.
        return addons_cache["names"]

    def apply_running() -> bool:
        from swirlgate import apply
        return apply.apply_running(apply.Paths(sys_root))

    def rollback_running() -> bool:
        from swirlgate import apply
        return apply.rollback_running(apply.Paths(sys_root))

    def trial_blocked(st: dict) -> str | None:
        """The sentence that says a change on trial cannot be confirmed, or that nothing will roll it back by itself;
        the Pending page and the banner above every page both show it."""
        if st.get("state") != "pending":
            return None
        from swirlgate import apply
        return apply.not_confirmable(apply.Paths(sys_root), st) or (apply.NO_ROLLBACK_TIMER if st.get("no_timer") else None)

    def page(request: Request, template: str, session: users.Session, status_code: int = 200,
             page_path: str | None = None, **context) -> HTMLResponse:
        """`page_path`: the page this is, for a POST that answers with one instead of leading back to it."""
        page_path = page_path or request.url.path
        cfg, _ = stage.load()
        # The running config, not the staged one: a staged rename has not been applied yet, and a
        # rename of the applied one still waits for the next boot to take effect.
        renames = status.pending_renames(sys_root, stage.load_running()[0])
        # While an OS rollback is staged every page says so (base.html); the record decides it without
        # asking root, see snapshots.rollback_page_state.
        rollback = snapshots.rollback_page_state(sys_root, uptime=sysinfo.uptime(sys_root))
        return render(request, template, status_code, language=session.user.language,
                      me=session.user,
                      theme=session.user.theme, mode=session.user.mode,
                      csrf=session.csrf,
                      device_name=cfg.system.hostname or socket.gethostname(), unapplied=stage.has_changes(),
                      page_path=page_path, group=group_of(page_path), docs_url=docs_of(page_path),
                      pending_state=(pending := priv_state()), pending_blocked=trial_blocked(pending),
                      pending_applying=pending.get("state") == "pending" and apply_running(),
                      pending_rolling_back=pending.get("state") == "pending" and rollback_running(),
                      installed_addons=installed_addons(),
                      renames=renames, rollback=rollback, **context)

    def back(url: str) -> RedirectResponse:
        return RedirectResponse(url, status_code=303)

    def signed_in(request: Request, conn: sqlite3.Connection, user: users.User,
                  target: str = "/") -> RedirectResponse:
        response = back(target)
        response.set_cookie(SESSION_COOKIE, users.start_session(conn, user), httponly=True,
                            samesite="lax", secure=request.url.scheme == "https",
                            max_age=users.SESSION_IDLE)
        return remember_look(request, response, user.theme, user.mode, user.language)

    def remember_look(request: Request, response, theme: str, mode: str, language: str):
        # The cookie's value is put together from the two lists' own words, never from what was sent: a word that is in
        # neither list becomes the first of its list, so nothing a request carries can reach the header.
        theme = next((t for t in users.THEMES if t == theme), users.THEMES[0])
        mode = next((m for m in users.MODES if m == mode), users.MODES[0])
        language = next((code for code in users.LANGUAGES if code == language), users.LANGUAGES[0])
        response.set_cookie(LOOK_COOKIE, f"{theme}.{mode}.{language}", httponly=True, samesite="lax",
                            secure=request.url.scheme == "https", max_age=LOOK_COOKIE_AGE)
        return response

    def password_gate(request: Request, session: users.Session, conn: sqlite3.Connection,
                      password: str, kind: str) -> str:
        """Ask a signed-in user for their own password again, with the sign-in's own throttle (FAIL_LIMIT
        failures in FAIL_WINDOW seconds per address, counted per `kind`) and its journal line, which CrowdSec
        reads. Returns "ok", "wrong" or "throttled"."""
        ip = request.client.host if request.client else "?"
        key = key_of(ip, kind)
        name = session.user.username
        slot = reserve(key, name)
        if slot is None:
            log_login("throttled", ip, session.user.username)
            request.state.signin_wait = wait_for(key)
            return "throttled"
        try:
            right = users.password_is(conn, session.user, password)
        except BaseException:
            settle(key, slot, "free", name)    # a failing check (a locked database) is not a wrong password
            raise
        if not right:
            settle(key, slot, "wrong", name)
            log_login("failed", ip, session.user.username)
            return "wrong"
        settle(key, slot, "ok", name)
        return "ok"

    app.state.helpers = {"current": current, "admin": admin, "check_origin": check_origin,
                         "check_csrf": check_csrf, "password_gate": password_gate, "page": page, "back": back,
                         "get_conn": get_conn, "installed_addons": installed_addons, "forbidden": Forbidden}

    @app.exception_handler(Redirect)
    async def _redirect(request: Request, exc: Redirect):
        return back(exc.url)

    @app.exception_handler(Forbidden)
    async def _forbidden(request: Request, exc: Forbidden):
        return render(request, "error.html", 403, message="You are not allowed to do that.")

    # One gate in front of every MCP and brain route. Defined before _headers, so the security headers
    # wrap its answers too. It stats the marker file itself and never asks the root helper: a paired
    # brain posts to /mcp every few seconds, and a slow or failing helper must not turn into 404s.
    @app.middleware("http")
    async def _ai_gate(request: Request, call_next) -> Response:
        from swirlgate.addons import ai
        path = request.url.path
        shown = path in BRAIN_PAGES and request.method in ("GET", "HEAD")
        if ai_route(path) and not shown and not ai.installed(sys_root):
            if path in AI_ENDPOINTS:
                return JSONResponse({"detail": "Not Found"}, status_code=404)
            return back("/addons")
        return await call_next(request)

    def docs_redirect(request: Request) -> str | None:
        """Where a request for /docs goes instead of being served, or None to serve it."""
        if docs_open():
            return None
        # One read-only connection, no migration and no WAL pragma: every file of a docs page asks, and the
        # docs are what a person reaches for when the console's database is the broken part. touch=False keeps
        # the check free of writes (an expired session is refused, as everywhere; its row is left for the next
        # console request to delete), so reading the docs does not count as use. Whatever sqlite or the
        # filesystem says, the answer is the redirect an unsigned request gets, never a 500.
        try:
            conn = sqlite3.connect(f"file:{state / 'swirlgate.db'}?mode=ro", uri=True, timeout=2,
                                   isolation_level=None, check_same_thread=False)
            conn.row_factory = sqlite3.Row
            try:
                if users.count(conn) == 0:
                    return "/setup"
                if users.session_for(conn, request.cookies.get(SESSION_COOKIE), touch=False) is not None:
                    return None
            finally:
                conn.close()
        except (sqlite3.Error, OSError):
            pass
        asked = request.url.path + (f"?{request.url.query}" if request.url.query else "")
        return "/login?" + urlencode({"next": asked}) if safe_next(asked) else "/login"

    # In front of the /docs mount, behind the security headers (defined next, so they wrap this answer too).
    @app.middleware("http")
    async def _docs_gate(request: Request, call_next) -> Response:
        if is_docs_path(request.url.path):
            target = await run_in_threadpool(docs_redirect, request)
            if target is not None:
                return back(target)
        return await call_next(request)

    # A request under a name that is not the box's own is refused before anything else looks at it
    # (hostcheck.py says which names those are). Defined after the gates above and before _headers: the
    # security headers still wrap the refusal, and neither the docs gate nor a route runs for it.
    host_check = HostCheck(stage)

    @app.middleware("http")
    async def _host_gate(request: Request, call_next) -> Response:
        header = request.headers.get("host")
        if not host_check.allowed(header):
            host_check.refused(header)
            return Response("421 Misdirected Request\nThis name is not one the console answers to. Add the name "
                            "the client asked for to [console] allowed_hosts in swirlgate.toml and apply the change.\n",
                            status_code=421, media_type="text/plain")
        return await call_next(request)

    # The agent's socket (serve.py) leads to /mcp and to nothing else: no page, sign-in or static file is there for it,
    # and it comes before the Host check, so every other path has one answer.
    # The path is the one the router matches (`scope`); request.url is put together with the Host header, which the
    # caller writes.
    @app.middleware("http")
    async def _agent_gate(request: Request, call_next) -> Response:
        if request.client is not None and brain_local.is_socket_peer(request.client.host) \
                and (request.method, request.scope["path"]) != ("POST", "/mcp"):
            return JSONResponse({"detail": "Not Found"}, status_code=404)
        return await call_next(request)

    @app.middleware("http")
    async def _headers(request: Request, call_next) -> Response:
        # Re-read the box's zone for every request (as fmt_ts does), so every local time the console or
        # the brain's tools give follows a `[system] timezone` apply without a restart.
        time.tzset()
        response = await call_next(request)
        response.headers.update(SECURITY_HEADERS)
        path = request.url.path
        if path == "/docs" or path.startswith("/docs/"):
            response.headers["Content-Security-Policy"] = docs_policy
            response.headers.setdefault("Cache-Control", "no-cache")
        elif path.startswith("/static/"):
            # The files change with the package and keep their address. Without a header a browser guesses how
            # long its copy is good from the file's age, and after an upgrade shows the new pages with the old
            # stylesheet for days. no-cache: the copy is kept, and asked about each time (an ETag answer is 304).
            response.headers.setdefault("Cache-Control", "no-cache")
        else:
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    # Added last, so it is the outermost layer: a body is checked before any route or parser sees it.
    app.add_middleware(BodyGuard, headers=SECURITY_HEADERS)

    @app.get("/setup", response_class=HTMLResponse)
    def setup_form(request: Request, conn: sqlite3.Connection = Depends(get_conn)):
        if users.count(conn):
            return back("/login")
        return render(request, "setup.html", error=None, username="")

    @app.post("/setup", dependencies=[Depends(check_origin)])
    def setup_submit(request: Request, code: str = Form(""), username: str = Form(""),
                     password: str = Form(""), password2: str = Form(""),
                     conn: sqlite3.Connection = Depends(get_conn)):
        if users.count(conn):
            return back("/login")

        def again(error: str, status_code: int):
            return render(request, "setup.html", status_code, error=error, username=username)

        if not setup_code.check(state, code):
            return again("Wrong setup code. Run `swirlgate setup-code` on this box's console.", 403)
        if password != password2:
            return again("The two passwords differ.", 400)
        try:
            user_id = users.create_first_admin(conn, username.strip(), password)
        except users.UserError as e:
            return again(str(e), 400)
        setup_code.discard(state)
        # The first admin lands on the wizard; the wizard (or its Skip) records `welcome_done` in the state DB.
        return signed_in(request, conn, users.User(user_id, username.strip(), "admin"), "/welcome")

    @app.get("/login", response_class=HTMLResponse)
    def login_form(request: Request, next: str = "", conn: sqlite3.Connection = Depends(get_conn)):
        if users.count(conn) == 0:
            return back("/setup")
        return render(request, "login.html", error=None, username="", next=safe_next(next))

    @app.post("/login", dependencies=[Depends(check_origin)])
    def login_submit(request: Request, username: str = Form(""), password: str = Form(""),
                     next: str = Form(""), conn: sqlite3.Connection = Depends(get_conn)):
        ip = request.client.host if request.client else "?"
        key = key_of(ip, "login")
        name = username.strip()
        slot = reserve(key, name)
        if slot is None:
            log_login("throttled", ip, username)
            # A refused try is evidence for the brain too, at the rate the console itself allows tries (the
            # name goes in as the journal line has it: only the characters a user name may have). Per source as the
            # limit counts it, and bounded for all of them: a refused try costs its sender nothing.
            allow, now = app.state.brain_throttle.allow, time.time()
            if (allow(f"{signin_wait.source_of(ip)}:login.limited", FAIL_LIMIT, now, FAIL_WINDOW)
                    and allow("login.limited", LIMITED_ROWS, now, FAIL_WINDOW)):
                failed_sign_in_row(conn, "login.limited", ip, username)
            wait = wait_for(key)
            response = render(request, "login.html", 429, username=username, next=safe_next(next),
                              error=signin_wait.wait_saying(wait))
            response.headers["Retry-After"] = str(wait)
            return response
        try:
            user = users.authenticate(conn, username.strip(), password)
        except BaseException:
            settle(key, slot, "free", name)
            raise
        if user is None:
            settle(key, slot, "wrong", name)
            if failed_rows.listed(signin_wait.source_of(ip)):
                failed_sign_in_row(conn, "login.fail", ip, username)
            log_login("failed", ip, username)
            return render(request, "login.html", 401, username=username, next=safe_next(next),
                          error="Wrong username or password.")
        settle(key, slot, "ok", name)
        audit.record(conn, user.username, "login.ok", ip)
        return signed_in(request, conn, user, safe_next(next) or "/")

    @app.post("/logout", dependencies=[Depends(check_origin)])
    def logout(request: Request, csrf: str = Form(""), session: users.Session = Depends(current),
               conn: sqlite3.Connection = Depends(get_conn)):
        check_csrf(session, csrf)
        users.end_session(conn, request.cookies.get(SESSION_COOKIE))
        response = back("/login")
        response.delete_cookie(SESSION_COOKIE)
        return response

    def addon_view(running: config.Config) -> dict:
        """The summary as the cards show it: a rule the running config turned off no longer counts
        (its last day of alerts would keep the card loud), and an alert that a device uses its own
        encrypted DNS becomes a hint while no zone blocks it."""
        from swirlgate.web.pages_suricata import doh_rule
        data = addon_summary.read(sys_root / addon_summary.SUMMARY.relative_to("/"))
        sur = data.get("suricata")
        if sur and sur.get("by_rule") is not None:
            off = {m for m in ((running.extra.get("suricata") or {}).get("disable") or []) if isinstance(m, int)}
            shown = [r for r in sur["by_rule"] if r.get("sid") not in off]
            sev = [sum(r["count"] for r in shown if (r.get("severity") or 3) == s) for s in (1, 2, 3)]
            sur = sur | {"alerts_24h": sum(sev), "high": sev[0], "medium": sev[1], "low": sev[2],
                         "doh": not any(z.block_doh for z in running.zones)
                                and any(doh_rule(r.get("signature", "")) for r in shown)}
            data = data | {"suricata": sur}
        if sur:
            cap = addon_summary.capture_view(sur, time.time())
            if cap and cap["warn"]:
                data = data | {"suricata": sur | {"capture_warn": cap}}
        return data

    @app.get("/", response_class=HTMLResponse)
    def overview(request: Request, session: users.Session = Depends(current),
                 conn: sqlite3.Connection = Depends(get_conn), refresh: str | None = None):
        running, errors = stage.load_running()
        # The strip's figures are read here, once per request; the rates come from the sampler, which
        # is the only thing that ever reads the counters twice.
        sampler = app.state.sampler
        rates: dict[str, tuple[float, float]] = {}
        for name in [p.name for p in running.ports] + [n.device for n in running.networks]:
            last = sampler.rate_now(name)
            if last is not None:
                rates[name] = (last[1], last[2])
        # the ten minutes behind each card: one scale per network, so down and up can be compared
        traffic = []
        for n in running.networks:
            down, up = sampler.rx_series(n.device), sampler.tx_series(n.device)
            scale = sysinfo.rate_top(down, up)
            traffic.append({"name": n.name, "device": n.device,
                            "down_points": sysinfo.sparkline(down, top=scale),
                            "up_points": sysinfo.sparkline(up, top=scale)})
        # With several uplinks each one's card says whether it is up and its share of the new connections
        uplink_state = {}
        if config.multiwan_on(running):
            code, out = stage.priv("multiwan-status")
            if not code and isinstance(out, dict):
                uplink_state = {u["name"]: u for u in out.get("uplinks", []) if isinstance(u, dict) and "name" in u}
        # The UPS card: what the helper reads from the UPS, while the running config watches one.
        ups_card = None
        if ups.settings(running) is not None and "ups" in installed_addons():
            code, out = stage.priv("ups-status")
            ups_card = out if not code and isinstance(out, dict) and out.get("configured") else {}
        # The Brain card exists only while a brain is paired and the AI add-on is installed.
        brain_row = brain.get(conn) if "ai" in installed_addons() else None
        mem = sysinfo.meminfo(sys_root)
        mem_pct = sysinfo.used_percent(mem)
        if mem_pct is not None:
            # the colour and the printed number have to agree: 79.999 prints as 80%
            mem_pct = float(round(mem_pct))
        # the same for the two other shares: each card is coloured by the whole number it prints
        disk = sysinfo.disk(sys_root)
        tracked = sysinfo.tracked(sys_root)
        disk_pct = float(round(disk.percent)) if disk and disk.percent is not None else None
        tracked_pct = float(round(tracked.percent)) if tracked and tracked.percent is not None else None
        fans = sysinfo.fans(sys_root)
        return page(request, "status.html", session, ports=status.ports(sys_root, running), uplink_state=uplink_state,
                    ups_card=ups_card,
                    brain=({"name": brain_row["name"], "mode": brain_row["mode"],
                            "alive": brain.alive(brain_row, time.time()),
                            "state": brain.state(brain_row, running, time.time()),
                            "model": brain.model_state(conn, brain_row, running, time.time())} if brain_row else None),
                    # Until the wizard is finished or skipped an admin's status page asks for it; viewers never see it.
                    welcome_hint=session.user.is_admin and db.get_setting(conn, db.WELCOME_DONE) is None,
                    networks=running.networks, leases=status.leases(sys_root, running),
                    running_errors=errors, verdict=pages_health.verdict(app.state.checks.latest()),
                    actions_running=len(actions.live(conn, time.time())),
                    cpu=sampler.cpu_now(), load=sysinfo.loadavg(sys_root), mem=mem,
                    disk=disk, disk_pct=disk_pct, tracked=tracked, tracked_pct=tracked_pct,
                    fans=fans, fan_fastest=max((f.rpm for f in fans), default=None),
                    fan_slowest=min((f.rpm for f in fans), default=None),
                    mem_pct=mem_pct, uptime=sysinfo.uptime(sys_root), restart=bootmark.restart_of(sys_root),
                    writes=storage.disk_writes(sys_root / storage.STATE.relative_to("/"), sys_root),
                    # the add-on cards: shown when the running config turns the add-on on; the
                    # figures come from the minute timer's summary (addon_summary.py), never the logs
                    ids_on=bool((running.extra.get("suricata") or {}).get("enabled")),
                    zeek_on=bool((running.extra.get("zeek") or {}).get("enabled")),
                    # An absent [crowdsec] is off; the section itself, even empty, is on.
                    crowdsec_on="crowdsec" in running.extra,
                    addon=addon_view(running),
                    temps=sysinfo.summary_temps(sysinfo.temperatures(sys_root)), rates=rates,
                    traffic=traffic, cpu_points=sysinfo.sparkline(sampler.cpu_series(), top=100.0),
                    # Fixed at 10 s (a query parameter is no place for instructions); on unless
                    # ?refresh=0, the Stop link, which holds until the next visit.
                    refresh=None if refresh == "0" else 10)

    def without_password() -> list[dict]:
        """The PPPoE networks of the staged copy that would have no password after an Apply, as the helper sees them."""
        if not stage.has_changes() or not any(n.proto == "pppoe" for n in stage.load()[0].networks):
            return []
        code, out = stage.priv("pppoe-status")
        found = out.get("staged_without") if not code and isinstance(out, dict) else None
        return found if isinstance(found, list) else []

    def changes_page(request: Request, session: users.Session, status_code: int = 200,
                     error: str | None = None, pending: bool | None = None, notice: str | None = None):
        moved = stage.moved()
        return page(request, "changes.html", session, status_code, diff=stage.diff(), errors=stage.load()[1],
                    pending=priv_state().get("state") == "pending" if pending is None else pending, error=error,
                    notice=notice if notice == SWEEP_REMOVED else None, without_password=without_password(),
                    moved=moved, moved_diff=stage.moved_diff() if moved else [])

    @app.get("/changes", response_class=HTMLResponse)
    def changes(request: Request, session: users.Session = Depends(current), error: str | None = None,
                notice: str | None = None):
        return changes_page(request, session, error=error, notice=notice)

    @app.post("/changes/rebase", dependencies=[Depends(check_origin)])
    def changes_rebase(request: Request, csrf: str = Form(""), session: users.Session = Depends(admin),
                       conn: sqlite3.Connection = Depends(get_conn)):
        check_csrf(session, csrf)
        if not stage.moved():
            return back("/changes")
        done = stage.rebase()
        audit.record(conn, session.user.username, "changes.rebase", "" if done else "refused: both changed the same lines")
        if not done:
            return changes_page(request, session, 400, error=REBASE_REFUSED)
        return back("/changes")

    def sweep_secrets() -> tuple[str | None, bool]:
        """(None, whether a stored secret was removed) when the helper settled the secrets of records that no
        configuration has any more; else (why not, False)."""
        code, out = stage.priv("secrets-sweep")
        if code == 0 and "error" not in out:
            return None, bool(out.get("removed"))
        return ("secrets-sweep failed: " + str(out.get("error", f"exit {code}")))[:500], False

    @app.post("/changes/discard", dependencies=[Depends(check_origin)])
    def changes_discard(request: Request, csrf: str = Form(""), session: users.Session = Depends(admin),
                        conn: sqlite3.Connection = Depends(get_conn)):
        check_csrf(session, csrf)
        stage.discard()
        from swirlgate import brain_proposals
        from swirlgate.web.pages_brain import running_config
        brain_proposals.forget_discarded(conn, running_config(stage))
        swept, removed = sweep_secrets()          # the secrets stored with records that only the discarded copy had
        audit.record(conn, session.user.username, "changes.discard", "" if swept is None else swept)
        if swept is not None:
            return changes_page(request, session, 500, error=SWEEP_FAILED)
        return back("/changes?notice=" + quote(SWEEP_REMOVED)) if removed else back("/changes")

    # An apply that starts Suricata or Zeek takes tens of seconds. The helper runs in a thread; the POST
    # waits APPLY_WAIT for it and otherwise sends the browser to
    # /changes/applying, which refreshes itself and shows the step apply writes (apply-progress.json,
    # world-readable). One apply at a time: the helper refuses a second one anyway.
    class ApplyJob:
        def __init__(self, username: str, action: str, wizard: bool):
            self.code: int | None = None
            self.out: dict = {}
            self.action, self.wizard = action, wizard
            self.thread = threading.Thread(target=self.work, args=(username,), daemon=True)

        def work(self, username: str) -> None:
            code, out = stage.apply()
            conn = db.connect(state)
            try:
                audit.record(conn, username, self.action, apply_audit_detail(code, out))
                if self.wizard and code in (0, 1) and not apply_failed(code, out):
                    db.set_setting(conn, db.WELCOME_DONE, "1")     # a successful apply is the wizard's finish
            finally:
                conn.close()
            self.out, self.code = out, code

    jobs: dict[str, ApplyJob] = {}          # "apply": the one running or not yet shown
    jobs_lock = threading.Lock()

    def apply_result(request: Request, session: users.Session, job: ApplyJob, refuse=None):
        """`refuse(status, message)`: the page that shows a refusal (the Changes page, or the wizard's review step)."""
        with jobs_lock:
            if jobs.get("apply") is job:
                del jobs["apply"]
        if job.code == 2 and job.out.get("moved"):
            return (refuse or changes_refusal)(request, session, 409, MOVED_UNDER_STAGED)
        if job.code == 2 and job.out.get("unmatched"):
            if refuse is not None:
                return refuse(request, session, 400, NO_PORT_MATCHES)
            return changes_refusal(request, session, 400, NO_PORT_MATCHES, unmatched=job.out["unmatched"])
        if job.code == 2 or apply_failed(job.code or 0, job.out):
            return (refuse or changes_refusal)(request, session, 400 if job.code == 2 else 502,
                                               job.out.get("error", "refused"))
        return back("/changes/pending")

    def changes_refusal(request: Request, session: users.Session, status: int, message: str,
                        unmatched: dict | None = None):
        if status == 409:
            return changes_page(request, session, 409, error=message, pending=False)
        return page(request, "changes.html", session, status, diff=stage.diff(), errors=stage.load()[1],
                    pending=False, error=message, unmatched=unmatched)

    def start_apply(request: Request, session: users.Session, action: str, wizard: bool = False, refuse=None,
                    nothing=None):
        """The one way an apply starts, for the Changes page and for the wizard: a single job at a time, the
        helper checks under its own lock that the running configuration is the one the staged copy was made from,
        and a slow apply is followed on /changes/applying."""
        with jobs_lock:
            job = jobs.get("apply")
            if job is not None and job.thread.is_alive():
                return back("/changes/applying")
            if not stage.has_changes():
                return back(nothing or "/changes")
            if stage.moved():
                return (refuse or changes_refusal)(request, session, 409, MOVED_UNDER_STAGED)
            job = jobs["apply"] = ApplyJob(session.user.username, action, wizard)
            job.thread.start()
        job.thread.join(APPLY_WAIT)
        if job.thread.is_alive():
            return back("/changes/applying")
        return apply_result(request, session, job, refuse)

    app.state.helpers["start_apply"] = start_apply

    @app.post("/changes/apply", dependencies=[Depends(check_origin)])
    def changes_apply(request: Request, csrf: str = Form(""), session: users.Session = Depends(admin)):
        check_csrf(session, csrf)
        return start_apply(request, session, "changes.apply")

    @app.get("/changes/applying", response_class=HTMLResponse)
    def changes_applying(request: Request, session: users.Session = Depends(current)):
        with jobs_lock:
            job = jobs.get("apply")
        if job is None:
            return back("/changes/pending")
        if not job.thread.is_alive():
            return apply_result(request, session, job)
        try:
            prog = json.loads((sys_root / "var/lib/swirlgate/apply-progress.json").read_text())
        except (OSError, ValueError):
            prog = {}
        return page(request, "applying.html", session, step=prog.get("step", "check"),
                    detail=prog.get("detail", ""))

    @app.get("/changes/pending", response_class=HTMLResponse)
    def changes_pending(request: Request, session: users.Session = Depends(current), busy: str | None = None):
        st = priv_state()
        return page(request, "pending.html", session, st=st, now=int(time.time()), blocked=trial_blocked(st),
                    busy=bool(busy), applying=apply_running(), rolling_back=rollback_running())

    @app.post("/changes/confirm", dependencies=[Depends(check_origin)])
    def changes_confirm(request: Request, csrf: str = Form(""), session: users.Session = Depends(admin),
                        conn: sqlite3.Connection = Depends(get_conn)):
        check_csrf(session, csrf)
        from swirlgate import apply
        if priv_state().get("state") == "pending" and rollback_running():
            return back("/changes/pending?busy=1")     # nothing to keep: the page says it is being rolled back
        code, out = stage.priv("confirm")
        kept = out.get("state") == "idle"   # exit 1 = kept, but the initramfs rebuild failed
        detail = "kept" if code == 0 else ("kept; " + "; ".join(out.get("failures", [])) if kept
                                            else out.get("error", ""))
        audit.record(conn, session.user.username, "changes.confirm", detail[:500])
        if code != 0 and out.get("error") == apply.CONFIRM_BUSY:
            return back("/changes/pending?busy=1")     # the change is still on trial; the page says why
        if code != 0 and not kept and out.get("error"):
            return back("/changes?error=" + quote(out["error"][:300]))
        if kept:
            from swirlgate import brain_proposals
            from swirlgate.web.pages_brain import running_config
            brain_proposals.confirmed(conn, running_config(stage), stage.load()[0], actor=session.user.username)
            stage.settle_after_confirm()  # a copy equal to the running config goes; one edited since the apply stays
            swept, _ = sweep_secrets()    # the secrets of records no configuration has any more go with it
            if swept is not None:
                audit.record(conn, session.user.username, "changes.discard", swept)
                return back("/changes?error=" + quote(SWEEP_FAILED))
        return back("/changes/pending")

    @app.post("/changes/rollback", dependencies=[Depends(check_origin)])
    def changes_rollback(csrf: str = Form(""), session: users.Session = Depends(admin),
                         conn: sqlite3.Connection = Depends(get_conn)):
        check_csrf(session, csrf)
        if priv_state().get("state") != "pending":
            # A stale tab or a second click after the confirm: the verb would put the confirmed text over a file somebody
            # edited over SSH. Only a change on trial is rolled back from here.
            return back("/changes?error=" + quote(NOTHING_TO_ROLL_BACK))
        if rollback_running():
            return back("/changes/pending")      # one is at work: a second verb would only wait for the first
        code, out = stage.priv("rollback")
        audit.record(conn, session.user.username, "changes.rollback", out.get("error", "")[:500])
        if code != 0 and out.get("error"):
            return back("/changes?error=" + quote(out["error"][:300]))
        return back("/changes/pending")

    # Own account: theme, language, password (any signed-in role); the forms live on /users.

    @app.get("/account", response_class=HTMLResponse)
    def account(request: Request, session: users.Session = Depends(current),
                saved: str | None = None):
        # The page lives under System → Users; this keeps old bookmarks working.
        return back("/users?saved=" + saved if saved in ("theme", "language") else "/users")

    @app.post("/account/password", dependencies=[Depends(check_origin)])
    def account_password(request: Request, csrf: str = Form(""), current_password: str = Form(""),
                         new_password: str = Form(""), new_password2: str = Form(""),
                         session: users.Session = Depends(current),
                         conn: sqlite3.Connection = Depends(get_conn)):
        check_csrf(session, csrf)
        ip = request.client.host if request.client else "?"
        key = key_of(ip, "account")
        name = session.user.username
        slot = reserve(key, name)
        if slot is None:
            wait = wait_for(key)
            response = users_page_resp(request, session, conn, 429, pw_error=signin_wait.wait_saying(wait))
            response.headers["Retry-After"] = str(wait)
            return response
        try:
            if new_password != new_password2:
                raise users.UserError("The two new passwords differ.")
            users.change_own_password(conn, session.user, current_password, new_password,
                                      request.cookies.get(SESSION_COOKIE))
        except users.UserError as e:
            # only a wrong current password keeps its slot; any other refusal gives it back
            settle(key, slot, "wrong" if isinstance(e, users.BadCurrentPassword) else "free", name)
            return users_page_resp(request, session, conn, 400, pw_error=str(e))
        except BaseException:
            settle(key, slot, "free", name)
            raise
        settle(key, slot, "ok", name)
        return users_page_resp(request, session, conn, pw_done=True)

    @app.post("/account/theme", dependencies=[Depends(check_origin)])
    def account_theme(request: Request, csrf: str = Form(""), theme: str | None = Form(None),
                      mode: str | None = Form(None), back_to: str = Form(""),
                      session: users.Session = Depends(current),
                      conn: sqlite3.Connection = Depends(get_conn)):
        check_csrf(session, csrf)
        try:
            # own account only: the id comes from the session. The header's button sends the mode alone.
            users.set_appearance(conn, session.user.id, theme, mode)
        except users.UserError as e:
            return users_page_resp(request, session, conn, 400, theme_error=str(e))
        # the header's toggle comes back to the page it was clicked on; only a path on this console
        to = back_to if back_to.startswith("/") and not back_to.startswith("//") and "\\" not in back_to else None
        return remember_look(request, back(to or "/users?saved=theme"),
                             theme or session.user.theme, mode or session.user.mode, session.user.language)

    @app.post("/account/language", dependencies=[Depends(check_origin)])
    def account_language(request: Request, csrf: str = Form(""), language: str = Form(""),
                         session: users.Session = Depends(current),
                         conn: sqlite3.Connection = Depends(get_conn)):
        check_csrf(session, csrf)
        try:
            # Own account only: the id comes from the session, like the theme above.
            users.set_language(conn, session.user.id, language)
        except users.UserError as e:
            return users_page_resp(request, session, conn, 400, language_error=str(e))
        # the pages before the sign-in (and after the sign-out) are in the language this browser last had
        return remember_look(request, back("/users?saved=language"), session.user.theme, session.user.mode, language)


    def users_page_resp(request, session, conn, status_code=200, error=None, pw_error=None,
                        pw_done=False, theme_error=None, theme_done=False,
                        language_error=None, language_done=False):
        # Open to every signed-in user: the admin parts (list, roles, resets, "Add a user") are rendered
        # only for admins, the own-account sections for everyone.
        return page(request, "users.html", session, status_code,
                    rows=users.all_users(conn) if session.user.is_admin else [],
                    roles=users.ROLES, error=error, pw_error=pw_error, pw_done=pw_done,
                    theme_error=theme_error, theme_done=theme_done,
                    language_error=language_error, language_done=language_done)

    @app.get("/users", response_class=HTMLResponse)
    def users_page(request: Request, session: users.Session = Depends(current),
                   conn: sqlite3.Connection = Depends(get_conn), saved: str | None = None):
        # the "saved" line comes back with the redirect the theme/language posts answer with
        return users_page_resp(request, session, conn,
                               theme_done=saved == "theme", language_done=saved == "language")

    def users_action(request, session, conn, fn):
        try:
            fn()
        except users.UserError as e:
            return users_page_resp(request, session, conn, 400, str(e))
        return back("/users")

    @app.post("/users", dependencies=[Depends(check_origin)])
    def users_create(request: Request, csrf: str = Form(""), username: str = Form(""),
                     password: str = Form(""), role: str = Form("viewer"),
                     session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        check_csrf(session, csrf)
        return users_action(request, session, conn, lambda: users.create(
            conn, username.strip(), password, role, actor=session.user.username))

    @app.post("/users/{user_id}/role", dependencies=[Depends(check_origin)])
    def users_role(request: Request, user_id: RowId, csrf: str = Form(""), role: str = Form(""),
                   session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        check_csrf(session, csrf)
        return users_action(request, session, conn, lambda: users.set_role(
            conn, user_id, role, actor=session.user.username))

    @app.post("/users/{user_id}/delete", dependencies=[Depends(check_origin)])
    def users_delete(request: Request, user_id: RowId, csrf: str = Form(""),
                     session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        check_csrf(session, csrf)
        return users_action(request, session, conn, lambda: users.delete(
            conn, user_id, actor=session.user.username))

    @app.post("/users/{user_id}/password", dependencies=[Depends(check_origin)])
    def users_password(request: Request, user_id: RowId, csrf: str = Form(""), password: str = Form(""),
                       session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        check_csrf(session, csrf)
        return users_action(request, session, conn, lambda: users.set_password(
            conn, user_id, password, actor=session.user.username))

    @app.get("/audit", response_class=HTMLResponse)
    def audit_page(request: Request, session: users.Session = Depends(admin),
                   conn: sqlite3.Connection = Depends(get_conn)):
        return page(request, "audit.html", session, rows=audit.recent(conn))

    @app.get("/search", response_class=HTMLResponse)
    def search_page(request: Request, q: str = "", session: users.Session = Depends(current)):
        """The header's search: a page's own name leads to it, anything else to a list. An empty field lists every page."""
        index, words = search.index(TEMPLATES.env), catalog(session.user.language).gettext
        query = " ".join(q[:search.QUERY_MAX].split())
        entries = index.offered(session.user.is_admin, installed_addons())
        if (url := index.exact(query, entries, words)) is not None:
            return back(url)
        found = index.find(query, entries, words)
        return page(request, "search.html", session, query=query, found=bool(found),
                    results=found or index.everything(entries))

    @app.get("/healthz")
    def healthz():
        return {"ok": True}

    from swirlgate.web import pages
    pages.register(app)
    preload_templates()
    return app
