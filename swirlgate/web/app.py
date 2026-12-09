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
import gettext
import hmac
import json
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
from urllib.parse import urlsplit

from fastapi import Depends, FastAPI, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from swirlgate import (__version__, actions, addon_summary, audit, brain, config, db, setup_code, snapshots, status, storage, sysinfo,
                   users)
from swirlgate.web.bodyguard import BodyGuard
from swirlgate.web.staging import Staging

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
    if language not in users.LANGUAGES or language == "en":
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


TEMPLATES.env.filters["ts"] = fmt_ts


def fmt_hhmm(t: float | None) -> str:
    """A time of day in the box's current zone ("14:05"), for a line that says when something was read."""
    if not t:
        return "—"
    time.tzset()
    return time.strftime("%H:%M", time.localtime(t))


TEMPLATES.env.filters["hhmm"] = fmt_hhmm
TEMPLATES.env.filters["bytes"] = lambda n: next(f"{n / 1024 ** i:.1f} {u}" for i, u in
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
FAIL_LIMIT = 5
FAIL_WINDOW = 60
_LOG_USER = re.compile(r"[^A-Za-z0-9._-]")


def log_login(outcome: str, ip: str, username: str = "") -> None:
    """One line per failed or throttled login on stderr, which systemd puts in the journal under
    swirlgate-web.service. CrowdSec parses it (packaging/crowdsec/), so the format is fixed and the name
    is cut to the characters a username may have: a name with spaces or `src=` in it must not be able
    to make the line say something else."""
    user = _LOG_USER.sub("", username)[:64]
    line = f"login {outcome} src={ip}" + (f" user={user}" if user else "")
    print(line, file=sys.stderr, flush=True)

# The nav's six groups; the first matching prefix decides which group a page belongs to.
# The sub-nav for each group lives in base.html. URLs stay flat: grouping is a menu concern only.
GROUP_OF = (("/ports", "network"), ("/networks", "network"), ("/dns", "network"), ("/dhcp", "network"),
            ("/ntp", "network"), ("/mdns", "network"), ("/adblock", "network"), ("/wireguard", "network"),
            ("/firewall", "firewall"), ("/addons", "addons"),
            ("/suricata", "addons"), ("/zeek", "addons"), ("/crowdsec", "addons"), ("/openvpn", "addons"),
            ("/ipsec", "addons"),
            ("/mcp-tokens", "addons"), ("/brain", "addons"),
            ("/changes", "changes"),
            ("/general", "system"),
            ("/history", "system"), ("/export", "system"), ("/security", "system"), ("/updates", "system"),
            ("/snapshots", "system"),
            ("/users", "system"), ("/audit", "system"), ("/backup", "system"),
            ("/notifications", "system"),
            ("/certificate", "system"),
            ("/traffic", "status"),
            ("/logs", "status"))             # Status → Logs (admin only)


# MCP and the brain belong to the AI add-on. With it off their pages go back to Add-ons, like the page of
# any add-on that is not installed, and the two routes a client calls without a session answer 404 before
# a token is looked at (no brain.refused row either).
AI_PAGES = ("/mcp-tokens", "/brain")
AI_ENDPOINTS = ("/mcp", "/brain/pair")


def ai_route(path: str) -> bool:
    return path in AI_ENDPOINTS or any(path == p or path.startswith(p + "/") for p in AI_PAGES)


def group_of(path: str) -> str:
    for prefix, group in GROUP_OF:
        if path.startswith(prefix):
            return group
    return "status"


# The header's Docs link opens the guide for the page it is clicked on; the first matching prefix
# decides, so the narrower prefixes come first. A page with no guide of its own gets the docs' home.
# Every target is a page in zensical.toml's nav: tests/test_web_nav.py checks each one exists.

# How long the Apply POST waits for the helper before showing the progress page.
APPLY_WAIT = 2.0
DOCS_OF = (("/networks/ipv6", "guides/ipv6/"), ("/networks", "guides/networks/"), ("/ports", "guides/uplink/"),
           ("/dns", "guides/dns/"), ("/adblock", "guides/dns/"), ("/wireguard", "guides/wireguard/"),
           ("/firewall/countries", "guides/geoip/"), ("/firewall", "guides/firewall/"), ("/addons", "guides/addons/"), ("/suricata", "guides/suricata/"), ("/zeek", "guides/zeek/"),
           ("/crowdsec", "guides/crowdsec/"), ("/openvpn", "guides/openvpn/"), ("/ipsec", "guides/ipsec/"),
           ("/changes", "explanation/how-it-works/"), ("/security", "explanation/hardening/"),
           ("/updates", "guides/updates/"), ("/snapshots", "guides/snapshots/"), ("/backup", "guides/backup/"), ("/notifications", "guides/notifications/"), ("/certificate", "guides/certificate/"),
           ("/mcp-tokens", "guides/mcp/"), ("/brain", "guides/brain/"),
           ("/logs", "guides/logs/"))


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


# The documentation site (Zensical, built by `make docs`, shipped in the .deb). Served at /docs without a
# sign-in: it is the same text as the public site, and it is most needed when nothing else works. The
# theme puts a few small scripts inline and draws its search dialog with an inline stylesheet;
# tools/docs_csp.py lists their hashes at build time, so the docs get `script-src` and `style-src` with
# exactly those and nothing else becomes allowed. The console pages keep their own policy, which allows
# no inline script or style at all.
DOCS_DIR = Path(os.environ.get("SWIRLGATE_DOCS_DIR", "/usr/share/swirlgate/docs"))
DOCS_HASHES = "csp-hashes.txt"
DOCS_STYLE_HASHES = "csp-style-hashes.txt"


def _hashes(path: Path) -> str:
    try:
        found = [h for h in path.read_text().split() if h.startswith("sha256-")]
    except OSError:
        found = []
    return " ".join(["'self'"] + [f"'{h}'" for h in found])


def docs_csp(docs_dir: Path) -> str:
    return (f"default-src 'self'; script-src {_hashes(docs_dir / DOCS_HASHES)}; "
            f"style-src {_hashes(docs_dir / DOCS_STYLE_HASHES)}; img-src 'self' data:; "
            "frame-ancestors 'none'; form-action 'self'; base-uri 'none'")


class Redirect(Exception):
    def __init__(self, url: str):
        self.url = url


class Forbidden(Exception):
    pass


def create_app(state_dir: Path | None = None, staging: Staging | None = None,
               sys_root: Path = Path("/"), sampler: sysinfo.Sampler | None = None,
               docs_dir: Path | None = None) -> FastAPI:
    state = state_dir or db.state_dir()
    stage = staging or Staging(state)
    # Rates need two readings, so the process keeps its own sampler. uvicorn runs a single process
    # (swirlgate-web.service), so one thread is enough. An injected sampler is the caller's to start
    # (the tests drive it without a thread).
    own_sampler = sampler or sysinfo.Sampler(sys_root)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        # a lifespan, not add_event_handler("startup"): Starlette 1.x removed the event handlers
        if sampler is None:
            own_sampler.start()
        yield
        flush = getattr(_app.state, "mcp_flush", None)      # the brain's counted read calls, written when the process stops
        if flush is not None:
            flush()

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
    app.state.sys_root = sys_root
    app.state.sampler = own_sampler
    app.state.state_dir = state
    app.state.brain_throttle = brain.Throttle()      # /brain/pair's rate, brain.refused's rhythm
    failures: dict[str, list[float]] = {}
    failures_lock = threading.Lock()

    def reserve(key: str) -> float | None:
        """One password check's slot under `key`, or None when FAIL_LIMIT are already in the window. The
        slot is taken BEFORE the (slow, GIL-releasing) hash check, under a lock: checking the list first and
        appending after would let a burst of parallel requests all pass the limit. Handlers run in a
        thread pool, so this is the one place the list is read and written."""
        now = time.monotonic()
        with failures_lock:
            recent = [t for t in failures.get(key, []) if now - t < FAIL_WINDOW]
            failures[key] = recent
            if len(recent) >= FAIL_LIMIT:
                return None
            recent.append(now)
            return now

    def settle(key: str, slot: float, outcome: str) -> None:
        """"wrong": the slot stays. "ok": the whole count for `key` is cleared. "free": the slot goes back
        (a request that never reached the password check)."""
        with failures_lock:
            if outcome == "ok":
                failures.pop(key, None)
            elif outcome == "free":
                lst = failures.get(key, [])
                if slot in lst:
                    lst.remove(slot)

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

    def render(request: Request, template: str, status_code: int = 200, language: str = "en",
               **context) -> HTMLResponse:
        # The templates keep their gettext callables on the environment, so installing the catalog and
        # rendering are one critical section.
        with RENDER_LOCK:
            translate_as(language)
            return TEMPLATES.TemplateResponse(request, template,
                                              {"version": __version__, **context},
                                              status_code=status_code)

    def priv_state() -> dict:
        # state.json is world-readable and every page reads it for the banner: read it here instead of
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

    def page(request: Request, template: str, session: users.Session, status_code: int = 200,
             **context) -> HTMLResponse:
        cfg, _ = stage.load()
        # The running config, not the staged one: a staged rename has not been applied yet, and a
        # rename of the applied one still waits for the next boot to take effect.
        renames = status.pending_renames(sys_root, config.loads(stage.running_text())[0])
        # While an OS rollback is staged every page says so (base.html); the record decides it without
        # asking root, see snapshots.rollback_page_state.
        rollback = snapshots.rollback_page_state(sys_root, uptime=sysinfo.uptime(sys_root))
        return render(request, template, status_code, language=session.user.language,
                      me=session.user,
                      theme=session.user.theme,
                      csrf=session.csrf,
                      device_name=cfg.system.hostname or socket.gethostname(), unapplied=stage.has_changes(),
                      group=group_of(request.url.path), docs_url=docs_of(request.url.path),
                      pending_state=priv_state(),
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
        return response

    def password_gate(request: Request, session: users.Session, conn: sqlite3.Connection,
                      password: str, kind: str) -> str:
        """Ask a signed-in user for their own password again, with the sign-in's own throttle (FAIL_LIMIT
        failures in FAIL_WINDOW seconds per address, counted per `kind`) and its journal line, which CrowdSec
        reads. Returns "ok", "wrong" or "throttled"."""
        ip = request.client.host if request.client else "?"
        key = f"{ip}:{kind}"
        slot = reserve(key)
        if slot is None:
            log_login("throttled", ip, session.user.username)
            return "throttled"
        try:
            right = users.password_is(conn, session.user, password)
        except BaseException:
            settle(key, slot, "free")          # a failing check (a locked database) is not a wrong password
            raise
        if not right:
            settle(key, slot, "wrong")
            log_login("failed", ip, session.user.username)
            return "wrong"
        settle(key, slot, "ok")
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
        if ai_route(path) and not ai.installed(sys_root):
            if path in AI_ENDPOINTS:
                return JSONResponse({"detail": "Not Found"}, status_code=404)
            return back("/addons")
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
        elif not path.startswith("/static/"):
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
    def login_form(request: Request, conn: sqlite3.Connection = Depends(get_conn)):
        if users.count(conn) == 0:
            return back("/setup")
        return render(request, "login.html", error=None, username="")

    @app.post("/login", dependencies=[Depends(check_origin)])
    def login_submit(request: Request, username: str = Form(""), password: str = Form(""),
                     conn: sqlite3.Connection = Depends(get_conn)):
        ip = request.client.host if request.client else "?"
        key = ip + ":login"
        slot = reserve(key)
        if slot is None:
            log_login("throttled", ip, username)
            return render(request, "login.html", 429, username=username,
                          error="Too many failed attempts. Wait a minute and try again.")
        try:
            user = users.authenticate(conn, username.strip(), password)
        except BaseException:
            settle(key, slot, "free")
            raise
        if user is None:
            settle(key, slot, "wrong")
            audit.record(conn, username.strip()[:64] or "?", "login.fail", ip)
            log_login("failed", ip, username)
            return render(request, "login.html", 401, username=username,
                          error="Wrong username or password.")
        settle(key, slot, "ok")
        audit.record(conn, user.username, "login.ok", ip)
        return signed_in(request, conn, user)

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
            sev = [sum(r["count"] for r in shown if r.get("severity") == s) for s in (1, 2, 3)]
            sur = sur | {"alerts_24h": sum(sev), "high": sev[0], "medium": sev[1], "low": sev[2],
                         "doh": not any(z.block_doh for z in running.zones)
                                and any(doh_rule(r.get("signature", "")) for r in shown)}
            data = data | {"suricata": sur}
        return data

    @app.get("/", response_class=HTMLResponse)
    def overview(request: Request, session: users.Session = Depends(current),
                 conn: sqlite3.Connection = Depends(get_conn), refresh: str | None = None):
        running, errors = config.loads(stage.running_text())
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
        # The Brain card exists only while a brain is paired and the AI add-on is installed.
        brain_row = brain.get(conn) if "ai" in installed_addons() else None
        mem = sysinfo.meminfo(sys_root)
        mem_pct = sysinfo.used_percent(mem)
        if mem_pct is not None:
            # the colour and the printed number have to agree: 79.999 prints as 80%
            mem_pct = float(round(mem_pct))
        return page(request, "status.html", session, ports=status.ports(sys_root, running),
                    brain=({"name": brain_row["name"], "mode": brain_row["mode"],
                            "alive": brain.alive(brain_row, time.time()),
                            "state": brain.state(brain_row, running, time.time())} if brain_row else None),
                    # Until the wizard is finished or skipped an admin's status page asks for it; viewers never see it.
                    welcome_hint=session.user.is_admin and db.get_setting(conn, db.WELCOME_DONE) is None,
                    networks=running.networks, leases=status.leases(sys_root, running),
                    running_errors=errors, now=int(time.time()),
                    actions_running=len(actions.live(conn, time.time())),
                    cpu=sampler.cpu_now(), load=sysinfo.loadavg(sys_root), mem=mem,
                    mem_pct=mem_pct, uptime=sysinfo.uptime(sys_root),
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

    @app.get("/changes", response_class=HTMLResponse)
    def changes(request: Request, session: users.Session = Depends(current), error: str | None = None):
        _, errors = stage.load()
        return page(request, "changes.html", session, diff=stage.diff(), errors=errors,
                    pending=priv_state().get("state") == "pending", error=error)

    @app.post("/changes/discard", dependencies=[Depends(check_origin)])
    def changes_discard(csrf: str = Form(""), session: users.Session = Depends(admin),
                        conn: sqlite3.Connection = Depends(get_conn)):
        check_csrf(session, csrf)
        stage.discard()
        audit.record(conn, session.user.username, "changes.discard")
        return back("/changes")

    # An apply that starts Suricata or Zeek takes tens of seconds. The helper runs in a thread; the POST
    # waits APPLY_WAIT for it and otherwise sends the browser to
    # /changes/applying, which refreshes itself and shows the step apply writes (apply-progress.json,
    # world-readable like state.json). One apply at a time: the helper refuses a second one anyway.
    class ApplyJob:
        def __init__(self, username: str):
            self.code: int | None = None
            self.out: dict = {}
            self.thread = threading.Thread(target=self.work, args=(username,), daemon=True)

        def work(self, username: str) -> None:
            code, out = stage.priv("apply")
            conn = db.connect(state)
            try:
                audit.record(conn, username, "changes.apply",
                             ("refused: " if code == 2 else "timeout: " if code == 124 else "")
                             + (out.get("error", "") if code in (2, 124) else "pending")[:500])
            finally:
                conn.close()
            self.out, self.code = out, code

    jobs: dict[str, ApplyJob] = {}          # "apply": the one running or not yet shown
    jobs_lock = threading.Lock()

    def apply_result(request: Request, session: users.Session, job: ApplyJob):
        with jobs_lock:
            if jobs.get("apply") is job:
                del jobs["apply"]
        if job.code == 2:
            return page(request, "changes.html", session, 400, diff=stage.diff(), errors=stage.load()[1],
                        pending=False, error=job.out.get("error", "refused"))
        return back("/changes/pending")

    @app.post("/changes/apply", dependencies=[Depends(check_origin)])
    def changes_apply(request: Request, csrf: str = Form(""), session: users.Session = Depends(admin)):
        check_csrf(session, csrf)
        with jobs_lock:
            job = jobs.get("apply")
            if job is not None and job.thread.is_alive():
                return back("/changes/applying")
            if not stage.has_changes():
                return back("/changes")
            job = jobs["apply"] = ApplyJob(session.user.username)
            job.thread.start()
        job.thread.join(APPLY_WAIT)
        if job.thread.is_alive():
            return back("/changes/applying")
        return apply_result(request, session, job)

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
    def changes_pending(request: Request, session: users.Session = Depends(current)):
        st = priv_state()
        return page(request, "pending.html", session, st=st, now=int(time.time()))

    @app.post("/changes/confirm", dependencies=[Depends(check_origin)])
    def changes_confirm(request: Request, csrf: str = Form(""), session: users.Session = Depends(admin),
                        conn: sqlite3.Connection = Depends(get_conn)):
        check_csrf(session, csrf)
        code, out = stage.priv("confirm")
        kept = out.get("state") == "idle"   # exit 1 = kept, but the initramfs rebuild failed
        detail = "kept" if code == 0 else ("kept; " + "; ".join(out.get("failures", [])) if kept
                                            else out.get("error", ""))
        audit.record(conn, session.user.username, "changes.confirm", detail[:500])
        if kept:
            stage.discard()               # running now equals what was staged
        return back("/changes/pending")

    @app.post("/changes/rollback", dependencies=[Depends(check_origin)])
    def changes_rollback(csrf: str = Form(""), session: users.Session = Depends(admin),
                         conn: sqlite3.Connection = Depends(get_conn)):
        check_csrf(session, csrf)
        code, out = stage.priv("rollback")
        audit.record(conn, session.user.username, "changes.rollback", out.get("error", "")[:500])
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
        key = ip + ":account"
        slot = reserve(key)
        if slot is None:
            return users_page_resp(request, session, conn, 429,
                                   pw_error="Too many failed attempts. Wait a minute and try again.")
        try:
            if new_password != new_password2:
                raise users.UserError("The two new passwords differ.")
            users.change_own_password(conn, session.user, current_password, new_password,
                                      request.cookies.get(SESSION_COOKIE))
        except users.UserError as e:
            # only a wrong current password keeps its slot; any other refusal gives it back
            settle(key, slot, "wrong" if isinstance(e, users.BadCurrentPassword) else "free")
            return users_page_resp(request, session, conn, 400, pw_error=str(e))
        except BaseException:
            settle(key, slot, "free")
            raise
        settle(key, slot, "ok")
        return users_page_resp(request, session, conn, pw_done=True)

    @app.post("/account/theme", dependencies=[Depends(check_origin)])
    def account_theme(request: Request, csrf: str = Form(""), theme: str = Form(""),
                      back_to: str = Form(""),
                      session: users.Session = Depends(current),
                      conn: sqlite3.Connection = Depends(get_conn)):
        check_csrf(session, csrf)
        try:
            users.set_theme(conn, session.user.id, theme)   # own account only: the id comes from the session
        except users.UserError as e:
            return users_page_resp(request, session, conn, 400, theme_error=str(e))
        # the header's toggle comes back to the page it was clicked on; only a path on this console
        if back_to.startswith("/") and not back_to.startswith("//") and "\\" not in back_to:
            return back(back_to)
        return back("/users?saved=theme")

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
        return back("/users?saved=language")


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
    def users_role(request: Request, user_id: int, csrf: str = Form(""), role: str = Form(""),
                   session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        check_csrf(session, csrf)
        return users_action(request, session, conn, lambda: users.set_role(
            conn, user_id, role, actor=session.user.username))

    @app.post("/users/{user_id}/delete", dependencies=[Depends(check_origin)])
    def users_delete(request: Request, user_id: int, csrf: str = Form(""),
                     session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        check_csrf(session, csrf)
        return users_action(request, session, conn, lambda: users.delete(
            conn, user_id, actor=session.user.username))

    @app.post("/users/{user_id}/password", dependencies=[Depends(check_origin)])
    def users_password(request: Request, user_id: int, csrf: str = Form(""), password: str = Form(""),
                       session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        check_csrf(session, csrf)
        return users_action(request, session, conn, lambda: users.set_password(
            conn, user_id, password, actor=session.user.username))

    @app.get("/audit", response_class=HTMLResponse)
    def audit_page(request: Request, session: users.Session = Depends(admin),
                   conn: sqlite3.Connection = Depends(get_conn)):
        return page(request, "audit.html", session, rows=audit.recent(conn))

    @app.get("/healthz")
    def healthz():
        return {"ok": True, "version": __version__}

    from swirlgate.web import pages
    pages.register(app)
    return app
