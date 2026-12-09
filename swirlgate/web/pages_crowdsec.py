"""The CrowdSec page (/crowdsec): what the add-on is told to watch, and who it is banning right now.

The settings live in `cfg.extra["crowdsec"]` (a plain table owned by swirlgate/modules/crowdsec.py), so the
form is staged the way the other add-on pages stage theirs: through `edit`, which runs the module's own
`validate` before anything is written. There is no `enabled` key: an absent `[crowdsec]` table *is* off, so
the form's "Ban attackers" tick decides whether the table exists.

A refused save stages nothing and puts each complaint next to its field: the same `validate` runs again
over the table the form built, and its dotted paths (`crowdsec.ban`) name the field, so `crowdsec.html`
shows the message in that field's slot. A message that is not about one of these fields goes in the general
line at the top, as on every other page. The fields show what was typed, so the mistake stays on screen.

The live half comes from the root helper (`priv("crowdsec-status")`): cscli is root's, and the console only
sees the fixed fields swirlgate/addons/crowdsec_status.py keeps (this box's own decisions, per-source lines
read/parsed, the bouncers' last pull, the Central API's state, whether the Console has this box). A part
that failed is one error line and the page still renders; if the helper did not answer, that is the one
line. Besides the config an admin may lift a ban (`priv("crowdsec-unban", ip)`), enroll the box in the
CrowdSec Console (`priv("crowdsec-enroll", input=key + "\n")`: the key crosses to the helper on stdin, as
the PPPoE password does, and never comes back to the browser or into an audit row), and ask for a reload
after accepting the box at app.crowdsec.net. All three are audited. The Central API line says when its
answer was read (an OK is kept 5 minutes, an error 10), and an admin's "Check now"
(`priv("crowdsec-capi-check")`) asks again, at most once a minute. A viewer reads, and gets no form, no
Unban and no Check now buttons.
"""
from __future__ import annotations

import copy
import sqlite3

from fastapi import Depends, FastAPI, Form, Request
from fastapi.responses import HTMLResponse

from swirlgate import audit, users
from swirlgate.addons import crowdsec_status
from swirlgate.config import Config
from swirlgate.modules import crowdsec
from swirlgate.web.pages import editor

# One plain sentence per community mode, in the order the radios show them. Not sharing is not "no list",
# it is a smaller one, so the sentence has to say which.
COMMUNITY = (
    ("share", "Share and receive",
     "Sends this box's attack signals — address, scenario, time — to CrowdSec, and gets the full community list back."),
    ("receive", "Receive only",
     "Sends nothing to CrowdSec, and gets a smaller community list."),
    ("off", "Off",
     "No Central API at all: only this box's own logs decide who is banned."),
)
# The sources, with the sentence each one reads. The Suricata box is only offered when that add-on is
# on, because swirlgate/modules/crowdsec.py refuses the source otherwise.
SOURCE_HELP = {"sshd": "SSH logins that failed", "console": "Console logins that failed",
               "suricata": "Suricata alerts"}


def field_errors(cfg: Config, section: dict) -> tuple[dict[str, str], set[str]]:
    """What swirlgate/modules/crowdsec.py would say about the table the form just built:
    (field -> its messages, every full "path: message"). The staged config is copied, never touched."""
    probe = copy.deepcopy(cfg)
    probe.extra["crowdsec"] = section
    by_field: dict[str, list[str]] = {}
    whole: set[str] = set()
    for e in crowdsec.MODULE.validate(probe):
        whole.add(str(e))
        by_field.setdefault(e.path.partition(".")[2] or "crowdsec", []).append(e.message)
    return {key: "; ".join(v) for key, v in by_field.items()}, whole


def register(app: FastAPI) -> None:
    h = app.state.helpers
    stage = app.state.staging
    current, admin, get_conn, check_origin, page = h["current"], h["admin"], h["get_conn"], h["check_origin"], h["page"]
    check_csrf, back = h["check_csrf"], h["back"]
    edit = editor(app)

    def installed() -> bool:
        # The shared ~10 s cache (app.py) — the menu asks on every page
        return "crowdsec" in h["installed_addons"]()

    def live() -> dict:
        """crowdsec-status, or one error line when the helper itself did not answer."""
        code, out = stage.priv("crowdsec-status")
        if code or not isinstance(out, dict):
            return {"error": (out or {}).get("error") or "the root helper did not answer", "st": {}}
        return {"error": None, "st": out}

    def crowdsec_page(request: Request, session: users.Session, status_code: int = 200,
                      error: str | None = None, fe: dict | None = None, form: dict | None = None):
        cfg, _ = stage.load()
        inst = installed()
        raw = cfg.extra.get("crowdsec")
        # An absent section is off, and the form then shows what turning it on would mean: swirlgate's own
        # defaults (crowdsec.Settings), not empty boxes. `form` wins over both after a refused save.
        s = crowdsec.settings(cfg) or crowdsec.Settings()
        f = form or {}
        sur = cfg.extra.get("suricata")
        suricata_on = isinstance(sur, dict) and sur.get("enabled") is True
        ticked = set(f.get("sources", s.sources))
        scanned = set(f.get("portscan", s.portscan))
        reached = set(f.get("remote", s.remote))
        # Nothing to ask the helper about while the section is off: cscli would only answer that the
        # Local API is not listening.
        st = live() if inst and raw is not None else {"error": None, "st": {}}
        return page(request, "crowdsec.html", session, status_code,
                    installed=inst, enabled=raw is not None,
                    modes=COMMUNITY, community=f.get("community", s.community), ban=f.get("ban", s.ban),
                    blocklists=("blocklists" in f) if form else s.blocklists,
                    # The Console's write path, shown like the other checkboxes (its own default
                    # when the section never names it), and what was typed after a refused save.
                    console_management=("console_management" in f) if form else s.console_management,
                    sources=[{"src": name, "help": SOURCE_HELP[name], "ticked": name in ticked,
                              "offered": name != "suricata" or suricata_on} for name in crowdsec.SOURCES],
                    zones=[{"zone": z, "ticked": z.name in scanned} for z in cfg.zones],
                    allow="\n".join(f.get("allow", s.allow)), outbound=f.get("outbound", s.outbound),
                    networks=[{"net": n, "ticked": n.name in reached} for n in cfg.networks],
                    status=st["st"], status_error=st["error"],
                    capi_refused=crowdsec_status.refused((st["st"] or {}).get("capi")),
                    fe=fe or {}, error=error)

    @app.get("/crowdsec", response_class=HTMLResponse)
    def crowdsec_view(request: Request, session: users.Session = Depends(current)):
        # No add-on, no page — back to Install, not an error
        if not installed():
            return back("/addons")
        return crowdsec_page(request, session)

    @app.post("/crowdsec", dependencies=[Depends(check_origin)])
    def crowdsec_save(request: Request, csrf: str = Form(""), on: str = Form(""),
                      community: str = Form(""), ban: str = Form(""), blocklists: str = Form(""),
                      console_management: str = Form(""),
                      sources: list[str] = Form(default=[]), portscan: list[str] = Form(default=[]),
                      allow: str = Form(""), outbound: str = Form(""),
                      remote: list[str] = Form(default=[]),
                      session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        built: dict = {}

        def fn(cfg: Config):
            if not on:
                # No table = off: swirlgate/modules/crowdsec.py renders nothing and stops both units.
                cfg.extra.pop("crowdsec", None)
                return
            picked_src, scanned, reached = set(sources), set(portscan), set(remote)
            # Config order, and only names that exist: a stale checkbox must not stage a bad config.
            # The values themselves stay as typed, so the module's validation is what reports them.
            section = {"community": community,
                       "ban": ban.strip(),
                       "sources": [x for x in crowdsec.SOURCES if x in picked_src],
                       "portscan": [z.name for z in cfg.zones if z.name in scanned],
                       "allow": [x.strip() for x in allow.splitlines() if x.strip()],
                       "outbound": bool(outbound),
                       "remote": [n.name for n in cfg.networks if n.name in reached]}
            if console_management:
                # A checkbox always says something, so the key is written (unlike `blocklists`,
                # which is only offered while the Central API is on). Its "the Console needs the
                # Central API" complaint is exactly what the field shows when community is off.
                section["console_management"] = True
            if community != "off":
                # With the Central API off the key stays out of the table: the module's default
                # applies, and its "blocklists need the Central API" complaint never fires on a form
                # that never asked for them.
                section["blocklists"] = bool(blocklists)
            built["section"] = section
            cfg.extra["crowdsec"] = section

        def refused(msg: str):
            """The message `edit` joined, split back to the fields it belongs to."""
            if not built:
                return crowdsec_page(request, session, 400, msg)
            section = built["section"]
            fe, whole = field_errors(stage.load()[0], section)
            left = [part for part in msg.split("; ") if part not in whole]
            return crowdsec_page(request, session, 400, "; ".join(left) or None, fe, section)

        return edit(request, session, conn, csrf, "crowdsec", fn, "/crowdsec", refused)

    @app.post("/crowdsec/enroll", dependencies=[Depends(check_origin)])
    def crowdsec_enroll(request: Request, csrf: str = Form(""), key: str = Form(""),
                        session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        check_csrf(session, csrf)
        secret = key.strip()
        if not secret:
            return crowdsec_page(request, session, 400, "type the enrollment key")
        # The key goes to the helper on stdin, like the PPPoE password: never an argument (not in
        # `ps` or the sudo log), never in the audit row, and never back out to the browser.
        code, out = stage.priv("crowdsec-enroll", input=secret + "\n")
        if code or not isinstance(out, dict):
            return crowdsec_page(request, session, 400,
                                 (out or {}).get("error") or "the root helper did not enroll this box")
        audit.record(conn, session.user.username, "crowdsec.enroll")   # the fact, never the value
        return back("/crowdsec")

    @app.post("/crowdsec/reload", dependencies=[Depends(check_origin)])
    def crowdsec_reload(request: Request, csrf: str = Form(""),
                        session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        check_csrf(session, csrf)
        code, out = stage.priv("crowdsec-reload")
        if code or not isinstance(out, dict):
            return crowdsec_page(request, session, 400,
                                 (out or {}).get("error") or "the root helper did not reload crowdsec")
        audit.record(conn, session.user.username, "crowdsec.reload")
        return back("/crowdsec")

    @app.post("/crowdsec/capi-check", dependencies=[Depends(check_origin)])
    def crowdsec_capi_check(request: Request, csrf: str = Form(""),
                            session: users.Session = Depends(admin)):
        """Ask the Central API again now instead of showing the kept answer. The helper does it at
        most once a minute (crowdsec_status.CHECK_NOW_EVERY): pressing again within it shows the answer
        just read, and costs no login."""
        check_csrf(session, csrf)
        code, out = stage.priv("crowdsec-capi-check")
        if code or not isinstance(out, dict):
            return crowdsec_page(request, session, 400,
                                 (out or {}).get("error") or "the root helper did not answer")
        return back("/crowdsec")

    @app.post("/crowdsec/unban", dependencies=[Depends(check_origin)])
    def crowdsec_unban(request: Request, csrf: str = Form(""), ip: str = Form(""),
                       session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        check_csrf(session, csrf)
        addr = ip.strip()
        code, out = stage.priv("crowdsec-unban", addr)
        audit.record(conn, session.user.username, "crowdsec.unban", addr[:128])
        if code or not isinstance(out, dict) or not out.get("ok"):
            return crowdsec_page(request, session, 400,
                                 (out or {}).get("error") or "the root helper did not lift the ban")
        return back("/crowdsec")
