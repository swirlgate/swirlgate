"""The IPsec page: the tunnels, their state, and their pre-shared keys.

The tunnels are ordinary config ([[ipsec]]), edited through `edit` like every other page: the config's own
validation runs before anything is staged, so a refused add or removal says what swirlgate.config says. The
live half comes from the root helper (`priv("ipsec-status")`): swanctl and systemctl are root's, and the
console only sees names, booleans, states and byte counts, never a key. A tunnel that is only staged shows
no live state: it starts on the next apply.

The key itself is the one secret here, and it leaves the browser exactly one way: the key form POSTs it to
this page, which hands it to `priv("ipsec-psk", NAME, input=key)` on stdin; never an argument, never an
audit row (the audit records `ipsec.psk` with the tunnel name), never back out to the browser. "Generate"
makes the key in this process (ipsec_psk.generate), sends it the same way, and shows it once on the answer
page: the other end needs it, and nothing else ever displays it again. After either one the page says the
tunnel reloads only on apply: writing a key changes no running tunnel by itself.
"""
from __future__ import annotations

import re
import sqlite3

from fastapi import Depends, FastAPI, Form, Request
from fastapi.responses import HTMLResponse

from swirlgate import audit, ipsec_psk, users
from swirlgate.config import Config, Ipsec
from swirlgate.modules import ipsec
from swirlgate.web.pages import FormError, editor


def _list(text: str) -> list[str]:
    return [x for x in re.split(r"[\s,]+", text.strip()) if x]


def register(app: FastAPI) -> None:
    h = app.state.helpers
    stage = app.state.staging
    current, admin, get_conn, check_origin, page = h["current"], h["admin"], h["get_conn"], h["check_origin"], h["page"]
    check_csrf = h["check_csrf"]
    edit = editor(app)

    def installed() -> bool:
        return "ipsec" in h["installed_addons"]()

    def live() -> dict:
        code, out = stage.priv("ipsec-status")
        return out if not code and isinstance(out, dict) else {}

    def ipsec_page(request: Request, session: users.Session, status_code: int = 200,
                   error: str | None = None, notice: str | None = None, shown: str | None = None):
        cfg, _ = stage.load()
        state = live()
        known = {t.get("name"): t for t in state.get("tunnels", []) if isinstance(t, dict)}
        tunnels = []
        for t in cfg.ipsec:
            tunnels.append({"t": t, "live": known.get(t.name),
                            "peer": {"remote": t.local_id or "this box's address",
                                     "local_subnets": t.remote_subnets,
                                     "remote_subnets": t.local_subnets,
                                     "proposals": ipsec.PROPOSALS.get(t.proposals, ipsec.PROPOSALS["modern"]),
                                     "initiate": not t.initiate}})
        return page(request, "ipsec.html", session, status_code, installed=installed(),
                    tunnels=tunnels, state=state, zones=[z.name for z in cfg.zones],
                    proposals=list(ipsec.PROPOSALS), error=error, notice=notice, shown=shown)

    def fail(request, session):
        return lambda e: ipsec_page(request, session, 400, e)

    @app.get("/ipsec", response_class=HTMLResponse)
    def ipsec_view(request: Request, session: users.Session = Depends(current)):
        if not installed():
            return h["back"]("/addons")
        return ipsec_page(request, session)

    @app.post("/ipsec/add", dependencies=[Depends(check_origin)])
    def tunnel_add(request: Request, csrf: str = Form(""), name: str = Form(""), zone: str = Form(""),
                   remote: str = Form(""), local_subnets: str = Form(""), remote_subnets: str = Form(""),
                   proposals: str = Form("modern"), initiate: str = Form(""),
                   local_id: str = Form(""), remote_id: str = Form(""),
                   session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            if any(t.name == name.strip() for t in cfg.ipsec):
                raise FormError(f"'{name.strip()}' is already a tunnel")
            cfg.ipsec.append(Ipsec(
                name=name.strip(), zone=zone.strip(), remote=remote.strip(),
                local_subnets=_list(local_subnets), remote_subnets=_list(remote_subnets),
                initiate=initiate.strip() not in ("", "off"), proposals=proposals.strip(),
                local_id=local_id.strip() or None, remote_id=remote_id.strip() or None))
        return edit(request, session, conn, csrf, "ipsec.add", fn, "/ipsec", fail(request, session))

    @app.post("/ipsec/{name}/delete", dependencies=[Depends(check_origin)])
    def tunnel_delete(request: Request, name: str, csrf: str = Form(""),
                      session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            if not any(t.name == name for t in cfg.ipsec):
                raise FormError(f"no tunnel named '{name}'")
            cfg.ipsec = [t for t in cfg.ipsec if t.name != name]
        return edit(request, session, conn, csrf, "ipsec.delete", fn, "/ipsec", fail(request, session))

    @app.post("/ipsec/{name}/psk", dependencies=[Depends(check_origin)])
    def psk_set(request: Request, name: str, csrf: str = Form(""), key: str = Form(""),
                generate: str = Form(""),
                session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        check_csrf(session, csrf)
        if not ipsec_psk.IPSEC_NAME_RE.match(name):
            return ipsec_page(request, session, 400, f"no tunnel named '{name}'")
        shown = None
        if generate:
            # The key is made here and shown once, on this answer only: the other end needs it, and
            # the box never reads a stored key back out.
            shown = ipsec_psk.generate()
            secret = shown
        else:
            secret = key.strip()
            if not secret:
                return ipsec_page(request, session, 400, "type the pre-shared key")
        # stdin, never argv (as crowdsec-enroll takes the Console key). ipsec_psk.write checks the
        # length and the alphabet; the audit row carries the tunnel name and nothing else.
        code, out = stage.priv("ipsec-psk", name, input=secret + "\n")
        if code or not isinstance(out, dict):
            return ipsec_page(request, session, 400, (out or {}).get("error")
                              or "the root helper did not store the key")
        audit.record(conn, session.user.username, "ipsec.psk", name)
        return ipsec_page(request, session, 200, notice=out.get("reload")
                          or "apply to (re)load the tunnel", shown=shown)
