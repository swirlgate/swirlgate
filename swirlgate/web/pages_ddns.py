"""Network → Names → Dynamic DNS: keep a public name pointed at the uplink's address.

The settings (`[ddns]`) are ordinary config, staged like every other edit (Changes → Apply → Confirm) and checked by
`config.validate` inside `edit`. The live half (what was last sent, the address on the uplink now, whether a token
is stored) comes from `priv("ddns-status")`, never the token itself.

The provider's API token is the one secret here and leaves the browser exactly one way: this page hands it to the
root helper's stdin (`priv("ddns-secret")`; an empty line removes it), as the ACME token and the PPPoE password do.
Never an argument, never the staged config, never an audit row, never shown back. The token and "Update now" act at
once on what is applied; the name and the provider wait for the next apply.
"""
from __future__ import annotations

import sqlite3

from fastapi import Depends, FastAPI, Form, Request
from fastapi.responses import HTMLResponse

from swirlgate import audit, config, ddns_secret, users
from swirlgate.config import Config, Ddns
from swirlgate.web.pages import FormError, editor


def register(app: FastAPI) -> None:
    h = app.state.helpers
    stage = app.state.staging
    current, admin, get_conn, check_origin, page = h["current"], h["admin"], h["get_conn"], h["check_origin"], h["page"]
    check_csrf = h["check_csrf"]
    edit = editor(app)

    def ddns_page(request: Request, session: users.Session, status_code: int = 200,
                  error: str | None = None, notice: str | None = None):
        cfg, _ = stage.load()
        code, out = stage.priv("ddns-status")
        st = out if not code and isinstance(out, dict) else None
        return page(request, "ddns.html", session, status_code, ddns=cfg.ddns, st=st,
                    providers=config.DDNS_PROVIDERS, uplinks=config.wan_uplinks(cfg),
                    error=error, notice=notice)

    def fail(request, session):
        return lambda e: ddns_page(request, session, 400, e)

    @app.get("/ddns", response_class=HTMLResponse)
    def ddns_view(request: Request, session: users.Session = Depends(current)):
        return ddns_page(request, session)

    @app.post("/ddns/settings", dependencies=[Depends(check_origin)])
    def ddns_save(request: Request, csrf: str = Form(""), enabled: str = Form(""), provider: str = Form("cloudflare"),
                  name: str = Form(""), zone: str = Form(""), network: str = Form(""),
                  session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            if not enabled:
                cfg.ddns = None
                return
            if not name.strip():
                raise FormError("give the name that should follow the uplink's address")
            cfg.ddns = Ddns(name=name.strip().lower(), provider=provider or "cloudflare",
                            zone=zone.strip().lower() or None, network=network.strip() or None)
        return edit(request, session, conn, csrf, "ddns", fn, "/ddns", fail(request, session))

    @app.post("/ddns/token", dependencies=[Depends(check_origin)])
    def ddns_token(request: Request, csrf: str = Form(""), token: str = Form(""),
                   session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        """The token's only path: to the helper's stdin, never argv, never the staged config, never back to a browser."""
        check_csrf(session, csrf)
        value = token.strip()
        if not value:
            return ddns_page(request, session, 400, "type the token")
        try:
            ddns_secret.check(value)
        except ddns_secret.SecretError as e:
            return ddns_page(request, session, 400, str(e))
        code, out = stage.priv("ddns-secret", input=value + "\n")
        if code or not isinstance(out, dict):
            return ddns_page(request, session, 400, (out or {}).get("error") or "the root helper did not store the token")
        audit.record(conn, session.user.username, "ddns.token", "set")
        return ddns_page(request, session, 200, notice="the token is stored on this box")

    @app.post("/ddns/token/remove", dependencies=[Depends(check_origin)])
    def ddns_token_remove(request: Request, csrf: str = Form(""),
                          session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        check_csrf(session, csrf)
        code, out = stage.priv("ddns-secret", input="\n")
        if code or not isinstance(out, dict):
            return ddns_page(request, session, 400, (out or {}).get("error") or "the root helper did not remove the token")
        audit.record(conn, session.user.username, "ddns.token", "removed")
        return ddns_page(request, session, 200, notice="the token is removed from this box")

    @app.post("/ddns/update", dependencies=[Depends(check_origin)])
    def ddns_update(request: Request, csrf: str = Form(""),
                    session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        """Ask the provider now, for the *applied* settings; what happened is in the status above."""
        check_csrf(session, csrf)
        code, out = stage.priv("ddns-update")
        if code or not isinstance(out, dict):
            return ddns_page(request, session, 400, (out or {}).get("error") or "the root helper did not answer")
        last = out.get("state") or {}
        audit.record(conn, session.user.username, "ddns.update", "failed" if last.get("ok") is False else (last.get("action") or "checked"))
        if last.get("ok") is False:
            return ddns_page(request, session, 400, last.get("error") or "the update failed")
        return ddns_page(request, session, 200, notice="The name was checked against the provider; the result is in the status above.")
