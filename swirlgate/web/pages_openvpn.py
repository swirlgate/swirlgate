"""The OpenVPN page: the server's settings, its clients, who is connected, and the profiles.

The settings and the client list are `cfg.extra["openvpn"]`, owned by modules/openvpn.py, edited through
`edit` like every other page (the module's validation runs before anything is staged). A client added
here gets its certificate on the next apply; a client removed here is shut out by the apply and revoked at the
confirm (a change on trial revokes nothing, so a rollback gives the client its access back).

What the box knows only as root comes from the helper: `priv("openvpn-status")` (certificate states and
dates, who is connected, never a key) and `priv("openvpn-profile", NAME)`, the download. That one carries
the client's private key, so it is an admin-only POST (with the CSRF token, never a GET a link or a
prefetch could trigger), the audit records the name and never the text, and the answer is not cached.
"""
from __future__ import annotations

import re
import sqlite3

from fastapi import Depends, FastAPI, Form, Request
from fastapi.responses import HTMLResponse, Response

from swirlgate import audit, users
from swirlgate.config import Config
from swirlgate.modules import openvpn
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
        return "openvpn" in h["installed_addons"]()

    def live() -> dict:
        code, out = stage.priv("openvpn-status")
        return out if not code and isinstance(out, dict) else {}

    def ovpn_page(request: Request, session: users.Session, status_code: int = 200, error: str | None = None):
        cfg, _ = stage.load()
        s = cfg.extra.get("openvpn")
        section = dict(s) if isinstance(s, dict) else None
        state = live()
        known = {c.get("name"): c for c in state.get("clients", []) if isinstance(c, dict)}
        on_line = {c.get("name"): c for c in state.get("connected", []) if isinstance(c, dict)}
        clients = []
        for name in (section or {}).get("clients", []):
            clients.append({"name": name, "cert": known.get(name), "live": on_line.get(name)})
        gone = [c for c in known.values() if c.get("state") in ("revoked", "revoking")]
        return page(request, "openvpn.html", session, status_code, installed=installed(), section=section,
                    defaults=openvpn.Settings(), state=state, clients=clients, gone=gone,
                    zones=[z.name for z in cfg.zones], error=error)

    def fail(request, session):
        return lambda e: ovpn_page(request, session, 400, e)

    @app.get("/openvpn", response_class=HTMLResponse)
    def ovpn_view(request: Request, session: users.Session = Depends(current)):
        if not installed():
            return h["back"]("/addons")
        return ovpn_page(request, session)

    @app.post("/openvpn", dependencies=[Depends(check_origin)])
    def ovpn_save(request: Request, csrf: str = Form(""), zone: str = Form(""), network: str = Form(""),
                  port: str = Form(""), proto: str = Form("udp"), dns: str = Form(""), routes: str = Form(""),
                  full_tunnel: str = Form(""), host: str = Form(""),
                  session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            try:
                number = int(port.strip() or "1194")
            except ValueError:
                raise FormError("the port must be a whole number") from None
            old = cfg.extra.get("openvpn")
            section = {"zone": zone.strip(), "network": network.strip(), "port": number,
                       "proto": proto.strip(), "dns": bool(dns), "routes": _list(routes),
                       "full_tunnel": bool(full_tunnel)}
            if host.strip():
                section["host"] = host.strip()
            section["clients"] = list(old.get("clients", [])) if isinstance(old, dict) else []
            cfg.extra["openvpn"] = section
        return edit(request, session, conn, csrf, "openvpn.set", fn, "/openvpn", fail(request, session))

    @app.post("/openvpn/off", dependencies=[Depends(check_origin)])
    def ovpn_off(request: Request, csrf: str = Form(""),
                 session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            cfg.extra.pop("openvpn", None)
        return edit(request, session, conn, csrf, "openvpn.off", fn, "/openvpn", fail(request, session))

    @app.post("/openvpn/clients/add", dependencies=[Depends(check_origin)])
    def client_add(request: Request, csrf: str = Form(""), name: str = Form(""),
                   session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            s = cfg.extra.get("openvpn")
            if not isinstance(s, dict):
                raise FormError("save the server settings first")
            n = name.strip().lower()
            if n in s.get("clients", []):
                raise FormError(f"'{n}' is already a client")
            s["clients"] = [*s.get("clients", []), n]
        return edit(request, session, conn, csrf, "openvpn.clients.add", fn, "/openvpn", fail(request, session))

    @app.post("/openvpn/clients/{name}/delete", dependencies=[Depends(check_origin)])
    def client_delete(request: Request, name: str, csrf: str = Form(""),
                      session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            s = cfg.extra.get("openvpn")
            if not isinstance(s, dict) or name not in s.get("clients", []):
                raise FormError(f"no client named '{name}'")
            s["clients"] = [c for c in s["clients"] if c != name]
        return edit(request, session, conn, csrf, "openvpn.clients.delete", fn, "/openvpn", fail(request, session))

    @app.post("/openvpn/clients/{name}/profile", dependencies=[Depends(check_origin)])
    def client_profile(request: Request, name: str, csrf: str = Form(""),
                       session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        check_csrf(session, csrf)
        if not openvpn.CLIENT_RE.match(name):
            return ovpn_page(request, session, 400, f"no client named '{name}'")
        code, out = stage.priv("openvpn-profile", name)
        if code or not isinstance(out, dict) or not isinstance(out.get("profile"), str):
            return ovpn_page(request, session, 400,
                             (out or {}).get("error") or "the root helper did not make the profile")
        audit.record(conn, session.user.username, "openvpn.profile", name)   # the name, never the text
        return Response(out["profile"], media_type="application/x-openvpn-profile", headers={
            "Content-Disposition": f'attachment; filename="{name}.ovpn"',
            "Cache-Control": "no-store"})
