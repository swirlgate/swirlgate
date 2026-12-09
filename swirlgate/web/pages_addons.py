"""The Add-ons page: what swirlgate can put on the box beyond the network stack.

Nothing here goes through the staged config: an add-on is installed on the system itself, so the page
calls the root helper directly, as app.py's /changes routes do. The name in the path is passed to the
helper as its one argument; the helper knows only the add-ons in swirlgate's own registry and answers "no
add-on named ..." (exit code 2) for anything else, and this page then re-renders with status 400 and that
message. Both POSTs (admin, CSRF, origin) are written to the audit log. `privsock.timeout_for` gives an
add-on call a long timeout: apt over the network takes minutes, not seconds.
"""
from __future__ import annotations

import sqlite3

from fastapi import Depends, FastAPI, Form, Request
from fastapi.responses import HTMLResponse

from swirlgate import audit, users


def register(app: FastAPI) -> None:
    h = app.state.helpers
    stage = app.state.staging
    current, admin, get_conn = h["current"], h["admin"], h["get_conn"]
    check_origin, page, back = h["check_origin"], h["page"], h["back"]

    def addons() -> list[dict]:
        """Every add-on of the registry and whether it is installed (the helper reads dpkg)."""
        code, out = stage.priv("addons")
        return out.get("addons", []) if code == 0 else []

    def addons_page(request: Request, session: users.Session, status_code: int = 200,
                    error: str | None = None) -> HTMLResponse:
        return page(request, "addons.html", session, status_code, addons=addons(), error=error)

    @app.get("/addons", response_class=HTMLResponse)
    def addons_view(request: Request, session: users.Session = Depends(current)):
        return addons_page(request, session)

    def act(request: Request, session: users.Session, conn: sqlite3.Connection, verb: str,
            name: str, action: str) -> HTMLResponse:
        code, out = stage.priv(verb, name)
        audit.record(conn, session.user.username, action, name)
        if code == 2:
            return addons_page(request, session, 400, out.get("error", "refused"))
        h["installed_addons"](force=True)   # the menu answers at once after install/remove
        return back("/addons")

    @app.post("/addons/{name}/install", dependencies=[Depends(check_origin)])
    def addons_install(request: Request, name: str, csrf: str = Form(""),
                       session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        h["check_csrf"](session, csrf)
        return act(request, session, conn, "addon-install", name, "addon.install")

    @app.post("/addons/{name}/remove", dependencies=[Depends(check_origin)])
    def addons_remove(request: Request, name: str, csrf: str = Form(""),
                      session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        h["check_csrf"](session, csrf)
        return act(request, session, conn, "addon-remove", name, "addon.remove")
