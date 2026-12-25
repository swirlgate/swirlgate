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
import time

from fastapi import Depends, FastAPI, Form, Request
from fastapi.responses import HTMLResponse

from swirlgate import audit, brain, db, users
from swirlgate.web.pages_brain import running_config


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
                    error: str | None = None, kept: list[str] | None = None, confirm: dict | None = None,
                    result: dict | None = None) -> HTMLResponse:
        conn = db.connect(app.state.state_dir)
        try:
            state = brain.state(brain.get(conn), running_config(stage), time.time())
        finally:
            conn.close()
        return page(request, "addons.html", session, status_code, addons=addons(), error=error, kept=kept,
                    confirm=confirm, result=result, brain_state=state)

    @app.get("/addons", response_class=HTMLResponse)
    def addons_view(request: Request, session: users.Session = Depends(current)):
        return addons_page(request, session)

    def act(request: Request, session: users.Session, conn: sqlite3.Connection, verb: str,
            name: str, action: str) -> HTMLResponse:
        # who asked: the brain's switch writes it into the pairing's own row and notification
        code, out = stage.priv(verb, name, input=session.user.username + "\n")
        audit.record(conn, session.user.username, action, name)
        if code == 2:
            return addons_page(request, session, 400, out.get("error", "refused"))
        h["installed_addons"](force=True)   # the menu answers at once after install/remove
        if verb == "addon-remove" and isinstance(out.get("kept"), list) and out["kept"]:
            # what stays on the box is told once, on the page the person lands on, instead of a silent redirect
            return addons_page(request, session, kept=[k for k in out["kept"] if isinstance(k, str)])
        return back("/addons")

    @app.post("/addons/{name}/install", dependencies=[Depends(check_origin)])
    def addons_install(request: Request, name: str, csrf: str = Form(""),
                       session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        h["check_csrf"](session, csrf)
        return act(request, session, conn, "addon-install", name, "addon.install")

    @app.post("/addons/{name}/remove", dependencies=[Depends(check_origin)])
    def addons_remove(request: Request, name: str, csrf: str = Form(""), delete_data: str = Form(""),
                      session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        h["check_csrf"](session, csrf)
        if delete_data:
            # "Also delete its data" only asks here: the page lists what exists on this box and what would be
            # lost, and the second POST (below) is what deletes. Nothing is changed by this one.
            code, out = stage.priv("addon-data", name)
            if code != 0:
                return addons_page(request, session, 400, out.get("error", "refused"))
            if out.get("blocked"):
                return addons_page(request, session, 400, out["blocked"])
            return addons_page(request, session, confirm={
                "name": name, "title": next((a["title"] for a in addons() if a["name"] == name), name),
                "paths": [p for p in out.get("paths", []) if isinstance(p, str)]})
        return act(request, session, conn, "addon-remove", name, "addon.remove")

    @app.post("/addons/{name}/remove-data", dependencies=[Depends(check_origin)])
    def addons_remove_data(request: Request, name: str, csrf: str = Form(""),
                           session: users.Session = Depends(admin)):
        """The confirmed deletion. The root helper writes the audit row itself, with the paths it deleted and the
        signed-in name that came with the request, so the console adds none."""
        h["check_csrf"](session, csrf)
        code, out = stage.priv("addon-remove-data", name, input=session.user.username + "\n")
        if code != 0:
            return addons_page(request, session, 400, out.get("error", "refused"))
        h["installed_addons"](force=True)
        return addons_page(request, session, result={
            "title": next((a["title"] for a in addons() if a["name"] == name), name),
            "deleted": [p for p in out.get("deleted", []) if isinstance(p, str)],
            "left": [x for x in out.get("left", []) if isinstance(x, dict)],
            "left_more": out.get("left_more", 0) if isinstance(out.get("left_more", 0), int) else 0,
            "audit": out.get("audit")})
