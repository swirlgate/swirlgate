"""System → Updates: what the box still needs, and the administrator's two buttons.

Everything live comes from the root helper (`priv("updates-status")`): apt is root's, and the
console only sees the fixed fields swirlgate/updates.py keeps. A part of the status that failed is one
error line and the page still renders; if the helper itself did not answer, that is the one line.

The actions are the three admin verbs — `updates-refresh` (check now), `updates-run` (install now,
in the transient unit) and `reboot`. All three are refused by the helper while apt is busy, and the
page shows the reason instead of a button that would only fail. The reboot is the one action behind
a confirmation: the Reboot button POSTs to /updates/reboot, which only renders a page that says
what will happen ("the network is down for about a minute"), and the second POST
(/updates/reboot/confirm) is what asks the helper for it. The shut down works the same way: `poweroff`,
two POSTs (/updates/poweroff, /updates/poweroff/confirm); the box stays down until someone presses its
power button.

While swirlgate-upgrade.service runs the page follows the run (`/static/updates-watch.js`, the console's one
script): the run restarts the console under itself, for 4 to 21 seconds, and a plain meta refresh that lands
in that gap leaves the browser on its own error page for good, because nothing retries. The script asks for
this page again every few seconds, shrugs off the refused connections, and reloads once the page says the
run is over (`<meta name="swirlgate-upgrade">`: running, idle or unknown). Without script the page falls
back to a meta refresh inside <noscript>. `?refresh=0` is the "stop following" link.
The outcome afterwards comes from the record the upgrade script left (last_manual, read by
updates.read_record). The "who" of the last manual run is the audit row, not a field of the record: the
record is written by root's script, the audit knows who pressed the button.

A viewer reads: no forms, no buttons. Every POST is CSRF + origin checked and audited
(`updates.refresh`, `updates.run`, `system.reboot`, `system.poweroff`).
"""
from __future__ import annotations

import sqlite3

from fastapi import Depends, FastAPI, Form, Request
from fastapi.responses import HTMLResponse

from swirlgate import audit, users


def _age(seconds) -> str:
    """The lists' age the way a person reads it."""
    if seconds is None:
        return "unknown"
    if seconds < 7200:
        return "fresh"
    return f"{seconds / 86400:.1f} days old"


def register(app: FastAPI) -> None:
    h = app.state.helpers
    stage = app.state.staging
    current, admin, get_conn, check_origin, page = h["current"], h["admin"], h["get_conn"], h["check_origin"], h["page"]
    check_csrf, back = h["check_csrf"], h["back"]

    def checks() -> dict:
        code, out = stage.priv("updates-status")
        if not code and isinstance(out, dict):
            return {"st": out, "error": None}
        return {"st": {}, "error": (out or {}).get("error") or "the root helper did not answer"}

    def last_run_actor(conn: sqlite3.Connection) -> str | None:
        """Who started the last manual upgrade: the newest updates.run audit row."""
        row = conn.execute("SELECT actor FROM audit WHERE action = 'updates.run' "
                           "ORDER BY id DESC LIMIT 1").fetchone()
        return row["actor"] if row else None

    def updates_page(request: Request, session: users.Session, conn: sqlite3.Connection,
                     status_code: int = 200, error: str | None = None, confirm_reboot: bool = False,
                     confirm_poweroff: bool = False):
        d = checks()
        st = d["st"]
        running = bool((st.get("upgrade") or {}).get("running"))
        state = "unknown" if d["error"] else ("running" if running else "idle")
        return page(request, "updates.html", session, status_code, u=st, u_error=d["error"],
                    age=_age(st.get("lists_age")), running=running, upgrade_state=state,
                    watch=running and request.query_params.get("refresh") != "0",
                    actor=last_run_actor(conn), error=error, confirm_reboot=confirm_reboot,
                    confirm_poweroff=confirm_poweroff)

    @app.get("/updates", response_class=HTMLResponse)
    def updates_view(request: Request, session: users.Session = Depends(current),
                     conn: sqlite3.Connection = Depends(get_conn)):
        return updates_page(request, session, conn)

    @app.post("/updates/refresh", dependencies=[Depends(check_origin)])
    def updates_refresh(request: Request, csrf: str = Form(""),
                        session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        check_csrf(session, csrf)
        code, out = stage.priv("updates-refresh")
        audit.record(conn, session.user.username, "updates.refresh")
        if code or not (out or {}).get("ok"):
            return updates_page(request, session, conn, 400,
                                (out or {}).get("refused") or (out or {}).get("error")
                                or "the root helper did not check for updates")
        if isinstance(out.get("warning"), str):     # refreshed, but one source failed: say which
            return updates_page(request, session, conn, 200, out["warning"])
        return back("/updates")

    @app.post("/updates/run", dependencies=[Depends(check_origin)])
    def updates_run(request: Request, csrf: str = Form(""),
                    session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        check_csrf(session, csrf)
        code, out = stage.priv("updates-run")
        audit.record(conn, session.user.username, "updates.run")
        if code or not (out or {}).get("started"):
            return updates_page(request, session, conn, 400,
                                (out or {}).get("refused") or (out or {}).get("error")
                                or "the upgrade did not start")
        # the run can restart the console by itself: come back to a page that re-reads itself
        return back("/updates?refresh=5")

    @app.post("/updates/reboot", dependencies=[Depends(check_origin)])
    def reboot_ask(request: Request, csrf: str = Form(""),
                   session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        """The first POST only shows the confirmation page; nothing has asked the helper yet."""
        check_csrf(session, csrf)
        return updates_page(request, session, conn, confirm_reboot=True)

    @app.post("/updates/reboot/confirm", dependencies=[Depends(check_origin)])
    def reboot_go(request: Request, csrf: str = Form(""),
                  session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        check_csrf(session, csrf)
        code, out = stage.priv("reboot")
        audit.record(conn, session.user.username, "system.reboot")
        if code or not (out or {}).get("ok"):
            return updates_page(request, session, conn, 400,
                                (out or {}).get("refused") or (out or {}).get("error")
                                or "the reboot was not carried out", confirm_reboot=True)
        return back("/updates")

    @app.post("/updates/poweroff", dependencies=[Depends(check_origin)])
    def poweroff_ask(request: Request, csrf: str = Form(""),
                     session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        """The first POST only shows the confirmation page; nothing has asked the helper yet."""
        check_csrf(session, csrf)
        return updates_page(request, session, conn, confirm_poweroff=True)

    @app.post("/updates/poweroff/confirm", dependencies=[Depends(check_origin)])
    def poweroff_go(request: Request, csrf: str = Form(""),
                    session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        check_csrf(session, csrf)
        code, out = stage.priv("poweroff")
        audit.record(conn, session.user.username, "system.poweroff")
        if code or not (out or {}).get("ok"):
            return updates_page(request, session, conn, 400,
                                (out or {}).get("refused") or (out or {}).get("error")
                                or "the shutdown was not carried out", confirm_poweroff=True)
        return back("/updates")
