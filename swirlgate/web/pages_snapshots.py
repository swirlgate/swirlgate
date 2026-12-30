"""System → Maintenance → Snapshots: snapper's list, and the OS rollback it makes possible.

Everything live comes from the root helper (`priv("snapshots-status")`): the mount table, snapper's
list and the subvolume ids are root's to read, and the console only sees the fixed fields
swirlgate/snapshots.py keeps. A part of that read that failed is one error line and the page still
renders; if the helper did not answer at all, that is the one line.

A box whose layout is wrong (ext4, snapshots nested in the root) is reported and nothing else is
offered: there is no subvolume here to rename, and the page says which install would give one.

The actions are the three verbs `snapshots-rollback N`, `snapshots-rollback-cancel` and
`snapshots-drop-old-root NAME`; the two that change the boot order go behind a confirmation that says what
goes back and what does not. The confirmation is the first POST; the second one asks the helper. The
signed-in username goes to the helper on stdin, the way the CLI does, so the audit line the helper writes
names who clicked. The console writes no audit row of its own for these three: the helper already did, and
a second line would double-count one click.

**Reboot is not this page's.** A staged rollback needs a reboot to take effect, and the reboot is
the Updates page's: the button here POSTs to `/updates/reboot`, which shows its confirmation, and the
second POST there is what reboots. One reboot route, one reboot confirmation, for the whole console.

A viewer reads; every action needs admin (403 otherwise). Every POST is CSRF + origin checked.
"""
from __future__ import annotations

import re
import sqlite3

from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse

from swirlgate import snapshots, users

SNAPSHOT_NUMBER = re.compile(r"^[0-9]{1,9}\Z")


def _pairs(snaps: list[dict]) -> list[dict]:
    """snapper's list as the table shows it: one row per snapshot, each `post` folded into the `pre`
    it belongs to. snapper's apt hook makes a pre/post pair around every apt run; the pair is one
    event, and the post's own row would only ask "which of these two do I roll back to?" — the
    answer is always the pre, so the post is shown as a mark on it."""
    # pre number -> the post that closes it (snapper writes pre_number as a string, number as an int)
    posts = {s["pre_number"]: s["number"] for s in snaps if s["type"] == "post" and s["pre_number"]}
    rows = []
    for s in snaps:
        if s["type"] == "post":
            continue
        rows.append({**s, "post": posts.get(str(s["number"]))})
    return rows


def _name_or_404(name: str) -> str:
    """An old root's name comes from btrfs's listing, never from the URL: anything that is not our
    own shape is a 404 before the helper is even asked."""
    if not snapshots.OLD_ROOT_RE.match(name or ""):
        raise HTTPException(404)
    return name


def register(app: FastAPI) -> None:
    h = app.state.helpers
    stage = app.state.staging
    current, admin, get_conn, check_origin, page = h["current"], h["admin"], h["get_conn"], h["check_origin"], h["page"]
    check_csrf, back = h["check_csrf"], h["back"]

    def checks() -> dict:
        code, out = stage.priv("snapshots-status")
        if not code and isinstance(out, dict):
            return {"st": out, "error": None}
        return {"st": {}, "error": (out or {}).get("error") or "the root helper did not answer"}

    def rb_of(st: dict) -> dict:
        return st.get("rollback") or {}

    def snapshots_page(request: Request, session: users.Session, conn: sqlite3.Connection,
                       status_code: int = 200, error: str | None = None,
                       confirm: dict | None = None):
        d = checks()
        st = d["st"]
        rb = rb_of(st)
        return page(request, "snapshots.html", session, status_code, st=st, rb=rb,
                    s_error=d["error"], rows=_pairs(st.get("snapshots") or []),
                    kept_pairs=snapshots.kept_pairs((st.get("snapper") or {}).get("config") or {}),
                    confirm=confirm, error=error)

    def actor(session: users.Session) -> str:
        """The username the helper puts in its audit line — the same way `swirlgate rollback` sends
        the name of whoever typed the command."""
        return session.user.username + "\n"

    def refused(out: dict, fallback: str) -> str:
        return (out or {}).get("error") or (out or {}).get("refused") or fallback


    @app.get("/snapshots", response_class=HTMLResponse)
    def snapshots_view(request: Request, session: users.Session = Depends(current),
                       conn: sqlite3.Connection = Depends(get_conn)):
        return snapshots_page(request, session, conn)

    # The rollback: stage, cancel.

    @app.post("/snapshots/rollback/{number}", dependencies=[Depends(check_origin)])
    def rollback_ask(request: Request, number: str, csrf: str = Form(""),
                     session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        """The first POST only shows the confirmation page; nothing has asked the helper yet."""
        check_csrf(session, csrf)
        if not SNAPSHOT_NUMBER.match(number) or number == "0":
            raise HTTPException(404)
        d = checks()
        snap = next((s for s in (d["st"].get("snapshots") or []) if str(s["number"]) == number), None)
        if snap is None or snap["type"] == "post":
            return snapshots_page(request, session, conn, 404,
                                  f"#{number} is not a snapshot this box can roll back to "
                                  "(a post is the after-half of a pair; roll back to its pre)")
        if not rb_of(d["st"]).get("layout_ok"):
            return snapshots_page(request, session, conn, 400,
                                  rb_of(d["st"]).get("reason") or "this box has no OS rollback")
        return snapshots_page(request, session, conn,
                              confirm={"kind": "rollback", "number": number, "snap": snap,
                                       "staged": rb_of(d["st"]).get("staged")})

    @app.post("/snapshots/rollback/{number}/confirm", dependencies=[Depends(check_origin)])
    def rollback_go(request: Request, number: str, csrf: str = Form(""),
                    session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        check_csrf(session, csrf)
        if not SNAPSHOT_NUMBER.match(number) or number == "0":
            raise HTTPException(404)
        code, out = stage.priv("snapshots-rollback", number, input=actor(session))
        if code or not (out or {}).get("old_root"):
            return snapshots_page(request, session, conn, 400,
                                  refused(out, "the rollback was not staged"))
        return back("/snapshots")

    @app.post("/snapshots/cancel", dependencies=[Depends(check_origin)])
    def rollback_cancel(request: Request, csrf: str = Form(""),
                        session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        """No confirmation here: cancelling puts the box back the way it was, which is the safe
        direction of the two, and the banner that offers it says exactly that."""
        check_csrf(session, csrf)
        code, out = stage.priv("snapshots-rollback-cancel", input=actor(session))
        if code:
            return snapshots_page(request, session, conn, 400, refused(out, "the staged rollback was not cancelled"))
        return back("/snapshots")

    # The root the last rollback left behind.

    @app.post("/snapshots/drop-old-root/{name}", dependencies=[Depends(check_origin)])
    def drop_ask(request: Request, name: str, csrf: str = Form(""),
                 session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        check_csrf(session, csrf)
        _name_or_404(name)
        return snapshots_page(request, session, conn, confirm={"kind": "drop", "name": name})

    @app.post("/snapshots/drop-old-root/{name}/confirm", dependencies=[Depends(check_origin)])
    def drop_go(request: Request, name: str, csrf: str = Form(""),
                session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        check_csrf(session, csrf)
        _name_or_404(name)
        code, out = stage.priv("snapshots-drop-old-root", name, input=actor(session))
        if code or not (out or {}).get("deleted"):
            return snapshots_page(request, session, conn, 400, refused(out, "the old root was not deleted"))
        return back("/snapshots")
