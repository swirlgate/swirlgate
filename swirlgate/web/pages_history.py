"""The History page: configs that were confirmed, their diff to the running one.

`apply.confirm` keeps every confirmed config in /var/lib/swirlgate/history/<YYYYmmdd-HHMMSS>.toml.
The page shows each version and how it differs from the running config; an admin can copy one back
into the staged copy — which is how a known-good config goes back on the box: stage it here, apply
it on the Changes page, so the rollback timer covers it as always.

Names are matched against a strict pattern before any file is opened, so a request cannot reach
anything outside the history directory.
"""
from __future__ import annotations

import difflib
import re
import sqlite3

from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse

from swirlgate import audit, users


def register(app: FastAPI) -> None:
    h = app.state.helpers
    stage = app.state.staging
    current, admin, get_conn = h["current"], h["admin"], h["get_conn"]
    check_origin, page, back = h["check_origin"], h["page"], h["back"]
    name_re = re.compile(r"^\d{8}-\d{6}$")

    def history_dir():
        return app.state.sys_root / "var/lib/swirlgate/history"

    def versions() -> list[str]:
        """Names of the confirmed configs, newest first."""
        try:
            found = [p.name for p in history_dir().glob("*.toml") if name_re.fullmatch(p.stem)]
        except OSError:
            found = []
        return sorted(found, reverse=True)

    def one(name: str) -> str:
        """The text of one version — 404 unless the name is well formed and the file is there,
        so a request can never reach outside the history directory."""
        path = history_dir() / f"{name}.toml"
        if not name_re.fullmatch(name) or not path.is_file():
            raise HTTPException(status_code=404, detail="no such version")
        return path.read_text()

    def diff_to_running(old: str) -> list[str]:
        """What this version differs from the running config by (same shape as Staging.diff)."""
        return list(difflib.unified_diff(stage.running_text().splitlines(), old.splitlines(),
                                         fromfile="running", tofile="that version", lineterm=""))

    @app.get("/history", response_class=HTMLResponse)
    def history_view(request: Request, session: users.Session = Depends(current)):
        return page(request, "history.html", session, names=versions())

    @app.get("/history/{name}", response_class=HTMLResponse)
    def history_one(request: Request, name: str, session: users.Session = Depends(current)):
        text = one(name)
        return page(request, "history_one.html", session, name=name, text=text,
                    diff=diff_to_running(text))

    # Put an old version back, the same way every other page changes the config: stage it.

    @app.post("/history/{name}/stage", dependencies=[Depends(check_origin)])
    def history_stage(request: Request, name: str, csrf: str = Form(""),
                      session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        h["check_csrf"](session, csrf)
        text = one(name)
        stage.write_text(text)
        audit.record(conn, session.user.username, f"staged.history.{name}")
        return back("/changes")
