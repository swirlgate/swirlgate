"""The NTP page: chrony status and what swirlgate serves (time servers per network)."""
from __future__ import annotations

import re
import sqlite3

from fastapi import Depends, FastAPI, Form, Request
from fastapi.responses import HTMLResponse

from swirlgate import users
from swirlgate.config import Config, Ntp
from swirlgate.web.pages import editor


def _list(text: str) -> list[str]:
    return [x for x in re.split(r"[\s,]+", text.strip()) if x]


def register(app: FastAPI) -> None:
    h = app.state.helpers
    stage = app.state.staging
    current, admin, get_conn, check_origin, page = h["current"], h["admin"], h["get_conn"], h["check_origin"], h["page"]
    edit = editor(app)

    def time_status() -> dict:
        code, out = stage.priv("ntp-status")
        return out if not code and isinstance(out, dict) else {"running": False}

    def ntp_page(request: Request, session: users.Session, status_code: int = 200, error: str | None = None):
        cfg, _ = stage.load()
        return page(request, "ntp.html", session, status_code, ntp=cfg.ntp,
                    ntp_nets=[n for n in cfg.networks if n.proto == "static" and n.address],
                    time=time_status(), error=error)

    def fail(request, session):
        return lambda e: ntp_page(request, session, 400, e)

    @app.get("/ntp", response_class=HTMLResponse)
    def ntp_view(request: Request, session: users.Session = Depends(current)):
        return ntp_page(request, session)

    @app.post("/ntp/settings", dependencies=[Depends(check_origin)])
    def ntp_save(request: Request, csrf: str = Form(""), managed: str = Form(""), servers: str = Form(""),
                 serve: list[str] = Form(default=[]), session: users.Session = Depends(admin),
                 conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            if not managed:
                cfg.ntp = None                       # back to Debian's defaults
                return
            ticked = set(serve)
            cfg.ntp = Ntp(servers=_list(servers),
                          serve=[n.name for n in cfg.networks if n.name in ticked])
        return edit(request, session, conn, csrf, "ntp", fn, "/ntp", fail(request, session))
