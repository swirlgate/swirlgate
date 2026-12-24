"""Add-ons → UPS: where the UPS is plugged in, when the box shuts down, and what the UPS says now.

The settings are `cfg.extra["ups"]`, owned by modules/ups.py and staged through `edit` like every other page. The form
asks where the UPS is and keeps the keys of that shape only: the two shapes exclude each other in the config, and the
fields of the one not chosen are not sent anywhere.

The live half comes from `priv("ups-status")`. The password for another machine's NUT server is the one secret: this
page hands it to the root helper's stdin (`priv("ups-secret")`; an empty line removes it). Never an argument, never the
staged config, never an audit row, never shown back. It acts at once; the settings wait for the next apply.
"""
from __future__ import annotations

import sqlite3

from fastapi import Depends, FastAPI, Form, Request
from fastapi.responses import HTMLResponse

from swirlgate import audit, ups_secret, users
from swirlgate.config import Config
from swirlgate.modules import ups
from swirlgate.web.pages import FormError, editor

UNIT_NAMES = {"driver": ups.DRIVER_UNIT, "server": ups.UPSD_UNIT, "monitor": ups.MONITOR_UNIT}


def _form(section: dict | None) -> dict:
    """The form's fields for a staged [ups]; the fields of the shape that is not in use are empty or its defaults."""
    s = section or {}
    shape = "off" if s.get("enabled") is not True else "server" if any(k in s for k in ups.CLIENT) else "usb"
    return {"shape": shape, "driver": s.get("driver", ups.DEFAULT_DRIVER), "server": s.get("server", ""),
            "name": s.get("name", ""), "user": s.get("user", ""), "shutdown_after": s.get("shutdown_after") or ""}


def register(app: FastAPI) -> None:
    h = app.state.helpers
    stage = app.state.staging
    current, admin, get_conn, check_origin, page = h["current"], h["admin"], h["get_conn"], h["check_origin"], h["page"]
    check_csrf = h["check_csrf"]
    edit = editor(app)

    def installed() -> bool:
        return "ups" in h["installed_addons"]()

    def ups_page(request: Request, session: users.Session, status_code: int = 200, error: str | None = None,
                 notice: str | None = None, form: dict | None = None):
        cfg, _ = stage.load()
        s = cfg.extra.get("ups")
        shown = form or _form(s if isinstance(s, dict) else None)
        code, out = stage.priv("ups-status") if installed() else (1, None)
        # the simulated UPS is for a rehearsal from the config file: offered only where it is in use
        drivers = [*ups.USB_DRIVERS, *([ups.SIMULATED] if shown["driver"] == ups.SIMULATED else [])]
        return page(request, "ups.html", session, status_code, installed=installed(), form=shown, drivers=drivers,
                    st=out if not code and isinstance(out, dict) else None, unit_names=UNIT_NAMES, error=error, notice=notice)

    @app.get("/ups", response_class=HTMLResponse)
    def ups_view(request: Request, session: users.Session = Depends(current)):
        if not installed():
            return h["back"]("/addons")
        return ups_page(request, session)

    @app.post("/ups", dependencies=[Depends(check_origin)])
    def ups_save(request: Request, csrf: str = Form(""), shape: str = Form("off"), driver: str = Form(""),
                 server: str = Form(""), name: str = Form(""), user: str = Form(""), shutdown_after: str = Form(""),
                 session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        typed = {"shape": shape, "driver": driver.strip(), "server": server.strip(), "name": name.strip(),
                 "user": user.strip(), "shutdown_after": shutdown_after.strip()}

        def fn(cfg: Config):
            old = cfg.extra.get("ups")
            old = old if isinstance(old, dict) else {}
            if shape == "off":
                if old:                          # the rest of it stays, for the day it is switched on again
                    old["enabled"] = False
                return
            section: dict = {"enabled": True}
            if shape == "usb":
                section["driver"] = typed["driver"] or ups.DEFAULT_DRIVER
                if section["driver"] == ups.SIMULATED and "port" in old:
                    section["port"] = old["port"]
            elif shape == "server":
                if not typed["server"] or not typed["user"]:
                    raise FormError("give the server's address and the user")
                section |= {"server": typed["server"].lower(), "name": typed["name"] or ups.DEFAULT_NAME,
                            "user": typed["user"]}
            else:
                raise FormError("choose where the UPS is plugged in")
            if typed["shutdown_after"]:
                try:
                    section["shutdown_after"] = int(typed["shutdown_after"])
                except ValueError:
                    raise FormError("the minutes on battery must be a whole number") from None
            cfg.extra["ups"] = section
        return edit(request, session, conn, csrf, "ups", fn, "/ups",
                    lambda e: ups_page(request, session, 400, e, form=typed))

    @app.post("/ups/password", dependencies=[Depends(check_origin)])
    def ups_password(request: Request, csrf: str = Form(""), password: str = Form(""),
                     session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        """The password's only path: to the helper's stdin, never argv, never the staged config, never back to a browser."""
        check_csrf(session, csrf)
        if not password:
            return ups_page(request, session, 400, "type the password")
        try:
            ups_secret.check(password)
        except ups_secret.SecretError as e:
            return ups_page(request, session, 400, str(e))
        code, out = stage.priv("ups-secret", input=password + "\n")
        if code or not isinstance(out, dict):
            return ups_page(request, session, 400, (out or {}).get("error") or "the root helper did not store the password")
        audit.record(conn, session.user.username, "ups.password", "set")
        return ups_page(request, session, 200, notice="the password is stored on this box")

    @app.post("/ups/password/remove", dependencies=[Depends(check_origin)])
    def ups_password_remove(request: Request, csrf: str = Form(""),
                            session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        check_csrf(session, csrf)
        code, out = stage.priv("ups-secret", input="\n")
        if code or not isinstance(out, dict):
            return ups_page(request, session, 400, (out or {}).get("error") or "the root helper did not remove the password")
        audit.record(conn, session.user.username, "ups.password", "removed")
        return ups_page(request, session, 200, notice="the password is removed from this box")
