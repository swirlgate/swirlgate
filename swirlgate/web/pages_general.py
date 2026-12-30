"""The System → General page: the box's host name, clock and keyboard, and the module lock. The setup wizard and the power buttons are
reached from here too; their routes are in pages_welcome.py and pages_updates.py.

`[system]` is the section about the machine itself, not about its network. The first three fields are optional: an
empty choice leaves the installed value alone (swirlgate never picks a zone or a layout by
itself). What is set becomes the OS host name (modules/hostname.py), the clock every time rule and log line
runs on (modules/timezone.py) and the keyboard on the box's own screen (modules/keymap.py). Staged like
every other edit: nothing moves until Apply.

The module lock (modules/module_lock.py) is a checkbox, off by default. The page also says what the kernel does now, which
the setting alone cannot: a lock that is switched off stays closed until the next reboot.

The time-zone list is the box's own tzdata (`zoneinfo.available_timezones()`), the same files
`config.zone_ok` checks a name against and `timedatectl list-timezones` walks. The keyboard list is
a short fixed one — the layouts Debian's console-setup really carries; anything else belongs in the
config file, where config.validate still checks the shape.
"""
from __future__ import annotations

import sqlite3
import zoneinfo

from fastapi import Depends, FastAPI, Form, Request
from fastapi.responses import HTMLResponse

from swirlgate import module_lock as kernel_lock
from swirlgate import users
from swirlgate.config import ZONE_RE, Config
from swirlgate.web.pages import editor

# The layouts the page offers: not the whole of xkeyboard-config, the ones likely to be typed at the box's
# own screen, in the order the console shows them. `tr:f` is the Turkish F variant.
KEYMAPS = ("us", "gb", "de", "fr", "es", "it", "tr", "tr:f", "se", "no", "dk", "fi", "nl", "pl", "pt", "br", "jp")


def zone_names(current: str | None) -> list[str]:
    """Every zone this box has, sorted, with the configured one kept in the list even if tzdata
    stopped carrying it (a staged name must never be silently dropped by the form)."""
    # Only names config.validate accepts: the list and the check must never disagree.
    names = sorted(z for z in zoneinfo.available_timezones() if ZONE_RE.match(z))
    if current and current not in names:
        names.append(current)
    return names


def keymap_names(current: str | None) -> list[str]:
    """The fixed list, with a layout written into the config by hand kept in it: a Save of any other
    field must not drop it."""
    names = list(KEYMAPS)
    if current and current not in names:
        names.append(current)
    return names


def register(app: FastAPI) -> None:
    h = app.state.helpers
    stage = app.state.staging
    current, admin, get_conn, check_origin, page = h["current"], h["admin"], h["get_conn"], h["check_origin"], h["page"]
    edit = editor(app)

    def general_page(request: Request, session: users.Session, status_code: int = 200,
                     error: str | None = None):
        cfg, _ = stage.load()
        return page(request, "general.html", session, status_code, system=cfg.system,
                    zones=zone_names(cfg.system.timezone), keymaps=keymap_names(cfg.system.keymap),
                    locked=kernel_lock.locked(app.state.sys_root), error=error)

    @app.get("/general", response_class=HTMLResponse)
    def general_view(request: Request, session: users.Session = Depends(current)):
        return general_page(request, session)

    @app.post("/general", dependencies=[Depends(check_origin)])
    def general_save(request: Request, csrf: str = Form(""), hostname: str = Form(""),
                     timezone: str = Form(""), keymap: str = Form(""), module_lock: str = Form(""),
                     session: users.Session = Depends(admin),
                     conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            # An empty choice is "leave the OS alone": the key goes out of the config, and the
            # module renders nothing (nothing already on the box is removed).
            cfg.system.hostname = hostname.strip() or None
            cfg.system.timezone = timezone.strip() or None
            cfg.system.keymap = keymap.strip() or None
            cfg.system.module_lock = module_lock == "on"
        return edit(request, session, conn, csrf, "system.general", fn, "/general",
                    lambda e: general_page(request, session, 400, e))

