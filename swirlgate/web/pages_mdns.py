"""The mDNS reflector page (/mdns): which networks carry mDNS to each other.

Save stages `[mdns]` with the ticked names in the config's order; fewer than two ticked removes the
section (one network is not reflection, and config.validate says so). The list offers the networks
that have an address of their own — static or dhcp — because that is what avahi reflects between;
the rest of the rules (the zone the default route leaves by, a name that is not a network) are
`config.validate`'s to refuse, and its message is what the form shows — the way the export page
leaves an uplink to it. What the reflector is doing right now is not shown: the page is about the
config, like the export page is about its collectors.
"""
from __future__ import annotations

import sqlite3

from fastapi import Depends, FastAPI, Form, Request
from fastapi.responses import HTMLResponse

from swirlgate import users
from swirlgate.config import Config, Mdns
from swirlgate.web.pages import editor


def register(app: FastAPI) -> None:
    h = app.state.helpers
    stage = app.state.staging
    current, admin, get_conn, check_origin, page = h["current"], h["admin"], h["get_conn"], h["check_origin"], h["page"]
    edit = editor(app)

    def mdns_page(request: Request, session: users.Session, status_code: int = 200,
                  error: str | None = None):
        cfg, _ = stage.load()
        chosen = set(cfg.mdns.networks) if cfg.mdns else set()
        return page(request, "mdns.html", session, status_code, mdns=cfg.mdns,
                    nets=[{"net": n, "ticked": n.name in chosen}
                          for n in cfg.networks if n.proto in ("static", "dhcp")],
                    error=error)

    def fail(request, session):
        return lambda e: mdns_page(request, session, 400, e)

    @app.get("/mdns", response_class=HTMLResponse)
    def mdns_view(request: Request, session: users.Session = Depends(current)):
        return mdns_page(request, session)

    @app.post("/mdns", dependencies=[Depends(check_origin)])
    def mdns_save(request: Request, csrf: str = Form(""), networks: list[str] = Form(default=[]),
                  session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            ticked = {n.name for n in cfg.networks} & set(networks)
            # Fewer than two ticked = no section: the reflector is off, its file goes away, and the
            # module's reload stops the unit and gives Debian's avahi units back.
            cfg.mdns = None if len(ticked) < 2 else Mdns(
                networks=[n.name for n in cfg.networks if n.name in ticked])
        return edit(request, session, conn, csrf, "mdns", fn, "/mdns", fail(request, session))
