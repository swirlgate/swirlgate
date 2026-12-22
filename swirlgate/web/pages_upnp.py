"""The port-mapping page (/upnp): which networks' devices may open their own ports, and what is open now.

Save stages `[upnp]` with the ticked networks in the config's order; none ticked removes the section. The list offers
the inside networks with an address of their own, the networks `config.validate` accepts; everything else it refuses
(a port range below 1024, a lifetime outside the engine's limits) is what the form shows, the way the mDNS page
leaves its rules to it.

The open mappings are the engine's lease file (`priv("upnp-mappings")`, read-only). A description is whatever the
device sent, so the helper has already cut it to printable text, and the template escapes it like any other value.
Remove asks the helper (`priv("upnp-remove", "tcp:27015")`), which restarts the engine without that mapping, and is
audited. A viewer reads the list and gets no form and no Remove.
"""
from __future__ import annotations

import sqlite3

from fastapi import Depends, FastAPI, Form, Request
from fastapi.responses import HTMLResponse

from swirlgate import audit, status, users
from swirlgate import config
from swirlgate.config import Config, Upnp
from swirlgate.web.pages import editor


def time_left(seconds) -> str:
    """`3h 05m`, `12m`, `45s`; empty for a mapping that does not expire."""
    if not isinstance(seconds, int) or seconds < 0:
        return ""
    if seconds >= 3600:
        return f"{seconds // 3600}h {seconds % 3600 // 60:02d}m"
    return f"{seconds // 60}m" if seconds >= 60 else f"{seconds}s"


def register(app: FastAPI) -> None:
    h = app.state.helpers
    stage = app.state.staging
    current, admin, get_conn, check_origin, page = h["current"], h["admin"], h["get_conn"], h["check_origin"], h["page"]
    check_csrf, back = h["check_csrf"], h["back"]
    edit = editor(app)

    def offered(cfg: Config):
        """The networks a device may ask on: static, an address of their own, not where the default route leaves."""
        wan = {n.zone for n in config.wan_uplinks(cfg)}
        return [n for n in cfg.networks if n.proto == "static" and n.interface is not None and not n.gateway
                and n.zone not in wan]

    def live(cfg: Config) -> dict:
        """The engine's state and mappings, with the device each belongs to by its DHCP lease."""
        code, out = stage.priv("upnp-mappings")
        if code or not isinstance(out, dict):
            return {"error": True, "running": False, "rows": []}
        by_ip = {lease.ip: lease for lease in status.leases(app.state.sys_root, cfg)}
        rows = []
        for m in out.get("mappings", []):
            lease = by_ip.get(m.get("address"))
            rows.append({**m, "left_text": time_left(m.get("left")),
                         "device": (lease.hostname or lease.mac) if lease else None})
        return {"error": False, "running": bool(out.get("running")), "rows": rows}

    def upnp_page(request: Request, session: users.Session, status_code: int = 200, error: str | None = None,
                  form: dict | None = None):
        cfg, _ = stage.load()
        u = cfg.upnp
        chosen = set(u.networks) if u else set()
        f = form or {}
        # Only ask the helper while the section is on: with it off nothing runs and the lease file is not read.
        state = live(cfg) if u is not None else {"error": False, "running": False, "rows": []}
        return page(request, "upnp.html", session, status_code, upnp=u,
                    nets=[{"net": n, "ticked": n.name in chosen} for n in offered(cfg)],
                    ports=f.get("ports", u.ports if u else Upnp().ports),
                    lifetime=f.get("max_lifetime", str(u.max_lifetime if u else Upnp().max_lifetime)),
                    protocols=f.get("protocols", u.protocols if u else Upnp().protocols),
                    uplinks=config.wan_uplinks(cfg) if len(config.wan_uplinks(cfg)) > 1 else [],
                    state=state, error=error)

    def fail(request, session, form):
        return lambda e: upnp_page(request, session, 400, e, form)

    @app.get("/upnp", response_class=HTMLResponse)
    def upnp_view(request: Request, session: users.Session = Depends(current)):
        return upnp_page(request, session)

    @app.post("/upnp", dependencies=[Depends(check_origin)])
    def upnp_save(request: Request, csrf: str = Form(""), networks: list[str] = Form(default=[]),
                  ports: str = Form(""), max_lifetime: str = Form(""), protocols: list[str] = Form(default=[]),
                  network: str = Form(""),
                  session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        form = {"ports": ports, "max_lifetime": max_lifetime, "protocols": protocols}

        def fn(cfg: Config):
            ticked = {n.name for n in cfg.networks} & set(networks)
            if not ticked:
                cfg.upnp = None         # off: the file goes away, and the module's reload stops the engine
                return
            try:
                lifetime = int(max_lifetime.strip())
            except ValueError:
                lifetime = max_lifetime         # the value stays as typed: validation says what it takes
            # the uplink is asked for only when there are several; with one it stays as it was (usually unset)
            uplink = network.strip() or (cfg.upnp.network if cfg.upnp is not None else None)
            cfg.upnp = Upnp(networks=[n.name for n in cfg.networks if n.name in ticked], ports=ports.strip(),
                            max_lifetime=lifetime, protocols=[p for p in config.UPNP_PROTOCOLS if p in protocols],
                            network=uplink)
        return edit(request, session, conn, csrf, "upnp", fn, "/upnp", fail(request, session, form))

    @app.post("/upnp/remove", dependencies=[Depends(check_origin)])
    def upnp_remove(request: Request, csrf: str = Form(""), mapping: str = Form(""),
                    session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        check_csrf(session, csrf)
        what = mapping.strip()
        code, out = stage.priv("upnp-remove", what)
        audit.record(conn, session.user.username, "upnp.remove", what[:32])
        if code or not isinstance(out, dict) or not out.get("ok"):
            return upnp_page(request, session, 400, (out or {}).get("error") or "the root helper did not remove the mapping")
        return back("/upnp")
