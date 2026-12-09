"""The DHCP page: per-network DHCP server settings, static leases, live leases.

The forwarder and local records are on /dns, the time on /ntp, the blocklist on /adblock.
"""
from __future__ import annotations

import sqlite3

from fastapi import Depends, FastAPI, Form, Request
from fastapi.responses import HTMLResponse

from swirlgate import status, users
from swirlgate.config import Config, Dhcp, Host
from swirlgate.web.pages import FormError, editor


def dhcp_numbers(start: str, end: str) -> tuple[int, int]:
    """A pool as the forms ask for it (the first and the last host number: 100 and 250 for .100–.250)
    turned into the config's `start` and `limit` (a count, OpenWrt's shape). Whether the range fits the
    network is `config.validate`'s, refused by `edit`."""
    try:
        first, last = int(start), int(end)
    except ValueError:
        raise FormError("the first and last address must be whole numbers") from None
    if last < first:
        raise FormError("the last address comes before the first")
    return first, last - first + 1


def register(app: FastAPI) -> None:
    h = app.state.helpers
    stage = app.state.staging
    current, admin, get_conn, check_origin, page = h["current"], h["admin"], h["get_conn"], h["check_origin"], h["page"]
    edit = editor(app)

    def dhcp_page(request: Request, session: users.Session, status_code: int = 200, error: str | None = None):
        cfg, _ = stage.load()
        rows = []
        for n in cfg.networks:
            if n.proto != "static" or not n.address:
                continue
            d = cfg.dhcp.get(n.name)
            first = last = None
            if d:
                base = n.interface.network.network_address
                first, last = base + d.start, base + d.start + d.limit - 1
            rows.append({"net": n, "dhcp": d or Dhcp(), "enabled": d is not None, "first": first, "last": last})
        return page(request, "dhcp.html", session, status_code, rows=rows, hosts=cfg.hosts,
                    leases=status.leases(app.state.sys_root, cfg),
                    quarantined={q.mac.lower() for q in cfg.quarantine}, error=error)

    def fail(request, session):
        return lambda e: dhcp_page(request, session, 400, e)

    @app.get("/dhcp", response_class=HTMLResponse)
    def dhcp_view(request: Request, session: users.Session = Depends(current)):
        return dhcp_page(request, session)

    @app.post("/dhcp/net/{network}", dependencies=[Depends(check_origin)])
    def dhcp_net(request: Request, network: str, csrf: str = Form(""), enabled: str = Form(""),
                 start: str = Form(""), end: str = Form(""), lease: str = Form(""),
                 session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            if cfg.network(network) is None:
                raise FormError(f"no network named '{network}'")
            if not enabled:
                cfg.dhcp.pop(network, None)
                return
            s, n = dhcp_numbers(start, end)
            cfg.dhcp[network] = Dhcp(start=s, limit=n, lease=lease.strip())
        return edit(request, session, conn, csrf, "dhcp.net", fn, "/dhcp", fail(request, session))

    @app.post("/dhcp/hosts/add", dependencies=[Depends(check_origin)])
    def hosts_add(request: Request, csrf: str = Form(""), name: str = Form(""), mac: str = Form(""),
                  ip: str = Form(""), session: users.Session = Depends(admin),
                  conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            cfg.hosts.append(Host(name=name.strip(), mac=mac.strip().lower(), ip=ip.strip()))
        return edit(request, session, conn, csrf, "dhcp.hosts.add", fn, "/dhcp", fail(request, session))

    @app.post("/dhcp/hosts/{name}/delete", dependencies=[Depends(check_origin)])
    def hosts_delete(request: Request, name: str, csrf: str = Form(""),
                     session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            before = len(cfg.hosts)
            cfg.hosts = [x for x in cfg.hosts if x.name != name]
            if len(cfg.hosts) == before:
                raise FormError(f"no static lease named '{name}'")
        return edit(request, session, conn, csrf, "dhcp.hosts.delete", fn, "/dhcp", fail(request, session))
