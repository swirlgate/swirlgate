"""System → Security → Canary: the decoy address and decoy ports (`[canary]`).

The Security page shows the card (its state and the latest hits); this page edits the section. Save stages it
like every other section (Changes → Apply → Confirm) and `config.validate` (which runs `canary.problems`) refuses
what would make a decoy something real; its sentence is what the form shows, with what was typed kept. A form
with nothing in it, and "Turn off", remove the section. The networks on offer are the ones with devices behind them
(`canary.inside_networks`), and each is listed with its range, DHCP pool and static leases so the address can be
chosen outside them.
"""
from __future__ import annotations

import ipaddress
import sqlite3

from fastapi import Depends, FastAPI, Form, Request
from fastapi.responses import HTMLResponse

from swirlgate import canary, config, users
from swirlgate.config import Canary, Config
from swirlgate.web.pages import editor


def state_of(stage, cfg: Config) -> str:
    """How the staged section compares with the applied one: "none" (neither has it), "on" (the same),
    "staged" (a new or changed section waits for Apply), "removal" (taking it out waits for Apply)."""
    try:
        running, bad = config.loads(stage.running_text())
        applied = None if bad else running.canary
    except (OSError, ValueError):
        applied = None
    if cfg.canary == applied:
        return "none" if cfg.canary is None else "on"
    return "removal" if cfg.canary is None else "staged"


def summary(c: Canary | None) -> dict | None:
    if c is None:
        return None
    return {"address": c.address, "tcp": c.tcp_ports, "udp": c.udp_ports, "networks": ", ".join(c.networks)}


def hints(cfg: Config) -> list[dict]:
    """For each network a decoy can live in: its range, the box's own address, the DHCP pool and the static leases."""
    out = []
    for n in canary.inside_networks(cfg):
        iface = n.interface
        net = iface.network
        d = cfg.dhcp.get(n.name)
        pool = None
        if d is not None and isinstance(d.start, int) and isinstance(d.limit, int) and d.limit > 0:
            base = int(net.network_address)
            pool = f"{ipaddress.ip_address(base + d.start)}–{ipaddress.ip_address(base + d.start + d.limit - 1)}"
        leases = 0
        for h in cfg.hosts:
            try:
                if ipaddress.ip_address(h.ip) in net:
                    leases += 1
            except ValueError:
                pass
        out.append({"name": n.name, "net": str(net), "box": str(iface.ip), "pool": pool, "leases": leases})
    return out


def register(app: FastAPI) -> None:
    h = app.state.helpers
    stage = app.state.staging
    current, admin, get_conn, check_origin, page = h["current"], h["admin"], h["get_conn"], h["check_origin"], h["page"]
    edit = editor(app)

    def canary_page(request: Request, session: users.Session, status_code: int = 200,
                    error: str | None = None, typed: dict | None = None):
        cfg, _ = stage.load()
        c = cfg.canary
        values = typed if typed is not None else {
            "address": (c.address or "") if c else "", "tcp_ports": (c.tcp_ports or "") if c else "",
            "udp_ports": (c.udp_ports or "") if c else "", "networks": list(c.networks) if c else []}
        return page(request, "canary.html", session, status_code, state=state_of(stage, cfg), now=summary(c),
                    nets=hints(cfg), values=values, error=error)

    @app.get("/security/canary", response_class=HTMLResponse)
    def canary_view(request: Request, session: users.Session = Depends(current)):
        return canary_page(request, session)

    def typed_of(address: str, tcp_ports: str, udp_ports: str, networks: list[str]) -> dict:
        return {"address": address, "tcp_ports": tcp_ports, "udp_ports": udp_ports, "networks": list(networks)}

    @app.post("/security/canary", dependencies=[Depends(check_origin)])
    def canary_save(request: Request, csrf: str = Form(""), address: str = Form(""), tcp_ports: str = Form(""),
                    udp_ports: str = Form(""), networks: list[str] = Form(default=[]),
                    session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            a, t, u = address.strip(), "".join(tcp_ports.split()), "".join(udp_ports.split())
            # nothing typed and nothing ticked is "no canary"; ticked networks with nothing to put on them are
            # left to the validation, which says what the networks are for
            cfg.canary = None if not (a or t or u or networks) else Canary(
                address=a or None, tcp_ports=t or None, udp_ports=u or None,
                networks=[n.name for n in cfg.networks if n.name in networks]
                + [n for n in dict.fromkeys(networks) if cfg.network(n) is None])
        what = "canary.remove" if not (address.strip() or tcp_ports.strip() or udp_ports.strip() or networks) else "canary"
        return edit(request, session, conn, csrf, what, fn, "/security/canary",
                    lambda e: canary_page(request, session, 400, e, typed_of(address, tcp_ports, udp_ports, networks)))

    @app.post("/security/canary/off", dependencies=[Depends(check_origin)])
    def canary_off(request: Request, csrf: str = Form(""),
                   session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            cfg.canary = None
        return edit(request, session, conn, csrf, "canary.remove", fn, "/security/canary",
                    lambda e: canary_page(request, session, 400, e))
