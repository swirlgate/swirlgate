"""The IPv6 page: each network's IPv6 mode and addresses, the box's ULA prefix,
anti-spoofing per network, and what the kernel has right now (`swirlgate-priv ipv6-status`).

An empty field means "not set". Keys that do not belong to the chosen mode are cleared, so switching a
network from static to delegated drops its address6 instead of failing on it. Everything else (a second
uplink, a delegated network with nothing to delegate from, an overlap) is `config.validate`'s to refuse.
"""
from __future__ import annotations

import sqlite3

from fastapi import Depends, FastAPI, Form, Request
from fastapi.responses import HTMLResponse

from swirlgate import config, users
from swirlgate.config import Config, Ipv6
from swirlgate.web.pages import FormError, editor


def _blank(text: str) -> str | None:
    return text.strip() or None


def _int(text: str, what: str) -> int | None:
    t = text.strip()
    if not t:
        return None
    try:
        return int(t, 0) if what == "subnet_id" else int(t)
    except ValueError:
        raise FormError(f"{what}: a whole number") from None


def register(app: FastAPI) -> None:
    h = app.state.helpers
    stage = app.state.staging
    current, admin, get_conn = h["current"], h["admin"], h["get_conn"]
    check_origin, page = h["check_origin"], h["page"]
    edit = editor(app)

    def live() -> dict:
        code, out = stage.priv("ipv6-status")
        if code or not isinstance(out, dict):
            return {"error": "the root helper did not answer", "addresses": {}, "default": None}
        return {"error": None, "addresses": out.get("addresses") or {}, "default": out.get("default")}

    def ipv6_page(request: Request, session: users.Session, status_code: int = 200,
                  error: str | None = None) -> HTMLResponse:
        cfg, _ = stage.load()
        return page(request, "networks_ipv6.html", session, status_code, networks=cfg.networks,
                    ula=cfg.ipv6.ula_prefix if cfg.ipv6 else None, modes=config.IPV6_MODES,
                    live=live(), error=error)

    @app.get("/networks/ipv6", response_class=HTMLResponse)
    def ipv6_view(request: Request, session: users.Session = Depends(current)):
        return ipv6_page(request, session)

    @app.post("/networks/ipv6", dependencies=[Depends(check_origin)])
    def ipv6_box(request: Request, csrf: str = Form(""), ula_prefix: str = Form(""),
                 session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            ula = _blank(ula_prefix)
            cfg.ipv6 = Ipv6(ula_prefix=ula) if ula else None
        return edit(request, session, conn, csrf, "ipv6", fn, "/networks/ipv6",
                    lambda e: ipv6_page(request, session, 400, e))

    @app.post("/networks/{name}/ipv6", dependencies=[Depends(check_origin)])
    def ipv6_network(request: Request, name: str, csrf: str = Form(""), ipv6: str = Form("off"),
                     address6: str = Form(""), gateway6: str = Form(""), pd_length: str = Form(""),
                     subnet_id: str = Form(""), antispoof: str = Form(""),
                     session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            n = cfg.network(name)
            if n is None:
                raise FormError(f"no network named '{name}'")
            if ipv6 not in config.IPV6_MODES:
                raise FormError(f"ipv6: one of {', '.join(config.IPV6_MODES)}")
            n.ipv6 = ipv6
            n.address6 = _blank(address6) if ipv6 == "static" else None
            n.gateway6 = _blank(gateway6) if ipv6 == "static" else None
            n.pd_length = _int(pd_length, "pd_length") if ipv6 == "dhcpv6" else None
            n.subnet_id = _int(subnet_id, "subnet_id") if ipv6 == "delegated" else None
            n.antispoof = bool(antispoof)
            if ipv6 == "static" and n.address6 is None:
                raise FormError("a static IPv6 network needs address6, e.g. 2001:db8:0:10::1/64")
        return edit(request, session, conn, csrf, "networks.ipv6", fn, "/networks/ipv6",
                    lambda e: ipv6_page(request, session, 400, e))
