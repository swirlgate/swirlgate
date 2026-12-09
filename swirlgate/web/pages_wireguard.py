"""The WireGuard page: interfaces, their peers, each interface's public key and live peer state.

Interfaces and peers are ordinary config ([[wireguard]], [[wireguard_peer]]), edited through `edit`
like every other page. The private key is not: apply makes it on the box and it never leaves it. The
public key and the handshake/traffic numbers come from the root helper (`priv("wg-status")`), which
reads the RUNNING config — an interface that is only staged shows "made on the first apply".

A peer's preshared key is the same kind of secret: the page shows only "preshared key: on/off". The key
itself is never asked for here (`wg-psk` is not a console verb); read it with `swirlgate wg-psk` from a
root shell.
"""
from __future__ import annotations

import ipaddress
import re
import sqlite3

from fastapi import Depends, FastAPI, Form, Request
from fastapi.responses import HTMLResponse

from swirlgate import users
from swirlgate.config import Config, Wireguard, WireguardPeer
from swirlgate.web.pages import FormError, editor


def _list(text: str) -> list[str]:
    return [x for x in re.split(r"[\s,]+", text.strip()) if x]


def _opt_int(text: str, what: str) -> int | None:
    text = text.strip()
    if not text:
        return None
    try:
        return int(text)
    except ValueError:
        raise FormError(f"{what} must be a whole number") from None


def register(app: FastAPI) -> None:
    h = app.state.helpers
    stage = app.state.staging
    current, admin, get_conn, check_origin, page = h["current"], h["admin"], h["get_conn"], h["check_origin"], h["page"]
    edit = editor(app)

    def live() -> dict[str, dict]:
        code, out = stage.priv("wg-status")
        if code:
            return {}
        return {i.get("name"): i for i in out.get("interfaces", []) if isinstance(i, dict)}

    def wg_page(request: Request, session: users.Session, status_code: int = 200, error: str | None = None):
        cfg, _ = stage.load()
        state = live()
        rows = []
        for wg in cfg.wireguard:
            s = state.get(wg.name, {})
            peers_live = s.get("peers") or {}
            try:
                net = str(ipaddress.IPv4Interface(wg.address).network)
            except ValueError:
                net = None
            rows.append({
                "wg": wg, "net": net, "public_key": s.get("public_key"), "up": bool(s.get("up")),
                "peers": [{"peer": p, "live": peers_live.get(p.public_key)}
                          for p in cfg.wireguard_peers if p.interface == wg.name],
            })
        return page(request, "wireguard.html", session, status_code, rows=rows,
                    zones=[z.name for z in cfg.zones], error=error)

    def fail(request, session):
        return lambda e: wg_page(request, session, 400, e)

    @app.get("/wireguard", response_class=HTMLResponse)
    def wg_view(request: Request, session: users.Session = Depends(current)):
        return wg_page(request, session)

    @app.post("/wireguard/add", dependencies=[Depends(check_origin)])
    def wg_add(request: Request, csrf: str = Form(""), name: str = Form(""), address: str = Form(""),
               zone: str = Form(""), listen_port: str = Form(""),
               session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            cfg.wireguard.append(Wireguard(name=name.strip(), address=address.strip(), zone=zone.strip(),
                                           listen_port=_opt_int(listen_port, "listen port")))
        return edit(request, session, conn, csrf, "wireguard.add", fn, "/wireguard", fail(request, session))

    @app.post("/wireguard/{name}/delete", dependencies=[Depends(check_origin)])
    def wg_delete(request: Request, name: str, csrf: str = Form(""),
                  session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            if not any(w.name == name for w in cfg.wireguard):
                raise FormError(f"no WireGuard interface named '{name}'")
            if any(p.interface == name for p in cfg.wireguard_peers):
                raise FormError(f"'{name}' still has peers; remove them first")
            cfg.wireguard = [w for w in cfg.wireguard if w.name != name]
        return edit(request, session, conn, csrf, "wireguard.delete", fn, "/wireguard", fail(request, session))

    @app.post("/wireguard/{name}/peers/add", dependencies=[Depends(check_origin)])
    def peer_add(request: Request, name: str, csrf: str = Form(""), peer: str = Form(""),
                 public_key: str = Form(""), allowed_ips: str = Form(""), endpoint: str = Form(""),
                 keepalive: str = Form(""), preshared_key: str = Form(""),
                 session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            if not any(w.name == name for w in cfg.wireguard):
                raise FormError(f"no WireGuard interface named '{name}'")
            if any(p.interface == name and p.name == peer.strip() for p in cfg.wireguard_peers):
                raise FormError(f"'{name}' already has a peer named '{peer.strip()}'")
            cfg.wireguard_peers.append(WireguardPeer(
                interface=name, name=peer.strip(), public_key=public_key.strip(),
                allowed_ips=_list(allowed_ips), endpoint=endpoint.strip() or None,
                keepalive=_opt_int(keepalive, "keepalive"), preshared_key=bool(preshared_key)))
        return edit(request, session, conn, csrf, "wireguard.peers.add", fn, "/wireguard", fail(request, session))

    @app.post("/wireguard/{name}/peers/{peer}/delete", dependencies=[Depends(check_origin)])
    def peer_delete(request: Request, name: str, peer: str, csrf: str = Form(""),
                    session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            before = len(cfg.wireguard_peers)
            cfg.wireguard_peers = [p for p in cfg.wireguard_peers if not (p.interface == name and p.name == peer)]
            if len(cfg.wireguard_peers) == before:
                raise FormError(f"'{name}' has no peer named '{peer}'")
        return edit(request, session, conn, csrf, "wireguard.peers.delete", fn, "/wireguard", fail(request, session))
