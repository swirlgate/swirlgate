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
import sqlite3

from fastapi import Depends, FastAPI, Form, Query, Request
from fastapi.responses import HTMLResponse

from swirlgate import config, users
from swirlgate.config import Config, Wireguard, WireguardPeer
from swirlgate.web.pages import (RECORD_GONE, STALE, FormError, apply_fields, check_unchanged, edit_form,
                                 editor, _list)


def _opt_int(text: str, what: str) -> int | None:
    text = text.strip()
    if not text:
        return None
    try:
        return int(text)
    except ValueError:
        raise FormError(f"{what} must be a whole number") from None


def interface_form(w: Wireguard) -> dict:
    """An interface as its edit form shows it. The name is not a field: it is the key file's name and
    what the peers point at, so it is not changed here."""
    return {"name": w.name, "address": w.address, "zone": w.zone,
            "listen_port": "" if w.listen_port is None else str(w.listen_port)}


def peer_fields(name: str, public_key: str, allowed_ips: str, endpoint: str, keepalive: str, uplink: str = "") -> dict:
    """A peer's fields as the add and the edit form write them; the preshared key is not among them
    (a key is made on apply, an edit can only ask for one, see `peer_edit`). `uplink` is one name, or several
    separated by commas (the first that is up); the form has the field only on a box with several uplinks."""
    names = _list(uplink)
    return {"name": name.strip(), "public_key": public_key.strip(), "allowed_ips": _list(allowed_ips),
            "endpoint": endpoint.strip() or None, "keepalive": _opt_int(keepalive, "keepalive"),
            "uplink": None if not names else names[0] if len(names) == 1 else names}


def uplink_text(p: WireguardPeer) -> str:
    return "" if p.uplink is None else p.uplink if isinstance(p.uplink, str) else ", ".join(str(u) for u in p.uplink)


def peer_form(p: WireguardPeer) -> dict:
    return {"name": p.name, "public_key": p.public_key, "allowed_ips": ", ".join(p.allowed_ips),
            "endpoint": p.endpoint or "", "keepalive": "" if p.keepalive is None else str(p.keepalive),
            "uplink": uplink_text(p), "preshared_key": p.preshared_key}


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

    def wg_page(request: Request, session: users.Session, status_code: int = 200, error: str | None = None,
                editing: list[str] | None = None, draft: dict | None = None):
        """`editing` is ["wg0"] for an interface's form or ["wg0", "phone"] for a peer's."""
        cfg, _ = stage.load()
        form = None
        if editing and session.user.is_admin:
            if len(editing) == 1:
                form = edit_form(next((w for w in cfg.wireguard if w.name == editing[0]), None), draft, interface_form)
            else:
                form = edit_form(next((p for p in cfg.wireguard_peers
                                       if [p.interface, p.name] == editing), None), draft, peer_form)
            if form is None and error is None:
                error, status_code = RECORD_GONE, 404
        if form is None:
            editing = None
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
                "peers": [{"peer": p, "live": peers_live.get(p.public_key), "uplink": uplink_text(p)}
                          for p in cfg.wireguard_peers if p.interface == wg.name],
            })
        return page(request, "wireguard.html", session, status_code, rows=rows,
                    zones=[z.name for z in cfg.zones], error=error, editing=editing, form=form,
                    uplinks=[n.name for n in config.uplinks(cfg)] if config.multiwan_on(cfg) else [])

    def fail(request, session):
        return lambda e: wg_page(request, session, 400, e)

    @app.get("/wireguard", response_class=HTMLResponse)
    def wg_view(request: Request, interface: str | None = Query(None, alias="edit"),
                peer: str | None = Query(None), session: users.Session = Depends(current)):
        if interface is None:
            return wg_page(request, session)
        return wg_page(request, session, editing=[interface] if peer is None else [interface, peer])

    @app.post("/wireguard/add", dependencies=[Depends(check_origin)])
    def wg_add(request: Request, csrf: str = Form(""), name: str = Form(""), address: str = Form(""),
               zone: str = Form(""), listen_port: str = Form(""),
               session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            cfg.wireguard.append(Wireguard(name=name.strip(), address=address.strip(), zone=zone.strip(),
                                           listen_port=_opt_int(listen_port, "listen port")))
        return edit(request, session, conn, csrf, "wireguard.add", fn, "/wireguard", fail(request, session))

    @app.post("/wireguard/{old}/edit", dependencies=[Depends(check_origin)])
    def wg_edit(request: Request, old: str, csrf: str = Form(""), was: str = Form(""), address: str = Form(""),
                zone: str = Form(""), listen_port: str = Form(""),
                session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            wg = check_unchanged(next((w for w in cfg.wireguard if w.name == old), None), was)
            # The name stays: the private key file, the public key the peers hold and the peers' own
            # rows are all keyed by it. The second (IPv6) address is not in the form and is kept.
            apply_fields(wg, {"address": address.strip(), "zone": zone.strip(),
                              "listen_port": _opt_int(listen_port, "listen port")})
        typed = {"name": old, "address": address, "zone": zone, "listen_port": listen_port, "was": was}
        return edit(request, session, conn, csrf, "wireguard.edit", fn, "/wireguard",
                    lambda e: wg_page(request, session, 400, e, None if e in STALE else [old],
                                      None if e in STALE else typed))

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
                 keepalive: str = Form(""), preshared_key: str = Form(""), uplink: str = Form(""),
                 session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            if not any(w.name == name for w in cfg.wireguard):
                raise FormError(f"no WireGuard interface named '{name}'")
            cfg.wireguard_peers.append(WireguardPeer(
                interface=name, **peer_fields(peer, public_key, allowed_ips, endpoint, keepalive, uplink),
                preshared_key=bool(preshared_key)))
        return edit(request, session, conn, csrf, "wireguard.peers.add", fn, "/wireguard", fail(request, session))

    @app.post("/wireguard/{name}/peers/{old}/edit", dependencies=[Depends(check_origin)])
    def peer_edit(request: Request, name: str, old: str, csrf: str = Form(""), was: str = Form(""),
                  peer: str = Form(""), public_key: str = Form(""), allowed_ips: str = Form(""),
                  endpoint: str = Form(""), keepalive: str = Form(""), preshared_key: str = Form(""),
                  uplink: str = Form(""), has_uplink: str = Form(""),
                  session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            p = check_unchanged(next((q for q in cfg.wireguard_peers if (q.interface, q.name) == (name, old)), None),
                                was)
            fields = peer_fields(peer, public_key, allowed_ips, endpoint, keepalive, uplink)
            if not has_uplink:
                # The form had no such field (one uplink): what the file says is kept. An empty field and a missing
                # one arrive alike, so the form says by a hidden field of its own that it showed this one.
                del fields["uplink"]
            if p.preshared_key and fields["name"] != p.name:
                # The key is stored under the peer's name: a new name would get a new key and leave
                # the old one behind, and the device would stop connecting.
                raise FormError("a peer with a preshared key keeps its name: remove it and add it again to rename it")
            apply_fields(p, fields)
            # A preshared key is never shown back and an edit never replaces or drops one; it can only
            # ask for a key on a peer that has none.
            if preshared_key and not p.preshared_key:
                p.preshared_key = True
        typed = {"name": peer, "public_key": public_key, "allowed_ips": allowed_ips, "endpoint": endpoint,
                 "keepalive": keepalive, "uplink": uplink, "preshared_key": bool(preshared_key), "was": was}
        return edit(request, session, conn, csrf, "wireguard.peers.edit", fn, "/wireguard",
                    lambda e: wg_page(request, session, 400, e, None if e in STALE else [name, old],
                                      None if e in STALE else typed))

    @app.post("/wireguard/{name}/peers/{peer}/delete", dependencies=[Depends(check_origin)])
    def peer_delete(request: Request, name: str, peer: str, csrf: str = Form(""),
                    session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            before = len(cfg.wireguard_peers)
            cfg.wireguard_peers = [p for p in cfg.wireguard_peers if not (p.interface == name and p.name == peer)]
            if len(cfg.wireguard_peers) == before:
                raise FormError(f"'{name}' has no peer named '{peer}'")
        return edit(request, session, conn, csrf, "wireguard.peers.delete", fn, "/wireguard", fail(request, session))
