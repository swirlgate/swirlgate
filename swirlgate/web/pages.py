"""Network pages: each edits the staged config, never the running system.

The pattern every page follows (see ports below):
  GET  /<page>            load the staged config, render a template
  POST /<page>/<verb>     `edit(...)` with a function that changes the Config in place; raise
                          FormError for a problem the form itself caused
`edit` refuses a change that adds validation errors (the existing ones stay visible on the Changes
page), records it in the audit log and saves the staged copy.
"""
from __future__ import annotations

import sqlite3
from collections.abc import Callable

from fastapi import Depends, FastAPI, Form, Request
from fastapi.responses import HTMLResponse

from swirlgate import audit, config, status, users
from swirlgate.config import Config, Port, Vlan


class FormError(ValueError):
    pass


def editor(app: FastAPI):
    """The shared POST handler body: change the staged Config with `fn`, refuse new errors."""
    h = app.state.helpers
    stage = app.state.staging

    def edit(request: Request, session: users.Session, conn: sqlite3.Connection, csrf: str,
             what: str, fn: Callable[[Config], None], ok_url: str, on_error: Callable[[str], HTMLResponse]):
        h["check_csrf"](session, csrf)
        cfg, before = stage.load()
        try:
            fn(cfg)
        except FormError as e:
            return on_error(str(e))
        from swirlgate.modules import all_modules
        # The console's own root: a time zone is only real if this box has its tzdata file, and the
        # console's sandbox reads the same /usr/share/zoneinfo the page listed.
        root = app.state.sys_root
        from swirlgate.addons import ai
        # Against the running config, as apply judges it
        try:
            running, bad = config.loads(stage.running_text())
            running = None if bad else running
        except (OSError, ValueError):
            running = None
        # And a new quarantine of the brain's own host, the neighbour table over the root helper
        from swirlgate import brain_host
        after = config.validate(cfg, root) + ai.config_errors(cfg, root, running) + \
            brain_host.config_errors(cfg, root, running, stage.priv) + \
            [e for m in all_modules() for e in m.validate(cfg)]
        staged = stage.load()[0]
        before_all = before + config.validate(staged, root) + ai.config_errors(staged, root, running) + \
            brain_host.config_errors(staged, root, running, stage.priv) + \
            [e for m in all_modules() for e in m.validate(staged)]
        new = [e for e in after if str(e) not in {str(b) for b in before_all}]
        if new:
            return on_error("; ".join(str(e) for e in new))
        stage.save(cfg)
        audit.record(conn, session.user.username, f"staged.{what}")
        return h["back"](ok_url)
    return edit


def register(app: FastAPI) -> None:
    from swirlgate.web import (pages_adblock, pages_backup, pages_blockfeed, pages_brain, pages_crowdsec, pages_addons, pages_dhcp, pages_dns, pages_export,
                           pages_firewall, pages_general, pages_history, pages_ipv6, pages_logs, pages_mcp, pages_mdns, pages_networks, pages_ntp,
                           pages_notify, pages_actions, pages_certificate,
                           pages_security, pages_snapshots, pages_suricata, pages_traffic, pages_updates,
                           pages_openvpn, pages_ipsec, pages_welcome, pages_wireguard, pages_zeek)
    register_ports(app)
    pages_networks.register(app)
    pages_general.register(app)
    pages_ipv6.register(app)
    pages_mcp.register(app)
    pages_backup.register(app)
    pages_blockfeed.register(app)
    pages_firewall.register(app)
    pages_dhcp.register(app)
    pages_dns.register(app)
    pages_ntp.register(app)
    pages_notify.register(app)
    pages_certificate.register(app)
    pages_actions.register(app)
    pages_brain.register(app)
    pages_mdns.register(app)
    pages_adblock.register(app)
    pages_history.register(app)
    pages_export.register(app)
    pages_security.register(app)
    pages_welcome.register(app)
    pages_updates.register(app)
    pages_snapshots.register(app)
    pages_addons.register(app)
    pages_suricata.register(app)
    pages_zeek.register(app)
    pages_openvpn.register(app)
    pages_ipsec.register(app)
    pages_crowdsec.register(app)
    pages_wireguard.register(app)
    pages_traffic.register(app)
    pages_logs.register(app)


def register_ports(app: FastAPI) -> None:
    h = app.state.helpers
    stage = app.state.staging
    current, admin, get_conn = h["current"], h["admin"], h["get_conn"]
    check_origin, page = h["check_origin"], h["page"]
    edit = editor(app)

    # Ports: which NIC is which, and which network each belongs to.

    def ports_page(request: Request, session: users.Session, status_code: int = 200, error: str | None = None):
        cfg, _ = stage.load()
        owner = {p: n.name for n in cfg.networks for p in n.ports}
        return page(request, "ports.html", session, status_code, rows=status.ports(app.state.sys_root, cfg),
                    macs={p.name: p.mac for p in cfg.ports},
                    clones={p.name: p.clone_mac for p in cfg.ports if p.clone_mac},
                    networks=cfg.networks, found=status.unconfigured(app.state.sys_root, cfg),
                    vlans=[{"vlan": v, "network": owner.get(v.name)} for v in cfg.vlans],
                    port_names=[p.name for p in cfg.ports], error=error)

    @app.get("/ports", response_class=HTMLResponse)
    def ports_view(request: Request, session: users.Session = Depends(current)):
        return ports_page(request, session)

    @app.post("/ports/assign", dependencies=[Depends(check_origin)])
    def ports_assign(request: Request, csrf: str = Form(""), port: str = Form(""), network: str = Form(""),
                     session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            if port not in {p.name for p in cfg.ports} | {v.name for v in cfg.vlans}:
                raise FormError(f"no port named '{port}'")
            target = cfg.network(network) if network else None
            if network and target is None:
                raise FormError(f"no network named '{network}'")
            for n in cfg.networks:
                if port in n.ports and n is not target:
                    if len(n.ports) == 1:
                        raise FormError(f"'{port}' is the only port of network '{n.name}'; "
                                        "give that network another port or delete it first")
                    n.ports.remove(port)
            if target is not None and port not in target.ports:
                target.ports.append(port)
        return edit(request, session, conn, csrf, "ports.assign", fn, "/ports",
                    lambda e: ports_page(request, session, 400, e))

    @app.post("/ports/add", dependencies=[Depends(check_origin)])
    def ports_add(request: Request, csrf: str = Form(""), name: str = Form(""), mac: str = Form(""),
                  session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            cfg.ports.append(Port(name=name.strip(), mac=mac.strip().lower()))
        return edit(request, session, conn, csrf, "ports.add", fn, "/ports",
                    lambda e: ports_page(request, session, 400, e))

    @app.post("/ports/delete", dependencies=[Depends(check_origin)])
    def ports_delete(request: Request, csrf: str = Form(""), port: str = Form(""),
                     session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            if any(port in n.ports for n in cfg.networks):
                raise FormError(f"'{port}' is in a network; unassign it first")
            if any(v.port == port for v in cfg.vlans):
                raise FormError(f"'{port}' carries VLANs; remove them first")
            before = len(cfg.ports)
            cfg.ports = [p for p in cfg.ports if p.name != port]
            if len(cfg.ports) == before:
                raise FormError(f"no port named '{port}'")
        return edit(request, session, conn, csrf, "ports.delete", fn, "/ports",
                    lambda e: ports_page(request, session, 400, e))

    @app.post("/ports/{name}/mac", dependencies=[Depends(check_origin)])
    def ports_mac(request: Request, name: str, csrf: str = Form(""), clone_mac: str = Form(""),
                  session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        """The MAC this port puts on the wire. Empty = the NIC's own (the key goes away)."""
        def fn(cfg: Config):
            port = next((p for p in cfg.ports if p.name == name), None)
            if port is None:
                raise FormError(f"no port named '{name}'")
            value = clone_mac.strip().lower()
            port.clone_mac = value or None
        return edit(request, session, conn, csrf, "ports.mac", fn, "/ports",
                    lambda e: ports_page(request, session, 400, e))

    # VLANs: tagged virtual ports on a physical one.

    @app.post("/ports/vlans/add", dependencies=[Depends(check_origin)])
    def vlans_add(request: Request, csrf: str = Form(""), name: str = Form(""), port: str = Form(""),
                  vid: str = Form("", alias="id"),
                  session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            try:
                n = int(vid)
            except ValueError:
                raise FormError("the VLAN id is a number, 1-4094") from None
            cfg.vlans.append(Vlan(name=name.strip(), port=port.strip(), id=n))
        return edit(request, session, conn, csrf, "ports.vlan.add", fn, "/ports",
                    lambda e: ports_page(request, session, 400, e))

    @app.post("/ports/vlans/delete", dependencies=[Depends(check_origin)])
    def vlans_delete(request: Request, csrf: str = Form(""), name: str = Form(""),
                     session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            if any(name in n.ports for n in cfg.networks):
                raise FormError(f"VLAN '{name}' is in a network; unassign it first")
            before = len(cfg.vlans)
            cfg.vlans = [v for v in cfg.vlans if v.name != name]
            if len(cfg.vlans) == before:
                raise FormError(f"no VLAN named '{name}'")
        return edit(request, session, conn, csrf, "ports.vlan.delete", fn, "/ports",
                    lambda e: ports_page(request, session, 400, e))
