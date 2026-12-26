"""The Networks page: which ports form a network, its zone, its address and its gateway.

An empty form string means "not set" (None). Everything a form cannot get wrong on its own (an address that
overlaps another network, a port that already belongs to a network, a change that strands a route or an
existing DHCP server) is caught by `config.validate` inside `edit`, which refuses the change and re-renders
this page with status 400 and the message. The PPPoE password is stored at once by the root helper (stdin),
not staged: the add and the edit form carry it (`SecretStep`) and so does the page's own password form.

A second uplink and `[multiwan]` need each other: neither passes the validation alone, and every form is validated
whole. So the form that adds the second uplink can stage the section with it, and the one that takes the
second-to-last uplink away can take the section out, each only when its box is ticked.
"""
from __future__ import annotations

import sqlite3

from fastapi import Depends, FastAPI, Form, Request
from fastapi.responses import HTMLResponse

from swirlgate import audit, config, pppoe_secret, users
from swirlgate.config import Config, Multiwan, Network, Sqm, SqmLine
from swirlgate.web.pages import FormError, SecretStep, _blank, check_unchanged, editor
from swirlgate.web.pages_multiwan import switch_off


def _pppoe(proto: str, username: str, mtu: str) -> tuple[str | None, int | None]:
    """username and mtu for a PPPoE network; both None for any other proto."""
    if proto != "pppoe":
        return None, None
    m = mtu.strip()
    try:
        return _blank(username), int(m) if m else None
    except ValueError:
        raise FormError("MTU must be a whole number") from None


def net_fields(proto: str, address: str, gateway: str, username: str,
               mtu: str) -> dict:
    """The proto-dependent half of a network, as this page reads a form: an empty string is "not set", only
    a static network has an address and a gateway, the login and the MTU belong to pppoe. Both the add and
    the edit form go through here, and so does the first-login wizard's internet step, so it builds the same
    Network the page does. `config.validate` checks the values themselves (a prefix, an ISP login, an MTU in
    1280-1492), which is what turns a wrong one into a refused change."""
    if proto not in config.PROTOS:
        raise FormError(f"proto: one of {', '.join(config.PROTOS)}")
    addr, gw = _blank(address), _blank(gateway)
    if proto != "static":
        addr = gw = None                      # dhcp/none/pppoe get their address from the ISP
    elif addr is None:
        raise FormError("a static network needs an address with a prefix, e.g. 192.168.10.1/24")
    user, m = _pppoe(proto, username, mtu)
    return {"proto": proto, "address": addr, "gateway": gw, "username": user, "mtu": m}


def set_network(cfg: Config, name: str, ports: list[str], zone: str, fields: dict) -> Network:
    """Add the network `name` to the Config, or rewrite it if it is already there — the same Network
    the add form appends and the edit form updates, so a network the first-login wizard wrote is
    indistinguishable from one made here. Values are checked by `config.validate` in `edit`, which
    refuses a change that would add an error (a port in two networks, an address that overlaps)."""
    n = cfg.network(name)
    if n is None:
        n = Network(name=name, ports=list(ports), zone=zone, **fields)
        cfg.networks.append(n)
    else:
        n.ports, n.zone = list(ports), zone
        for key, value in fields.items():
            setattr(n, key, value)
    return n


ADD = "+add"                 # the add form's name in a draft: no network can have it
# What an edit answers when it is right only together with a change of [multiwan] that was not ticked. The page says
# each in its own words, with the uplinks named.
TOGETHER, ALONE = "tick: together", "tick: alone"
NOT_AN_UPLINK = ("the box for Multi-WAN is ticked, but this network is no uplink: that takes the proto dhcp or pppoe, "
                 "or a gateway")


def default_routes(cfg: Config) -> int:
    """How many networks hold a default route as config.validate counts them: more than one needs [multiwan]."""
    return len([n for n in cfg.networks if n.gateway or n.proto == "pppoe"])


def with_multiwan(cfg: Config, name: str, had: int, together: bool, alone: bool) -> None:
    """Settle [multiwan] after the network `name` was added, changed or removed. `had`: `default_routes` before that.
    `together` and `alone` are the two boxes."""
    ups = config.uplinks(cfg)
    if cfg.multiwan is None:
        if together and name not in {n.name for n in ups}:
            raise FormError(NOT_AN_UPLINK)
        if together and len(ups) > 1:
            cfg.multiwan = Multiwan()
        elif default_routes(cfg) > max(had, 1):
            raise FormError(TOGETHER)
    elif len(ups) < 2:
        if not alone:
            raise FormError(ALONE)
        switch_off(cfg)


def password_step(proto: str, password: str, name: str | None = None, sessions: int = 1) -> SecretStep:
    """The PPPoE password typed in the add or the edit form; empty keeps what is stored. It goes to the helper's
    stdin after the network is staged, as the page's own password form sends it. With several PPPoE networks each
    session has its own password, named after its network."""
    if password and proto != "pppoe":
        raise FormError("a password belongs to a PPPoE network: choose pppoe as the way it gets its address")
    if sessions > 1 and name:
        return SecretStep("pppoe-network-password", (name,), password, pppoe_secret.check, ("pppoe.password", name))
    return SecretStep("pppoe-password", (), password, pppoe_secret.check, ("pppoe.password", ""))


def store_pppoe_password(stage, conn: sqlite3.Connection, who: str, password: str, network: str | None = None) -> str | None:
    """The one path a PPPoE password takes: to the root helper's stdin, never into the config, the
    staged copy or the audit row. Returns None when it is stored, the helper's reason when
    it is not. The audit line records the fact, not the value."""
    code, out = stage.priv("pppoe-network-password", network, input=password + "\n") if network \
        else stage.priv("pppoe-password", input=password + "\n")
    if code:
        return str(out.get("error", "?"))
    audit.record(conn, who, "pppoe.password", network or "")
    return None


def register(app: FastAPI) -> None:
    h = app.state.helpers
    stage = app.state.staging
    current, admin, get_conn = h["current"], h["admin"], h["get_conn"]
    check_origin, page = h["check_origin"], h["page"]
    edit = editor(app)

    def networks_page(request: Request, session: users.Session, status_code: int = 200,
                      error: str | None = None, draft: dict | None = None) -> HTMLResponse:
        """`draft`: the form that was refused, as typed but for its password; `form` says which (ADD, or a network)."""
        cfg, _ = stage.load()
        need = {TOGETHER: "together", ALONE: "alone"}.get(error or "")
        used = {p for n in cfg.networks for p in n.ports}
        return page(request, "networks.html", session, status_code, networks=cfg.networks,
                    zones=cfg.zones, dhcp=cfg.dhcp, protos=config.PROTOS,
                    free_ports=[p for p in [*(p.name for p in cfg.ports), *(v.name for v in cfg.vlans)]
                                if p not in used],
                    pppoe=pppoe_status(cfg), error=None if need else error, need=need, draft=draft or {}, ADD=ADD,
                    uplinks=[n.name for n in config.uplinks(cfg)], multiwan=cfg.multiwan is not None)

    def refused(request: Request, session: users.Session, form: str, password: str, **typed):
        draft = {"form": form, "retype": bool(password), **typed}
        return lambda e: networks_page(request, session, 400, e, draft)

    def pppoe_status(cfg: Config) -> list[dict]:
        """One entry per PPPoE network: its session, and whether its password is stored. With several sessions each
        has its own password (and the helper answers for each); with one it is the one password of the box."""
        nets = [n for n in cfg.networks if n.proto == "pppoe"]
        if not nets:
            return []
        code, out = stage.priv("pppoe-status")
        out = out if not code and isinstance(out, dict) else {}
        # the page shows the staged networks: whether each has a password once applied is the helper's answer about them
        without = {w["network"] for w in out["staged_without"]} if "staged_without" in out else None
        by_name = {x.get("network"): x for x in out.get("sessions", []) if isinstance(x, dict)}
        rows = []
        for n in nets:
            one = by_name.get(n.name) or ({} if len(nets) > 1 else out)
            stored = bool(one.get("password_set")) if without is None else n.name not in without
            rows.append({"net": n, "password_set": stored, "up": bool(one.get("up")),
                         "address": one.get("address"), "peer": one.get("peer"),
                         "applied": one.get("device") == n.device, "own": len(nets) > 1})
        return rows

    @app.get("/networks", response_class=HTMLResponse)
    def networks_view(request: Request, session: users.Session = Depends(current)):
        return networks_page(request, session)

    def sqm_page(request: Request, session: users.Session, status_code: int = 200,
                 error: str | None = None) -> HTMLResponse:
        cfg, _ = stage.load()
        # With several uplinks ([multiwan]) the page has one block per uplink: each line has its own rates, and a line
        # left out is shown as not shaped
        shaped = {}
        if cfg.sqm is not None:
            shaped = {cfg.sqm.network: cfg.sqm, **{x.network: x for x in cfg.sqm.also}}
        ups = config.uplinks(cfg) if cfg.multiwan is not None else []
        return page(request, "networks_sqm.html", session, status_code, networks=cfg.networks,
                    sqm=cfg.sqm, error=error, multi=bool(ups), uplink_rows=[{"net": n, "sqm": shaped.get(n.name)} for n in ups],
                    unshaped=[n.name for n in ups if n.name not in shaped] if shaped else [])

    @app.get("/networks/sqm", response_class=HTMLResponse)
    def sqm_view(request: Request, session: users.Session = Depends(current)):
        return sqm_page(request, session)


    @app.post("/networks/add", dependencies=[Depends(check_origin)])
    def networks_add(request: Request, csrf: str = Form(""), name: str = Form(""), zone: str = Form(""),
                     port: str = Form(""), proto: str = Form("static"), address: str = Form(""),
                     gateway: str = Form(""), username: str = Form(""), mtu: str = Form(""),
                     password: str = Form(""), together: str = Form(""), session: users.Session = Depends(admin),
                     conn: sqlite3.Connection = Depends(get_conn)):
        fail = refused(request, session, ADD, password, name=name, zone=zone, port=port, proto=proto, address=address,
                       gateway=gateway, username=username, mtu=mtu, together=together)

        def fn(cfg: Config):
            had = default_routes(cfg)
            new_name = name.strip()
            if not new_name:
                raise FormError("give the network a name")
            if cfg.network(new_name) is not None:
                raise FormError(f"a network named '{new_name}' already exists")
            if cfg.zone(zone.strip()) is None:
                raise FormError(f"no zone named '{zone.strip()}'")
            if port.strip() not in {p.name for p in cfg.ports} | {v.name for v in cfg.vlans}:
                raise FormError("pick the port this network lives on")
            cfg.networks.append(Network(name=new_name, ports=[port.strip()], zone=zone.strip(),
                                        **net_fields(proto, address, gateway, username, mtu)))
            with_multiwan(cfg, new_name, had, bool(together), False)
        try:
            others = len([n for n in stage.load()[0].networks if n.proto == "pppoe"])
            step = password_step(proto, password, name.strip(), others + (1 if proto == "pppoe" else 0))
        except FormError as e:
            return fail(str(e))
        return edit(request, session, conn, csrf, "networks.add", fn, "/networks", fail, step)


    @app.post("/networks/{name}/edit", dependencies=[Depends(check_origin)])
    def networks_edit(request: Request, name: str, csrf: str = Form(""), was: str = Form(""), zone: str = Form(""),
                      proto: str = Form("static"), address: str = Form(""), gateway: str = Form(""),
                      username: str = Form(""), mtu: str = Form(""), password: str = Form(""),
                      together: str = Form(""), alone: str = Form(""),
                      session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        fail = refused(request, session, name, password, zone=zone, proto=proto, address=address, gateway=gateway,
                       username=username, mtu=mtu, together=together, alone=alone, was=was)

        def fn(cfg: Config):
            had = default_routes(cfg)
            n = check_unchanged(cfg.network(name), was)
            if cfg.zone(zone.strip()) is None:
                raise FormError(f"no zone named '{zone.strip()}'")
            n.zone = zone.strip()
            for key, value in net_fields(proto, address, gateway, username, mtu).items():
                setattr(n, key, value)
            with_multiwan(cfg, name, had, bool(together), bool(alone))
        try:
            others = len([n for n in stage.load()[0].networks if n.proto == "pppoe" and n.name != name])
            step = password_step(proto, password, name, others + (1 if proto == "pppoe" else 0))
        except FormError as e:
            return fail(str(e))
        return edit(request, session, conn, csrf, "networks.edit", fn, "/networks", fail, step)

    # Delete (its DHCP settings go with it; the zone stays)

    @app.post("/networks/{name}/delete", dependencies=[Depends(check_origin)])
    def networks_delete(request: Request, name: str, csrf: str = Form(""), alone: str = Form(""),
                        session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            if cfg.network(name) is None:
                raise FormError(f"no network named '{name}'")
            cfg.networks = [n for n in cfg.networks if n.name != name]
            cfg.dhcp.pop(name, None)
            with_multiwan(cfg, name, default_routes(cfg), False, bool(alone))
        return edit(request, session, conn, csrf, "networks.delete", fn, "/networks",
                    lambda e: networks_page(request, session, 400, e))

    # The PPPoE password: a secret, so it skips staging and goes straight to the helper.

    @app.post("/networks/pppoe-password", dependencies=[Depends(check_origin)])
    def pppoe_password(request: Request, csrf: str = Form(""), password: str = Form(""), network: str = Form(""),
                       session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        h["check_csrf"](session, csrf)
        if not password:
            return networks_page(request, session, 400, "type the PPPoE password")
        cfg, _ = stage.load()
        named = network.strip()
        if named and not any(n.name == named and n.proto == "pppoe" for n in cfg.networks):
            return networks_page(request, session, 400, f"no PPPoE network named '{named}'")
        problem = store_pppoe_password(stage, conn, session.user.username, password,
                                       named if named and len([n for n in cfg.networks if n.proto == "pppoe"]) > 1 else None)
        if problem:
            return networks_page(request, session, 400, f"password not stored: {problem}")
        return h["back"]("/networks")

    # SQM (cake) on the uplink.

    @app.post("/networks/sqm/uplinks", dependencies=[Depends(check_origin)])
    async def sqm_save_uplinks(request: Request, session: users.Session = Depends(admin),
                               conn: sqlite3.Connection = Depends(get_conn)):
        """The form with one block per uplink ([multiwan]): the first shaped uplink in the file is `[sqm]`, each
        further one a `[[sqm.also]]`."""
        form = await request.form()

        def field(name: str) -> str:
            v = form.get(name)
            return v if isinstance(v, str) else ""

        def fn(cfg: Config):
            lines = []
            for n in config.uplinks(cfg):
                if not field(f"enabled_{n.name}"):
                    continue
                try:
                    down, up = int(field(f"download_{n.name}")), int(field(f"upload_{n.name}"))
                    oh = int(field(f"overhead_{n.name}")) if field(f"overhead_{n.name}").strip() else None
                except ValueError:
                    raise FormError(f"download, upload and overhead of {n.name} are whole numbers") from None
                lines.append((n.name, down, up, oh))
            if not lines:
                cfg.sqm = None
                return
            first, rest = lines[0], lines[1:]
            cfg.sqm = Sqm(network=first[0], download=first[1], upload=first[2], overhead=first[3],
                          also=[SqmLine(network=a, download=d, upload=u, overhead=o) for a, d, u, o in rest])
        return edit(request, session, conn, field("csrf"), "sqm", fn, "/networks/sqm",
                    lambda e: sqm_page(request, session, 400, e))

    @app.post("/networks/sqm", dependencies=[Depends(check_origin)])
    def sqm_save(request: Request, csrf: str = Form(""), enabled: str = Form(""), network: str = Form(""),
                 download: str = Form(""), upload: str = Form(""), overhead: str = Form(""),
                 session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            if not enabled:
                cfg.sqm = None
                return
            try:
                down, up = int(download), int(upload)
                oh = int(overhead) if overhead.strip() else None
            except ValueError:
                raise FormError("download, upload and overhead are whole numbers") from None
            # the further uplinks' rates ([[sqm.also]]) are edited in the file or with the CLI; this form keeps them
            cfg.sqm = Sqm(network=network.strip(), download=down, upload=up, overhead=oh,
                          also=list(cfg.sqm.also) if cfg.sqm is not None else [])
        return edit(request, session, conn, csrf, "sqm", fn, "/networks/sqm",
                    lambda e: sqm_page(request, session, 400, e))
