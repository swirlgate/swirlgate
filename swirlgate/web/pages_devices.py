"""Status → Devices: every device the box knows, and one page that joins what it knows about one of them.

  GET /devices               a row per device: a DHCP lease, a [[host]] or an entry of the neighbour table, tied by the MAC
                             address; `?network=` shows one network's, `?edit=<MAC>` puts the name's field in that row
  GET /devices/<address or MAC>
                             who it is, its last 15 minutes, what the running configuration sets for it, the timed actions
                             on it and the brain's incident reports that name it
  POST /devices/<MAC>/name   an admin names the device, or takes the name away (swirlgate/device_names.py)

The two pages only read the box, through the readers of the MCP tool `host_view` (swirlgate/mcp.py) and with their
bounds. A setting is shown with a link to the page that edits it. The one thing edited here is the device's name in the
console, which is no setting of the box.

A viewer sees what the joined pages show a viewer. The names a device looked up, the outside addresses it talked to and
the server names in its alerts are on no page a viewer can open (the query log is in Status → Logs, an admin's page), so
for a viewer they are not even read.

A host name, a DNS name and a rule's text are the device's or a stranger's words: they are printed in quotes or beside a
word that says so, and they are never part of a heading or of a link's address."""
from __future__ import annotations

import ipaddress
import re
import sqlite3
import time
from dataclasses import dataclass, field

from urllib.parse import quote

from fastapi import Depends, FastAPI, Form, Request
from fastapi.responses import HTMLResponse

from swirlgate import brain_reports, config, device_names, expected, mcp, netparse, status, textclean, users
from swirlgate.actions import ISOLATE, PAIR
from swirlgate.config import Config
from swirlgate.web.pages_firewall import window

MINUTES = mcp.HOST_MINUTES
NAME_MAX = 64
SEEN_NOW = ("reachable", "delay", "probe")     # the kernel's states of an entry it relies on or is asking about
REPORT_LINKS = 8                               # devices linked under one report

# What may be a MAC or an address in a report's text; `mac_of` and `address_of` decide. A colon or a full stop after it is
# the sentence's, and an address with a prefix length is a network.
_ADDRESS = re.compile(r"(?<![0-9A-Za-z.:])(?:(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}(?![0-9A-Za-z]|:[0-9A-Fa-f])"
                      r"|\d{1,3}(?:\.\d{1,3}){3}(?![0-9A-Za-z/]|\.\d)"
                      r"|(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{1,4}(?![0-9A-Za-z/]|:[0-9A-Fa-f:]))")


def mac_of(value) -> str | None:
    text = value.strip().lower() if isinstance(value, str) else ""
    return text if netparse.MAC_ELEMENT.fullmatch(text) else None


def address_of(value) -> str | None:
    try:
        return str(netparse.parse_addr(value))
    except ValueError:
        return None


def network_of(cfg: Config, address: str) -> str | None:
    """The inside network an address belongs to; None for an address outside and for the box's own."""
    ip = ipaddress.ip_address(address)
    if any(own == ip for own, _, _ in config._own_static_addresses(cfg)):
        return None
    for n in cfg.networks:
        if n.proto in ("dhcp", "pppoe") or n.gateway:
            continue
        for own in (n.address, n.address6):
            try:
                if own and ip in ipaddress.ip_interface(own).network:
                    return n.name
            except ValueError:
                continue
    return None


def path_of(cfg: Config, value) -> str | None:
    """The device page of a MAC or of one address on an inside network; None for anything else (a prefix, an outside
    address, the box's own)."""
    mac = mac_of(value)
    if mac is not None:
        return f"/devices/{mac}"
    address = address_of(value)
    return f"/devices/{address}" if address is not None and network_of(cfg, address) else None


def named_in(cfg: Config, text: str) -> list[dict]:
    """The devices a report's text names, each once: [{text, path}]. The addresses are rebuilt from their numbers."""
    out: dict[str, dict] = {}
    for found in _ADDRESS.findall(text):
        path = path_of(cfg, found)
        if path is not None:
            out.setdefault(path, {"text": path.removeprefix("/devices/"), "path": path})
    return list(out.values())[:REPORT_LINKS]


@dataclass
class Device:
    mac: str | None
    label: str | None = None                # the administrator's name for it in the console
    name: str | None = None                 # the administrator's, from [[host]]
    said: str | None = None                 # what the device calls itself in its DHCP request
    addresses: list[str] = field(default_factory=list)     # the one the page is about first
    networks: list[str] = field(default_factory=list)
    lease: status.Lease | None = None
    state: str | None = None                # its neighbour entry's, the freshest one
    seen: int | None = None                 # when it last asked for its lease
    marks: dict = field(default_factory=dict)

    @property
    def key(self) -> str:
        return self.mac or self.addresses[0]

    @property
    def given(self) -> str | None:
        """The administrator's name for it: the console's before the static lease's."""
        return self.label or self.name

    @property
    def now(self) -> bool:
        return self.state in SEEN_NOW

    def add(self, address: str, network: str | None) -> None:
        if address not in self.addresses:
            self.addresses.append(address)
        if network and network not in self.networks:
            self.networks.append(network)


def asked_at(cfg: Config, lease: status.Lease, now: float) -> int | None:
    """When the lease was last asked for: its end less its length. None for one that never ends. A device that asked for a
    shorter lease than the network's asked later than this says, never earlier."""
    pool = cfg.dhcp.get(lease.network or "")
    length = config.every_seconds(pool.lease) if pool is not None else None
    return min(lease.expires - length, int(now)) if lease.expires is not None and length else None


def known(cfg: Config, leases: list[status.Lease], neighbours: list[dict], now: float,
          labels: dict[str, str] | None = None) -> list[Device]:
    """Every device, by network and name. A lease that ran out is nobody's; an address leased to one MAC is not another's,
    whatever an old neighbour entry says. `labels` are the console's names by MAC; one for a device the box does not
    know adds no device."""
    found: dict[str, Device] = {}
    live: dict[str, status.Lease] = {}
    end = lambda x: float("inf") if x.expires is None else x.expires       # noqa: E731
    for x in leases:
        if (x.expires is None or x.expires >= now) and mac_of(x.mac) and (x.ip not in live or end(x) > end(live[x.ip])):
            live[x.ip] = x
    for x in sorted(live.values(), key=end, reverse=True):
        d = found.setdefault(x.mac, Device(x.mac))
        d.add(x.ip, x.network)
        d.said = d.said or textclean.clean(x.hostname, NAME_MAX) or None
        if d.lease is None:
            d.lease, d.seen = x, asked_at(cfg, x, now)
    for h in cfg.hosts:
        mac, address = mac_of(h.mac), address_of(h.ip)
        if mac is None or address is None:
            continue
        d = found.setdefault(mac, Device(mac))
        d.name = d.name or h.name
        d.add(address, network_of(cfg, address))
    fresh = lambda r: r["state"] not in SEEN_NOW                           # noqa: E731
    for r in sorted(neighbours, key=lambda r: (fresh(r), ":" in r["address"])):
        owner = live.get(r["address"])
        if owner is not None and owner.mac != r["mac"]:
            continue
        d = found.setdefault(r["mac"], Device(r["mac"]))
        d.add(r["address"], r["network"])
        d.state = d.state or r["state"]
    for d in found.values():
        d.label = (labels or {}).get(d.mac)
    order = {n.name: i for i, n in enumerate(cfg.networks)}

    def place(d: Device):
        ip = ipaddress.ip_address(d.addresses[0])
        name = (d.given or d.said or "").casefold()
        return order.get(d.networks[0] if d.networks else "", len(order)), not name, name, ip.version, int(ip)
    return sorted(found.values(), key=place)


def holds(items: list[str], d: Device) -> list[str]:
    """The entries of a list of addresses, prefixes and MACs (`protected`, `testers`) that are about this device."""
    out = []
    for item in items:
        if mac_of(item) is not None:
            if mac_of(item) == d.mac:
                out.append(item)
            continue
        try:
            net = ipaddress.ip_network(str(item).strip(), strict=False)
        except ValueError:
            continue
        if any(within(net, a) for a in d.addresses):
            out.append(item)
    return out


def within(net, address: str) -> bool:
    ip = ipaddress.ip_address(address)
    return ip.version == net.version and ip in net


def quarantined(cfg: Config, d: Device):
    return next((q for q in cfg.quarantine if d.mac is not None and mac_of(q.mac) == d.mac), None)


def settings(cfg: Config, d: Device) -> dict:
    """What the running configuration sets for this device, its whole network's time rules and pin included."""
    zones = {n.zone for n in cfg.networks if n.name in d.networks}

    def from_it(src_ip: str | None) -> bool:
        try:
            return any(within(ipaddress.ip_network(src_ip, strict=False), a) for a in d.addresses)
        except ValueError:
            return False
    hosts = [h for h in cfg.hosts if mac_of(h.mac) == d.mac and d.mac or address_of(h.ip) in d.addresses]
    host_names = {h.name for h in hosts}
    timed = [{"rule": r, "window": window(r), "whole": r.src_ip is None} for r in cfg.rules
             if window(r) and r.src in zones and (r.src_ip is None or from_it(r.src_ip))]
    pins, routes = [], []
    if config.multiwan_on(cfg):
        pins = [n for n in cfg.networks if n.name in d.networks and n.uplink]
        routes = [{"rule": r, "uplinks": " → ".join(config.multiwan_rule_uplinks(r)), "whole": r.network is not None}
                  for r in cfg.multiwan.rule
                  if r.network in d.networks or r.host in host_names or r.src_ip is not None and from_it(r.src_ip)
                  or r.src_mac is not None and mac_of(r.src_mac) == d.mac]
    a = cfg.actions if cfg.actions is not None else config.Actions()
    flows = []
    for x in a.expected:
        f = expected.flow(x, cfg)
        if f is not None and (f.mac == d.mac if f.mac is not None else any(within(n, i) for n in f.nets for i in d.addresses)):
            flows.append(x)
    return {"hosts": hosts, "quarantine": quarantined(cfg, d), "timed": timed, "pins": pins, "routes": routes,
            "protected": holds(a.protected, d), "testers": holds(a.testers, d), "expected": flows}


def alerted(ctx: mcp.Context, cfg: Config) -> set[str] | None:
    """The addresses at either end of an alert in the last MINUTES; None with Suricata off, or when its log was not read."""
    if not mcp.suricata_on(cfg):
        return None
    code, out = ctx.priv("suricata-window", str(MINUTES), "any")
    if code or not isinstance(out, dict) or not out.get("available", True):
        return None
    rows = [r for r in out.get("rows") or [] if isinstance(r, dict)]
    severe = [r for r in out.get("severe_sources") or [] if isinstance(r, dict)]
    return {a for a in [address_of(r.get(k)) for r in rows for k in ("src_ip", "dest_ip")]
            + [address_of(r.get("src")) for r in severe] if a}


def reports_of(conn: sqlite3.Connection, d: Device) -> list[dict]:
    """The brain's incident reports, of those its Reports page shows, that name one of the device's addresses or its MAC."""
    mine = {*d.addresses, *([d.mac] if d.mac else [])}
    return [dict(r) for r in brain_reports.newest(conn) if r["kind"] == "incident" and any(
        (mac_of(x) or address_of(x)) in mine for x in _ADDRESS.findall(f"{r['title']}\n{r['body']}"))]


def register(app: FastAPI) -> None:
    h = app.state.helpers
    stage = app.state.staging
    current, admin, get_conn, page = h["current"], h["admin"], h["get_conn"], h["page"]

    def reader(conn: sqlite3.Connection) -> mcp.Context:
        """The tools' view of the box for one page: the configuration that runs, and each question to the root helper
        asked once however many readers have it."""
        text, answers = stage.running_text(), {}

        def priv(verb: str, *args: str) -> tuple[int, dict]:
            if (verb, *args) not in answers:
                answers[verb, *args] = stage.priv(verb, *args)
            return answers[verb, *args]
        return mcp.Context(running_text=lambda: text, priv=priv, sys_root=app.state.sys_root, conn=conn,
                           loads=stage.loads)

    def everything(ctx: mcp.Context, cfg: Config) -> tuple[list[Device], bool]:
        """(the devices, whether the neighbour table was read)."""
        try:
            table, read = mcp.neighbour_rows(ctx, cfg), True
        except mcp.ToolError:
            table, read = [], False
        return known(cfg, status.leases(app.state.sys_root, cfg), table, time.time(), device_names.names(ctx.conn)), read

    def running_actions(ctx: mcp.Context) -> list[dict]:
        code, out = ctx.priv("actions-status")
        return [a for a in out.get("live") or [] if isinstance(a, dict)] if not code and isinstance(out, dict) else []

    def acted_on(live: list[dict], d: Device) -> bool:
        macs = {d.mac} if d.mac else set()
        return any(mcp.action_names(a, address, macs) for a in live for address in d.addresses or [None])

    @app.get("/devices", response_class=HTMLResponse)
    def devices_view(request: Request, network: str | None = None, edit: str | None = None,
                     session: users.Session = Depends(current),
                     conn: sqlite3.Connection = Depends(get_conn)):
        ctx = reader(conn)
        cfg = ctx.running()
        devices, read = everything(ctx, cfg)
        alerts, live = alerted(ctx, cfg), running_actions(ctx)
        listed = cfg.actions if cfg.actions is not None else config.Actions()
        for d in devices:
            d.marks = {"alerts": bool(alerts) and not alerts.isdisjoint(d.addresses),
                       "quarantined": quarantined(cfg, d) is not None, "held": acted_on(live, d),
                       "protected": bool(holds(listed.protected, d)), "tester": bool(holds(listed.testers, d))}
        names = [n.name for n in cfg.networks if any(n.name in d.networks for d in devices)]
        chosen = network if network in names else None
        return page(request, "devices.html", session, total=len(devices), networks=names, chosen=chosen,
                    devices=[d for d in devices if chosen is None or chosen in d.networks],
                    editing=mac_of(edit) if session.user.is_admin else None, name_max=device_names.NAME_MAX,
                    table_read=read, alerts_known=alerts is not None, minutes=MINUTES)

    @app.get("/devices/{key}", response_class=HTMLResponse)
    def device_view(request: Request, key: str, session: users.Session = Depends(current),
                    conn: sqlite3.Connection = Depends(get_conn)):
        ctx = reader(conn)
        cfg = ctx.running()
        mac, address = mac_of(key), address_of(key)
        if mac is None and (address is None or network_of(cfg, address) is None):
            return page(request, "device.html", session, 404, d=None)
        devices, read = everything(ctx, cfg)
        d = next((x for x in devices if (x.mac == mac if mac else address in x.addresses)), None)
        seen = d is not None
        if d is None:
            d = Device(mac, label=device_names.names(conn).get(mac) if mac else None)
            if address:
                d.add(address, network_of(cfg, address))
        if address:                                 # the address that was asked for is the one the page is about
            d.addresses.sort(key=lambda a: a != address)
        about = next((a for a in d.addresses if network_of(cfg, a)), None)
        is_admin = session.user.is_admin
        wanted = ["alerts", *(["connections", "dns"] if is_admin else []), "actions"]
        got, missing = mcp.host_sections(ctx, about, wanted) if about else ({}, {})
        if not is_admin:                            # the names of servers the device talked to, as the DNS names are
            for row in (got.get("alerts") or {}).get("rows", []):
                row.pop("http_host", None), row.pop("tls_server_name", None)
        off = {"alerts": not mcp.suricata_on(cfg), "connections": not mcp._zeek_on(cfg), "dns": not cfg.dns.log_queries}
        net = network_of(cfg, about) if about else None
        watched = {name: net in (cfg.extra.get(name) or {}).get("networks", []) for name in ("suricata", "zeek")}
        if not about and d.mac:                     # an isolation is by MAC: it is known without an address
            code, out = ctx.priv("actions-status")
            if not code and isinstance(out, dict):
                got["actions"] = {k: [a for a in out.get(source) or [] if isinstance(a, dict) and mcp.action_names(a, None, {d.mac})]
                                  for k, source in (("live", "live"), ("ended", "recent"))}
        code, out = ctx.priv("counters")
        sent = next((x.get("bytes") for x in (out.get("devices") or [] if not code and isinstance(out, dict) else [])
                     if d.mac and mac_of(x.get("mac")) == d.mac), None)
        inside = (got.get("connections") or {}).get("inside")
        ports = {n.name: n.ports for n in cfg.networks if n.name in d.networks}
        return page(request, "device.html", session, d=d, seen=seen, table_read=read, about=about, minutes=MINUTES,
                    ports=ports, sent=sent, got=got, missing=missing, off=off, watched=watched, net=net,
                    name_max=device_names.NAME_MAX,
                    kinds={"isolate": ISOLATE, "pair": PAIR},
                    reached=[{"address": a, "path": path_of(cfg, a)} for a in inside["top_responders"]] if inside else [],
                    conf=settings(cfg, d),
                    reports=reports_of(conn, d) if "ai" in h["installed_addons"]() else [])

    @app.post("/devices/{key}/name", dependencies=[Depends(h["check_origin"])])
    def device_name(request: Request, key: str, csrf: str = Form(""), name: str = Form(""), back: str = Form(""),
                    network: str = Form(""), session: users.Session = Depends(admin),
                    conn: sqlite3.Connection = Depends(get_conn)):
        h["check_csrf"](session, csrf)
        mac = mac_of(key)
        if mac is None:
            return page(request, "device.html", session, 404, d=None)
        device_names.give(conn, mac, name, session.user.username)
        if back != "list":
            return h["back"](f"/devices/{mac}")
        return h["back"]("/devices" + (f"?network={quote(network, safe='')}" if network else "") + f"#{mac}")
