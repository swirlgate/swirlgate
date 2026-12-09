"""The Firewall section: four pages sharing one sub-nav, all staging changes the same way.

  GET /firewall              zones + the forwarding matrix
  GET /firewall/rules        rules, including time windows
  GET /firewall/redirects    port forwardings
  GET /firewall/quarantine   quarantined devices

Same shape as the Ports page (see pages.py): each GET renders the staged Config, every POST changes
it in place through `edit`, which refuses a change that would add validation errors. An empty form
string means "not set" (None); for a zone's three policies it means the Zone default.
"""
from __future__ import annotations

import sqlite3

from fastapi import Depends, FastAPI, Form, Request
from fastapi.responses import HTMLResponse

import re

from swirlgate import status, users
from swirlgate.config import WEEKDAYS, Config, Forwarding, Quarantine, Redirect, Rule, Zone
from swirlgate.web.pages import FormError, editor


def window(rule: Rule) -> str:
    """A rule's time window as one line of the rules table ("" = no window)."""
    parts = []
    if rule.weekdays:
        parts.append(", ".join(rule.weekdays))
    if rule.start_time:
        parts.append(f"{rule.start_time}\u2013{rule.stop_time}")
    return " \u00b7 ".join(parts)


def zone_fields(input_pol: str, output_pol: str, forward_pol: str,
                masquerade: bool, force_dns: bool = False, block_doh: bool = False) -> dict:
    """A zone's policies and switches as this page reads them: an empty policy string means the
    Zone default. The zones form and the first-login wizard's internet step both come through here,
    so the zone the wizard writes is exactly one this page would have made."""
    return {"input": input_pol.strip() or Zone.input,
            "output": output_pol.strip() or Zone.output,
            "forward": forward_pol.strip() or Zone.forward,
            "masquerade": masquerade, "force_dns": force_dns, "block_doh": block_doh}


def set_zone(cfg: Config, name: str, fields: dict) -> Zone:
    """Add the zone `name`, or change the one that is there — never a second zone with the same name.
    The policies themselves are checked by `config.validate` in `edit`."""
    z = cfg.zone(name)
    if z is None:
        z = Zone(name=name, **fields)
        cfg.zones.append(z)
    else:
        for key, value in fields.items():
            setattr(z, key, value)
    return z


def register(app: FastAPI) -> None:
    h = app.state.helpers
    stage = app.state.staging
    current, admin, get_conn = h["current"], h["admin"], h["get_conn"]
    check_origin, page = h["check_origin"], h["page"]
    edit = editor(app)

    def zones_page(request: Request, session: users.Session, status_code: int = 200,
                   error: str | None = None):
        cfg, _ = stage.load()
        return page(request, "firewall.html", session, status_code, zones=cfg.zones,
                    forwardings=cfg.forwardings, forwarded={(f.src, f.dest) for f in cfg.forwardings},
                    policies=("accept", "reject", "drop"), networks=cfg.networks, error=error)

    def rules_page(request: Request, session: users.Session, status_code: int = 200,
                   error: str | None = None):
        cfg, _ = stage.load()
        return page(request, "firewall_rules.html", session, status_code, zones=cfg.zones,
                    rules=cfg.rules, policies=("accept", "reject", "drop"),
                    rule_protos=("tcp", "udp", "icmp", "any"), weekdays=list(WEEKDAYS),
                    windows={r.name: window(r) for r in cfg.rules}, error=error)

    def redirects_page(request: Request, session: users.Session, status_code: int = 200,
                       error: str | None = None):
        cfg, _ = stage.load()
        return page(request, "firewall_redirects.html", session, status_code, zones=cfg.zones,
                    redirects=cfg.redirects, networks=cfg.networks, error=error)

    def quarantine_page(request: Request, session: users.Session, status_code: int = 200,
                        error: str | None = None):
        cfg, _ = stage.load()
        return page(request, "firewall_quarantine.html", session, status_code,
                    quarantine=cfg.quarantine,
                    lease_of={l.mac: l for l in status.leases(app.state.sys_root, cfg)}, error=error)


    @app.get("/firewall", response_class=HTMLResponse)
    def firewall_view(request: Request, session: users.Session = Depends(current)):
        return zones_page(request, session)

    @app.get("/firewall/rules", response_class=HTMLResponse)
    def rules_view(request: Request, session: users.Session = Depends(current)):
        return rules_page(request, session)

    @app.get("/firewall/redirects", response_class=HTMLResponse)
    def redirects_view(request: Request, session: users.Session = Depends(current)):
        return redirects_page(request, session)

    @app.get("/firewall/quarantine", response_class=HTMLResponse)
    def quarantine_view(request: Request, session: users.Session = Depends(current)):
        return quarantine_page(request, session)


    @app.post("/firewall/zones/add", dependencies=[Depends(check_origin)])
    def zones_add(request: Request, csrf: str = Form(""), name: str = Form(""),
                  input_pol: str = Form("", alias="input"), output_pol: str = Form("", alias="output"),
                  forward_pol: str = Form("", alias="forward"),
                  masquerade: str = Form(""), force_dns: str = Form(""), block_doh: str = Form(""),
                  session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            # A second zone with the same name stays config.validate's problem to report: this form
            # adds, it does not quietly change the zone that is already there.
            cfg.zones.append(Zone(name=name.strip(),
                                  **zone_fields(input_pol, output_pol, forward_pol,
                                                masquerade == "on", force_dns == "on", block_doh == "on")))
        return edit(request, session, conn, csrf, "firewall.zone.add", fn, "/firewall",
                    lambda e: zones_page(request, session, 400, e))

    @app.post("/firewall/zones/{name}/edit", dependencies=[Depends(check_origin)])
    def zones_edit(request: Request, name: str, csrf: str = Form(""),
                   input_pol: str = Form("", alias="input"), output_pol: str = Form("", alias="output"),
                  forward_pol: str = Form("", alias="forward"),
                   masquerade: str = Form(""), force_dns: str = Form(""), block_doh: str = Form(""),
                   session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            if cfg.zone(name) is None:
                raise FormError(f"no zone named '{name}'")
            set_zone(cfg, name, zone_fields(input_pol, output_pol, forward_pol,
                                            masquerade == "on", force_dns == "on", block_doh == "on"))
        return edit(request, session, conn, csrf, "firewall.zone.edit", fn, "/firewall",
                    lambda e: zones_page(request, session, 400, e))

    @app.post("/firewall/zones/{name}/delete", dependencies=[Depends(check_origin)])
    def zones_delete(request: Request, name: str, csrf: str = Form(""),
                     session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            if cfg.zone(name) is None:
                raise FormError(f"no zone named '{name}'")
            used = [n.name for n in cfg.networks_in(name)]
            if used:
                raise FormError(f"zone '{name}' still has networks: {', '.join(used)}")
            cfg.zones = [z for z in cfg.zones if z.name != name]
            cfg.forwardings = [f for f in cfg.forwardings if f.src != name and f.dest != name]
            cfg.rules = [r for r in cfg.rules if r.src != name and r.dest != name]
        return edit(request, session, conn, csrf, "firewall.zone.delete", fn, "/firewall",
                    lambda e: zones_page(request, session, 400, e))

    # Forwarding matrix: the ticked boxes replace every forwarding.

    @app.post("/firewall/forwardings", dependencies=[Depends(check_origin)])
    def forwardings_set(request: Request, csrf: str = Form(""),
                        fw: list[str] = Form(default=[]),
                        session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            names = [z.name for z in cfg.zones]
            at = {name: i for i, name in enumerate(names)}
            pairs = set()
            for value in fw:
                src, sep, dest = value.partition(">")
                if not sep:
                    raise FormError(f"'{value}' is not a src>dest pair")
                if src not in at:
                    raise FormError(f"no zone named '{src}'")
                if dest not in at:
                    raise FormError(f"no zone named '{dest}'")
                if src == dest:
                    raise FormError(f"'{src}' to itself: use the zone's forward policy")
                pairs.add((src, dest))
            cfg.forwardings = [Forwarding(src=s, dest=d)
                               for s, d in sorted(pairs, key=lambda p: (at[p[0]], at[p[1]]))]
        return edit(request, session, conn, csrf, "firewall.forwardings", fn, "/firewall",
                    lambda e: zones_page(request, session, 400, e))


    @app.post("/firewall/rules/add", dependencies=[Depends(check_origin)])
    def rules_add(request: Request, csrf: str = Form(""), name: str = Form(""), src: str = Form(""),
                  dest: str = Form(""), proto: str = Form(""), src_ip: str = Form(""),
                  dest_ip: str = Form(""), dest_port: str = Form(""), target: str = Form(""),
                  start_time: str = Form(""), stop_time: str = Form(""),
                  weekdays: list[str] = Form(default=[]),
                  session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            cfg.rules.append(Rule(name=name.strip(), src=src.strip(), target=target.strip() or None,
                                  dest=dest.strip() or None, proto=proto.strip() or None,
                                  src_ip=src_ip.strip() or None, dest_ip=dest_ip.strip() or None,
                                  dest_port=dest_port.strip() or None,
                                  start_time=start_time.strip() or None, stop_time=stop_time.strip() or None,
                                  weekdays=[d for d in weekdays if d in WEEKDAYS] or None))
        return edit(request, session, conn, csrf, "firewall.rule.add", fn, "/firewall/rules",
                    lambda e: rules_page(request, session, 400, e))

    @app.post("/firewall/rules/{name}/delete", dependencies=[Depends(check_origin)])
    def rules_delete(request: Request, name: str, csrf: str = Form(""),
                     session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            before = len(cfg.rules)
            cfg.rules = [r for r in cfg.rules if r.name != name]
            if len(cfg.rules) == before:
                raise FormError(f"no rule named '{name}'")
        return edit(request, session, conn, csrf, "firewall.rule.delete", fn, "/firewall/rules",
                    lambda e: rules_page(request, session, 400, e))

    # Port forwarding ([[redirect]])

    @app.post("/firewall/redirects/add", dependencies=[Depends(check_origin)])
    def redirects_add(request: Request, csrf: str = Form(""), name: str = Form(""), src: str = Form(""),
                      proto: str = Form(""), src_dport: str = Form(""), dest_ip: str = Form(""),
                      dest_port: str = Form(""),
                      session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            cfg.redirects.append(Redirect(name=name.strip(), src=src.strip(), proto=proto.strip(),
                                          src_dport=src_dport.strip(), dest_ip=dest_ip.strip(),
                                          dest_port=dest_port.strip() or None))
        return edit(request, session, conn, csrf, "firewall.redirect.add", fn, "/firewall/redirects",
                    lambda e: redirects_page(request, session, 400, e))

    @app.post("/firewall/redirects/{name}/delete", dependencies=[Depends(check_origin)])
    def redirects_delete(request: Request, name: str, csrf: str = Form(""),
                         session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            before = len(cfg.redirects)
            cfg.redirects = [r for r in cfg.redirects if r.name != name]
            if len(cfg.redirects) == before:
                raise FormError(f"no port forwarding named '{name}'")
        return edit(request, session, conn, csrf, "firewall.redirect.delete", fn, "/firewall/redirects",
                    lambda e: redirects_page(request, session, 400, e))

    # Device quarantine ([[quarantine]])
    # Also reached from the DHCP page's lease table ("back" = /dhcp), with the lease's hostname as
    # the suggested name; a hostname that is not a valid name is cleaned up rather than refused.

    @app.post("/firewall/quarantine/add", dependencies=[Depends(check_origin)])
    def quarantine_add(request: Request, csrf: str = Form(""), mac: str = Form(""), name: str = Form(""),
                       note: str = Form(""), back: str = Form(""),
                       session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        url = "/dhcp" if back == "/dhcp" else "/firewall/quarantine"
        m = mac.strip().lower()

        def fn(cfg: Config):
            label = re.sub(r"[^A-Za-z0-9_.-]+", "-", name.strip()).strip("-")[:32] \
                or "dev-" + m.replace(":", "")[-6:]
            if any(q.mac.lower() == m for q in cfg.quarantine):
                raise FormError(f"{m} is already quarantined")
            from swirlgate import brain_host
            if cfg.brain is not None and m == brain_host.paired_mac(conn):
                raise FormError(f"{m} is the paired brain's own network card: quarantining it would cut the brain off "
                                "in both directions. To take the brain out, switch it offline or unpair it on "
                                "Add-ons \u2192 Brain.")
            cfg.quarantine.append(Quarantine(mac=m, name=label, note=note.strip()))
        return edit(request, session, conn, csrf, "firewall.quarantine.add", fn, url,
                    lambda e: quarantine_page(request, session, 400, e))

    @app.post("/firewall/quarantine/release", dependencies=[Depends(check_origin)])
    def quarantine_release(request: Request, csrf: str = Form(""), mac: str = Form(""),
                           session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        m = mac.strip().lower()

        def fn(cfg: Config):
            before = len(cfg.quarantine)
            cfg.quarantine = [q for q in cfg.quarantine if q.mac.lower() != m]
            if len(cfg.quarantine) == before:
                raise FormError(f"{m} is not quarantined")
        return edit(request, session, conn, csrf, "firewall.quarantine.release", fn, "/firewall/quarantine",
                    lambda e: quarantine_page(request, session, 400, e))
