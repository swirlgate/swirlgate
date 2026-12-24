"""Four pages of the Firewall section, all staging changes the same way (Canary, Block feeds, Block countries and
Actions have modules of their own).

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

from fastapi import Depends, FastAPI, Form, Query, Request
from fastapi.responses import HTMLResponse

import re

from swirlgate import status, users
from swirlgate.config import WEEKDAYS, Config, Forwarding, Quarantine, Redirect, Rule, Zone
from swirlgate.web.pages import (RECORD_GONE, STALE, FormError, apply_fields, check_unchanged, edit_form,
                                 editor)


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


def rule_fields(name: str, src: str, dest: str, proto: str, src_ip: str, dest_ip: str, dest_port: str,
                target: str, start_time: str, stop_time: str, weekdays: list[str]) -> dict:
    """A rule's fields as the form writes them; the add form and the edit form both come through here,
    so a rule means the same whichever form made it. Values are judged by `config.validate` in `edit`."""
    return {"name": name.strip(), "src": src.strip(), "target": target.strip() or None,
            "dest": dest.strip() or None, "proto": proto.strip() or None,
            "src_ip": src_ip.strip() or None, "dest_ip": dest_ip.strip() or None,
            "dest_port": dest_port.strip() or None,
            "start_time": start_time.strip() or None, "stop_time": stop_time.strip() or None,
            "weekdays": [d for d in weekdays if d in WEEKDAYS] or None}


def rule_form(r: Rule) -> dict:
    """A rule as the edit form shows it (every value a string, the days a list)."""
    return {"name": r.name, "src": r.src, "dest": r.dest or "", "proto": r.proto or "any",
            "src_ip": r.src_ip or "", "dest_ip": r.dest_ip or "", "dest_port": r.dest_port or "",
            "target": r.target or "", "start_time": r.start_time or "", "stop_time": r.stop_time or "",
            "weekdays": list(r.weekdays or [])}


def redirect_fields(name: str, src: str, proto: str, src_dport: str, dest_ip: str, dest_port: str) -> dict:
    """A port forwarding's fields as the form writes them (shared by the add and the edit form)."""
    return {"name": name.strip(), "src": src.strip(), "proto": proto.strip(), "src_dport": src_dport.strip(),
            "dest_ip": dest_ip.strip(), "dest_port": dest_port.strip() or None}


def redirect_form(r: Redirect) -> dict:
    return {"name": r.name, "src": r.src, "proto": r.proto, "src_dport": r.src_dport,
            "dest_ip": r.dest_ip, "dest_port": r.dest_port or ""}


def quarantine_fields(mac: str, name: str, note: str) -> dict:
    """A quarantined device's name and note as the add and the edit form write them. A name that is not a valid
    one (a lease's hostname can be anything) is cleaned up, and an empty one is made from the MAC."""
    label = re.sub(r"[^A-Za-z0-9_.-]+", "-", name.strip()).strip("-")[:32] or "dev-" + mac.replace(":", "")[-6:]
    return {"name": label, "note": note.strip()}


def quarantine_form(q: Quarantine) -> dict:
    return {"name": q.name, "note": q.note}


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
                    forwarded={(f.src, f.dest) for f in cfg.forwardings},
                    policies=("accept", "reject", "drop"), networks=cfg.networks, error=error)

    def rules_page(request: Request, session: users.Session, status_code: int = 200,
                   error: str | None = None, editing: str | None = None, draft: dict | None = None):
        cfg, _ = stage.load()
        form = None
        if editing is not None and session.user.is_admin:
            form = edit_form(next((r for r in cfg.rules if r.name == editing), None), draft, rule_form)
            if form is None and error is None:
                error, status_code = RECORD_GONE, 404
        return page(request, "firewall_rules.html", session, status_code, zones=cfg.zones,
                    rules=cfg.rules, policies=("accept", "reject", "drop"),
                    rule_protos=("tcp", "udp", "icmp", "any"), weekdays=list(WEEKDAYS),
                    windows={r.name: window(r) for r in cfg.rules}, error=error,
                    editing=editing if form else None, form=form)

    def redirects_page(request: Request, session: users.Session, status_code: int = 200,
                       error: str | None = None, editing: str | None = None, draft: dict | None = None):
        cfg, _ = stage.load()
        form = None
        if editing is not None and session.user.is_admin:
            form = edit_form(next((r for r in cfg.redirects if r.name == editing), None), draft, redirect_form)
            if form is None and error is None:
                error, status_code = RECORD_GONE, 404
        return page(request, "firewall_redirects.html", session, status_code, zones=cfg.zones,
                    redirects=cfg.redirects, error=error,
                    editing=editing if form else None, form=form)

    def quarantine_page(request: Request, session: users.Session, status_code: int = 200,
                        error: str | None = None, editing: str | None = None, draft: dict | None = None):
        cfg, _ = stage.load()
        form = None
        if editing is not None and session.user.is_admin:
            found = next((q for q in cfg.quarantine if q.mac.lower() == editing.lower()), None)
            form = edit_form(found, draft, quarantine_form)
            if form is None and error is None:
                error, status_code = RECORD_GONE, 404
        return page(request, "firewall_quarantine.html", session, status_code,
                    quarantine=cfg.quarantine,
                    lease_of={l.mac: l for l in status.leases(app.state.sys_root, cfg)}, error=error,
                    editing=editing if form else None, form=form)


    @app.get("/firewall", response_class=HTMLResponse)
    def firewall_view(request: Request, session: users.Session = Depends(current)):
        return zones_page(request, session)

    @app.get("/firewall/rules", response_class=HTMLResponse)
    def rules_view(request: Request, edit_name: str | None = Query(None, alias="edit"),
                   session: users.Session = Depends(current)):
        return rules_page(request, session, editing=edit_name)

    @app.get("/firewall/redirects", response_class=HTMLResponse)
    def redirects_view(request: Request, edit_name: str | None = Query(None, alias="edit"),
                       session: users.Session = Depends(current)):
        return redirects_page(request, session, editing=edit_name)

    @app.get("/firewall/quarantine", response_class=HTMLResponse)
    def quarantine_view(request: Request, edit_name: str | None = Query(None, alias="edit"),
                        session: users.Session = Depends(current)):
        return quarantine_page(request, session, editing=edit_name)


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
            cfg.rules.append(Rule(**rule_fields(name, src, dest, proto, src_ip, dest_ip, dest_port, target,
                                                start_time, stop_time, weekdays)))
        return edit(request, session, conn, csrf, "firewall.rule.add", fn, "/firewall/rules",
                    lambda e: rules_page(request, session, 400, e))

    @app.post("/firewall/rules/{old}/edit", dependencies=[Depends(check_origin)])
    def rules_edit(request: Request, old: str, csrf: str = Form(""), was: str = Form(""),
                   name: str = Form(""), src: str = Form(""), dest: str = Form(""), proto: str = Form(""),
                   src_ip: str = Form(""), dest_ip: str = Form(""), dest_port: str = Form(""),
                   target: str = Form(""), start_time: str = Form(""), stop_time: str = Form(""),
                   weekdays: list[str] = Form(default=[]),
                   session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            # The rule keeps its place in the list: its position decides which rule answers first.
            rule = check_unchanged(next((r for r in cfg.rules if r.name == old), None), was)
            apply_fields(rule, rule_fields(name, src, dest, proto, src_ip, dest_ip, dest_port, target,
                                           start_time, stop_time, weekdays))
        typed = {"name": name, "src": src, "dest": dest, "proto": proto, "src_ip": src_ip, "dest_ip": dest_ip,
                 "dest_port": dest_port, "target": target, "start_time": start_time, "stop_time": stop_time,
                 "weekdays": weekdays, "was": was}
        return edit(request, session, conn, csrf, "firewall.rule.edit", fn, "/firewall/rules",
                    lambda e: rules_page(request, session, 400, e,
                                         None if e in STALE else old, None if e in STALE else typed))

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
            cfg.redirects.append(Redirect(**redirect_fields(name, src, proto, src_dport, dest_ip, dest_port)))
        return edit(request, session, conn, csrf, "firewall.redirect.add", fn, "/firewall/redirects",
                    lambda e: redirects_page(request, session, 400, e))

    @app.post("/firewall/redirects/{old}/edit", dependencies=[Depends(check_origin)])
    def redirects_edit(request: Request, old: str, csrf: str = Form(""), was: str = Form(""),
                       name: str = Form(""), src: str = Form(""), proto: str = Form(""),
                       src_dport: str = Form(""), dest_ip: str = Form(""), dest_port: str = Form(""),
                       session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            redirect = check_unchanged(next((r for r in cfg.redirects if r.name == old), None), was)
            apply_fields(redirect, redirect_fields(name, src, proto, src_dport, dest_ip, dest_port))
        typed = {"name": name, "src": src, "proto": proto, "src_dport": src_dport, "dest_ip": dest_ip,
                 "dest_port": dest_port, "was": was}
        return edit(request, session, conn, csrf, "firewall.redirect.edit", fn, "/firewall/redirects",
                    lambda e: redirects_page(request, session, 400, e,
                                             None if e in STALE else old, None if e in STALE else typed))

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
            if any(q.mac.lower() == m for q in cfg.quarantine):
                raise FormError(f"{m} is already quarantined")
            from swirlgate import brain_host
            if cfg.brain is not None and m == brain_host.paired_mac(conn):
                raise FormError(f"{m} is the paired brain's own network card: quarantining it would cut the brain off "
                                "in both directions. To take the brain out, switch it offline or unpair it on "
                                "Add-ons \u2192 Brain.")
            cfg.quarantine.append(Quarantine(mac=m, **quarantine_fields(m, name, note)))
        return edit(request, session, conn, csrf, "firewall.quarantine.add", fn, url,
                    lambda e: quarantine_page(request, session, 400, e))

    @app.post("/firewall/quarantine/{old}/edit", dependencies=[Depends(check_origin)])
    def quarantine_edit(request: Request, old: str, csrf: str = Form(""), was: str = Form(""), name: str = Form(""),
                        note: str = Form(""), session: users.Session = Depends(admin),
                        conn: sqlite3.Connection = Depends(get_conn)):
        """The name and the note only: the MAC is which device is cut off, and changing that is a release and a
        quarantine, each with its own checks."""
        def fn(cfg: Config):
            q = check_unchanged(next((q for q in cfg.quarantine if q.mac.lower() == old.lower()), None), was)
            apply_fields(q, quarantine_fields(q.mac.lower(), name, note))
        typed = {"name": name, "note": note, "was": was}
        return edit(request, session, conn, csrf, "firewall.quarantine.edit", fn, "/firewall/quarantine",
                    lambda e: quarantine_page(request, session, 400, e, editing=None if e in STALE else old,
                                              draft=None if e in STALE else typed))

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
