"""The DNS page, in three parts: where the answers come from (the upstream servers, DNS over HTTPS or the Unbound add-on),
the names the box answers itself (local records, NXDOMAIN names), and the rebind exceptions with the query log."""
from __future__ import annotations

import sqlite3

from fastapi import Depends, FastAPI, Form, Query, Request
from fastapi.responses import HTMLResponse

from swirlgate import users
from swirlgate.config import Config, DohServer, DnsRecord
from swirlgate.modules import unbound
from swirlgate.modules.doh import PRESETS
from swirlgate.web.pages import (RECORD_GONE, STALE, FormError, apply_fields, check_unchanged, edit_form,
                                 editor, _list)


def record_fields(name: str, ip: str, subdomains: str) -> dict:
    """A local record's fields as the add and the edit form write them."""
    return {"name": name.strip().lower().rstrip("."), "ip": ip.strip(), "subdomains": subdomains == "on"}


def record_form(r: DnsRecord) -> dict:
    return {"name": r.name, "ip": r.ip, "subdomains": "on" if r.subdomains else ""}


def doh_fields(name: str, url: str, ip: str) -> dict:
    """A DoH server's fields as the add and the edit form write them."""
    return {"name": name.strip().lower(), "url": url.strip(), "ip": ip.strip()}


def doh_form(d: DohServer) -> dict:
    return {"name": d.name, "url": d.url, "ip": d.ip}


def register(app: FastAPI) -> None:
    h = app.state.helpers
    stage = app.state.staging
    current, admin, get_conn, check_origin, page = h["current"], h["admin"], h["get_conn"], h["check_origin"], h["page"]
    edit = editor(app)

    def doh_status() -> dict:
        code, out = stage.priv("doh-status")
        return out if not code and isinstance(out, dict) else {
            "active": False, "answered": False, "ms": None, "error": "the root helper did not answer"}

    def unbound_status() -> dict:
        code, out = stage.priv("unbound-status")
        return out if not code and isinstance(out, dict) else {
            "active": False, "answered": False, "validating": False, "ms": None, "queries": None, "cached": None,
            "failures": [], "error": "the root helper did not answer"}

    def dns_page(request: Request, session: users.Session, status_code: int = 200, error: str | None = None,
                 editing: str | None = None, draft: dict | None = None,
                 editing_doh: str | None = None, doh_draft: dict | None = None):
        cfg, _ = stage.load()
        form = server = None
        if editing is not None and session.user.is_admin:
            form = edit_form(next((r for r in cfg.dns_records if r.name == editing), None), draft, record_form)
            if form is None and error is None:
                error, status_code = RECORD_GONE, 404
        if editing_doh is not None and session.user.is_admin:
            server = edit_form(next((d for d in cfg.dns.doh if d.name == editing_doh), None), doh_draft, doh_form)
            if server is None and error is None:
                error, status_code = RECORD_GONE, 404
        on = unbound.on(cfg)
        # the add-on's section: where it is installed, and where the staged copy asks for it although it is not
        ub = {"on": on, "status": unbound_status() if on else None} \
            if on or "unbound" in h["installed_addons"]() else None
        return page(request, "dns.html", session, status_code, dns=cfg.dns, records=cfg.dns_records,
                    presets=PRESETS, doh=doh_status() if cfg.dns.doh else None, unbound=ub, error=error,
                    editing=editing if form else None, form=form,
                    editing_doh=editing_doh if server else None, server=server)

    def fail(request, session):
        return lambda e: dns_page(request, session, 400, e)

    @app.get("/dns", response_class=HTMLResponse)
    def dns_view(request: Request, edit_name: str | None = Query(None, alias="edit"),
                 doh_name: str | None = Query(None, alias="doh"), session: users.Session = Depends(current)):
        return dns_page(request, session, editing=edit_name, editing_doh=doh_name)

    @app.post("/dns/settings", dependencies=[Depends(check_origin)])
    def dns_save(request: Request, csrf: str = Form(""), upstream: str = Form(""),
                 rebind_domains: str = Form(""), log_queries: str = Form(""),
                 session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            cfg.dns.upstream = _list(upstream)
            cfg.dns.rebind_domains = [d.lower() for d in _list(rebind_domains)]
            cfg.dns.log_queries = bool(log_queries)
        return edit(request, session, conn, csrf, "dns", fn, "/dns", fail(request, session))

    @app.post("/dns/doh/add", dependencies=[Depends(check_origin)])
    def doh_add(request: Request, csrf: str = Form(""), name: str = Form(""), url: str = Form(""),
                ip: str = Form(""), preset: str = Form(""), session: users.Session = Depends(admin),
                conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            fields = doh_fields(name, url, ip)
            n, u, a = fields["name"], fields["url"], fields["ip"]
            if preset:
                if preset not in PRESETS:
                    raise FormError(f"unknown preset '{preset}'")
                if u:
                    raise FormError("pick a preset or give a URL, not both")
                _, u, a = PRESETS[preset]
                n = n or preset
            if not u or not a:
                raise FormError("give a URL and an address, or pick a preset")
            if any(d.name == n for d in cfg.dns.doh):
                raise FormError(f"a DoH server named '{n}' already exists")
            cfg.dns.doh.append(DohServer(name=n, url=u, ip=a))
        return edit(request, session, conn, csrf, "dns.doh.add", fn, "/dns", fail(request, session))

    @app.post("/dns/doh/{old}/edit", dependencies=[Depends(check_origin)])
    def doh_edit(request: Request, old: str, csrf: str = Form(""), was: str = Form(""), name: str = Form(""),
                 url: str = Form(""), ip: str = Form(""), session: users.Session = Depends(admin),
                 conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            server = check_unchanged(next((d for d in cfg.dns.doh if d.name == old), None), was)
            fields = doh_fields(name, url, ip)
            if any(d is not server and d.name == fields["name"] for d in cfg.dns.doh):
                raise FormError(f"a DoH server named '{fields['name']}' already exists")
            apply_fields(server, fields)
        typed = {"name": name, "url": url, "ip": ip, "was": was}
        return edit(request, session, conn, csrf, "dns.doh.edit", fn, "/dns",
                    lambda e: dns_page(request, session, 400, e, editing_doh=None if e in STALE else old,
                                       doh_draft=None if e in STALE else typed))

    @app.post("/dns/doh/delete", dependencies=[Depends(check_origin)])
    def doh_delete(request: Request, csrf: str = Form(""), name: str = Form(""),
                   session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            before = len(cfg.dns.doh)
            cfg.dns.doh = [d for d in cfg.dns.doh if d.name != name]
            if len(cfg.dns.doh) == before:
                raise FormError(f"no DoH server named '{name}'")
        return edit(request, session, conn, csrf, "dns.doh.delete", fn, "/dns", fail(request, session))

    @app.post("/dns/doh/fallback", dependencies=[Depends(check_origin)])
    def doh_fallback(request: Request, csrf: str = Form(""), fallback: str = Form("none"),
                     session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            cfg.dns.doh_fallback = fallback.strip()
        return edit(request, session, conn, csrf, "dns.doh.fallback", fn, "/dns", fail(request, session))

    @app.post("/dns/unbound", dependencies=[Depends(check_origin)])
    def unbound_save(request: Request, csrf: str = Form(""), enabled: str = Form(""),
                     session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            if enabled:
                cfg.extra["unbound"] = {"enabled": True}
            else:
                cfg.extra.pop("unbound", None)
        return edit(request, session, conn, csrf, "dns.unbound", fn, "/dns", fail(request, session))

    @app.post("/dns/records/add", dependencies=[Depends(check_origin)])
    def records_add(request: Request, csrf: str = Form(""), name: str = Form(""), ip: str = Form(""),
                    subdomains: str = Form(""), session: users.Session = Depends(admin),
                    conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            fields = record_fields(name, ip, subdomains)
            if any(r.name == fields["name"] for r in cfg.dns_records):
                raise FormError(f"'{fields['name']}' already has a record; remove it first")
            cfg.dns_records.append(DnsRecord(**fields))
        return edit(request, session, conn, csrf, "dns.records.add", fn, "/dns", fail(request, session))

    @app.post("/dns/records/{old}/edit", dependencies=[Depends(check_origin)])
    def records_edit(request: Request, old: str, csrf: str = Form(""), was: str = Form(""), name: str = Form(""),
                     ip: str = Form(""), subdomains: str = Form(""), session: users.Session = Depends(admin),
                     conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            rec = check_unchanged(next((r for r in cfg.dns_records if r.name == old), None), was)
            fields = record_fields(name, ip, subdomains)
            if any(r is not rec and r.name == fields["name"] for r in cfg.dns_records):
                raise FormError(f"'{fields['name']}' already has a record; remove it first")
            apply_fields(rec, fields)
        typed = {"name": name, "ip": ip, "subdomains": subdomains, "was": was}
        return edit(request, session, conn, csrf, "dns.records.edit", fn, "/dns",
                    lambda e: dns_page(request, session, 400, e, editing=None if e in STALE else old,
                                       draft=None if e in STALE else typed))

    @app.post("/dns/records/delete", dependencies=[Depends(check_origin)])
    def records_delete(request: Request, csrf: str = Form(""), name: str = Form(""),
                       session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            before = len(cfg.dns_records)
            cfg.dns_records = [r for r in cfg.dns_records if r.name != name]
            if len(cfg.dns_records) == before:
                raise FormError(f"no record for '{name}'")
        return edit(request, session, conn, csrf, "dns.records.delete", fn, "/dns", fail(request, session))

    @app.post("/dns/nxdomain/add", dependencies=[Depends(check_origin)])
    def nxdomain_add(request: Request, csrf: str = Form(""), name: str = Form(""),
                     session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            n = name.strip().lower().rstrip(".")
            if n in cfg.dns.nxdomain:
                raise FormError(f"'{n}' is already answered NXDOMAIN")
            cfg.dns.nxdomain.append(n)
        return edit(request, session, conn, csrf, "dns.nxdomain.add", fn, "/dns", fail(request, session))

    @app.post("/dns/nxdomain/delete", dependencies=[Depends(check_origin)])
    def nxdomain_delete(request: Request, csrf: str = Form(""), name: str = Form(""),
                        session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            before = len(cfg.dns.nxdomain)
            cfg.dns.nxdomain = [n for n in cfg.dns.nxdomain if n != name]
            if len(cfg.dns.nxdomain) == before:
                raise FormError(f"'{name}' is not in the list")
        return edit(request, session, conn, csrf, "dns.nxdomain.delete", fn, "/dns", fail(request, session))
