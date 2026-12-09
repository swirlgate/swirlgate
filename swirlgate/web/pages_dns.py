"""The DNS page: the forwarder settings, the DoH servers in front of them and the local records."""
from __future__ import annotations

import re
import sqlite3

from fastapi import Depends, FastAPI, Form, Request
from fastapi.responses import HTMLResponse

from swirlgate import users
from swirlgate.config import Config, DohServer, DnsRecord
from swirlgate.modules.doh import PRESETS
from swirlgate.web.pages import FormError, editor


def _list(text: str) -> list[str]:
    return [x for x in re.split(r"[\s,]+", text.strip()) if x]


def register(app: FastAPI) -> None:
    h = app.state.helpers
    stage = app.state.staging
    current, admin, get_conn, check_origin, page = h["current"], h["admin"], h["get_conn"], h["check_origin"], h["page"]
    edit = editor(app)

    def doh_status() -> dict:
        code, out = stage.priv("doh-status")
        return out if not code and isinstance(out, dict) else {
            "active": False, "answered": False, "ms": None, "error": "the root helper did not answer"}

    def dns_page(request: Request, session: users.Session, status_code: int = 200, error: str | None = None):
        cfg, _ = stage.load()
        return page(request, "dns.html", session, status_code, dns=cfg.dns, records=cfg.dns_records,
                    presets=PRESETS, doh=doh_status() if cfg.dns.doh else None, error=error)

    def fail(request, session):
        return lambda e: dns_page(request, session, 400, e)

    @app.get("/dns", response_class=HTMLResponse)
    def dns_view(request: Request, session: users.Session = Depends(current)):
        return dns_page(request, session)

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
            n, u, a = name.strip().lower(), url.strip(), ip.strip()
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

    @app.post("/dns/records/add", dependencies=[Depends(check_origin)])
    def records_add(request: Request, csrf: str = Form(""), name: str = Form(""), ip: str = Form(""),
                    subdomains: str = Form(""), session: users.Session = Depends(admin),
                    conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            n = name.strip().lower().rstrip(".")
            if any(r.name == n for r in cfg.dns_records):
                raise FormError(f"'{n}' already has a record; remove it first")
            cfg.dns_records.append(DnsRecord(name=n, ip=ip.strip(), subdomains=subdomains == "on"))
        return edit(request, session, conn, csrf, "dns.records.add", fn, "/dns", fail(request, session))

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
