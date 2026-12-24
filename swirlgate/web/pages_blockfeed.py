"""Firewall → Block feeds ([[block_feed]]: add, change, switch on and off, delete, their state, and "Update now",
where the root helper fetches every feed and refills the sets at once) and Firewall → Block countries
([geoip], the blocked countries on top)."""
from __future__ import annotations

import sqlite3

from fastapi import Depends, FastAPI, Form, Query, Request
from fastapi.responses import HTMLResponse

from swirlgate import audit, users
from swirlgate.config import BlockFeed, Config, Geoip
from swirlgate.web.pages import (RECORD_GONE, STALE, FormError, apply_fields, check_unchanged, edit_form,
                                 editor)


def feed_fields(name: str, url: str, kind: str, every: str) -> dict:
    """A block feed's fields as the add and the edit form write them (whether it is on has its own button)."""
    return {"name": name.strip(), "url": url.strip(), "kind": kind, "every": every.strip()}


def feed_form(f: BlockFeed) -> dict:
    return {"name": f.name, "url": f.url, "kind": f.kind, "every": f.every}


def register(app: FastAPI) -> None:
    h = app.state.helpers
    stage = app.state.staging
    current, admin, get_conn, check_origin, page = h["current"], h["admin"], h["get_conn"], h["check_origin"], h["page"]
    edit = editor(app)

    def feeds_page(request: Request, session: users.Session, status_code: int = 200, error: str | None = None,
                   editing: str | None = None, draft: dict | None = None):
        code, out = stage.priv("blockfeed-status")
        state = out.get("feeds", {}) if not code and isinstance(out, dict) else None
        cfg = stage.load()[0]
        form = None
        if editing is not None and session.user.is_admin:
            form = edit_form(next((f for f in cfg.block_feeds if f.name == editing), None), draft, feed_form)
            if form is None and error is None:
                error, status_code = RECORD_GONE, 404
        return page(request, "firewall_feeds.html", session, status_code, feeds=cfg.block_feeds,
                    state=state, error=error, editing=editing if form else None, form=form)

    def countries_page(request: Request, session: users.Session, status_code: int = 200,
                       error: str | None = None):
        code, out = stage.priv("blockfeed-status")
        geo = out.get("geoip", {}) if not code and isinstance(out, dict) else {}
        cfg = stage.load()[0]
        geoip = None
        if cfg.geoip is not None:
            rec = geo.get("geoip") if isinstance(geo.get("geoip"), dict) else {}
            rec = {"entries": rec.get("entries"), "ok": rec.get("ok"), "error": rec.get("error")}
            geoip = {"countries": cfg.geoip.countries, "direction": cfg.geoip.direction,
                     "every": cfg.geoip.every, "st": rec}
        return page(request, "firewall_countries.html", session, status_code, geoip=geoip,
                    status_known=not code and isinstance(out, dict), geo_error=error)

    @app.get("/firewall/feeds", response_class=HTMLResponse)
    def feeds_view(request: Request, edit_name: str | None = Query(None, alias="edit"),
                   session: users.Session = Depends(current)):
        return feeds_page(request, session, editing=edit_name)

    @app.get("/firewall/countries", response_class=HTMLResponse)
    def countries_view(request: Request, session: users.Session = Depends(current)):
        return countries_page(request, session)

    def post(what: str, fn, geo: bool = False):
        def handler(request: Request, csrf: str, session: users.Session, conn: sqlite3.Connection):
            if geo:
                return edit(request, session, conn, csrf, what, fn, "/firewall/countries",
                            lambda e: countries_page(request, session, 400, e))
            return edit(request, session, conn, csrf, what, fn, "/firewall/feeds",
                        lambda e: feeds_page(request, session, 400, e))
        return handler

    @app.post("/firewall/feeds/add", dependencies=[Depends(check_origin)])
    def feeds_add(request: Request, csrf: str = Form(""), name: str = Form(""), url: str = Form(""),
                  kind: str = Form("ip"), every: str = Form("1d"), session: users.Session = Depends(admin),
                  conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            if any(f.name == name.strip() for f in cfg.block_feeds):
                raise FormError(f"a feed named '{name.strip()}' already exists")
            cfg.block_feeds.append(BlockFeed(**feed_fields(name, url, kind, every)))
        return post("block_feed.add", fn)(request, csrf, session, conn)

    @app.post("/firewall/feeds/{old}/edit", dependencies=[Depends(check_origin)])
    def feeds_edit(request: Request, old: str, csrf: str = Form(""), was: str = Form(""), name: str = Form(""),
                   url: str = Form(""), kind: str = Form("ip"), every: str = Form(""),
                   session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            feed = check_unchanged(next((f for f in cfg.block_feeds if f.name == old), None), was)
            fields = feed_fields(name, url, kind, every)
            if any(f is not feed and f.name == fields["name"] for f in cfg.block_feeds):
                raise FormError(f"a feed named '{fields['name']}' already exists")
            apply_fields(feed, fields)
        typed = {"name": name, "url": url, "kind": kind, "every": every, "was": was}
        return edit(request, session, conn, csrf, "block_feed.edit", fn, "/firewall/feeds",
                    lambda e: feeds_page(request, session, 400, e, editing=None if e in STALE else old,
                                         draft=None if e in STALE else typed))

    @app.post("/firewall/countries", dependencies=[Depends(check_origin)])
    def feeds_geoip(request: Request, csrf: str = Form(""), countries: str = Form(""),
                    direction: str = Form("in"), every: str = Form("7d"),
                    session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        """The [geoip] section from the page. Codes may be separated by commas or spaces and
        typed in lower case; the config's own validation (249 ISO codes, 1d..7d) refuses the rest."""
        codes = [c.upper() for c in countries.replace(",", " ").split()]

        def fn(cfg: Config):
            if not codes:
                raise FormError("name at least one country (e.g. RU CN); to stop, use Turn off")
            seen = []
            for c in codes:
                if c not in seen:
                    seen.append(c)
            cfg.geoip = Geoip(countries=seen, direction=direction, every=every.strip())
        return post("geoip.set", fn, geo=True)(request, csrf, session, conn)

    @app.post("/firewall/countries/remove", dependencies=[Depends(check_origin)])
    def countries_remove(request: Request, csrf: str = Form(""), code: str = Form(""),
                         session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        """One country off the list; the last one off turns country blocking off."""
        def fn(cfg: Config):
            if cfg.geoip is None or code.upper() not in cfg.geoip.countries:
                raise FormError(f"'{code}' is not blocked")
            rest = [c for c in cfg.geoip.countries if c != code.upper()]
            if rest:
                cfg.geoip.countries = rest
            else:
                cfg.geoip = None
        return post("geoip.remove", fn, geo=True)(request, csrf, session, conn)

    @app.post("/firewall/countries/off", dependencies=[Depends(check_origin)])
    def feeds_geoip_off(request: Request, csrf: str = Form(""), session: users.Session = Depends(admin),
                        conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            cfg.geoip = None
        return post("geoip.off", fn, geo=True)(request, csrf, session, conn)

    @app.post("/firewall/feeds/toggle", dependencies=[Depends(check_origin)])
    def feeds_toggle(request: Request, csrf: str = Form(""), name: str = Form(""),
                     session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            f = next((f for f in cfg.block_feeds if f.name == name), None)
            if f is None:
                raise FormError(f"no feed named '{name}'")
            f.enabled = not f.enabled
        return post("block_feed.toggle", fn)(request, csrf, session, conn)

    @app.post("/firewall/feeds/delete", dependencies=[Depends(check_origin)])
    def feeds_delete(request: Request, csrf: str = Form(""), name: str = Form(""),
                     session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            if not any(f.name == name for f in cfg.block_feeds):
                raise FormError(f"no feed named '{name}'")
            cfg.block_feeds = [f for f in cfg.block_feeds if f.name != name]
        return post("block_feed.delete", fn)(request, csrf, session, conn)

    @app.post("/firewall/feeds/update", dependencies=[Depends(check_origin)])
    def feeds_update(request: Request, csrf: str = Form(""), session: users.Session = Depends(admin),
                     conn: sqlite3.Connection = Depends(get_conn)):
        h["check_csrf"](session, csrf)
        code, out = stage.priv("blockfeed-update")
        audit.record(conn, session.user.username, "block_feed.update")
        if code or not isinstance(out, dict) or not out.get("ok"):
            return feeds_page(request, session, 400, (out or {}).get("error", "the update failed: see the status below")
                              if isinstance(out, dict) else "the root helper did not answer")
        return h["back"]("/firewall/feeds")
