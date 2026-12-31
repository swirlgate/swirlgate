"""The Adblock page: the DNS blocklist feeds, their build status, and the never-block list.

The list itself is built by the daily `swirlgate-blocklist.service` (and by Apply, from the caches);
this page only edits the config and can start the job through `priv("blocklist-update")`.
"""
from __future__ import annotations

import sqlite3
import time

from fastapi import Depends, FastAPI, Form, Query, Request
from fastapi.responses import HTMLResponse

from swirlgate import audit, blocklist, sources, users
from swirlgate.config import Config, DnsPolicy, Feed
from swirlgate.web.pages import (RECORD_GONE, STALE, FormError, apply_fields, check_unchanged, edit_form,
                                 editor, source_rows, _list)


def feed_fields(name: str, url: str) -> dict:
    """A feed's fields as the add and the edit form write them (whether it is on has its own button)."""
    return {"name": name.strip().lower(), "url": url.strip()}


def feed_form(f: Feed) -> dict:
    return {"name": f.name, "url": f.url}


def register(app: FastAPI) -> None:
    h = app.state.helpers
    stage = app.state.staging
    current, admin, get_conn, check_origin, page = h["current"], h["admin"], h["get_conn"], h["check_origin"], h["page"]
    check_csrf, back = h["check_csrf"], h["back"]
    edit = editor(app)

    def adblock_page(request: Request, session: users.Session, status_code: int = 200, error: str | None = None,
                     editing: str | None = None, draft: DnsPolicy | None = None,
                     editing_feed: str | None = None, feed_draft: dict | None = None):
        """`editing`: the policy whose name was opened from the table; the form under the table then holds it (or
        `draft`, what a refused save had in it) and saves in place."""
        cfg, _ = stage.load()
        held = None
        if editing is not None and session.user.is_admin:
            held = draft or next((p for p in cfg.dns.policy if p.name == editing), None)
        form = None
        if editing_feed is not None and session.user.is_admin:
            form = edit_form(next((f for f in cfg.dns.feed if f.name == editing_feed), None), feed_draft, feed_form)
            if form is None and error is None:
                error, status_code = RECORD_GONE, 404
        rows = source_rows(stage) if cfg.dns.feed else []
        return page(request, "adblock.html", session, status_code, dns=cfg.dns, networks=cfg.networks, dhcp=cfg.dhcp,
                    bl=blocklist.read_state(app.state.sys_root), presets=blocklist.PRESETS, error=error, editing=held,
                    sources=sources.listed(rows, "dns_feed", [f.name for f in cfg.dns.feed], time.time()), answered=rows is not None,
                    editing_feed=editing_feed if form else None, feed=form)

    def fail(request, session):
        return lambda e: adblock_page(request, session, 400, e)

    @app.get("/adblock", response_class=HTMLResponse)
    def adblock_view(request: Request, edit: str | None = None, feed_name: str | None = Query(None, alias="feed"),
                     session: users.Session = Depends(current)):
        return adblock_page(request, session, editing=edit, editing_feed=feed_name)

    @app.post("/adblock/allow", dependencies=[Depends(check_origin)])
    def allow_save(request: Request, csrf: str = Form(""), allow: str | None = Form(None),
                   session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            if allow is not None:
                cfg.dns.allow = [d.lower() for d in _list(allow)]
        return edit(request, session, conn, csrf, "dns.allow", fn, "/adblock", fail(request, session))

    @app.post("/adblock/feeds/add", dependencies=[Depends(check_origin)])
    def feeds_add(request: Request, csrf: str = Form(""), name: str = Form(""), url: str = Form(""),
                  preset: str = Form(""), session: users.Session = Depends(admin),
                  conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            fields = feed_fields(name, url)
            n, u = fields["name"], fields["url"]
            if preset:
                if preset not in blocklist.PRESETS:
                    raise FormError(f"unknown preset '{preset}'")
                if u:
                    raise FormError("pick a preset or give a URL, not both")
                u = blocklist.PRESETS[preset][1]
                n = n or preset
            if not u:
                raise FormError("give a URL or pick a preset")
            if any(f.name == n for f in cfg.dns.feed):
                raise FormError(f"a feed named '{n}' already exists")
            cfg.dns.feed.append(Feed(name=n, url=u))
        return edit(request, session, conn, csrf, "dns.feed.add", fn, "/adblock", fail(request, session))

    @app.post("/adblock/feeds/{old}/edit", dependencies=[Depends(check_origin)])
    def feeds_edit(request: Request, old: str, csrf: str = Form(""), was: str = Form(""), name: str = Form(""),
                   url: str = Form(""), session: users.Session = Depends(admin),
                   conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            feed = check_unchanged(next((f for f in cfg.dns.feed if f.name == old), None), was)
            fields = feed_fields(name, url)
            if fields["name"] != feed.name:
                if any(f.name == fields["name"] for f in cfg.dns.feed):
                    raise FormError(f"a feed named '{fields['name']}' already exists")
                # A policy lists its feeds by name: a rename would leave it naming a feed that is not there.
                users_of = [p.name for p in cfg.dns.policy if feed.name in p.feeds]
                if users_of:
                    raise FormError(f"feed '{feed.name}' is used by policy {', '.join(users_of)}: "
                                    "untick it there before renaming it")
            apply_fields(feed, fields)
        typed = {"name": name, "url": url, "was": was}
        return edit(request, session, conn, csrf, "dns.feed.edit", fn, "/adblock",
                    lambda e: adblock_page(request, session, 400, e, editing_feed=None if e in STALE else old,
                                           feed_draft=None if e in STALE else typed))

    @app.post("/adblock/feeds/{name}/delete", dependencies=[Depends(check_origin)])
    def feeds_delete(request: Request, name: str, csrf: str = Form(""),
                     session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            before = len(cfg.dns.feed)
            cfg.dns.feed = [f for f in cfg.dns.feed if f.name != name]
            if len(cfg.dns.feed) == before:
                raise FormError(f"no feed named '{name}'")
        return edit(request, session, conn, csrf, "dns.feed.delete", fn, "/adblock", fail(request, session))

    @app.post("/adblock/feeds/{name}/toggle", dependencies=[Depends(check_origin)])
    def feeds_toggle(request: Request, name: str, csrf: str = Form(""),
                     session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            for f in cfg.dns.feed:
                if f.name == name:
                    f.enabled = not f.enabled
                    return
            raise FormError(f"no feed named '{name}'")
        return edit(request, session, conn, csrf, "dns.feed.toggle", fn, "/adblock", fail(request, session))

    # DNS policies (a stricter list for some networks)

    @app.post("/adblock/policy/add", dependencies=[Depends(check_origin)])
    def policy_add(request: Request, csrf: str = Form(""), name: str = Form(""), networks: list[str] = Form([]),
                   feeds: list[str] = Form([]), block: str = Form(""),
                   session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            n = name.strip()
            if any(p.name == n for p in cfg.dns.policy):
                raise FormError(f"a policy named '{n}' already exists")
            if not networks:
                raise FormError("tick at least one network")
            cfg.dns.policy.append(DnsPolicy(name=n, networks=list(networks), feeds=list(feeds),
                                       block=[d.lower() for d in _list(block)]))
        return edit(request, session, conn, csrf, "dns.policy.add", fn, "/adblock", fail(request, session))

    @app.post("/adblock/policy/{name}/edit", dependencies=[Depends(check_origin)])
    def policy_edit(request: Request, name: str, csrf: str = Form(""), networks: list[str] = Form([]),
                    feeds: list[str] = Form([]), block: str = Form(""),
                    session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        """A policy's networks, feeds and own names, changed in place. The name stays: it names the instance."""
        def fn(cfg: Config):
            pol = next((p for p in cfg.dns.policy if p.name == name), None)
            if pol is None:
                raise FormError(f"no policy named '{name}'")
            if not networks:
                raise FormError("tick at least one network")
            pol.networks, pol.feeds = list(networks), list(feeds)
            pol.block = [d.lower() for d in _list(block)]

        def refused(e):                 # the form comes back as it was sent, still on this policy
            cfg, _ = stage.load()
            known = any(p.name == name for p in cfg.dns.policy)
            draft = DnsPolicy(name=name, networks=list(networks), feeds=list(feeds), block=_list(block)) if known else None
            return adblock_page(request, session, 400, e, editing=name if known else None, draft=draft)
        return edit(request, session, conn, csrf, "dns.policy.edit", fn, "/adblock", refused)

    @app.post("/adblock/policy/{name}/delete", dependencies=[Depends(check_origin)])
    def policy_delete(request: Request, name: str, csrf: str = Form(""),
                      session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            before = len(cfg.dns.policy)
            cfg.dns.policy = [p for p in cfg.dns.policy if p.name != name]
            if len(cfg.dns.policy) == before:
                raise FormError(f"no policy named '{name}'")
        return edit(request, session, conn, csrf, "dns.policy.delete", fn, "/adblock", fail(request, session))

    @app.post("/adblock/update", dependencies=[Depends(check_origin)])
    def blocklist_update(request: Request, csrf: str = Form(""),
                         session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        check_csrf(session, csrf)
        code, out = stage.priv("blocklist-update")
        audit.record(conn, session.user.username, "blocklist.update",
                     "ok" if not code else f"failed: {out.get('error', '?')}"[:500])
        if code:
            return adblock_page(request, session, 400, out.get("error", "the update failed"))
        return back("/adblock")
