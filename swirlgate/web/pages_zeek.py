"""The Zeek page: what the add-on watches, and what its cluster is doing right now.

The settings live in `cfg.extra["zeek"]` (a plain dict owned by the add-on module), so this page edits
it the same way the other pages edit their part of the Config: through `edit`, which runs the module's
own validation before anything is staged.

The [[zeek.intel]] feeds are edited in the configuration file: the page shows each one's row (templates/_sources.html)
with its matches of the last day (`priv("zeek-intel")`, counts only), and saving the form keeps them.

The add-on is installed or not according to the root helper (`priv("addons")`), and the live state comes
from the helper too (`priv("zeek-status")`): `zeekctl status` and the sizes of the current log files are
root's, the console only sees the fixed fields the helper returns. Log contents never come over.
"""
from __future__ import annotations

import sqlite3
import time

from fastapi import Depends, FastAPI, Form, Request
from fastapi.responses import HTMLResponse

from swirlgate import config, sources, users
from swirlgate.config import Config
from swirlgate.web.pages import editor, source_rows


def register(app: FastAPI) -> None:
    h = app.state.helpers
    stage = app.state.staging
    current, admin, get_conn, check_origin, page = h["current"], h["admin"], h["get_conn"], h["check_origin"], h["page"]
    edit = editor(app)

    def installed() -> bool:
        # The shared ~10 s cache (app.py) — the menu asks on every page
        return "zeek" in h["installed_addons"]()

    def zeek_status() -> dict:
        code, out = stage.priv("zeek-status")
        if code:
            return {"nodes": [], "logs": []}
        return {"nodes": out.get("nodes", []), "logs": out.get("logs", [])}

    def intel_view(cfg: Config) -> dict:
        names = [f.name for f in config.zeek_intel(cfg)]
        if not names:
            return {"intel": [], "answered": True, "counted": None}
        rows = source_rows(stage)
        code, out = stage.priv("zeek-intel")
        out = out if not code and isinstance(out, dict) else {}
        matches, skipped = out.get("matches") or {}, out.get("skipped") or {}
        return {"intel": [{**r, "matches": matches.get(r["name"]), "skipped": skipped.get(r["name"])}
                          for r in sources.listed(rows, "zeek_intel", names, time.time())],
                "answered": rows is not None, "counted": out.get("complete")}

    def zeek_page(request: Request, session: users.Session, status_code: int = 200,
                  error: str | None = None):
        cfg, _ = stage.load()
        s = cfg.extra.get("zeek", {})
        chosen = set(s.get("networks", []))
        st = zeek_status()
        return page(request, "zeek.html", session, status_code,
                    installed=installed(), enabled=bool(s.get("enabled")),
                    networks=[{"net": n, "watched": n.name in chosen} for n in cfg.networks],
                    nodes=st["nodes"], logs=st["logs"], error=error, **intel_view(cfg))

    def fail(request, session):
        return lambda e: zeek_page(request, session, 400, e)

    @app.get("/zeek", response_class=HTMLResponse)
    def zeek_view(request: Request, session: users.Session = Depends(current)):
        # No add-on, no page — back to Install, not an error
        if not installed():
            return h["back"]("/addons")
        return zeek_page(request, session)

    @app.post("/zeek", dependencies=[Depends(check_origin)])
    def zeek_save(request: Request, csrf: str = Form(""), enabled: str = Form(""),
                  networks: list[str] = Form(default=[]),
                  session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            ticked = set(networks)
            was = cfg.extra.get("zeek", {})
            # Config order, and only names that exist: a stale checkbox must not stage a bad config.
            cfg.extra["zeek"] = {"enabled": bool(enabled),
                                 "networks": [n.name for n in cfg.networks if n.name in ticked],
                                 **({"intel": was["intel"]} if "intel" in was else {})}
        return edit(request, session, conn, csrf, "zeek", fn, "/zeek", fail(request, session))
