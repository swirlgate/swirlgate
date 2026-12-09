"""The Export page: the two feeds a collector on another machine reads, and whether they arrive.

NetFlow (flows) and the journal (log lines) are both a section in swirlgate.toml and a service on this
box, so the page is a form per section plus a status read of the thing the section starts. The
status comes from the root helper: pmacctd's counters are only reachable by poking its core and
reading the journal, and neither is the console user's.
"""
from __future__ import annotations

import sqlite3

from fastapi import Depends, FastAPI, Form, Request
from fastapi.responses import HTMLResponse

from swirlgate import users
from swirlgate.config import Config, JournalExport, Netflow
from swirlgate.web.pages import FormError, editor

DOWN = {"configured": False, "active": False, "instances": [], "error": "the root helper did not answer"}


def register(app: FastAPI) -> None:
    h = app.state.helpers
    stage = app.state.staging
    current, admin, get_conn = h["current"], h["admin"], h["get_conn"]
    check_origin, page = h["check_origin"], h["page"]
    edit = editor(app)

    def flows() -> dict:
        code, out = stage.priv("netflow-status")
        return out if not code and isinstance(out, dict) else dict(DOWN)

    def upload() -> dict:
        code, out = stage.priv("journal-status")
        return out if not code and isinstance(out, dict) else {"active": False, "lines": [],
                                                               "error": "the root helper did not answer"}

    def export_page(request: Request, session: users.Session, status_code: int = 200,
                    error: str | None = None):
        cfg, _ = stage.load()
        return page(request, "export.html", session, status_code, netflow=cfg.netflow,
                    journal=cfg.journal_export, flows=flows(), upload=upload(),
                    static_nets=[n for n in cfg.networks if n.proto == "static" and n.address],
                    error=error)

    @app.get("/export", response_class=HTMLResponse)
    def export_view(request: Request, session: users.Session = Depends(current)):
        return export_page(request, session)

    @app.post("/export/netflow", dependencies=[Depends(check_origin)])
    def netflow_save(request: Request, csrf: str = Form(""), managed: str = Form(""),
                     collector: str = Form(""), networks: list[str] = Form(default=[]),
                     version: str = Form("9"), max_flows: str = Form("16384"), maxlife: str = Form("300"),
                     session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            if not managed:
                cfg.netflow = None
                return
            ticked = set(networks)
            # the names go in as posted, in the config's order: refusing an uplink or a name that is
            # not a network is config.load's job, and its message is the one the form should show.
            posted = [n.name for n in cfg.networks if n.name in ticked]
            posted += [x for x in networks if x not in {n.name for n in cfg.networks}]
            def number(text: str, what: str) -> int:
                try:
                    return int(text.strip())
                except ValueError:
                    raise FormError(f"{what}: a whole number") from None
            cfg.netflow = Netflow(collector=collector.strip(), networks=posted,
                                  version=number(version, "Version"),
                                  max_flows=number(max_flows, "Flows tracked at once"),
                                  maxlife=number(maxlife, "Longest a flow waits"))
        return edit(request, session, conn, csrf, "netflow", fn, "/export",
                    lambda e: export_page(request, session, 400, e))

    @app.post("/export/journal", dependencies=[Depends(check_origin)])
    def journal_save(request: Request, csrf: str = Form(""), managed: str = Form(""), url: str = Form(""),
                     session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            cfg.journal_export = None if not managed else JournalExport(url=url.strip())
        return edit(request, session, conn, csrf, "journal_export", fn, "/export",
                    lambda e: export_page(request, session, 400, e))
