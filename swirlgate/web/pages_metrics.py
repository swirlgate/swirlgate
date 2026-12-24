"""The Metrics page: the two Prometheus exporters of the metrics add-on, where they answer, and what to give Prometheus.

The settings live in `cfg.extra["metrics"]` (swirlgate/modules/metrics.py owns and validates them). The page shows the
scrape addresses of the staged configuration, so that the snippet can be copied before the apply, and what runs now
from `priv("metrics-status")`.
"""
from __future__ import annotations

import re
import sqlite3
import time

from fastapi import Depends, FastAPI, Form, Request
from fastapi.responses import HTMLResponse

from swirlgate import config, users
from swirlgate.config import Config
from swirlgate.modules import metrics
from swirlgate.web.pages import editor

DOWN = {"configured": False, "units": {}, "missing": [], "elsewhere": [], "snapshot_age": None, "last_scrape": None,
        "error": "the root helper did not answer"}


def scrape_config(cfg: Config) -> str:
    """The `scrape_configs` entries for prometheus.yml: both jobs. One target each, on the first listed network: every
    address is the same box, and scraping two of them stores everything twice."""
    nets = metrics.listed(cfg)

    def targets(port: int) -> str:
        return ", ".join(f'"{n.interface.ip}:{port}"' for n in nets[:1])
    return ("scrape_configs:\n"
            f"  - job_name: node\n    static_configs:\n      - targets: [{targets(metrics.NODE_PORT)}]\n"
            f"  - job_name: swirlgate\n    static_configs:\n      - targets: [{targets(metrics.PORT)}]\n") if nets else ""


def register(app: FastAPI) -> None:
    h = app.state.helpers
    stage = app.state.staging
    current, admin, get_conn, check_origin, page = h["current"], h["admin"], h["get_conn"], h["check_origin"], h["page"]
    edit = editor(app)

    def installed() -> bool:
        return "metrics" in h["installed_addons"]()

    def state() -> dict:
        code, out = stage.priv("metrics-status")
        return out if not code and isinstance(out, dict) else dict(DOWN)

    def metrics_page(request: Request, session: users.Session, status_code: int = 200, error: str | None = None):
        cfg, _ = stage.load()
        s = cfg.extra.get("metrics", {})
        chosen = s.get("networks", [])
        st = state()
        up = {n.name for n in config.uplinks(cfg)}
        scraped = st.get("last_scrape")
        return page(request, "metrics.html", session, status_code, installed=installed(), enabled=bool(s.get("enabled")),
                    networks=[{"net": n, "chosen": n.name in chosen} for n in cfg.networks
                              if n.name in chosen or (n.proto == "static" and n.address and n.name not in up)],
                    listed=metrics.listed(cfg), allow=s.get("allow") or [], st=st,
                    running=bool(st["units"]) and all(v == "active" for v in st["units"].values()),
                    scraped_ago=max(0, int(time.time()) - scraped) if scraped else None,
                    node_port=metrics.NODE_PORT, port=metrics.PORT, snippet=scrape_config(cfg), error=error)

    @app.get("/metrics", response_class=HTMLResponse)
    def metrics_view(request: Request, session: users.Session = Depends(current)):
        if not installed():
            return h["back"]("/addons")
        return metrics_page(request, session)

    @app.post("/metrics", dependencies=[Depends(check_origin)])
    def metrics_save(request: Request, csrf: str = Form(""), enabled: str = Form(""),
                     networks: list[str] = Form(default=[]), allow: str = Form(""),
                     session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            ticked = set(networks)
            s: dict = {"enabled": bool(enabled), "networks": [n.name for n in cfg.networks if n.name in ticked]}
            sources = [x for x in re.split(r"[\s,]+", allow) if x]
            if sources:
                s["allow"] = sources
            cfg.extra["metrics"] = s
        return edit(request, session, conn, csrf, "metrics", fn, "/metrics",
                    lambda e: metrics_page(request, session, 400, e))
