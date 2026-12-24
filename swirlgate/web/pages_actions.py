"""Firewall → Actions: timed actions, block an address or isolate a device for a while.

An action is not config: it goes straight to the root helper (`action-add`, `action-release`, like Block
feeds' "Update now"), so nothing is staged and no apply is needed. The helper validates the request again
(the box's own addresses, the protected list, the lifetime), writes the audit line and the notification,
and the page shows its refusal as its own error. The actor is the signed-in user. A page cannot pass
`force`: an admin who wants a protected target uses the CLI's `--force`. The `protected` and `testers`
lists (the hosts whose alerts the brain reports and never acts on) are config and are staged. The page does
not refresh itself; the time left is the helper's, as of the render."""
from __future__ import annotations

import json
import sqlite3

from swirlgate.web.rowid import RowId
from fastapi import Depends, FastAPI, Form, Request
from fastapi.responses import HTMLResponse

from swirlgate import config, status, users
from swirlgate.actions import BLOCK, KINDS
from swirlgate.config import Actions, Config
from swirlgate.web.pages import FormError, editor

MINUTES = (10, 30, 60, 240, 1440)
BACK = ("/dhcp", "/suricata")           # the pages that carry a shortcut; anything else comes back here


def register(app: FastAPI) -> None:
    h = app.state.helpers
    stage = app.state.staging
    current, admin, get_conn, check_origin, page = h["current"], h["admin"], h["get_conn"], h["check_origin"], h["page"]
    check_csrf = h["check_csrf"]
    edit = editor(app)

    def names(cfg) -> tuple[dict, dict]:
        """A device's name by IP and by MAC: the static leases are the admin's own words, a lease's
        hostname is whatever the device announced (the template says so)."""
        by_ip: dict[str, tuple[str, bool]] = {}
        by_mac: dict[str, tuple[str, bool]] = {}
        for lease in status.leases(app.state.sys_root, cfg):
            if lease.hostname:
                by_ip[lease.ip] = by_mac[lease.mac] = (lease.hostname, True)
        for x in cfg.hosts:
            by_ip[x.ip] = by_mac[x.mac.lower()] = (x.name, False)
        return by_ip, by_mac

    def rows(items, cfg) -> list[dict]:
        by_ip, by_mac = names(cfg)
        out = []
        for a in items if isinstance(items, list) else []:
            if not isinstance(a, dict):
                continue
            who = (by_ip if a.get("kind") == BLOCK else by_mac).get(str(a.get("target")))
            left = int(a.get("seconds_left") or 0)
            out.append(a | {"device": who[0] if who else None, "device_chosen": bool(who and who[1]),
                            "hours": left // 3600, "mins": left % 3600 // 60})
        return out

    def actions_page(request: Request, session: users.Session, status_code: int = 200,
                     error: str | None = None):
        cfg = stage.load()[0]
        code, out = stage.priv("actions-status")
        known = not code and isinstance(out, dict)
        out = out if known else {}
        return page(request, "actions.html", session, status_code, live=rows(out.get("live"), cfg),
                    protected=cfg.actions.protected if cfg.actions is not None else [],
                    testers=cfg.actions.testers if cfg.actions is not None else [],
                    recent=rows(out.get("recent"), cfg), known=known, minutes=MINUTES, error=error)

    def refused(request: Request, session: users.Session, out):
        msg = out.get("error") if isinstance(out, dict) else None
        return actions_page(request, session, 400, msg or "the root helper did not answer")

    @app.get("/firewall/actions", response_class=HTMLResponse)
    def actions_view(request: Request, session: users.Session = Depends(current)):
        return actions_page(request, session)

    @app.post("/firewall/actions/add", dependencies=[Depends(check_origin)])
    def actions_add(request: Request, csrf: str = Form(""), kind: str = Form(""), target: str = Form(""),
                    minutes: int = Form(30), reason: str = Form(""), back: str = Form(""),
                    session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        check_csrf(session, csrf)
        if kind not in KINDS:
            return actions_page(request, session, 400, "pick what to do: block an address or isolate a device")
        if minutes not in MINUTES:
            return actions_page(request, session, 400, "pick one of the lifetimes in the list")
        req = {"kind": kind, "target": target.strip(), "minutes": minutes, "reason": reason.strip()[:200],
               "actor": session.user.username}
        code, out = stage.priv("action-add", input=json.dumps(req))
        if code or not isinstance(out, dict) or "action" not in out:
            return refused(request, session, out)
        return h["back"](back if back in BACK else "/firewall/actions")

    @app.post("/firewall/actions/{action_id}/release", dependencies=[Depends(check_origin)])
    def actions_release(request: Request, action_id: RowId, csrf: str = Form(""),
                        session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        check_csrf(session, csrf)
        code, out = stage.priv("action-release", str(action_id), input=session.user.username + "\n")
        if code or not isinstance(out, dict) or "action" not in out:
            return refused(request, session, out)
        return h["back"]("/firewall/actions")

    def lines(text: str) -> list[str]:
        """One value per line, blank lines ignored, a MAC in lower case."""
        items = []
        for line in text.splitlines():
            line = line.strip()
            if line:
                items.append(line.lower() if config.MAC_RE.match(line.lower()) else line)
        return items

    def set_list(cfg: Config, key: str, items: list[str]) -> None:
        """`[actions] <key>` = items, the other list kept; the section goes when both are empty."""
        if len(items) > 64:
            raise FormError("at most 64 entries")
        a = cfg.actions if cfg.actions is not None else Actions()
        setattr(a, key, items)
        cfg.actions = a if (a.protected or a.testers) else None

    @app.post("/firewall/actions/protected", dependencies=[Depends(check_origin)])
    def actions_protected(request: Request, csrf: str = Form(""), protected: str = Form(""),
                          session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        """`[actions] protected`, staged like every config edit: one address, prefix or MAC per line
        (blank lines ignored). `edit` runs the config's validation, so a line that is none of those, or
        one listed twice, is refused with the config's own words. An empty box (and no testers) removes the section."""
        items = lines(protected)
        return edit(request, session, conn, csrf, "actions.protected", lambda cfg: set_list(cfg, "protected", items),
                    "/firewall/actions", lambda e: actions_page(request, session, 400, e))

    @app.post("/firewall/actions/testers", dependencies=[Depends(check_origin)])
    def actions_testers(request: Request, csrf: str = Form(""), testers: str = Form(""),
                        session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        """`[actions] testers`, staged the same way: one address, MAC or prefix of at most /24 (IPv6: /120)
        per line; the config's validation refuses a wider prefix with its own words."""
        items = lines(testers)
        return edit(request, session, conn, csrf, "actions.testers", lambda cfg: set_list(cfg, "testers", items),
                    "/firewall/actions", lambda e: actions_page(request, session, 400, e))
