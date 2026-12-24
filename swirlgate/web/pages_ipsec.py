"""The IPsec page: the tunnels, their state, and their pre-shared keys.

The tunnels are ordinary config ([[ipsec]]), edited through `edit` like every other page: the config's own
validation runs before anything is staged, so a refused add or removal says what swirlgate.config says. The
live half comes from the root helper (`priv("ipsec-status")`): swanctl and systemctl are root's, and the
console only sees names, booleans, states and byte counts, never a key. A tunnel that is only staged shows
no live state: it starts on the next apply.

The key itself is the one secret here, and it leaves the browser exactly one way: the key form POSTs it to
this page, which hands it to `priv("ipsec-psk", NAME, input=key)` on stdin; never an argument, never an
audit row (the audit records `ipsec.psk` with the tunnel name), never back out to the browser. "Generate"
makes the key in this process (ipsec_psk.generate), sends it the same way, and shows it once on the answer
page: the other end needs it, and nothing else ever displays it again. After either one the page says the
tunnel reloads only on apply: writing a key changes no running tunnel by itself. The add form and the edit form
carry the key as well (`SecretStep`): the tunnel is staged, the key is stored at once, and a key for a tunnel that
never gets applied is removed again by the helper (`swirlgate/pending_secrets.py`).
"""
from __future__ import annotations

import sqlite3

from fastapi import Depends, FastAPI, Form, Query, Request
from fastapi.responses import HTMLResponse

from swirlgate import audit, ipsec_psk, users
from swirlgate.config import Config, Ipsec
from swirlgate.modules import ipsec
from swirlgate.web.pages import (RECORD_GONE, STALE, FormError, SecretStep, apply_fields, check_unchanged,
                                 edit_form, editor, _list)


def tunnel_fields(zone: str, remote: str, local_subnets: str, remote_subnets: str, proposals: str,
                  initiate: str, local_id: str, remote_id: str) -> dict:
    """A tunnel's fields as the add and the edit form write them (the name and the key are not among
    them). Values are judged by `config.validate` in `edit`."""
    return {"zone": zone.strip(), "remote": remote.strip(), "local_subnets": _list(local_subnets),
            "remote_subnets": _list(remote_subnets), "initiate": initiate.strip() not in ("", "off"),
            "proposals": proposals.strip(), "local_id": local_id.strip() or None,
            "remote_id": remote_id.strip() or None}


def tunnel_form(t: Ipsec) -> dict:
    return {"zone": t.zone, "remote": t.remote, "local_subnets": ", ".join(t.local_subnets),
            "remote_subnets": ", ".join(t.remote_subnets), "proposals": t.proposals, "initiate": t.initiate,
            "local_id": t.local_id or "", "remote_id": t.remote_id or ""}


def register(app: FastAPI) -> None:
    h = app.state.helpers
    stage = app.state.staging
    current, admin, get_conn, check_origin, page = h["current"], h["admin"], h["get_conn"], h["check_origin"], h["page"]
    check_csrf = h["check_csrf"]
    edit = editor(app)

    def installed() -> bool:
        return "ipsec" in h["installed_addons"]()

    def live() -> dict:
        code, out = stage.priv("ipsec-status")
        return out if not code and isinstance(out, dict) else {}

    def ipsec_page(request: Request, session: users.Session, status_code: int = 200,
                   error: str | None = None, notice: str | None = None, shown: str | None = None,
                   editing: str | None = None, draft: dict | None = None):
        cfg, _ = stage.load()
        form = None
        if editing is not None and session.user.is_admin:
            form = edit_form(next((t for t in cfg.ipsec if t.name == editing), None), draft, tunnel_form)
            if form is None and error is None:
                error, status_code = RECORD_GONE, 404
        state = live()
        known = {t.get("name"): t for t in state.get("tunnels", []) if isinstance(t, dict)}
        tunnels = []
        for t in cfg.ipsec:
            tunnels.append({"t": t, "live": known.get(t.name),
                            "peer": {"remote": t.local_id or "this box's address",
                                     "local_subnets": t.remote_subnets,
                                     "remote_subnets": t.local_subnets,
                                     "proposals": ipsec.PROPOSALS.get(t.proposals, ipsec.PROPOSALS["modern"]),
                                     "initiate": not t.initiate}})
        return page(request, "ipsec.html", session, status_code, installed=installed(),
                    tunnels=tunnels, state=state, zones=[z.name for z in cfg.zones],
                    proposals=list(ipsec.PROPOSALS), error=error, notice=notice, shown=shown,
                    editing=editing if form else None, form=form)

    def secret_step(name: str, key: str) -> SecretStep:
        """The key typed (or made) in the add or the edit form; empty keeps what is stored. The audit row names
        the tunnel and nothing else."""
        return SecretStep("ipsec-psk", (name,), key.strip(), ipsec_psk.check_key, ("ipsec.psk", name))

    def fail(request, session):
        return lambda e: ipsec_page(request, session, 400, e)

    @app.get("/ipsec", response_class=HTMLResponse)
    def ipsec_view(request: Request, edit_name: str | None = Query(None, alias="edit"),
                   session: users.Session = Depends(current)):
        if not installed():
            return h["back"]("/addons")
        return ipsec_page(request, session, editing=edit_name)

    @app.post("/ipsec/add", dependencies=[Depends(check_origin)])
    def tunnel_add(request: Request, csrf: str = Form(""), name: str = Form(""), zone: str = Form(""),
                   remote: str = Form(""), local_subnets: str = Form(""), remote_subnets: str = Form(""),
                   proposals: str = Form("modern"), initiate: str = Form(""),
                   local_id: str = Form(""), remote_id: str = Form(""), key: str = Form(""),
                   generate: str = Form(""),
                   session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            if any(t.name == name.strip() for t in cfg.ipsec):
                raise FormError(f"'{name.strip()}' is already a tunnel")
            cfg.ipsec.append(Ipsec(name=name.strip(), **tunnel_fields(
                zone, remote, local_subnets, remote_subnets, proposals, initiate, local_id, remote_id)))
        # A key made here is shown once, on the answer that follows: the other end needs it.
        shown = ipsec_psk.generate() if generate and not key.strip() else None
        resp = edit(request, session, conn, csrf, "ipsec.add", fn, "/ipsec", fail(request, session),
                    secret_step(name.strip(), shown or key))
        if shown and resp.status_code in (302, 303):
            return ipsec_page(request, session, 200, notice="the tunnel is staged and its key is stored; "
                              "apply to (re)load the tunnel", shown=shown)
        return resp

    @app.post("/ipsec/{name}/edit", dependencies=[Depends(check_origin)])
    def tunnel_edit(request: Request, name: str, csrf: str = Form(""), was: str = Form(""),
                    zone: str = Form(""), remote: str = Form(""), local_subnets: str = Form(""),
                    remote_subnets: str = Form(""), proposals: str = Form("modern"), initiate: str = Form(""),
                    local_id: str = Form(""), remote_id: str = Form(""), key: str = Form(""),
                    session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            # The name stays (the interface xfrm-<name> and the key file are called after it). The key is not part
            # of the config: an empty field keeps the stored one, a typed one replaces it.
            t = check_unchanged(next((x for x in cfg.ipsec if x.name == name), None), was)
            apply_fields(t, tunnel_fields(zone, remote, local_subnets, remote_subnets, proposals, initiate,
                                          local_id, remote_id))
        typed = {"zone": zone, "remote": remote, "local_subnets": local_subnets, "remote_subnets": remote_subnets,
                 "proposals": proposals, "initiate": initiate.strip() not in ("", "off"), "local_id": local_id,
                 "remote_id": remote_id, "was": was}
        return edit(request, session, conn, csrf, "ipsec.edit", fn, "/ipsec",
                    lambda e: ipsec_page(request, session, 400, e, editing=None if e in STALE else name,
                                         draft=None if e in STALE else typed), secret_step(name, key))

    @app.post("/ipsec/{name}/delete", dependencies=[Depends(check_origin)])
    def tunnel_delete(request: Request, name: str, csrf: str = Form(""),
                      session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            if not any(t.name == name for t in cfg.ipsec):
                raise FormError(f"no tunnel named '{name}'")
            cfg.ipsec = [t for t in cfg.ipsec if t.name != name]
        return edit(request, session, conn, csrf, "ipsec.delete", fn, "/ipsec", fail(request, session))

    @app.post("/ipsec/{name}/psk", dependencies=[Depends(check_origin)])
    def psk_set(request: Request, name: str, csrf: str = Form(""), key: str = Form(""),
                generate: str = Form(""),
                session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        check_csrf(session, csrf)
        if not ipsec_psk.IPSEC_NAME_RE.match(name):
            return ipsec_page(request, session, 400, f"no tunnel named '{name}'")
        shown = None
        if generate:
            # The key is made here and shown once, on this answer only: the other end needs it, and
            # the box never reads a stored key back out.
            shown = ipsec_psk.generate()
            secret = shown
        else:
            secret = key.strip()
            if not secret:
                return ipsec_page(request, session, 400, "type the pre-shared key")
        # stdin, never argv (as crowdsec-enroll takes the Console key). ipsec_psk.write checks the
        # length and the alphabet; the audit row carries the tunnel name and nothing else.
        code, out = stage.priv("ipsec-psk", name, input=secret + "\n")
        if code or not isinstance(out, dict):
            return ipsec_page(request, session, 400, (out or {}).get("error")
                              or "the root helper did not store the key")
        audit.record(conn, session.user.username, "ipsec.psk", name)
        return ipsec_page(request, session, 200, notice=out.get("reload")
                          or "apply to (re)load the tunnel", shown=shown)
