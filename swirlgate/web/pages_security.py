"""The Security page: what `swirlgate doctor` says about this box, and the SSH keys that may log in.

The checks need root (sshd -T, ss, the sudoers files), so they come from the root helper's read-only
`doctor` verb. A warning the owner has read and decided to keep can be accepted here (`doctor-accept`): it stays in the
list, marked, with who and when, until it is withdrawn or what the check finds changes. The keys are a config section ([[ssh_key]]), edited like every other section: staged
here, applied with the usual confirm window, rendered to /run/swirlgate/ssh/<user>.keys (see
swirlgate/modules/ssh_keys.py). A console admin who adds a key gives that key a shell on the box: the
page says so, and every change is in the audit log and the config history.
"""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from fastapi import Depends, FastAPI, Form, Request
from fastapi.responses import HTMLResponse

from swirlgate import db, sshkeys, users
from swirlgate.config import Config, SshKey
from swirlgate.web import pages_canary
from swirlgate.web.pages import FormError, editor

NO_LOGIN = ("nologin", "false", "sync", "halt", "shutdown")


def login_users(root: Path) -> list[str]:
    """People's accounts on this box (uid 1000-59999 with a real shell): the choices for a key."""
    out = []
    try:
        text = (root / "etc/passwd").read_text()
    except OSError:
        return out
    for line in text.splitlines():
        f = line.split(":")
        if len(f) >= 7 and f[2].isdigit() and 1000 <= int(f[2]) < 60000 \
                and not f[6].rstrip().endswith(NO_LOGIN) and f[0] != "swirlgate":
            out.append(f[0])
    return sorted(out)


def register(app: FastAPI) -> None:
    h = app.state.helpers
    stage = app.state.staging
    current, admin, get_conn, check_origin, page = h["current"], h["admin"], h["get_conn"], h["check_origin"], h["page"]
    edit = editor(app)

    def checks() -> dict:
        code, out = stage.priv("doctor")
        if not code and isinstance(out, dict) and isinstance(out.get("checks"), list):
            return {"checks": out["checks"], "error": None}
        return {"checks": [], "error": (out or {}).get("error") or "the root helper did not answer"}

    def canary_card(cfg: Config) -> dict:
        """The canary's state and its latest hits (the reader writes `canary.hit` audit rows)."""
        conn = db.connect(app.state.state_dir)
        try:
            rows = conn.execute("SELECT at, detail FROM audit WHERE action = 'canary.hit' "
                                "ORDER BY id DESC LIMIT 20").fetchall()
        except sqlite3.Error:
            rows = []
        finally:
            conn.close()
        return {"state": pages_canary.state_of(stage, cfg), "now": pages_canary.summary(cfg.canary),
                "hits": [{"at": r["at"], "detail": r["detail"]} for r in rows]}

    def security_page(request: Request, session: users.Session, status_code: int = 200,
                      error: str | None = None, form_key: str = "", doctor_error: str | None = None):
        cfg, _ = stage.load()
        keys = []
        for i, k in enumerate(cfg.ssh_keys):
            try:
                keys.append({"i": i, "user": k.user, **sshkeys.describe(k.key)})
            except (sshkeys.SshKeyError, AttributeError, TypeError):
                keys.append({"i": i, "user": k.user, "type": "?", "fingerprint": "invalid key", "comment": ""})
        return page(request, "security.html", session, status_code, doctor=checks(), keys=keys,
                    accounts=login_users(app.state.sys_root), error=error, form_key=form_key,
                    doctor_error=doctor_error, canary=canary_card(cfg))

    @app.get("/security", response_class=HTMLResponse)
    def security_view(request: Request, session: users.Session = Depends(current)):
        return security_page(request, session)

    def accepting(request: Request, session: users.Session, verb: str, body: dict):
        """Accept or withdraw a warning through the root helper, which writes the list and the audit row (the
        signed-in name is the row's actor). A refusal is the helper's own sentence."""
        code, out = stage.priv(verb, input=json.dumps({**body, "actor": session.user.username}) + "\n")
        if code or not isinstance(out, dict):
            return security_page(request, session, 400, doctor_error=(out or {}).get("error")
                                 or "the root helper did not answer")
        return h["back"]("/security")

    @app.post("/security/accept", dependencies=[Depends(check_origin)])
    def warning_accept(request: Request, csrf: str = Form(""), check: str = Form(""), key: str = Form(""),
                       reason: str = Form(""), session: users.Session = Depends(admin)):
        h["check_csrf"](session, csrf)
        return accepting(request, session, "doctor-accept", {"check": check, "key": key, "reason": reason})

    @app.post("/security/withdraw", dependencies=[Depends(check_origin)])
    def warning_withdraw(request: Request, csrf: str = Form(""), check: str = Form(""),
                         session: users.Session = Depends(admin)):
        h["check_csrf"](session, csrf)
        return accepting(request, session, "doctor-withdraw", {"check": check})

    @app.post("/security/keys/add", dependencies=[Depends(check_origin)])
    def key_add(request: Request, csrf: str = Form(""), user: str = Form(""), key: str = Form(""),
                session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            try:
                line = sshkeys.normalize(key)
            except sshkeys.SshKeyError as e:
                raise FormError(f"SSH key: {e}") from None
            cfg.ssh_keys.append(SshKey(user=user.strip(), key=line))
        return edit(request, session, conn, csrf, "ssh_key.add", fn, "/security",
                    lambda e: security_page(request, session, 400, e, key))

    @app.post("/security/keys/remove", dependencies=[Depends(check_origin)])
    def key_remove(request: Request, csrf: str = Form(""), user: str = Form(""), fingerprint: str = Form(""),
                   session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            # by user + fingerprint, not by position: another admin's edit may have moved the list
            def same(k: SshKey) -> bool:
                try:
                    return k.user == user and sshkeys.fingerprint(k.key) == fingerprint
                except (sshkeys.SshKeyError, AttributeError, TypeError):
                    return k.user == user and fingerprint == "invalid key"
            left = [k for k in cfg.ssh_keys if not same(k)]
            if len(left) == len(cfg.ssh_keys):
                raise FormError("that key is not in the config any more")
            cfg.ssh_keys = left
        return edit(request, session, conn, csrf, "ssh_key.remove", fn, "/security",
                    lambda e: security_page(request, session, 400, e))
