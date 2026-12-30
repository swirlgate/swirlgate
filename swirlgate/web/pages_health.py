"""Status → Health: what `swirlgate doctor` says about this box.

The checks need root (sshd -T, ss, the sudoers files), so they come from the root helper's read-only `doctor` verb. A
warning the owner has read and decided to keep can be accepted here (`doctor-accept`): it stays in the list, marked, with
who and when, until it is withdrawn or what the check finds changes. The two forms post to /security/accept and
/security/withdraw, and lead back here.
"""
from __future__ import annotations

import json

from fastapi import Depends, FastAPI, Form, Request
from fastapi.responses import HTMLResponse

from swirlgate import users

NO_ANSWER = "the root helper did not answer"


def register(app: FastAPI) -> None:
    h = app.state.helpers
    stage = app.state.staging
    current, admin, check_origin, page = h["current"], h["admin"], h["check_origin"], h["page"]

    def checks() -> dict:
        code, out = stage.priv("doctor")
        if not code and isinstance(out, dict) and isinstance(out.get("checks"), list):
            return {"checks": out["checks"], "error": None}
        return {"checks": [], "error": (out or {}).get("error") or NO_ANSWER}

    def health_page(request: Request, session: users.Session, status_code: int = 200, error: str | None = None):
        return page(request, "health.html", session, status_code, page_path="/health", doctor=checks(), error=error)

    @app.get("/health", response_class=HTMLResponse)
    def health_view(request: Request, session: users.Session = Depends(current)):
        return health_page(request, session)

    def accepting(request: Request, session: users.Session, verb: str, body: dict):
        """Accept or withdraw a warning through the root helper, which writes the list and the audit row (the
        signed-in name is the row's actor). A refusal is the helper's own sentence."""
        code, out = stage.priv(verb, input=json.dumps({**body, "actor": session.user.username}) + "\n")
        if code or not isinstance(out, dict):
            return health_page(request, session, 400, (out or {}).get("error") or NO_ANSWER)
        return h["back"]("/health")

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
