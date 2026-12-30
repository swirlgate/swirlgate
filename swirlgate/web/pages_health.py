"""Status → Health: what `swirlgate doctor` says about this box, and its verdict for the Overview.

The checks need root (sshd -T, ss, the sudoers files), so they come from the root helper's read-only `doctor` verb. A
warning the owner has read and decided to keep can be accepted here (`doctor-accept`): it stays in the list, marked, with
who and when, until it is withdrawn or what the check finds changes. The two forms post to /security/accept and
/security/withdraw, and lead back here.

One run is about fifty commands in a root unit of its own: a second or so on a small box, several with add-ons (zeekctl,
cscli), up to the verb's timeout when something hangs. The Health page runs it each time it is opened. The Overview
reloads itself every ten seconds and must not: `Checks` keeps the last answer for it and renews it in the background.
"""
from __future__ import annotations

import json
import threading
import time
from dataclasses import dataclass

from fastapi import Depends, FastAPI, Form, Request
from fastapi.responses import HTMLResponse

from swirlgate import users

NO_ANSWER = "the root helper did not answer"
KEEP = 60.0        # seconds an answer counts as fresh; the Overview asks for a new one after that
WAIT_FROM = 600.0  # an answer older than this says little about now: the Overview waits a moment for the next one
WAIT = 2.0         # that moment, in seconds, and the one for the very first answer


@dataclass(frozen=True)
class Answer:
    at: float              # time.monotonic() when the run started: what it saw is at least this old
    checks: list[dict]
    error: str | None = None


class Checks:
    """The doctor's last answer, shared by the Health page and the Overview."""

    def __init__(self, stage, open_db=None):
        self._stage = stage                 # its `priv` is looked up at each run
        # The read-only helper reads the console's database, which is in WAL mode: a reader that may not write can open
        # it only while another connection holds it open. A request has one; a run in the background has none, and
        # every check that reads the database would fail. So each run opens one of its own and closes it afterwards.
        self._open_db = open_db
        self._lock = threading.Lock()
        self._last: Answer | None = None
        self._renewing: threading.Event | None = None

    def run(self) -> Answer:
        """Run the checks now and keep the answer, a failed run's too: an older verdict must not stand in for it."""
        at = time.monotonic()
        held = None
        try:
            held = self._open_db() if self._open_db is not None else None
            code, out = self._stage.priv("doctor")
        except Exception as e:              # in the background nobody else would hear of it
            code, out = 1, {"error": str(e)}
        finally:
            if held is not None:
                held.close()
        out = out if isinstance(out, dict) else {}
        if not code and isinstance(out.get("checks"), list) and out["checks"]:
            answer = Answer(at, out["checks"])
        else:
            answer = Answer(at, [], str(out.get("error") or NO_ANSWER))
        with self._lock:
            if self._last is None or self._last.at <= at:      # a slow run may end after one that started later
                self._last = answer
        return answer

    def _renew(self, done: threading.Event) -> None:
        try:
            self.run()
        finally:
            with self._lock:
                self._renewing = None
            done.set()

    def latest(self) -> Answer | None:
        """The last answer, at once; when it is not fresh a new run starts behind it, one at a time. Only without an
        answer, or with a very old one, this waits, and never longer than WAIT. None: the first run is not done yet."""
        with self._lock:
            last, now = self._last, time.monotonic()
            if self._renewing is None and (last is None or now - last.at > KEEP):
                self._renewing = threading.Event()
                threading.Thread(target=self._renew, args=(self._renewing,), daemon=True).start()
            renewing = self._renewing
        if renewing is not None and (last is None or now - last.at > WAIT_FROM):
            renewing.wait(WAIT)
            with self._lock:
                last = self._last
        return last


def verdict(answer: Answer | None) -> dict:
    """The Overview's line. `checks` counts the checks that gave a result: one that was skipped looked at nothing. A
    warning the owner accepted is not one of `warnings`, and is counted by itself."""
    if answer is None:
        return {"state": "running"}
    if answer.error:
        return {"state": "error", "error": answer.error}
    failed = [c for c in answer.checks if c.get("level") == "fail"]
    warned = [c for c in answer.checks if c.get("level") == "warn"]
    open_warnings = [c for c in warned if not c.get("accepted")]
    age = time.monotonic() - answer.at
    return {"state": "done", "failed": len(failed), "warnings": len(open_warnings),
            "accepted": len(warned) - len(open_warnings),
            "checks": len(failed) + len(warned) + sum(c.get("level") == "ok" for c in answer.checks),
            "open": failed + open_warnings, "age": int(age) if age > KEEP else None}


def register(app: FastAPI) -> None:
    h = app.state.helpers
    stage = app.state.staging
    checks: Checks = app.state.checks
    current, admin, check_origin, page = h["current"], h["admin"], h["check_origin"], h["page"]

    def health_page(request: Request, session: users.Session, status_code: int = 200, error: str | None = None):
        return page(request, "health.html", session, status_code, page_path="/health", doctor=checks.run(), error=error)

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
