"""System → Notifications: the [[notify]] channels, what the sender last did with them,
their secret, and one test message.

The channels are ordinary config ([[notify]]), staged like every other edit and checked by `config.validate`
inside `edit`, so the page says what swirlgate.config says. The live half (last success, last error,
sent / dropped / suppressed, whether a secret file exists) comes from `priv("notify-status")`. A "test"
sends one message to that channel now (`priv("notify-test", NAME)`).

A channel's secret (a Telegram bot token, or a webhook's optional bearer token) is the one secret here and
leaves the browser exactly one way: this page hands it to the root helper's stdin, the way the PPPoE
password does (`pages_networks.store_pppoe_password`; an empty line removes it). Never an argument, never
the staged config, never an audit row (the audit records `notify.secret` with the channel name), never
shown back. The add and the edit form carry the secret too (`SecretStep`): the channel is staged, the secret
is stored at once, and a secret for a channel that never gets applied is removed again by the helper
(`swirlgate/pending_secrets.py`). A channel that is only staged has no state yet: it starts on the next apply.
"""
from __future__ import annotations

import sqlite3
from datetime import datetime, timezone

from fastapi import Depends, FastAPI, Form, Request
from fastapi.responses import HTMLResponse

from swirlgate import audit, config, users
from swirlgate import notify_secret as secret_file
from swirlgate.config import Config, Notify
from swirlgate.web.pages import FormError, SecretStep, _blank, check_unchanged, editor


def _epoch(stamp) -> int | None:
    """notify.py's state timestamps (ISO-8601 UTC, `Z`) as seconds, for the console's `ts` filter.

    Something else (a missing key, a value in another shape) shows as nothing rather than as a wrong time."""
    try:
        return int(datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp())
    except (TypeError, ValueError):
        return None


def channel_fields(kind: str, chat: str, url: str, min_severity: str, events: list[str]) -> dict:
    """The half of a channel a form carries besides its name: an empty chat or url is "not set", so
    each kind keeps only the field that belongs to it. The values themselves are the config's to
    judge (`config.validate` runs in `edit`): the chat id, the URL rule, the severity, the events."""
    return {"kind": kind, "chat": _blank(chat) if kind == "telegram" else None,
            "url": _blank(url) if kind == "webhook" else None,
            "min_severity": min_severity, "events": list(events)}


def register(app: FastAPI) -> None:
    h = app.state.helpers
    stage = app.state.staging
    current, admin, get_conn, check_origin, page = h["current"], h["admin"], h["get_conn"], h["check_origin"], h["page"]
    check_csrf = h["check_csrf"]
    edit = editor(app)

    def notify_page(request: Request, session: users.Session, status_code: int = 200,
                    error: str | None = None, notice: str | None = None):
        cfg, _ = stage.load()
        code, out = stage.priv("notify-status")
        state = out if not code and isinstance(out, dict) else None
        channels = []
        for c in cfg.notify:
            rec = ((state or {}).get("channels") or {}).get(c.name)
            rec = rec if isinstance(rec, dict) else {}
            channels.append({"c": c, "st": {"ok": _epoch(rec.get("last_success")),
                                            "err": rec.get("last_error"),
                                            "err_at": _epoch(rec.get("last_error_at")),
                                            "sent": rec.get("sent"), "dropped": rec.get("dropped"),
                                            "suppressed": rec.get("suppressed"),
                                            "secret": bool(rec.get("secret"))}})
        return page(request, "notify.html", session, status_code, channels=channels,
                    events=list(config.NOTIFY_EVENTS), severities=list(config.NOTIFY_SEVERITIES),
                    state=state, error=error, notice=notice)

    def secret_step(name: str, secret: str) -> SecretStep:
        """The secret typed in the add or the edit form; empty keeps what is stored. The audit row names the
        channel and nothing else."""
        return SecretStep("notify-secret", (name,), secret.strip(), secret_file.check, ("notify.secret", name))

    def fail(request, session):
        return lambda e: notify_page(request, session, 400, e)

    @app.get("/notifications", response_class=HTMLResponse)
    def notify_view(request: Request, session: users.Session = Depends(current)):
        return notify_page(request, session)

    @app.post("/notifications/add", dependencies=[Depends(check_origin)])
    def notify_add(request: Request, csrf: str = Form(""), name: str = Form(""), kind: str = Form(""),
                   chat: str = Form(""), url: str = Form(""), min_severity: str = Form("warn"),
                   events: list[str] = Form(default=[]), enabled: str = Form(""), secret: str = Form(""),
                   session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            if not name.strip():
                raise FormError("name the channel (lowercase letters, digits and dashes)")
            if any(c.name == name.strip() for c in cfg.notify):
                raise FormError(f"a channel named '{name.strip()}' already exists")
            cfg.notify.append(Notify(name=name.strip(), enabled=bool(enabled),
                                     **channel_fields(kind, chat, url, min_severity, events)))
        return edit(request, session, conn, csrf, "notify.add", fn, "/notifications",
                    fail(request, session), secret_step(name.strip(), secret))

    @app.post("/notifications/{name}/edit", dependencies=[Depends(check_origin)])
    def notify_edit(request: Request, name: str, csrf: str = Form(""), was: str = Form(""), kind: str = Form(""),
                    chat: str = Form(""), url: str = Form(""), min_severity: str = Form("warn"),
                    events: list[str] = Form(default=[]), enabled: str = Form(""), secret: str = Form(""),
                    session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            c = check_unchanged(next((c for c in cfg.notify if c.name == name), None), was)
            for key, value in channel_fields(kind, chat, url, min_severity, events).items():
                setattr(c, key, value)
            c.enabled = bool(enabled)
        return edit(request, session, conn, csrf, "notify.edit", fn, "/notifications",
                    fail(request, session), secret_step(name, secret))

    @app.post("/notifications/{name}/delete", dependencies=[Depends(check_origin)])
    def notify_delete(request: Request, name: str, csrf: str = Form(""),
                      session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            if not any(c.name == name for c in cfg.notify):
                raise FormError(f"no channel named '{name}'")
            cfg.notify = [c for c in cfg.notify if c.name != name]
        return edit(request, session, conn, csrf, "notify.delete", fn, "/notifications",
                    fail(request, session))

    # The two things the sender does, through the root helper.

    @app.post("/notifications/{name}/test", dependencies=[Depends(check_origin)])
    def notify_test(request: Request, name: str, csrf: str = Form(""),
                    session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        """One test message to this channel only, bypassing its filters: the verb writes it to the
        spool and starts the sender, so the page cannot say it arrived — only that it was sent off."""
        check_csrf(session, csrf)
        cfg, _ = stage.load()
        if not any(c.name == name for c in cfg.notify):
            return notify_page(request, session, 400, f"no channel named '{name}'")
        code, out = stage.priv("notify-test", name)
        if code or not isinstance(out, dict):
            return notify_page(request, session, 400, (out or {}).get("error")
                               or "the root helper did not answer")
        audit.record(conn, session.user.username, "notify.test", name)
        return notify_page(request, session, 200, notice="a test message is on its way to "
                                                        f"'{name}'; its result shows in the table below "
                                                        "once the sender has run")

    @app.post("/notifications/{name}/secret/remove", dependencies=[Depends(check_origin)])
    def notify_secret_remove(request: Request, name: str, csrf: str = Form(""),
                             session: users.Session = Depends(admin),
                             conn: sqlite3.Connection = Depends(get_conn)):
        """An empty line on the helper's stdin removes the secret file (a webhook goes on without its
        bearer token). The audit row is `notify.secret` with the channel name; there is no value."""
        check_csrf(session, csrf)
        cfg, _ = stage.load()
        if not any(c.name == name for c in cfg.notify):
            return notify_page(request, session, 400, f"no channel named '{name}'")
        code, out = stage.priv("notify-secret", name, input="\n")
        if code or not isinstance(out, dict):
            return notify_page(request, session, 400, (out or {}).get("error")
                               or "the root helper did not remove the secret")
        audit.record(conn, session.user.username, "notify.secret", f"{name} (removed)")
        return notify_page(request, session, 200, notice=f"the secret for '{name}' is removed from this box")

    @app.post("/notifications/{name}/secret", dependencies=[Depends(check_origin)])
    def notify_secret(request: Request, name: str, csrf: str = Form(""), secret: str = Form(""),
                      session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        """The token's only path: to the helper's stdin, never argv, never the staged config, never
        back to a browser. The audit row carries the channel name and nothing else."""
        check_csrf(session, csrf)
        cfg, _ = stage.load()
        if not any(c.name == name for c in cfg.notify):
            return notify_page(request, session, 400, f"no channel named '{name}'")
        token = secret.strip()
        if not token:
            return notify_page(request, session, 400, "type the secret")
        code, out = stage.priv("notify-secret", name, input=token + "\n")
        if code or not isinstance(out, dict):
            return notify_page(request, session, 400, (out or {}).get("error")
                               or "the root helper did not store the secret")
        audit.record(conn, session.user.username, "notify.secret", name)
        return notify_page(request, session, 200,
                           notice=f"the secret for '{name}' is stored on this box")
