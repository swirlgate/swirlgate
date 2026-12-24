"""System → Certificate: the certificate the console and its MCP endpoint present.

The settings are ordinary config, staged like every other edit (Changes → Apply → Confirm) and checked by
`config.validate` inside `edit`: a name that is not a fully qualified lower-case name, a `file` without
its paths. The live half (what the console serves now, the last attempt, whether a token is stored) comes
from `priv("cert-status")`, never the token itself.

The DNS API token is the one secret here and leaves the browser exactly one way: this page hands it to the
root helper's stdin (`priv("acme-secret", PROVIDER)`; an empty line removes it), as the PPPoE password and
a notification channel's secret do. Never an argument, never the staged config, never an audit row (the
audit says `cert.token` with the provider), never shown back. "Renew now" (`priv("cert-renew")`) and the
token act at once on what is applied; the mode and the name wait for the next apply.
"""
from __future__ import annotations

import sqlite3

from fastapi import Depends, FastAPI, Form, Request
from fastapi.responses import HTMLResponse

from swirlgate import acme_secret, audit, config, users
from swirlgate.config import Config, Console
from swirlgate.web.pages import FormError, SecretStep, editor

DONE = {"issued": "A certificate was issued and is in use; the console restarts in a few seconds to load it (you stay signed in).",
        "renewed": "The certificate was renewed and is in use; the console restarts in a few seconds to load it (you stay signed in).",
        "deployed": "A renewed certificate is now in use; the console restarts in a few seconds to load it (you stay signed in).",
        "current": "Nothing was due: the certificate in use is current.",
        "renamed": "The self-signed certificate was made again for the box's name and addresses of now, with the same key; the console restarts in a few seconds to load it (you stay signed in), and the browser asks once more to trust it.",
        "none": "The console uses its self-signed certificate: there is nothing to renew."}


def console_from_form(tls: str, name: str, provider: str, staging: str, email: str, cert: str, key: str) -> Console | None:
    """The `[console]` a form describes: only the keys that belong to the chosen mode are kept (the others
    would be refused by config.validate), and a self-signed console with no name is no section at all."""
    name = name.strip() or None
    if tls == "acme":
        return Console(tls="acme", name=name, provider=provider or "cloudflare", staging=bool(staging),
                       email=email.strip() or None)
    if tls == "file":
        return Console(tls="file", name=name, cert=cert.strip() or None, key=key.strip() or None)
    return Console(tls=tls, name=name) if (tls != "self-signed" or name) else None


def register(app: FastAPI) -> None:
    h = app.state.helpers
    stage = app.state.staging
    current, admin, get_conn, check_origin, page = h["current"], h["admin"], h["get_conn"], h["check_origin"], h["page"]
    check_csrf = h["check_csrf"]
    edit = editor(app)

    def cert_page(request: Request, session: users.Session, status_code: int = 200,
                  error: str | None = None, notice: str | None = None):
        cfg, _ = stage.load()
        code, out = stage.priv("cert-status")
        st = out if not code and isinstance(out, dict) else None
        console = cfg.console or Console()
        known = config.ACME_PROVIDERS.get(console.provider)
        return page(request, "certificate.html", session, status_code, console=console,
                    st=st, providers=config.ACME_PROVIDERS, provider_title=known.title if known else console.provider,
                    error=error, notice=notice)

    def fail(request, session):
        return lambda e: cert_page(request, session, 400, e)

    @app.get("/certificate", response_class=HTMLResponse)
    def cert_view(request: Request, session: users.Session = Depends(current)):
        return cert_page(request, session)

    @app.post("/certificate/settings", dependencies=[Depends(check_origin)])
    def cert_save(request: Request, csrf: str = Form(""), tls: str = Form("self-signed"), name: str = Form(""),
                  provider: str = Form("cloudflare"), staging: str = Form(""), email: str = Form(""),
                  cert: str = Form(""), key: str = Form(""), token: str = Form(""),
                  session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            if tls not in config.CONSOLE_TLS:
                raise FormError("choose how the console gets its certificate")
            # not certificate settings: kept as they were
            docs_public = bool(cfg.console and cfg.console.docs_public)
            allowed_hosts = list(cfg.console.allowed_hosts) if cfg.console else []
            cfg.console = console_from_form(tls, name, provider, staging, email, cert, key)
            if docs_public or allowed_hosts:
                cfg.console = cfg.console or Console()
                cfg.console.docs_public = docs_public
                cfg.console.allowed_hosts = allowed_hosts
        # The token typed with the settings: only for Let's Encrypt, stored for the provider the form names.
        value, chosen = token.strip(), provider or "cloudflare"
        if value and tls != "acme":
            return cert_page(request, session, 400, "a DNS API token belongs to Let's Encrypt: choose it, or leave the token empty")
        step = SecretStep("acme-secret", (chosen,), value, lambda v: acme_secret.check(chosen, v), ("cert.token", chosen))
        return edit(request, session, conn, csrf, "console.tls", fn, "/certificate", fail(request, session), step)

    @app.post("/certificate/token", dependencies=[Depends(check_origin)])
    def cert_token(request: Request, csrf: str = Form(""), token: str = Form(""),
                   session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        """The token's only path: to the helper's stdin, never argv, never the staged config, never back to
        a browser. It is stored for the provider the staged settings name (Cloudflare by default)."""
        check_csrf(session, csrf)
        cfg, _ = stage.load()
        provider = (cfg.console.provider if cfg.console else None) or "cloudflare"
        value = token.strip()
        if not value:
            return cert_page(request, session, 400, "type the token")
        code, out = stage.priv("acme-secret", provider, input=value + "\n")
        if code or not isinstance(out, dict):
            return cert_page(request, session, 400, (out or {}).get("error") or "the root helper did not store the token")
        audit.record(conn, session.user.username, "cert.token", provider)
        return cert_page(request, session, 200, notice="the token is stored on this box")

    @app.post("/certificate/token/remove", dependencies=[Depends(check_origin)])
    def cert_token_remove(request: Request, csrf: str = Form(""),
                          session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        check_csrf(session, csrf)
        cfg, _ = stage.load()
        provider = (cfg.console.provider if cfg.console else None) or "cloudflare"
        code, out = stage.priv("acme-secret", provider, input="\n")
        if code or not isinstance(out, dict):
            return cert_page(request, session, 400, (out or {}).get("error") or "the root helper did not remove the token")
        audit.record(conn, session.user.username, "cert.token", f"{provider} (removed)")
        return cert_page(request, session, 200, notice="the token is removed from this box")

    @app.post("/certificate/renew", dependencies=[Depends(check_origin)])
    def cert_renew(request: Request, csrf: str = Form(""),
                   session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        """Get, renew or re-deploy the certificate of the *applied* settings, now. It can take a minute or
        two (a DNS-01 challenge waits for the record to spread); a failure leaves the served certificate."""
        check_csrf(session, csrf)
        code, out = stage.priv("cert-renew")
        if not isinstance(out, dict):
            return cert_page(request, session, 400, "the root helper did not answer")
        audit.record(conn, session.user.username, "cert.renew", out.get("action") or "failed")
        if code or not out.get("ok"):
            return cert_page(request, session, 400, out.get("error") or "the certificate could not be renewed")
        return cert_page(request, session, 200, notice=DONE.get(out.get("action"), DONE["current"]))
