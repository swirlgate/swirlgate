"""The Brain menu (swirlgate/brain.py has the logic). Admins only for the POSTs; a viewer sees the state.

  GET  /brain          Status: with the brain switched off, how to switch it on; switched on, its state, the two switches
                       and the mode; the detection thresholds
  GET  /brain/model, /brain/permissions, /brain/schedule, /brain/reports
                       the settings, a page each, and what the brain wrote down. They are there while the brain is
                       switched off, because it can be switched on only once a [brain] section is applied. Without the
                       AI add-on all five only say what is missing
  POST /brain/on, /brain/off
                       switch the brain on or off: the root helper's addon-install and addon-remove for the add-on
                       `brain` (its package, its pairing, its service), audited like any add-on
  POST /brain/mode     set the mode (management, monitoring, defense) with a reason; no limit (not while offline)
  POST /brain/online   switch the brain online or offline: runtime state like the mode, not staged
  POST /brain/schedule, /brain/grants, /brain/model, /brain/model/remove
                       stage [brain] window and wake_mac, may_enter, defense_minutes, incident_reads and [brain.grants], and
                       [brain.model]. An endpoint outside the network is not staged at once: the page answers
                       with a confirmation that lists what would leave, per mode, from the grants; only the
                       confirm button stages `allow_external = true` (audit `brain.model.external`). The first of
                       these forms makes the [brain] section
  POST /brain/model/measure  ask the agent to measure the applied model (swirlgate/brain_score.py); one outside the
                       network is confirmed first, because its calls are paid. Runtime state, nothing is staged
  POST /brain/model/key  the model's API key to `swirlgate-priv brain-model-key` on stdin; never staged,
                       audited without it, never shown again
"""
from __future__ import annotations

import json
import sqlite3
import time

from fastapi import Depends, FastAPI, Form, Request
from fastapi.responses import HTMLResponse

from swirlgate import audit, brain, brain_act, brain_model, brain_reports, brain_score, config, mcp, users
from swirlgate.addons import ai
from swirlgate.config import BRAIN_APIS, BRAIN_MODES, GRANTABLE, Brain, BrainGrants, BrainModel, Config
from swirlgate.web.pages import FormError, SecretStep, editor
from swirlgate.web.pages_devices import named_in


def running_config(stage) -> config.Config | None:
    """The running config as the console reads it; None when it cannot be read or does not parse."""
    try:
        return config.loads(stage.running_text())[0]
    except (OSError, ValueError):
        return None


# What the Permissions form shows the first time, before there are any [brain.grants]: the defaults the
# console proposes. It is a form's starting point, not a default of the config: absent grants grant nothing.
PROPOSED_GRANTS = {
    "management": ["health", "config", "alerts", "notify", "maintain"],
    "monitoring": ["health", "config", "alerts", "notify", "maintain", "devices", "dns", "traffic"],
    "defense": ["health", "config", "alerts", "notify", "maintain", "devices", "dns", "traffic", "block", "isolate"],
}


def section(cfg: Config) -> Brain:
    """The staged [brain], made with every default when there is none yet: any form of these pages may be the first."""
    if cfg.brain is None:
        cfg.brain = Brain()
    return cfg.brain


def permissions(staged: Config) -> dict:
    """The Permissions form's state: the staged grants (or the proposal, the first time), may_enter, the clock, and the
    consent to share a triggered device's logs with the numbers that trigger."""
    b = staged.brain
    grants = {m: set(getattr(b.grants, m) if b is not None and b.grants is not None else PROPOSED_GRANTS[m])
              for m in BRAIN_MODES}
    return {"modes": BRAIN_MODES, "grants": grants, "staged": b is not None and b.grants is not None,
            "may_enter": b.may_enter if b is not None else "defense",
            "defense_minutes": b.defense_minutes if b is not None else 60,
            "incident_reads": b is not None and b.incident_reads, "bar": mcp.INCIDENT_ALERTS, "minutes": mcp.INCIDENT_MINUTES,
            # who else gets a triggered device's logs: the model's host, when it is outside the network
            "external_host": config.model_endpoint(b.model.url)[0] if is_external(b) else None}


# What a model can be shown, by group. The activity groups are the ones that say what people and devices do.
ACTIVITY = ("devices", "dns", "traffic")
OTHER_READ = ("health", "config", "alerts", "propose")     # propose: the table of alerts by rule
WHERE = {"on-box": "on this box", "private": "on your network", "external": "outside your network"}


def leaks(brain_cfg: Brain | None, grants: dict[str, list[str]] | None = None) -> list[dict]:
    """What the model would be shown in each mode: [{mode, activity, other}] for the modes that have any
    read group. `grants` (mode -> groups) overrides the config's, for a form that is not saved yet."""
    if grants is None:
        g = brain_cfg.grants if brain_cfg is not None else None
        grants = {m: list(getattr(g, m)) for m in BRAIN_MODES} if g is not None else {m: [] for m in BRAIN_MODES}
    out = []
    for m in BRAIN_MODES:
        activity = [x for x in ACTIVITY if x in grants.get(m, [])]
        other = [x for x in OTHER_READ if x in grants.get(m, [])]
        if activity or other:
            out.append({"mode": m, "activity": activity, "other": other})
    return out


def is_external(b: Brain | None) -> bool:
    return b is not None and b.model is not None and config.model_location(b.model.url) == "external"


def model_view(staged: Config, running: Config | None, sys_root) -> dict:
    """The Model section's state."""
    m = staged.brain.model if staged.brain is not None else None
    where = config.model_location(m.url) if m is not None else None
    ep = config.model_endpoint(m.url) if m is not None else None
    # Only a config from before the refusal can hold such a URL. The address alone does not tell the box's own ones.
    refused = config.model_refusal(staged, m.url) if m is not None else None
    if refused is not None and where is not None:
        where = "on-box"
    applied = running.brain.model if running is not None and running.brain is not None else None
    return {"model": m, "where": where, "where_label": WHERE.get(where, ""), "host": ep[0] if ep else None,
            "refused": refused, "by_name": ep is not None and config.model_address(ep[0]) is None,
            "applied": applied is not None, "differs": m != applied,
            "key_set": brain_model.is_set(sys_root), "apis": BRAIN_APIS}


def schedule(staged: Config, running: Config | None, now: float) -> dict:
    """The Schedule form's state: the staged window and wake MAC, and the running window's next edge."""
    b = staged.brain
    live = running.brain if running is not None else None
    nxt = brain.next_edge(live.window, now) if live is not None else None
    return {"window": (b.window or "") if b is not None else "",
            "wake_mac": (b.wake_mac or "") if b is not None else "",
            "next": {"edge": nxt[0], "at": nxt[1]} if nxt else None}


def thresholds_view(staged: Config, running: Config | None) -> dict:
    """The detection thresholds in force (the running configuration's, else the staged one's; the defaults when no
    [brain.thresholds] is set), and whether the staged ones differ."""
    def of(b: Brain | None) -> config.BrainThresholds:
        return b.thresholds if b is not None and b.thresholds is not None else config.BrainThresholds()
    live = running.brain if running is not None and running.brain is not None else staged.brain
    now = of(live)
    return {"now": now, "defaults": config.BrainThresholds(), "differs": staged.brain is not None and now != of(staged.brain),
            "bounds": {k: (low, high) for k, (_, low, high, _why) in config.BRAIN_THRESHOLDS.items()}}


TEMPLATE_OF = {"/brain": "brain.html", "/brain/model": "brain_model.html", "/brain/permissions": "brain_permissions.html",
               "/brain/schedule": "brain_schedule.html", "/brain/reports": "brain_reports.html"}


def register(app: FastAPI) -> None:
    h = app.state.helpers
    stage = app.state.staging
    current, admin, get_conn, check_origin, page = h["current"], h["admin"], h["get_conn"], h["check_origin"], h["page"]
    edit = editor(app)

    def brain_page(request: Request, session: users.Session, conn: sqlite3.Connection, status_code: int = 200,
                   error: str | None = None, confirm: dict | None = None, notice: str | None = None, at: str = "/brain"):
        """The page at `at`; a form's POST answers with the page the form is on."""
        if not ai.installed(app.state.sys_root):
            return page(request, TEMPLATE_OF[at], session, status_code, page_path=at, absent=True)
        running = running_config(stage)
        staged = stage.load()[0]
        row = brain.get(conn)
        now = time.time()
        live = running.brain if running is not None else None
        view = {"paired": None, "section": live is not None, "staged": staged.brain is not None,
                "installed": "brain" in h["installed_addons"](), "ended": brain.ended(conn) if row is None else None}
        if row is not None:
            ends = brain.defense_ends(row, running) if running is not None else None
            st = brain.state(row, running, now)
            view["paired"] = {"row": row, "alive": brain.alive(row, now),
                              # The switch: the state badge, since when and by whom, whether the agent runs
                              "state": st, "model": brain.model_state(conn, row, running, now),
                              "start_minutes": brain.start_minutes(running),
                              "fallback": live.fallback if live is not None else "act", "switched_at": row["online_since"] if row["online"] else row["offline_at"],
                              "switched_by": row["online_by"],
                              "agent_on": st == "offline" and row["last_seen_at"] is not None and brain.alive(row, now),
                              "since": row["last_seen_at"] or row["paired_at"],
                              "mode_since": row["mode_since"] or row["paired_at"], "mode_by": row["mode_by"] or "swirlgate",
                              "defense_ends": ends,
                              # From the ledger, the rows the limit itself counts (this brain's, last rolling hour)
                              "actions": None if live is None else {
                                  "used": brain_act.count_last_hour(conn, f"brain:{row['name']}", now),
                                  "limit": live.actions_per_hour}}
        view["perm"] = permissions(staged)
        view["schedule"] = schedule(staged, running, now)
        view["model"] = model_view(staged, running, app.state.sys_root)
        view["score"] = brain_score.view(conn, running, now)
        view["thresholds"] = thresholds_view(staged, running)
        reports = brain_reports.newest(conn) if at == "/brain/reports" else []
        return page(request, TEMPLATE_OF[at], session, status_code, page_path=at, v=view, error=error, confirm=confirm,
                    notice=notice, reports=reports,
                    devices={r["id"]: named_in(running, f"{r['title']}\n{r['body']}") for r in reports} if running else {})

    @app.get("/brain", response_class=HTMLResponse)
    @app.get("/brain/model", response_class=HTMLResponse)
    @app.get("/brain/permissions", response_class=HTMLResponse)
    @app.get("/brain/schedule", response_class=HTMLResponse)
    @app.get("/brain/reports", response_class=HTMLResponse)
    def brain_view(request: Request, session: users.Session = Depends(current),
                   conn: sqlite3.Connection = Depends(get_conn)):
        return brain_page(request, session, conn, at=request.url.path)

    def switch(request: Request, session: users.Session, conn: sqlite3.Connection, verb: str, action: str):
        """On and off are the add-on's install and removal (swirlgate/addons/install.py), with their audit rows. The
        helper is told who asked: it writes the pairing's own row and the notification."""
        code, out = stage.priv(verb, "brain", input=session.user.username + "\n")
        audit.record(conn, session.user.username, action, "brain")
        h["installed_addons"](force=True)
        out = out if isinstance(out, dict) else {}
        if code:
            return brain_page(request, session, conn, 400, out.get("error") or "the root helper did not answer")
        if out.get("warning"):
            return brain_page(request, session, conn, notice=out["warning"])
        return h["back"]("/brain")

    @app.post("/brain/on", dependencies=[Depends(check_origin)])
    def brain_on(request: Request, csrf: str = Form(""), session: users.Session = Depends(admin),
                 conn: sqlite3.Connection = Depends(get_conn)):
        h["check_csrf"](session, csrf)
        return switch(request, session, conn, "addon-install", "addon.install")

    @app.post("/brain/off", dependencies=[Depends(check_origin)])
    def brain_off(request: Request, csrf: str = Form(""), session: users.Session = Depends(admin),
                  conn: sqlite3.Connection = Depends(get_conn)):
        h["check_csrf"](session, csrf)
        return switch(request, session, conn, "addon-remove", "addon.remove")

    @app.post("/brain/mode", dependencies=[Depends(check_origin)])
    def brain_mode(request: Request, csrf: str = Form(""), mode: str = Form(""), reason: str = Form(""),
                   session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        h["check_csrf"](session, csrf)
        try:
            brain.set_mode(conn, running_config(stage) or Config(), mode, reason, actor=session.user.username,
                           by_brain=False)
        except brain.BrainError as e:
            return brain_page(request, session, conn, 400, str(e))
        return h["back"]("/brain")

    @app.post("/brain/online", dependencies=[Depends(check_origin)])
    def brain_online(request: Request, csrf: str = Form(""), online: str = Form(""),
                     session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        h["check_csrf"](session, csrf)
        if online not in ("0", "1"):
            return brain_page(request, session, conn, 400, "pick online or offline")
        try:
            brain.set_online(conn, running_config(stage), online == "1", actor=session.user.username,
                             reason="console", state_dir=app.state.state_dir)
        except brain.BrainError as e:
            return brain_page(request, session, conn, 400, str(e))
        return h["back"]("/brain")

    @app.post("/brain/schedule", dependencies=[Depends(check_origin)])
    def brain_schedule(request: Request, csrf: str = Form(""), window: str = Form(""), wake_mac: str = Form(""),
                       session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            b = section(cfg)
            b.window = window.strip() or None
            b.wake_mac = wake_mac.strip().lower() or None
        return edit(request, session, conn, csrf, "brain.schedule", fn, "/brain/schedule",
                    lambda e: brain_page(request, session, conn, 400, e, at="/brain/schedule"))

    @app.post("/brain/grants", dependencies=[Depends(check_origin)])
    async def brain_grants(request: Request, session: users.Session = Depends(admin),
                           conn: sqlite3.Connection = Depends(get_conn)):
        form = await request.form()
        new_grants = {m: [g for g in GRANTABLE if form.get(f"g_{m}_{g}")] for m in BRAIN_MODES}
        before = stage.load()[0].brain
        if is_external(before) and not form.get("confirm_external"):
            old = before.grants
            added = [g for m in BRAIN_MODES for g in ACTIVITY
                     if g in new_grants[m] and (old is None or g not in getattr(old, m))]
            if added:
                fields = [(f"g_{m}_{g}", "on") for m in BRAIN_MODES for g in new_grants[m]]
                fields += [("may_enter", str(form.get("may_enter", ""))),
                           ("defense_minutes", str(form.get("defense_minutes", ""))), ("confirm_external", "on")]
                fields += [("incident_reads", "on")] if form.get("incident_reads") else []
                return brain_page(request, session, conn, 200, confirm={
                    "kind": "grants", "action": "/brain/grants", "fields": fields,
                    "host": config.model_endpoint(before.model.url)[0], "leaks": leaks(before, new_grants),
                    "incident": bool(form.get("incident_reads"))}, at="/brain/permissions")

        def fn(cfg: Config):
            try:
                minutes = int(str(form.get("defense_minutes", "")).strip())
            except ValueError:
                raise FormError("defense minutes: a whole number, 10-1440") from None
            b = section(cfg)
            b.may_enter = str(form.get("may_enter", ""))
            b.defense_minutes = minutes
            b.grants = BrainGrants(**new_grants)
            b.incident_reads = bool(form.get("incident_reads"))      # ticking the box is the owner's consent
        return edit(request, session, conn, str(form.get("csrf", "")), "brain.grants", fn, "/brain/permissions",
                    lambda e: brain_page(request, session, conn, 400, e, at="/brain/permissions"))

    @app.post("/brain/model", dependencies=[Depends(check_origin)])
    def brain_model_set(request: Request, csrf: str = Form(""), api: str = Form(""), url: str = Form(""),
                        model: str = Form(""), context_tokens: str = Form("32768"), confirm: str = Form(""),
                        key: str = Form(""), request_fields: str = Form(""), has_request: str = Form(""),
                        session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        h["check_csrf"](session, csrf)
        staged = stage.load()[0]
        fields = {"api": api, "url": url.strip(), "model": model.strip(), "context_tokens": context_tokens.strip()}
        # `request`: a JSON object in one field. An emptied field and a form without it arrive alike, so the form says by a
        # hidden field that it showed this one; without that the table the config holds is kept.
        typed = None
        if has_request:
            fields |= {"request_fields": request_fields.strip(), "has_request": "1"}
            try:
                typed = json.loads(request_fields) if request_fields.strip() else {}
            except ValueError:
                typed = None
            if not isinstance(typed, dict):
                return brain_page(request, session, conn, 400, 'request fields: a JSON object such as {"reasoning_budget_tokens": 1024}, '
                                                               "or nothing", at="/brain/model")
        try:
            tokens = int(fields["context_tokens"])
        except ValueError:
            return brain_page(request, session, conn, 400, "context tokens: a whole number, 4096-2000000", at="/brain/model")
        where = config.model_location(fields["url"])
        host = (config.model_endpoint(fields["url"]) or ("",))[0]
        old = staged.brain.model if staged.brain is not None else None
        already = old is not None and old.allow_external and config.model_endpoint(old.url) == config.model_endpoint(fields["url"])
        secret = key.strip()
        try:
            if secret:
                brain_model.check(secret)
        except ValueError as e:
            return brain_page(request, session, conn, 400, f"the secret was refused, nothing was staged: {e}", at="/brain/model")
        if where == "external" and not confirm and not already:
            # The key is not carried over in a hidden field: the confirmation asks for it again.
            return brain_page(request, session, conn, 200, confirm={
                "kind": "model", "action": "/brain/model", "host": host, "leaks": leaks(staged.brain),
                "incident": staged.brain is not None and staged.brain.incident_reads,
                "fields": [*fields.items(), ("confirm", "on")], "ask_key": bool(secret)}, at="/brain/model")

        def fn(cfg: Config):
            section(cfg).model = BrainModel(api=fields["api"], url=fields["url"], model=fields["model"],
                                           context_tokens=tokens, allow_external=where == "external",
                                           temperature=old.temperature if old is not None else 0.2,
                                           powers=old.powers if old is not None else "measured",
                                           request=typed if typed is not None else dict(old.request) if old is not None else {})
        step = SecretStep("brain-model-key", (), secret, brain_model.check, ("brain.model.key", "set"))
        resp = edit(request, session, conn, csrf, "brain.model", fn, "/brain/model",
                    lambda e: brain_page(request, session, conn, 400, e, at="/brain/model"), step)
        if where == "external" and resp.status_code in (302, 303):
            audit.record(conn, session.user.username, "brain.model.external", host)
        return resp

    @app.post("/brain/model/remove", dependencies=[Depends(check_origin)])
    def brain_model_remove(request: Request, csrf: str = Form(""), session: users.Session = Depends(admin),
                           conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            if cfg.brain is None or cfg.brain.model is None:
                raise FormError("no model is staged")
            cfg.brain.model = None
        return edit(request, session, conn, csrf, "brain.model.remove", fn, "/brain/model",
                    lambda e: brain_page(request, session, conn, 400, e, at="/brain/model"))

    @app.post("/brain/model/measure", dependencies=[Depends(check_origin)])
    def brain_model_measure(request: Request, csrf: str = Form(""), confirm: str = Form(""),
                            session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        h["check_csrf"](session, csrf)
        running, now = running_config(stage), time.time()
        if (why := brain_score.refusal(conn, running, now)) is not None:
            return brain_page(request, session, conn, 400, why, at="/brain/model")
        m = running.brain.model
        if brain_score.outside(m) and not confirm:
            return brain_page(request, session, conn, 200, confirm={
                "kind": "measure", "host": config.model_endpoint(m.url)[0], "calls": brain_score.CALLS}, at="/brain/model")
        try:
            brain_score.ask(conn, running, actor=session.user.username, now=now)
        except brain_score.ScoreError as e:
            return brain_page(request, session, conn, 400, str(e), at="/brain/model")
        return h["back"]("/brain/model")

    @app.post("/brain/model/key", dependencies=[Depends(check_origin)])
    def brain_model_key(request: Request, csrf: str = Form(""), key: str = Form(""), remove: str = Form(""),
                        session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        """The key's only path: the helper's stdin. Not argv, not the staged config, not an audit row, not a page."""
        h["check_csrf"](session, csrf)
        staged = stage.load()[0]
        if staged.brain is None or staged.brain.model is None:
            return brain_page(request, session, conn, 400, "set the model first: the key belongs to the model", at="/brain/model")
        line = "" if remove else key.strip()
        if not remove and not line:
            return brain_page(request, session, conn, 400, "type the key", at="/brain/model")
        code, out = stage.priv("brain-model-key", input=line + "\n")
        if code or not isinstance(out, dict):
            return brain_page(request, session, conn, 400, (out or {}).get("error") or "the root helper did not store the key", at="/brain/model")
        audit.record(conn, session.user.username, "brain.model.key", "removed" if remove else "set")
        return brain_page(request, session, conn, 200, notice="the key was removed from this box" if remove
                          else "the key is stored on this box; it is shown nowhere", at="/brain/model")
