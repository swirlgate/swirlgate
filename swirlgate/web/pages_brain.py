"""Add-ons → Brain, and the one route the brain itself calls (swirlgate/brain.py has the logic).

  GET  /brain          the page, in three states: no [brain] (what a brain is, and a form that stages the
                       link), [brain] and nobody paired (the link, the certificate's fingerprint, the
                       address the agent uses, *Pair a brain*), paired (state, Unpair). Admins only for
                       the POSTs; a viewer sees the state and never a code.
  POST /brain/link     stage `[[network]]` + `[[zone]]` + `[brain]` (direct) or `[brain]` (lan) together; for a
                       direct link with `install_proxy` ticked and squid missing, `swirlgate-priv
                       brain-proxy-install` runs first (audited `brain.proxy.install`): a direct link with
                       updates on is refused until squid is there
  POST /brain/proxy-install  install the update proxy (squid) for a direct link
  POST /brain/mode     set the mode (management, monitoring, defense) with a reason; no limit (not while offline)
  POST /brain/online   switch the brain online or offline: runtime state like the mode, not staged
  GET  /brain also shows the detection thresholds in force (read-only: they are `[brain.thresholds]` in the file)
  POST /brain/schedule, /brain/grants, /brain/model, /brain/model/remove
                       stage [brain] window and wake_mac, may_enter, defense_minutes and [brain.grants], and
                       [brain.model]. An endpoint outside the network is not staged at once: the page answers
                       with a confirmation that lists what would leave, per mode, from the grants; only the
                       confirm button stages `allow_external = true` (audit `brain.model.external`)
  POST /brain/model/key  the model's API key to `swirlgate-priv brain-model-key` on stdin; never staged,
                       audited without it, never shown again
  POST /brain/code     make a pairing code; it is shown on the page that answers, once
  POST /brain/unpair   delete the pairing; the token dies with it
  POST /brain/pair     no session; JSON {"code", "name", "agent_version"}, body ≤ 4 KiB. The brain's side of
                       pairing: 403 with no detail unless the peer is `[brain] address` and the code is right
                       (a wrong code counts a try); at most 10 requests a minute overall (429). The answer is
                       {"token", "hostname", "version", "updates"}, once (`updates`: {"port": 3128} or null).
"""
from __future__ import annotations

import ipaddress
import json
import socket
import sqlite3
import time

from fastapi import Depends, FastAPI, Form, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse, JSONResponse

from swirlgate import __version__, audit, brain, brain_act, brain_model, brain_reports, config, users
from swirlgate.config import (BRAIN_APIS, BRAIN_MODES, GRANTABLE, Brain, BrainGrants, BrainModel, Config, Network,
                              Zone)
from swirlgate.modules import brain_proxy
from swirlgate.web.pages import FormError, SecretStep, editor

MAX_BODY = 4 * 1024
NO_STORE = {"Cache-Control": "no-store"}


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


SPARE_RANGE = ipaddress.ip_network("198.18.0.0/15")      # the benchmarking range: nobody's own network


def propose_link(cfg: Config) -> tuple[str, str]:
    """The first /30 of 198.18.0.0/15 that overlaps no configured network: (the box's address with its
    prefix, the brain's address). The admin can change both."""
    taken = []
    for n in cfg.networks:
        try:
            if n.interface is not None:
                taken.append(n.interface.network)
        except ValueError:
            continue
    for net in SPARE_RANGE.subnets(new_prefix=30):
        if not any(net.overlaps(t) for t in taken):
            hosts = list(net.hosts())
            return f"{hosts[0]}/30", str(hosts[1])
    return "", ""


def free_ports(cfg: Config) -> list[str]:
    """Ports of the config that no network uses and no VLAN rides on: what a direct link may take."""
    used = {p for n in cfg.networks for p in n.ports} | {v.port for v in cfg.vlans}
    return [p.name for p in cfg.ports if p.name not in used]


def lan_networks(cfg: Config) -> list[str]:
    """Inside networks a `lan` brain can sit on: static, with no gateway and no masquerading zone."""
    out = []
    for n in cfg.networks:
        zone = cfg.zone(n.zone)
        if n.proto == "static" and n.address and not n.gateway and not (zone and zone.masquerade):
            out.append(n.name)
    return out


def permissions(staged: Config) -> dict:
    """The Permissions matrix's state: the staged grants (or the proposal, the first time), may_enter, the clock.
    Editable only once a [brain] section is staged: the permissions are part of it."""
    b = staged.brain
    grants = {m: set(getattr(b.grants, m) if b is not None and b.grants is not None else PROPOSED_GRANTS[m])
              for m in BRAIN_MODES}
    return {"modes": BRAIN_MODES, "grants": grants, "editable": b is not None,
            "may_enter": b.may_enter if b is not None else "defense",
            "defense_minutes": b.defense_minutes if b is not None else 60}


# What a model can be shown, by group. The activity groups are the ones that say what people and devices do.
ACTIVITY = ("devices", "dns", "traffic")
OTHER_READ = ("health", "config", "alerts", "propose")     # propose: the table of alerts by rule
WHERE = {"on-brain": "on the brain", "private": "on your network", "external": "outside your network"}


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
    return b is not None and b.model is not None and config.model_location(b.model.url, b.address) == "external"


def model_view(staged: Config, running: Config | None, sys_root) -> dict | None:
    """The Model section's state, None while no [brain] section is staged (the model is part of it)."""
    b = staged.brain
    if b is None:
        return None
    m = b.model
    where = config.model_location(m.url, b.address) if m is not None else None
    ep = config.model_endpoint(m.url) if m is not None else None
    applied = running.brain.model if running is not None and running.brain is not None else None
    return {"model": m, "where": where, "where_label": WHERE.get(where, ""), "host": ep[0] if ep else None,
            "link": b.link, "applied": applied is not None, "differs": m != applied,
            "key_set": brain_model.is_set(sys_root), "apis": BRAIN_APIS}


def schedule(staged: Config, running: Config | None, now: float) -> dict:
    """The Schedule form's state: the staged window and wake MAC, and the running window's next edge."""
    b = staged.brain
    live = running.brain if running is not None else None
    nxt = brain.next_edge(live.window, now) if live is not None else None
    return {"editable": b is not None, "window": (b.window or "") if b is not None else "",
            "wake_mac": (b.wake_mac or "") if b is not None else "",
            "next": {"edge": nxt[0], "at": nxt[1]} if nxt else None}


def thresholds_view(staged: Config, running: Config | None) -> dict | None:
    """The detection thresholds in force (the running configuration's, else the staged one's: defaults
    when no [brain.thresholds] is set), and whether the staged ones differ. None while no [brain] section exists."""
    live = running.brain if running is not None and running.brain is not None else staged.brain
    if live is None:
        return None
    pick = lambda b: b.thresholds or config.BrainThresholds()      # noqa: E731
    now, later = pick(live), pick(staged.brain) if staged.brain is not None else pick(live)
    return {"now": now, "defaults": config.BrainThresholds(), "differs": now != later,
            "bounds": {k: (low, high) for k, (_, low, high, _why) in config.BRAIN_THRESHOLDS.items()}}


def register(app: FastAPI) -> None:
    h = app.state.helpers
    stage = app.state.staging
    current, admin, get_conn, check_origin, page = h["current"], h["admin"], h["get_conn"], h["check_origin"], h["page"]
    edit = editor(app)

    def brain_page(request: Request, session: users.Session, conn: sqlite3.Connection, status_code: int = 200,
                   error: str | None = None, code: tuple[str, int] | None = None, confirm: dict | None = None,
                   notice: str | None = None):
        running = running_config(stage)
        staged = stage.load()[0]
        row = brain.get(conn)
        now = time.time()
        link = running.brain if running is not None else None
        net = running.network(link.network) if link is not None else None
        view = {"paired": None, "link": link, "doctor": None, "address": None, "fingerprint": None,
                "code": brain.code_state(conn, now) if link is not None and row is None else None,
                "staged_only": staged.brain is not None and link is None and row is None}
        if row is not None:
            ends = brain.defense_ends(row, running) if running is not None else None
            st = brain.state(row, running, now)
            view["paired"] = {"row": row, "alive": brain.alive(row, now),
                              # The switch: the state badge, since when and by whom, whether the agent runs
                              "state": st, "model": brain.model_state(conn, row, running, now),
                              "start_minutes": brain.start_minutes(running), "switched_at": row["online_since"] if row["online"] else row["offline_at"],
                              "switched_by": row["online_by"],
                              "agent_on": st == "offline" and row["last_seen_at"] is not None and brain.alive(row, now),
                              "since": row["last_seen_at"] or row["paired_at"],
                              "mode_since": row["mode_since"] or row["paired_at"], "mode_by": row["mode_by"] or "swirlgate",
                              "defense_ends": ends,
                              # From the ledger, the rows the limit itself counts (this brain's, last rolling hour)
                              "actions": None if link is None else {
                                  "used": brain_act.count_last_hour(conn, f"brain:{row['name']}", now),
                                  "limit": link.actions_per_hour}}
        view["perm"] = permissions(staged)
        view["schedule"] = schedule(staged, running, now)
        if link is not None and row is None:
            c, out = stage.priv("doctor")
            checks = out.get("checks", []) if not c and isinstance(out, dict) else []
            view["doctor"] = next((x for x in checks if x.get("name") == "brain-link"), None)
            view["address"] = f"https://{net.interface.ip}:{config.CONSOLE_PORT}" if net and net.interface else None
            view["fingerprint"] = brain.console_fingerprint(app.state.state_dir)
        form = {}
        if link is None and row is None and not view["staged_only"]:
            box, ip = propose_link(staged)
            form = {"box": box, "ip": ip, "ports": free_ports(staged), "networks": lan_networks(staged)}
        view["model"] = model_view(staged, running, app.state.sys_root)
        view["thresholds"] = thresholds_view(staged, running)
        # The install button while a direct link with updates (staged or running) waits for squid
        squid = brain_proxy.squid_installed(app.state.sys_root)
        view["proxy"] = {"installed": squid,
                         "needed": not squid and (brain_proxy.enabled(staged)
                                                  or (running is not None and brain_proxy.enabled(running))),
                         # The names opted in to resolve inside, as the running config has them
                         "inside": list(link.update_inside_hosts) if link is not None and running is not None
                         and brain_proxy.enabled(running) else []}
        return page(request, "brain.html", session, status_code, v=view, form=form, error=error, new_code=code,
                    confirm=confirm, notice=notice, reports=brain_reports.newest(conn))

    @app.get("/brain", response_class=HTMLResponse)
    def brain_view(request: Request, session: users.Session = Depends(current),
                   conn: sqlite3.Connection = Depends(get_conn)):
        return brain_page(request, session, conn)

    def install_proxy(conn: sqlite3.Connection, session: users.Session) -> str | None:
        """Squid through the root helper; the error to show, or None. Audited whatever the outcome."""
        code, out = stage.priv("brain-proxy-install")
        audit.record(conn, session.user.username, "brain.proxy.install", "ok" if code == 0 else "failed")
        if code or not isinstance(out, dict):
            return "installing the update proxy failed: " + ((out or {}).get("error") or "the root helper did not answer")
        return None

    @app.post("/brain/proxy-install", dependencies=[Depends(check_origin)])
    def brain_proxy_install(request: Request, csrf: str = Form(""), session: users.Session = Depends(admin),
                            conn: sqlite3.Connection = Depends(get_conn)):
        h["check_csrf"](session, csrf)
        err = install_proxy(conn, session)
        if err:
            return brain_page(request, session, conn, 400, err)
        return h["back"]("/brain")

    @app.post("/brain/link", dependencies=[Depends(check_origin)])
    def brain_link(request: Request, csrf: str = Form(""), link: str = Form(""), port: str = Form(""),
                   box_address: str = Form(""), brain_address: str = Form(""), network: str = Form(""),
                   install_proxy_too: str = Form("", alias="install_proxy"),
                   session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        # The update proxy in the same step. Installed first: a direct link with updates on is refused
        # while squid is missing, so staging before the install could never succeed.
        if link == "direct" and install_proxy_too and not brain_proxy.squid_installed(app.state.sys_root):
            h["check_csrf"](session, csrf)
            if stage.load()[0].brain is not None:
                return brain_page(request, session, conn, 400, "a [brain] link is already in the staged configuration")
            err = install_proxy(conn, session)
            if err:
                return brain_page(request, session, conn, 400, err + " (nothing was staged)")

        def fn(cfg: Config):
            if cfg.brain is not None:
                raise FormError("a [brain] link is already in the staged configuration")
            ip = brain_address.strip()
            try:
                ipaddress.IPv4Address(ip)
            except ValueError:
                raise FormError("the brain's address must be an IPv4 address, e.g. 198.51.100.2") from None
            if link == "lan":
                if network not in lan_networks(cfg):
                    raise FormError("pick an inside network with a static address and no gateway")
                cfg.brain = Brain(link="lan", network=network, address=ip)
                return
            if link != "direct":
                raise FormError("pick a link: direct or lan")
            if port not in free_ports(cfg):
                raise FormError("pick a port that no network uses")
            try:
                box = ipaddress.IPv4Interface(box_address.strip())
            except ValueError:
                raise FormError("this box's address on the link must look like 198.18.0.1/30") from None
            name = next(n for n in ["brain"] + [f"brain{i}" for i in range(2, 100)]
                        if cfg.network(n) is None and cfg.zone(n) is None)
            cfg.zones.append(Zone(name=name, input="reject", forward="reject"))
            cfg.networks.append(Network(name=name, ports=[port], zone=name, proto="static", address=str(box)))
            cfg.brain = Brain(link="direct", network=name, address=ip)
        return edit(request, session, conn, csrf, "brain.link", fn, "/brain",
                    lambda e: brain_page(request, session, conn, 400, e))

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
            if cfg.brain is None:
                raise FormError("set up the link first: the schedule is part of the [brain] section")
            cfg.brain.window = window.strip() or None
            cfg.brain.wake_mac = wake_mac.strip().lower() or None
        return edit(request, session, conn, csrf, "brain.schedule", fn, "/brain",
                    lambda e: brain_page(request, session, conn, 400, e))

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
                return brain_page(request, session, conn, 200, confirm={
                    "kind": "grants", "action": "/brain/grants", "fields": fields,
                    "host": config.model_endpoint(before.model.url)[0], "leaks": leaks(before, new_grants),
                    "lan": before.link == "lan"})

        def fn(cfg: Config):
            if cfg.brain is None:
                raise FormError("set up the link first: the permissions are part of the [brain] section")
            try:
                minutes = int(str(form.get("defense_minutes", "")).strip())
            except ValueError:
                raise FormError("defense minutes: a whole number, 10-1440") from None
            cfg.brain.may_enter = str(form.get("may_enter", ""))
            cfg.brain.defense_minutes = minutes
            cfg.brain.grants = BrainGrants(**{m: [g for g in GRANTABLE if form.get(f"g_{m}_{g}")]
                                              for m in BRAIN_MODES})
        return edit(request, session, conn, str(form.get("csrf", "")), "brain.grants", fn, "/brain",
                    lambda e: brain_page(request, session, conn, 400, e))

    @app.post("/brain/model", dependencies=[Depends(check_origin)])
    def brain_model_set(request: Request, csrf: str = Form(""), api: str = Form(""), url: str = Form(""),
                        model: str = Form(""), context_tokens: str = Form("32768"), confirm: str = Form(""),
                        key: str = Form(""), session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        h["check_csrf"](session, csrf)
        staged = stage.load()[0]
        fields = {"api": api, "url": url.strip(), "model": model.strip(), "context_tokens": context_tokens.strip()}
        try:
            tokens = int(fields["context_tokens"])
        except ValueError:
            return brain_page(request, session, conn, 400, "context tokens: a whole number, 4096-2000000")
        if staged.brain is None:
            return brain_page(request, session, conn, 400, "set up the link first: the model is part of the [brain] section")
        where = config.model_location(fields["url"], staged.brain.address)
        host = (config.model_endpoint(fields["url"]) or ("",))[0]
        old = staged.brain.model
        already = old is not None and old.allow_external and config.model_endpoint(old.url) == config.model_endpoint(fields["url"])
        secret = key.strip()
        try:
            if secret:
                brain_model.check(secret)
        except ValueError as e:
            return brain_page(request, session, conn, 400, f"the secret was refused, nothing was staged: {e}")
        if where == "external" and not confirm and not already:
            # The key is not carried over in a hidden field: the confirmation asks for it again.
            return brain_page(request, session, conn, 200, confirm={
                "kind": "model", "action": "/brain/model", "host": host, "leaks": leaks(staged.brain),
                "fields": [*fields.items(), ("confirm", "on")], "lan": staged.brain.link == "lan",
                "ask_key": bool(secret)})

        def fn(cfg: Config):
            cfg.brain.model = BrainModel(api=fields["api"], url=fields["url"], model=fields["model"],
                                         context_tokens=tokens, allow_external=where == "external",
                                         temperature=old.temperature if old is not None else 0.2)
        step = SecretStep("brain-model-key", (), secret, brain_model.check, ("brain.model.key", "set"))
        resp = edit(request, session, conn, csrf, "brain.model", fn, "/brain",
                    lambda e: brain_page(request, session, conn, 400, e), step)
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
        return edit(request, session, conn, csrf, "brain.model.remove", fn, "/brain",
                    lambda e: brain_page(request, session, conn, 400, e))

    @app.post("/brain/model/key", dependencies=[Depends(check_origin)])
    def brain_model_key(request: Request, csrf: str = Form(""), key: str = Form(""), remove: str = Form(""),
                        session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        """The key's only path: the helper's stdin. Not argv, not the staged config, not an audit row, not a page."""
        h["check_csrf"](session, csrf)
        staged = stage.load()[0]
        if staged.brain is None or staged.brain.model is None:
            return brain_page(request, session, conn, 400, "set the model first: the key belongs to the model")
        line = "" if remove else key.strip()
        if not remove and not line:
            return brain_page(request, session, conn, 400, "type the key")
        code, out = stage.priv("brain-model-key", input=line + "\n")
        if code or not isinstance(out, dict):
            return brain_page(request, session, conn, 400, (out or {}).get("error") or "the root helper did not store the key")
        audit.record(conn, session.user.username, "brain.model.key", "removed" if remove else "set")
        return brain_page(request, session, conn, 200, notice="the key was removed from this box" if remove
                          else "the key is stored on this box; it is shown nowhere")

    @app.post("/brain/code", dependencies=[Depends(check_origin)])
    def brain_code(request: Request, csrf: str = Form(""), session: users.Session = Depends(admin),
                   conn: sqlite3.Connection = Depends(get_conn)):
        h["check_csrf"](session, csrf)
        running = running_config(stage)
        try:
            if running is None:
                raise brain.BrainError("the running configuration cannot be read")
            made = brain.make_code(conn, running, actor=session.user.username)
        except brain.BrainError as e:
            return brain_page(request, session, conn, 400, str(e))
        return brain_page(request, session, conn, 200, code=made)

    @app.post("/brain/unpair", dependencies=[Depends(check_origin)])
    def brain_unpair(request: Request, csrf: str = Form(""), session: users.Session = Depends(admin),
                     conn: sqlite3.Connection = Depends(get_conn)):
        h["check_csrf"](session, csrf)
        try:
            brain.unpair(conn, actor=session.user.username)
        except brain.BrainError as e:
            return brain_page(request, session, conn, 400, str(e))
        return h["back"]("/brain")

    @app.post("/brain/pair")
    async def brain_pair(request: Request, conn: sqlite3.Connection = Depends(get_conn)):
        peer = request.client.host if request.client else None
        cfg = running_config(stage)
        refused = JSONResponse({"error": "refused"}, status_code=403, headers=NO_STORE)
        # Who is asking comes first: anyone else gets the same bare 403 and uses none of the rate.
        if cfg is None or cfg.brain is None or not brain.same_address(peer, cfg.brain.address):
            return refused
        if not app.state.brain_throttle.allow("brain.pair", brain.PAIR_PER_MINUTE, time.time()):
            return JSONResponse({"error": "too many requests"}, status_code=429, headers={**NO_STORE, "Retry-After": "60"})
        body = await request.body()
        if len(body) > MAX_BODY:
            return JSONResponse({"error": "request too large"}, status_code=413, headers=NO_STORE)
        try:
            data = json.loads(body)
        except ValueError:
            data = None
        if not isinstance(data, dict):
            return JSONResponse({"error": "a JSON object with code, name and agent_version"}, status_code=400,
                                headers=NO_STORE)
        try:
            token = brain.pair(conn, cfg, peer, data.get("code"), data.get("name"), data.get("agent_version"))
        except brain.PairRefused:
            return refused
        except brain.BadRequest as e:
            return JSONResponse({"error": str(e)}, status_code=400, headers=NO_STORE)
        try:                                            # the MAC it paired from, while the session is fresh
            await run_in_threadpool(brain.learn_mac, conn, cfg, stage.priv)
        except Exception:                               # noqa: BLE001 — the pairing stands; doctor brain-host says so
            pass
        return JSONResponse({"token": token, "hostname": cfg.system.hostname or socket.gethostname(),
                             "version": __version__, "updates": brain_proxy.answer(cfg)}, headers=NO_STORE)
