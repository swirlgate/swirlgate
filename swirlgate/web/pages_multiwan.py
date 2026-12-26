"""Network → Multi-WAN: several uplinks used together.

The settings (`[multiwan]`, each uplink's weight and priority, each inside network's pin) are ordinary config, staged
like every other edit (Changes → Apply → Confirm) and checked by `config.validate` inside `edit`. The live table (each
uplink's state, since when, address, last probe, share and traffic) is swirlgate-multiwan.service's own state, read
through `priv("multiwan-status")`; it is what runs now, not what is staged.
"""
from __future__ import annotations

import sqlite3

from fastapi import Depends, FastAPI, Form, Request
from fastapi.responses import HTMLResponse

from swirlgate import config, users
from swirlgate.config import Config, Multiwan, MultiwanRule
from swirlgate.web.pages import FormError, editor


def rule_summary(r: MultiwanRule) -> str:
    """What a rule matches, in a line: the source, the destination, the service."""
    parts = []
    for label, value in (("network", r.network), ("device", r.host), ("MAC", r.src_mac), ("from", r.src_ip),
                         ("to", r.dest)):
        if value:
            parts.append(f"{label} {value}")
    if r.domains:
        parts.append("names " + ", ".join(r.domains))
    if r.proto:
        parts.append(f"{r.proto} {r.dest_port}" if r.dest_port else r.proto)
    return "; ".join(parts)


def whole(text: str, what: str) -> int | None:
    """A number typed in a form, None when the field was left empty."""
    text = (text or "").strip()
    if not text:
        return None
    try:
        return int(text)
    except ValueError:
        raise FormError(f"{what} must be a whole number") from None


def switch_off(cfg: Config) -> None:
    """Take [multiwan] out with every per-network key that means nothing without it; what is left of one would be
    refused by the validation."""
    cfg.multiwan = None
    for n in cfg.networks:
        n.weight = n.priority = n.uplink = n.fallback = n.restricted = None


def register(app: FastAPI) -> None:
    h = app.state.helpers
    stage = app.state.staging
    current, admin, get_conn, check_origin, page = h["current"], h["admin"], h["get_conn"], h["check_origin"], h["page"]
    edit = editor(app)

    def multiwan_page(request: Request, session: users.Session, status_code: int = 200, error: str | None = None,
                      form: dict | None = None):
        cfg, _ = stage.load()
        ups = config.uplinks(cfg)
        code, out = stage.priv("multiwan-status")
        live = out if not code and isinstance(out, dict) else None
        up_names = {n.name for n in ups}
        inside = [n for n in cfg.networks if n.name not in up_names and n.proto != "none"]
        live_rules = {r.get("name"): r for r in (live or {}).get("rules", []) if isinstance(r, dict)}
        rules = [{"rule": r, "live": live_rules.get(r.name), "fallback": config.multiwan_rule_fallback(r),
                  "what": rule_summary(r), "chain": " → ".join(config.multiwan_rule_uplinks(r))} for r in (cfg.multiwan.rule if cfg.multiwan else [])]
        edit_name = request.query_params.get("edit")
        editing = next((r for r in (cfg.multiwan.rule if cfg.multiwan else []) if r.name == edit_name), None)
        return page(request, "multiwan.html", session, status_code, mw=cfg.multiwan, uplinks=ups, inside=inside,
                    live=live, rules=rules, editing=editing, hosts=cfg.hosts, form=form,
                    targets=", ".join(cfg.multiwan.probe_targets if cfg.multiwan else config.MULTIWAN_PROBE_TARGETS),
                    defaults=Multiwan(), error=error)

    def fail(request, session):
        return lambda e: multiwan_page(request, session, 400, e)

    @app.get("/multiwan", response_class=HTMLResponse)
    def multiwan_view(request: Request, session: users.Session = Depends(current)):
        return multiwan_page(request, session)

    @app.post("/multiwan", dependencies=[Depends(check_origin)])
    async def multiwan_save(request: Request, session: users.Session = Depends(admin),
                            conn: sqlite3.Connection = Depends(get_conn)):
        form = await request.form()

        def field(name: str, default: str = "") -> str:
            v = form.get(name)
            return v if isinstance(v, str) else default

        def fn(cfg: Config):
            # cleared first, so "off" and "failover" never leave a per-network key that the validation would refuse
            # for the section being gone or the mode having no use for it
            before = cfg.multiwan
            switch_off(cfg)
            if not field("enabled"):
                return
            mode = field("mode", "balance")
            targets = [t.strip() for t in field("probe_targets").replace("\n", ",").split(",") if t.strip()]
            cfg.multiwan = Multiwan(
                mode=mode, sticky=bool(field("sticky")) and mode == "balance",
                probe_targets=targets or list(config.MULTIWAN_PROBE_TARGETS),
                probe_interval=whole(field("probe_interval"), "the probe interval") or Multiwan().probe_interval,
                down_after=whole(field("down_after"), "failed rounds") or Multiwan().down_after,
                up_after=whole(field("up_after"), "good rounds") or Multiwan().up_after,
                restricted_probe_interval=whole(field("restricted_probe_interval"), "the restricted probe interval")
                or Multiwan().restricted_probe_interval,
                rule=list(before.rule) if before is not None else [])
            ups = {n.name for n in config.uplinks(cfg)}
            for n in cfg.networks:
                if n.name in ups:
                    n.restricted = True if field(f"restricted_{n.name}") else None
                    if mode == "balance" and not n.restricted:
                        n.weight = whole(field(f"weight_{n.name}"), f"the weight of {n.name}")
                    n.priority = whole(field(f"priority_{n.name}"), f"the priority of {n.name}")
                else:
                    pin = field(f"pin_{n.name}")
                    if pin:
                        n.uplink = pin
                        n.fallback = field(f"fallback_{n.name}") or None
        return edit(request, session, conn, field("csrf"), "multiwan", fn, "/multiwan", fail(request, session))


    def rule_of(form, old: MultiwanRule | None = None) -> MultiwanRule:
        """A rule from the add and the edit form; an empty field is unset."""
        def f(name: str) -> str | None:
            v = form.get(name)
            return v.strip() or None if isinstance(v, str) else None
        domains = [d.strip().lower() for d in (f("domains") or "").replace("\n", ",").split(",") if d.strip()]
        first, then = f("uplink") or "", f("uplink2")
        return MultiwanRule(name=(f("name") or "").lower(), uplink=[first, then] if then else first, fallback=f("fallback"),
                            network=f("network"), host=f("host"), src_mac=(f("src_mac") or "").lower() or None,
                            src_ip=f("src_ip"), dest=f("dest"), domains=domains, proto=f("proto"),
                            dest_port=f("dest_port"))

    def need_section(cfg: Config) -> Multiwan:
        if cfg.multiwan is None:
            raise FormError("turn Multi-WAN on first (the settings below); a rule needs the uplinks to be used together")
        return cfg.multiwan

    @app.post("/multiwan/rules/add", dependencies=[Depends(check_origin)])
    async def rule_add(request: Request, session: users.Session = Depends(admin),
                       conn: sqlite3.Connection = Depends(get_conn)):
        form = await request.form()

        def fn(cfg: Config):
            mw = need_section(cfg)
            r = rule_of(form)
            if any(x.name == r.name for x in mw.rule):
                raise FormError(f"a rule named '{r.name}' already exists")
            mw.rule.append(r)
        return edit(request, session, conn, str(form.get("csrf") or ""), "multiwan.rule.add", fn, "/multiwan",
                    lambda e: multiwan_page(request, session, 400, e, dict(form)))

    @app.post("/multiwan/rules/{old}/edit", dependencies=[Depends(check_origin)])
    async def rule_edit(request: Request, old: str, session: users.Session = Depends(admin),
                        conn: sqlite3.Connection = Depends(get_conn)):
        form = await request.form()

        def fn(cfg: Config):
            mw = need_section(cfg)
            i = next((i for i, x in enumerate(mw.rule) if x.name == old), None)
            if i is None:
                raise FormError(f"no rule named '{old}'")
            mw.rule[i] = rule_of(form)           # the rule keeps its place in the order
        return edit(request, session, conn, str(form.get("csrf") or ""), "multiwan.rule.edit", fn, "/multiwan",
                    lambda e: multiwan_page(request, session, 400, e, dict(form)))

    @app.post("/multiwan/rules/{name}/delete", dependencies=[Depends(check_origin)])
    def rule_delete(request: Request, name: str, csrf: str = Form(""), session: users.Session = Depends(admin),
                    conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            mw = need_section(cfg)
            if not any(x.name == name for x in mw.rule):
                raise FormError(f"no rule named '{name}'")
            mw.rule = [x for x in mw.rule if x.name != name]
        return edit(request, session, conn, csrf, "multiwan.rule.delete", fn, "/multiwan",
                    lambda e: multiwan_page(request, session, 400, e))

    @app.post("/multiwan/rules/{name}/move", dependencies=[Depends(check_origin)])
    def rule_move(request: Request, name: str, csrf: str = Form(""), direction: str = Form(""),
                  session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            mw = need_section(cfg)
            i = next((i for i, x in enumerate(mw.rule) if x.name == name), None)
            if i is None:
                raise FormError(f"no rule named '{name}'")
            j = i - 1 if direction == "up" else i + 1 if direction == "down" else i
            if 0 <= j < len(mw.rule):
                mw.rule[i], mw.rule[j] = mw.rule[j], mw.rule[i]
        return edit(request, session, conn, csrf, "multiwan.rule.move", fn, "/multiwan",
                    lambda e: multiwan_page(request, session, 400, e))
