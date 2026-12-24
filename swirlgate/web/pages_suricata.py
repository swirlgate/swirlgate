"""The Suricata page: what the add-on watches, and the alerts it has raised.

The settings live in `cfg.extra["suricata"]` (a plain dict owned by the add-on module), so this page
edits it the same way the other pages edit their part of the Config: through `edit`, which runs the
module's own validation before anything is staged.

The add-on is installed or not according to the root helper (`priv("addons")`), and the alerts come
from the helper too (`priv("suricata-alerts")`): eve.json is root's, the console only sees the fixed
fields the helper returns, newest first.
"""
from __future__ import annotations

import ipaddress
import json
import re
import sqlite3
import time
import tomllib
from pathlib import Path

from fastapi import Depends, FastAPI, Form, Request
from fastapi.responses import HTMLResponse

from swirlgate import addon_summary, brain_proposals, db, fsio, sysinfo, users
from swirlgate.addons.suricata_rules import KINDS, rule_kind  # noqa: F401  (KINDS: the catalog's test)
from swirlgate.config import Config
from swirlgate.modules import suricata as sur_module
from swirlgate.modules.suricata import MODES
from swirlgate.web.pages import FormError, editor
from swirlgate.web.pages_brain import running_config


def doh_rule(signature: str) -> bool:
    """An alert that says a device uses its own encrypted DNS (ET's DoH rules)."""
    return "DNS over HTTPS" in signature or "DoH" in signature


# IPS needs room for inline Suricata *and* suricata-update next to it: at 2 GB the update is OOM-killed, at
# 4 GB both fit. MemTotal is what the kernel keeps after its own reservations, so a "4 GB" box reports
# ~3.7-3.9 GB: the bar is set below that, not at 4.0.
IPS_MIN_RAM = 3_500_000_000
IPS_RAM_MESSAGE = "IPS needs at least 4 GB of memory, and this box has less"
HISTORY = Path("var/lib/swirlgate/history")
HISTORY_NAME = re.compile(r"\d{8}-\d{6}\Z")
# How far back ids_since reads: one confirmed config per apply, so this is months on a box that is not changed every day.
HISTORY_LIMIT = 1000


def ram_too_small(sys_root: Path) -> bool:
    """True when the box has less memory than IPS needs. A box whose /proc/meminfo cannot be read
    is not refused: the check is there to stop a known-small box, not to guess."""
    mem = sysinfo.meminfo(sys_root)
    return mem is not None and mem.total < IPS_MIN_RAM


def _ids_on(text: str) -> bool:
    try:
        s = tomllib.loads(text).get("suricata") or {}
    except (tomllib.TOMLDecodeError, AttributeError):
        return False
    return isinstance(s, dict) and s.get("enabled") is True and s.get("mode", "ids") == "ids"


def ids_since(sys_root: Path) -> tuple[float, bool] | None:
    """Since when the box has run Suricata in ids mode without a break, from the confirmed configs
    in the apply history (apply.confirm keeps each one as <YYYYmmdd-HHMMSS>.toml, local time).

    Walks back from the newest while each config has Suricata on in ids mode; the oldest of that run
    is the start. Returns (its time, at_least) — at_least when the run reaches the oldest config the
    history still has, so the real start may be earlier — or None when the newest confirmed config
    is not ids (or there is no history)."""
    try:
        names = sorted((p for p in (sys_root / HISTORY).glob("*.toml") if HISTORY_NAME.match(p.stem)),
                       key=lambda p: p.stem, reverse=True)[:HISTORY_LIMIT]
    except OSError:
        return None
    start = None
    for p in names:
        try:
            on = _ids_on(p.read_text())
        except OSError:
            on = False
        if not on:
            break
        start = p
    if start is None:
        return None
    at = time.mktime(time.strptime(start.stem, "%Y%m%d-%H%M%S"))
    return at, start == names[-1]


def by_rule(sys_root) -> list[dict]:
    s = addon_summary.read(sys_root / addon_summary.SUMMARY.relative_to("/")).get("suricata") or {}
    return s.get("by_rule") or []


def inline_numbers(sys_root, now: float | None = None) -> dict | None:
    """What the inline verdicts were, for the block shown in ips mode; None while the summary has none."""
    s = addon_summary.read(sys_root / addon_summary.SUMMARY.relative_to("/")).get("suricata")
    return addon_summary.inline_view(s, time.time() if now is None else now)


def capture_numbers(sys_root, now: float | None = None) -> dict | None:
    """The capture's missed-packet share of the last hour, for the line under the alert heading; None while
    the summary has none (ips mode, no stats yet, a reading too old)."""
    s = addon_summary.read(sys_root / addon_summary.SUMMARY.relative_to("/")).get("suricata")
    return addon_summary.capture_view(s, time.time() if now is None else now)


def default_rows(cfg: Config) -> list[dict]:
    """The rules the product has off unless the admin turns them on, as rows of the turned-off table: one
    for Suricata's stream-engine event rules while the config does not turn them on. `default` marks it
    (the table says "off by default"); its matcher is what Turn on stages as an `enable` entry."""
    if not (cfg.extra.get("suricata") or {}).get("enabled") or not sur_module.default_off(cfg):
        return []
    return [{"sid": None, "matcher": sur_module.STREAM_GROUP, "default": True}]


# The names of turned-off rules, for display only. A rule that is off raises no alert, so after a day it
# drops out of the 24 h summary and the table would have only its number left. The console keeps the name
# it last saw for each SID here, in its own state directory, not in swirlgate.toml: the config, and
# anything that reads it or talks about rules (the brain, MCP), names a rule by its SID alone.
NAMES_FILE = "suricata-rule-names.json"


def read_names(state: Path) -> dict[int, dict]:
    try:
        raw = json.loads((state / NAMES_FILE).read_text())
    except (OSError, ValueError):
        return {}
    out = {}
    for k, v in (raw.items() if isinstance(raw, dict) else []):
        if str(k).isdigit() and isinstance(v, dict) and isinstance(v.get("signature"), str):
            out[int(k)] = {"signature": v["signature"], "severity": v.get("severity")}
    return out


def remember_names(state: Path, seen: list[dict], sids: set[int]) -> dict[int, dict]:
    """Keep the name (and severity) of every SID in `sids` that the summary shows; write only when
    something new or changed. Returns what is known now."""
    names = read_names(state)
    new = dict(names)
    for r in seen:
        if r.get("sid") in sids and r.get("signature"):
            new[r["sid"]] = {"signature": r["signature"], "severity": r.get("severity")}
    if new != names:
        try:
            fsio.atomic_write(state / NAMES_FILE,
                              json.dumps({str(k): v for k, v in sorted(new.items())}, indent=1) + "\n",
                              mode=0o640)
        except OSError:
            pass                                   # display only: never fail the page for it
    return new


def rule_tables(seen: list[dict], disable: list,
                names: dict[int, dict] | None = None) -> tuple[list[dict], list[dict]]:
    """The page's two tables, each rule in one of them: the rules that alerted in the last 24 hours
    and are on, and every entry of the staged `disable` list — by SID, smallest first, so a rule
    turned off or on moves from one table to the other and keeps its place there. A turned-off SID
    with no alert in the 24 hours has no name to show; a `group:`/`re:` matcher has no number and
    comes last."""
    sids = {m for m in disable if isinstance(m, int)}
    row = lambda r: r | {"kind": rule_kind(r.get("signature", ""))}
    on = sorted((row(r) for r in seen if r["sid"] not in sids), key=lambda r: r["sid"])
    known = {r["sid"]: row(r) for r in seen}
    for sid, n in (names or {}).items():          # off and quiet for a day: the name kept at Turn off
        if sid not in known:
            known[sid] = row({"sid": sid} | ({"signature": n["signature"]})
                             | ({"severity": n["severity"]} if n.get("severity") is not None else {}))
    off = [(known.get(m) or {"sid": m}) | {"matcher": m} for m in sorted(sids)]
    off += [{"sid": None, "matcher": m} for m in sorted(str(m) for m in disable if not isinstance(m, int))]
    return on, off


def turn_off(section: dict, sid: int) -> None:
    """Turn one rule off in the staged [suricata] section. A rule the admin turned on is turned off again by taking
    it out of `enable` (a rule that is off by default is then off again); one that is on by itself goes into
    `disable`."""
    if sid <= 0:
        raise FormError("pick a rule")
    if sid in (section.get("drop") or []):
        raise FormError("that rule drops: set it back to alert only before turning it off")
    on = [m for m in (section.get("enable") or []) if str(m) != str(sid)]
    if len(on) != len(section.get("enable") or []):
        if on:
            section["enable"] = on
        else:
            section.pop("enable", None)
        if sid in sur_module.STREAM_SIDS:
            return
    off = list(section.get("disable") or [])
    if sid not in off:
        off.append(sid)
    section["disable"] = off


# Recent alerts, a page at a time. The helper hands over at most 200, newest first; page 1 is the newest.
ALERTS_PER_PAGE = 20


def pager(current: int, total: int) -> list[int | None]:
    """The page numbers to link: the first two, the last two and two either side of the current
    one; None where two or more are left out (shown as "…")."""
    keep = {1, 2, total - 1, total} | set(range(current - 2, current + 3))
    keep |= {n for n in range(2, total) if n - 1 in keep and n + 1 in keep}   # "…" for one page is no shorter
    out: list[int | None] = []
    for n in range(1, total + 1):
        if n in keep:
            out.append(n)
        elif out and out[-1] is not None:
            out.append(None)
    return out


def alerts_page(alerts: list[dict], wanted: str | None, sid: str | None = None) -> dict:
    """One page of the alerts and what the pager needs. `wanted` is the `alerts` query value: present
    (any value) means the section was opened by a pager link, so the page opens it again. `sid` (a
    rule's SID, from a link in the rule tables) keeps that rule's alerts only, and opens the section."""
    # ASCII digits only, and short: str.isdigit() also says yes to "²", which int() refuses (a 500)
    only = int(sid) if sid and sid.isascii() and sid.isdigit() and len(sid) <= 10 else None
    if only is not None:
        alerts = [a for a in alerts if a.get("signature_id") == only]
    pages = max(1, -(-len(alerts) // ALERTS_PER_PAGE))
    try:
        current = min(max(int(wanted or 1), 1), pages)
    except ValueError:
        current = 1
    start = (current - 1) * ALERTS_PER_PAGE
    return {"rows": alerts[start:start + ALERTS_PER_PAGE], "total": len(alerts), "page": current,
            "pages": pages, "links": pager(current, pages) if pages > 1 else [],
            "open": wanted is not None or only is not None, "sid": only,
            "query": f"sid={only}&" if only is not None else ""}
def own_networks(cfg: Config) -> list:
    """The networks the box is a router for: its static inside networks (an uplink, the one with a
    gateway, is the way out, not part of the box) and the WireGuard ones."""
    nets = []
    for n in cfg.networks:
        if n.address and not n.gateway:
            nets.append(n.interface.network)
        if n.address6 and not n.gateway6:
            nets.append(n.interface6.network)
    for w in cfg.wireguard:
        for a in (w.address, w.address6):
            try:
                nets.append(ipaddress.ip_interface(a).network) if a else None
            except ValueError:
                pass
    return nets


def block_target(alert: dict, own: list) -> str | None:
    """The address the 'Block 30 min' button offers for an alert: the one of the two that is not
    inside one of the box's own networks. None when both are inside (an inside host talking to
    another), and None when both are outside (which of them is the culprit is not for this page)."""
    out = []
    for key in ("src_ip", "dest_ip"):
        try:
            ip = ipaddress.ip_address(str(alert.get(key)))
        except ValueError:
            continue
        if not any(ip.version == n.version and ip in n for n in own):
            out.append(str(ip))
    return out[0] if len(out) == 1 else None


def register(app: FastAPI) -> None:
    h = app.state.helpers
    stage = app.state.staging
    current, admin, get_conn, check_origin, page = h["current"], h["admin"], h["get_conn"], h["check_origin"], h["page"]
    edit = editor(app)

    def installed() -> bool:
        # The shared ~10 s cache (app.py) — the menu asks on every page
        return "suricata" in h["installed_addons"]()

    def alerts() -> list[dict]:
        code, out = stage.priv("suricata-alerts")
        if code:
            return []
        got = out.get("alerts", [])
        return sorted(got, key=lambda a: str(a.get("timestamp") or ""), reverse=True)

    def proposals_view(cfg: Config) -> dict | None:
        from swirlgate.addons import ai
        if not ai.installed(app.state.sys_root):
            return None
        conn = db.connect(app.state.state_dir)
        try:
            return brain_proposals.view(conn, running_config(stage), cfg)
        finally:
            conn.close()

    def suricata_page(request: Request, session: users.Session, status_code: int = 200,
                      error: str | None = None):
        cfg, _ = stage.load()
        proposals = proposals_view(cfg)
        s = cfg.extra.get("suricata", {})
        chosen = set(s.get("networks", []))
        seen = by_rule(app.state.sys_root)
        disable = s.get("disable") or []
        drops = s.get("drop") or []
        # Every page view keeps the names of the turned-off rules the summary still shows, so a rule
        # turned off gets its name while it is still in the 24 h window.
        names = remember_names(stage.state, seen, {m for m in disable if isinstance(m, int)})
        on, off = rule_tables(seen, disable, names)
        off = default_rows(cfg) + off
        drop_sids = {m for m in drops if isinstance(m, int)}
        on = [r | {"drops": r["sid"] in drop_sids} for r in on]
        signatures = {sid: n["signature"] for sid, n in names.items()} | {r["sid"]: r["signature"] for r in seen
                                                                          if r.get("signature")}
        own = own_networks(cfg)
        mode = s.get("mode") if s.get("mode") in MODES else "ids"
        since = ids_since(app.state.sys_root) if mode == "ids" else None
        return page(request, "suricata.html", session, status_code,
                    installed=installed(), enabled=bool(s.get("enabled")), suricata_mode=mode,
                    stream_on=sur_module.STREAM_GROUP in [str(m) for m in (s.get("enable") or [])],
                    ids_days=int((time.time() - since[0]) // 86400) if since else None,
                    ids_since=time.strftime("%Y-%m-%d", time.localtime(since[0])) if since else None,
                    ids_at_least=bool(since and since[1]),
                    ram_short=ram_too_small(app.state.sys_root),
                    inline=inline_numbers(app.state.sys_root) if mode == "ips" and s.get("enabled") else None,
                    capture=capture_numbers(app.state.sys_root) if mode == "ids" and s.get("enabled") else None,
                    networks=[{"net": n, "watched": n.name in chosen} for n in cfg.networks],
                    alerts=alerts_page([a | {"block": block_target(a, own)} for a in alerts()],
                                       request.query_params.get("alerts"), request.query_params.get("sid")),
                    error=error, rules=on, disabled=off, dropping=drops, names=signatures, proposals=proposals,
                    # Only the page the asker was sent to reloads itself: anybody else may be filling in the form
                    reload=int(time.time()) if proposals and proposals["state"] == "waiting"
                    and "proposals" in request.query_params else None)

    def fail(request, session):
        return lambda e: suricata_page(request, session, 400, e)

    @app.get("/suricata", response_class=HTMLResponse)
    def suricata_view(request: Request, session: users.Session = Depends(current)):
        # No add-on, no page — back to Install, not an error
        if not installed():
            return h["back"]("/addons")
        return suricata_page(request, session)

    @app.post("/suricata", dependencies=[Depends(check_origin)])
    def suricata_save(request: Request, csrf: str = Form(""), enabled: str = Form(""),
                      networks: list[str] = Form(default=[]), mode: str = Form(""),
                      session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            ticked = set(networks)
            before = cfg.extra.get("suricata", {})
            if mode and mode not in MODES:
                raise FormError("pick ids or ips")
            # Only the switch is checked: a box already in ips is not locked out of saving its page.
            if mode == "ips" and before.get("mode") != "ips" and ram_too_small(app.state.sys_root):
                raise FormError(IPS_RAM_MESSAGE)
            # Config order, and only names that exist: a stale checkbox must not stage a bad config.
            section = {"enabled": bool(enabled),
                       "networks": [n.name for n in cfg.networks if n.name in ticked]}
            # The mode radio: `ips` is written; `ids` is the default, so it is written only when the
            # TOML already said `mode` (a box that never chose stays without the key). A form with no
            # mode at all keeps what the TOML said.
            if mode == "ips" or (mode == "ids" and "mode" in before):
                section["mode"] = mode
            elif not mode and "mode" in before:
                section["mode"] = before["mode"]
            # The tuning lists have their own buttons below the form (and `enable` only the TOML):
            # rebuilding the table without them would quietly undo a drop or a turned-off rule.
            for keep in ("sources", "drop", "disable", "enable"):
                if keep in before:
                    section[keep] = before[keep]
            cfg.extra["suricata"] = section
        return edit(request, session, conn, csrf, "suricata", fn, "/suricata", fail(request, session))

    # A noisy rule off, and back on: the `disable` list (suricata-update's disable.conf)

    @app.post("/suricata/rules/off", dependencies=[Depends(check_origin)])
    def rule_off(request: Request, csrf: str = Form(""), sid: int = Form(0),
                 session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        was: dict = {}

        def fn(cfg: Config):
            section = cfg.extra.setdefault("suricata", {})
            was["off"] = sid in (section.get("disable") or [])
            turn_off(section, sid)
            remember_names(stage.state, by_rule(app.state.sys_root), {sid})
        out = edit(request, session, conn, csrf, "suricata.rule.off", fn, "/suricata", fail(request, session))
        if out.status_code == 303 and not was["off"]:
            brain_proposals.forget_picks(conn, {sid})      # turned off by hand now, whoever picked it from a list earlier
        return out

    # Rules to silence, proposed by the paired brain and picked by a person (swirlgate/brain_proposals.py)

    @app.post("/suricata/proposals/ask", dependencies=[Depends(check_origin)])
    def proposals_ask(request: Request, csrf: str = Form(""), session: users.Session = Depends(admin),
                      conn: sqlite3.Connection = Depends(get_conn)):
        from swirlgate.addons import ai
        h["check_csrf"](session, csrf)
        if not installed() or not ai.installed(app.state.sys_root):
            return h["back"]("/addons")
        try:
            brain_proposals.ask(conn, running_config(stage), stage.load()[0], by_rule(app.state.sys_root), stage.priv,
                                actor=session.user.username)
        except brain_proposals.ProposalError as e:
            return suricata_page(request, session, 400, str(e))
        return h["back"]("/suricata?proposals=1#proposals")

    @app.post("/suricata/proposals/stage", dependencies=[Depends(check_origin)])
    def proposals_stage(request: Request, csrf: str = Form(""), rid: str = Form("", alias="request"),
                        sid: list[int] = Form(default=[]), session: users.Session = Depends(admin),
                        conn: sqlite3.Connection = Depends(get_conn)):
        picked: dict = {}

        def fn(cfg: Config):
            seen = by_rule(app.state.sys_root)
            try:
                picked["take"], picked["left"] = brain_proposals.pick(conn, rid, sid, seen, cfg)
            except brain_proposals.ProposalError as e:
                raise FormError(str(e)) from None
            section = cfg.extra.setdefault("suricata", {})
            for s in picked["take"]:
                turn_off(section, s)
            remember_names(stage.state, seen, set(picked["take"]))
        out = edit(request, session, conn, csrf, "suricata.proposal", fn, "/suricata?proposals=1#proposals",
                   fail(request, session))
        if out.status_code == 303:
            brain_proposals.record_pick(conn, rid, picked["take"], picked["left"], actor=session.user.username)
        return out

    @app.post("/suricata/rules/stream-off", dependencies=[Depends(check_origin)])
    def stream_off(request: Request, csrf: str = Form(""),
                   session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        """The stream-engine event rules, turned on as a group, go back to the product's default: the group leaves
        `enable`, and nothing is written into the admin's `disable`."""
        def fn(cfg: Config):
            section = cfg.extra.get("suricata") or {}
            on = list(section.get("enable") or [])
            keep = [m for m in on if str(m) != sur_module.STREAM_GROUP]
            if len(keep) == len(on):
                raise FormError("those rules are not turned on")
            if keep:
                section["enable"] = keep
            else:
                section.pop("enable", None)
        return edit(request, session, conn, csrf, "suricata.rule.off", fn, "/suricata", fail(request, session))

    @app.post("/suricata/rules/on", dependencies=[Depends(check_origin)])
    def rule_on(request: Request, csrf: str = Form(""), matcher: str = Form(""),
                session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            section = cfg.extra.get("suricata") or {}
            off = list(section.get("disable") or [])
            keep = [m for m in off if str(m) != matcher]
            if len(keep) == len(off):
                # Not in the admin's list: it can still be off by default. Turning it on is an `enable`
                # entry; the default stays the product's and is never written into the admin's `disable`.
                if matcher == sur_module.STREAM_GROUP and sur_module.default_off(cfg):
                    section = cfg.extra.setdefault("suricata", {})
                    section["enable"] = list(section.get("enable") or []) + [matcher]
                    return
                raise FormError("that rule is not turned off")
            if keep:
                section["disable"] = keep
            else:
                section.pop("disable", None)
        return edit(request, session, conn, csrf, "suricata.rule.on", fn, "/suricata", fail(request, session))

    # A rule that should block in ips mode, and back to alert only: the `drop` list.

    @app.post("/suricata/rules/drop", dependencies=[Depends(check_origin)])
    def rule_drop(request: Request, csrf: str = Form(""), sid: int = Form(0),
                  session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            if sid <= 0:
                raise FormError("pick a rule")
            section = cfg.extra.setdefault("suricata", {})
            if sid in (section.get("disable") or []):
                raise FormError("that rule is turned off: turn it back on before it can drop")
            drops = list(section.get("drop") or [])
            if sid not in drops:
                drops.append(sid)
            section["drop"] = drops
        return edit(request, session, conn, csrf, "suricata.rule.drop", fn, "/suricata", fail(request, session))

    @app.post("/suricata/rules/alert", dependencies=[Depends(check_origin)])
    def rule_alert(request: Request, csrf: str = Form(""), matcher: str = Form(""),
                   session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            section = cfg.extra.get("suricata") or {}
            drops = list(section.get("drop") or [])
            keep = [m for m in drops if str(m) != matcher]
            if len(keep) == len(drops):
                raise FormError("that rule does not drop")
            if keep:
                section["drop"] = keep
            else:
                section.pop("drop", None)
        return edit(request, session, conn, csrf, "suricata.rule.alert", fn, "/suricata", fail(request, session))
