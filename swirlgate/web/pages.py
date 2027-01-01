"""What the pages that edit the config share, and the Ports page. An edit changes the staged config, never the running
system.

The pattern every page follows (see ports below):
  GET  /<page>            load the staged config, render a template
  POST /<page>/<verb>     `edit(...)` with a function that changes the Config in place; raise
                          FormError for a problem the form itself caused
`edit` refuses a change that adds validation errors (the existing ones stay visible on the Changes
page), records it in the audit log and saves the staged copy.
"""
from __future__ import annotations

import dataclasses
import hashlib
import hmac
import json
import re
import sqlite3
from collections.abc import Callable

from fastapi import Depends, FastAPI, Form, Query, Request
from fastapi.responses import HTMLResponse

from swirlgate import audit, config, fsio, status, users
from swirlgate.config import Config, Port, Vlan


class FormError(ValueError):
    pass


# What an edit says when the record it opened is no longer the one in the staged config (another tab
# or another administrator removed, renamed or changed it). Fixed texts: the console translates them.
RECORD_GONE = "this record was removed or renamed since the page was loaded; open it again from the list"
RECORD_CHANGED = "this record was changed since the page was loaded; open it again to see the new values"
STALE = (RECORD_GONE, RECORD_CHANGED)


def fingerprint(record) -> str:
    """A short digest of a record's stored fields. An edit form carries the digest of the record it was
    opened from, and the save is refused when the staged record no longer has it, so two tabs cannot
    overwrite each other. Secrets are not config fields (a peer's preshared key is only a yes/no here),
    so none ends up in a page."""
    text = json.dumps(dataclasses.asdict(record), sort_keys=True, default=str)
    return hashlib.sha256(text.encode()).hexdigest()[:16]


def check_unchanged(found, was: str):
    """`found` (the staged record the edit addresses, or None) if the form still describes it; else
    FormError. A missing digest counts as changed: an edit is always made from a form that carried one."""
    if found is None:
        raise FormError(RECORD_GONE)
    if not was or not hmac.compare_digest(was.encode(), fingerprint(found).encode()):
        raise FormError(RECORD_CHANGED)
    return found


def _list(text: str) -> list[str]:
    """The values of a form field that takes several, separated by spaces, lines or commas."""
    return [x for x in re.split(r"[\s,]+", text.strip()) if x]


def _blank(text: str) -> str | None:
    """An empty form field is "not set"."""
    return text.strip() or None


def apply_fields(record, fields: dict) -> None:
    """Write the form's fields into the existing record. Fields the form does not carry keep their stored
    value, and the record keeps its place in its list: an edit never rebuilds or moves anything."""
    for key, value in fields.items():
        setattr(record, key, value)


def edit_form(found, draft: dict | None, to_form: Callable) -> dict | None:
    """What an open edit form shows: the typed values after a refusal (`draft`, which keeps the digest
    of the record the form was opened from), else the stored record with its digest."""
    if found is None:
        return None
    return draft or {**to_form(found), "was": fingerprint(found)}


@dataclasses.dataclass
class SecretStep:
    """A secret that arrives in the same form as the record it belongs to. It is checked before anything is
    staged, handed to the root helper's stdin (never an argument) after the record is staged, and the staged
    change is taken back when the helper refuses it, so a record is never left staged without the secret the
    form carried. `check` raises ValueError with a message that never holds the value; `audit` is the row
    (action, detail) that records the fact and never the value."""
    verb: str
    args: tuple[str, ...]
    value: str
    check: Callable[[str], None]
    audit: tuple[str, str]


# The edits that can remove a record a secret may have been stored for while it was only staged.
TAKES_A_RECORD_OUT = frozenset({"notify.delete", "ipsec.delete", "networks.delete", "networks.edit", "brain.model.remove",
                                "console.tls"})


def source_rows(stage) -> list[dict] | None:
    """The rows of `sources-status` (swirlgate/sources.py), None when the root helper did not give them."""
    code, out = stage.priv("sources-status")
    found = out.get("sources") if not code and isinstance(out, dict) else None
    return found if isinstance(found, list) else None


def restore_staged(stage, previous: str | None) -> None:
    """Put the staged copy back as it was before an edit: the earlier text, or no staged copy at all."""
    if previous is None:
        stage.discard()
    else:
        fsio.atomic_write(stage.staged_path, previous, mode=0o640)


def editor(app: FastAPI):
    """The shared POST handler body: change the staged Config with `fn`, refuse new errors."""
    h = app.state.helpers
    stage = app.state.staging

    def edit(request: Request, session: users.Session, conn: sqlite3.Connection, csrf: str,
             what: str, fn: Callable[[Config], None], ok_url: str, on_error: Callable[[str], HTMLResponse],
             secret: SecretStep | None = None):
        h["check_csrf"](session, csrf)
        cfg, before = stage.load()
        try:
            fn(cfg)
            if secret is not None and secret.value:
                try:
                    secret.check(secret.value)
                except ValueError as e:
                    raise FormError(f"the secret was refused, nothing was staged: {e}") from None
        except FormError as e:
            return on_error(str(e))
        from swirlgate.modules import all_modules
        # The console's own root: a time zone is only real if this box has its tzdata file, and the
        # console's sandbox reads the same /usr/share/zoneinfo the page listed.
        root = app.state.sys_root
        from swirlgate.addons import ai
        # Against the running config, as apply judges it
        try:
            running, bad = stage.load_running()
            running = None if bad else running
        except (OSError, ValueError):
            running = None
        after = config.validate(cfg, root) + ai.config_errors(cfg, root, running) + \
            [e for m in all_modules() for e in m.validate(cfg)]
        staged = stage.load()[0]
        before_all = before + config.validate(staged, root) + ai.config_errors(staged, root, running) + \
            [e for m in all_modules() for e in m.validate(staged)]
        new = [e for e in after if str(e) not in {str(b) for b in before_all}]
        if new:
            return on_error("; ".join(str(e) for e in new))
        previous = stage.staged_path.read_text() if stage.staged_path.exists() else None
        stage.save(cfg)
        if secret is not None and secret.value:
            # Staged first: the helper accepts a secret for a record that is only staged, and a refusal below
            # takes the staging back. Stored second, at once, in its usual place; the record waits for Apply.
            code, out = stage.priv(secret.verb, *secret.args, input=secret.value + "\n")
            if code or not isinstance(out, dict):
                restore_staged(stage, previous)
                stage.priv("secrets-sweep")           # whatever a helper that died halfway left behind
                why = str((out or {}).get("error") or "the root helper did not answer").replace(secret.value, "…")
                return on_error(f"the secret was not stored, so nothing was staged: {why}")
            audit.record(conn, session.user.username, *secret.audit)
        audit.record(conn, session.user.username, f"staged.{what}")
        if what in TAKES_A_RECORD_OUT:
            stage.priv("secrets-sweep")               # a secret stored for a record that was just taken out again
        return h["back"](ok_url)
    return edit


def register(app: FastAPI) -> None:
    from swirlgate.web import (pages_adblock, pages_backup, pages_blockfeed, pages_brain, pages_crowdsec, pages_addons, pages_dhcp, pages_dns, pages_export,
                           pages_devices, pages_firewall, pages_general, pages_health, pages_history, pages_ipv6, pages_logs, pages_mcp, pages_mdns, pages_metrics, pages_networks, pages_ntp,
                           pages_notify, pages_actions, pages_certificate, pages_ddns, pages_canary, pages_multiwan,
                           pages_security, pages_snapshots, pages_suricata, pages_traffic, pages_updates, pages_upnp,
                           pages_openvpn, pages_ipsec, pages_ups, pages_welcome, pages_wireguard, pages_zeek)
    register_ports(app)
    pages_networks.register(app)
    pages_general.register(app)
    pages_ipv6.register(app)
    pages_mcp.register(app)
    pages_backup.register(app)
    pages_blockfeed.register(app)
    pages_firewall.register(app)
    pages_dhcp.register(app)
    pages_dns.register(app)
    pages_ntp.register(app)
    pages_notify.register(app)
    pages_certificate.register(app)
    pages_ddns.register(app)
    pages_actions.register(app)
    pages_brain.register(app)
    pages_mdns.register(app)
    pages_metrics.register(app)
    pages_upnp.register(app)
    pages_multiwan.register(app)
    pages_adblock.register(app)
    pages_history.register(app)
    pages_export.register(app)
    pages_health.register(app)
    pages_security.register(app)
    pages_canary.register(app)
    pages_welcome.register(app)
    pages_updates.register(app)
    pages_snapshots.register(app)
    pages_addons.register(app)
    pages_suricata.register(app)
    pages_zeek.register(app)
    pages_openvpn.register(app)
    pages_ups.register(app)
    pages_ipsec.register(app)
    pages_crowdsec.register(app)
    pages_wireguard.register(app)
    pages_traffic.register(app)
    pages_devices.register(app)
    pages_logs.register(app)


def vlan_fields(name: str, port: str, vid: str) -> dict:
    """A VLAN's fields as the add and the edit form write them."""
    try:
        n = int(vid)
    except ValueError:
        raise FormError("the VLAN id is a number, 1-4094") from None
    return {"name": name.strip(), "port": port.strip(), "id": n}


def vlan_form(v: Vlan) -> dict:
    return {"name": v.name, "port": v.port, "id": str(v.id)}


def register_ports(app: FastAPI) -> None:
    h = app.state.helpers
    stage = app.state.staging
    current, admin, get_conn = h["current"], h["admin"], h["get_conn"]
    check_origin, page = h["check_origin"], h["page"]
    edit = editor(app)

    # Ports: which NIC is which, and which network each belongs to.

    def ports_page(request: Request, session: users.Session, status_code: int = 200, error: str | None = None,
                   editing: str | None = None, draft: dict | None = None):
        cfg, _ = stage.load()
        form = None
        if editing is not None and session.user.is_admin:
            form = edit_form(next((v for v in cfg.vlans if v.name == editing), None), draft, vlan_form)
            if form is None and error is None:
                error, status_code = RECORD_GONE, 404
        owner = {p: n.name for n in cfg.networks for p in n.ports}
        return page(request, "ports.html", session, status_code, rows=status.ports(app.state.sys_root, cfg),
                    macs={p.name: p.mac for p in cfg.ports},
                    clones={p.name: p.clone_mac for p in cfg.ports if p.clone_mac},
                    networks=cfg.networks, found=status.unconfigured(app.state.sys_root, cfg),
                    vlans=[{"vlan": v, "network": owner.get(v.name)} for v in cfg.vlans],
                    port_names=[p.name for p in cfg.ports], error=error,
                    editing=editing if form else None, form=form)

    @app.get("/ports", response_class=HTMLResponse)
    def ports_view(request: Request, edit_name: str | None = Query(None, alias="edit"),
                   session: users.Session = Depends(current)):
        return ports_page(request, session, editing=edit_name)

    @app.post("/ports/assign", dependencies=[Depends(check_origin)])
    def ports_assign(request: Request, csrf: str = Form(""), port: str = Form(""), network: str = Form(""),
                     session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            if port not in {p.name for p in cfg.ports} | {v.name for v in cfg.vlans}:
                raise FormError(f"no port named '{port}'")
            target = cfg.network(network) if network else None
            if network and target is None:
                raise FormError(f"no network named '{network}'")
            for n in cfg.networks:
                if port in n.ports and n is not target:
                    if len(n.ports) == 1:
                        raise FormError(f"'{port}' is the only port of network '{n.name}'; "
                                        "give that network another port or delete it first")
                    n.ports.remove(port)
            if target is not None and port not in target.ports:
                target.ports.append(port)
        return edit(request, session, conn, csrf, "ports.assign", fn, "/ports",
                    lambda e: ports_page(request, session, 400, e))

    @app.post("/ports/add", dependencies=[Depends(check_origin)])
    def ports_add(request: Request, csrf: str = Form(""), name: str = Form(""), mac: str = Form(""),
                  session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            cfg.ports.append(Port(name=name.strip(), mac=mac.strip().lower()))
        return edit(request, session, conn, csrf, "ports.add", fn, "/ports",
                    lambda e: ports_page(request, session, 400, e))

    @app.post("/ports/delete", dependencies=[Depends(check_origin)])
    def ports_delete(request: Request, csrf: str = Form(""), port: str = Form(""),
                     session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            if any(port in n.ports for n in cfg.networks):
                raise FormError(f"'{port}' is in a network; unassign it first")
            if any(v.port == port for v in cfg.vlans):
                raise FormError(f"'{port}' carries VLANs; remove them first")
            before = len(cfg.ports)
            cfg.ports = [p for p in cfg.ports if p.name != port]
            if len(cfg.ports) == before:
                raise FormError(f"no port named '{port}'")
        return edit(request, session, conn, csrf, "ports.delete", fn, "/ports",
                    lambda e: ports_page(request, session, 400, e))

    @app.post("/ports/{name}/mac", dependencies=[Depends(check_origin)])
    def ports_mac(request: Request, name: str, csrf: str = Form(""), clone_mac: str = Form(""),
                  session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        """The MAC this port puts on the wire. Empty = the NIC's own (the key goes away)."""
        def fn(cfg: Config):
            port = next((p for p in cfg.ports if p.name == name), None)
            if port is None:
                raise FormError(f"no port named '{name}'")
            value = clone_mac.strip().lower()
            port.clone_mac = value or None
        return edit(request, session, conn, csrf, "ports.mac", fn, "/ports",
                    lambda e: ports_page(request, session, 400, e))

    @app.post("/ports/{name}/name", dependencies=[Depends(check_origin)])
    def ports_rename(request: Request, name: str, csrf: str = Form(""), new: str = Form(""),
                     session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        """Another name for a port. The networks and VLANs on it say the port by its name, so they follow."""
        def fn(cfg: Config):
            port = next((p for p in cfg.ports if p.name == name), None)
            if port is None:
                raise FormError(f"no port named '{name}'")
            # The NIC keeps its old name until a boot, so the port's networks are down from the apply on. A change
            # made through one of them could never be confirmed: the timer would take it back every time.
            from swirlgate.web.pages_devices import address_of, network_of
            asker = address_of(request.client.host) if request.client else None
            through = network_of(cfg, asker) if asker else None
            on_it = {name} | {v.name for v in cfg.vlans if v.port == name}
            if new.strip() != name and through and on_it & set(cfg.network(through).ports):
                raise FormError(f"you reach the console through network '{through}', which is on port '{name}': a "
                                "renamed port's networks are down from the apply until a reboot, so this change could "
                                "not be confirmed; rename the port from another network")
            port.name = new.strip()
            for n in cfg.networks:
                n.ports = [port.name if x == name else x for x in n.ports]
            for v in cfg.vlans:
                if v.port == name:
                    v.port = port.name
        return edit(request, session, conn, csrf, "ports.rename", fn, "/ports",
                    lambda e: ports_page(request, session, 400, e))

    # VLANs: tagged virtual ports on a physical one.

    @app.post("/ports/vlans/add", dependencies=[Depends(check_origin)])
    def vlans_add(request: Request, csrf: str = Form(""), name: str = Form(""), port: str = Form(""),
                  vid: str = Form("", alias="id"),
                  session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            cfg.vlans.append(Vlan(**vlan_fields(name, port, vid)))
        return edit(request, session, conn, csrf, "ports.vlan.add", fn, "/ports",
                    lambda e: ports_page(request, session, 400, e))

    @app.post("/ports/vlans/{old}/edit", dependencies=[Depends(check_origin)])
    def vlans_edit(request: Request, old: str, csrf: str = Form(""), was: str = Form(""), name: str = Form(""),
                   port: str = Form(""), vid: str = Form("", alias="id"),
                   session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            vlan = check_unchanged(next((v for v in cfg.vlans if v.name == old), None), was)
            fields = vlan_fields(name, port, vid)
            # A network lists the VLAN by its name, which is all that refers to it: a rename would leave the network
            # on a port that is not there. Its port and id are nobody else's business.
            holders = [n.name for n in cfg.networks if vlan.name in n.ports]
            if fields["name"] != vlan.name and holders:
                raise FormError(f"VLAN '{vlan.name}' is used by network {', '.join(holders)}: "
                                "take it out of the network before renaming it")
            apply_fields(vlan, fields)
        typed = {"name": name, "port": port, "id": vid, "was": was}
        return edit(request, session, conn, csrf, "ports.vlan.edit", fn, "/ports",
                    lambda e: ports_page(request, session, 400, e, editing=None if e in STALE else old,
                                         draft=None if e in STALE else typed))

    @app.post("/ports/vlans/delete", dependencies=[Depends(check_origin)])
    def vlans_delete(request: Request, csrf: str = Form(""), name: str = Form(""),
                     session: users.Session = Depends(admin), conn: sqlite3.Connection = Depends(get_conn)):
        def fn(cfg: Config):
            if any(name in n.ports for n in cfg.networks):
                raise FormError(f"VLAN '{name}' is in a network; unassign it first")
            before = len(cfg.vlans)
            cfg.vlans = [v for v in cfg.vlans if v.name != name]
            if len(cfg.vlans) == before:
                raise FormError(f"no VLAN named '{name}'")
        return edit(request, session, conn, csrf, "ports.vlan.delete", fn, "/ports",
                    lambda e: ports_page(request, session, 400, e))
