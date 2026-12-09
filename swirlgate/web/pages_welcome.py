"""The first-login wizard: the few things every fresh box needs, as one plain form per step.

A freshly installed box comes up with the factory config; the wizard walks the first admin through
what it needs — this box's name, clock and keyboard, an SSH key, and later the internet link, the
first LAN and the management port — and writes each answer straight into the **staged config**, the
same way every other page does. Nothing here applies anything: the wizard ends on the normal
Changes → Apply → Confirm path, and leaving halfway keeps what was already staged.

The only state besides the staged config is one flag in the console's state DB (`db.WELCOME_DONE`):
finished or skipped. It is not a config key, so finishing the wizard is never an unapplied change.
Admins only: a viewer never sees the wizard or the status-page hint.

The step list below is the whole shape of the wizard: a later step is one more entry here plus its
render/stage functions and its pair of lines in `render_step`/`stage_step`; the routes (`/welcome`,
`/welcome/<n>`) follow the list. Two routes are extra: `POST /welcome/3/pppoe-password` (the internet-link
step's), because that answer is a secret and goes to the root helper instead of into the staged config, and
`POST /welcome/6/apply`, the review step's Apply. The review step stages nothing: it hands the staged file to
the same helper verb the Changes page uses.

Two things the first-LAN step writes are not on its form, because a LAN whose zone's input is `reject` needs
them to work at all, and nobody should have to know them: one `dns-dhcp-lan` rule (their DHCP and DNS requests
reach the box) and this network in `[ntp] serve` (their devices get the time from it, and DHCP hands out
its address). Both are the shapes the examples and the reference config already carry, added by name; see
`lan_access`.
"""
from __future__ import annotations

import re
import sqlite3
import tomllib

from fastapi import Depends, FastAPI, Form, Request
from fastapi.responses import HTMLResponse

from swirlgate import audit, db, sshkeys, users
from swirlgate.config import Config, Dhcp, Forwarding, Network, Ntp, Rule, SshKey
from swirlgate.web.pages import FormError, editor
from swirlgate.web.staging import canonical
from swirlgate.web.pages_dhcp import dhcp_numbers
from swirlgate.web.pages_firewall import set_zone, zone_fields
from swirlgate.web.pages_general import keymap_names, zone_names
from swirlgate.web.pages_networks import net_fields, set_network, store_pppoe_password

# The box's Linux account: the one the installer makes and the one SSH should reach. The console's
# own admin accounts are people; a key added here is the key for that account (docs/install.md).
WIZARD_SSH_USER = "swirlgateadmin"

# The internet link's name, network and zone both: the one every example and every guide uses, and the one
# first-LAN step's forwarding (LAN → wan) points at. `mgmt` is the network the installer put the install port in:
# the way in to this console, so its ports are never offered as the uplink.
WAN_NETWORK = "wan"
MGMT_NETWORK = "mgmt"
# The first LAN's name, network and zone both, and the address the step shows as a starting point: RFC 1918
# space, a placeholder to check against the real plan, not a value copied from somebody's network.
LAN_NETWORK = "lan"
LAN_ADDRESS = "192.168.10.1/24"
# The wizard offers three ways to get an address; `none` (a network with no address of its own) is the
# Networks page's, for special setups.
WAN_PROTOS = ("dhcp", "pppoe", "static")


def _list(text: str) -> list[str]:
    return [x for x in re.split(r"[\s,]+", text.strip()) if x]


def port_choices(cfg: Config, mine: Network | None, mine_note: str = "the internet link today") -> list[dict]:
    """Every port and VLAN of this box, each marked with whether a step may put it on its network: a port
    already in another network is not free, and the management network's ports are how the wizard was
    reached: moving them to the uplink side would cut the console off mid-setup. `mine` is the network the
    step itself is writing (its own ports come back marked as such, so the step can edit what it wrote
    before)."""
    ports = set(mine.ports) if mine else set()
    holder = {p: n.name for n in cfg.networks for p in n.ports}
    out = []
    for name in [*(p.name for p in cfg.ports), *(v.name for v in cfg.vlans)]:
        owner = holder.get(name)
        if owner is None:
            out.append({"name": name, "free": True, "note": ""})
        elif name in ports:
            out.append({"name": name, "free": True, "note": mine_note})
        elif owner == MGMT_NETWORK:
            out.append({"name": name, "free": False, "note": "management, in use"})
        else:
            out.append({"name": name, "free": False, "note": f"in network {owner}"})
    return out


# One entry per step: the number in the URL (/welcome/1) and the title on the page. The wizard's
# order is this list — later steps append here and get their route without anything else moving.
STEPS = [
    {"n": 1, "title": "This box", "blurb": "The name, the clock and the keyboard of this machine."},
    {"n": 2, "title": "SSH key", "blurb": "A key that may sign in as swirlgateadmin, so you can "
                                          "leave the password behind."},
    {"n": 3, "title": "Internet link", "blurb": "Which port faces your provider, and how it gets its "
                                                "address: DHCP, PPPoE or a fixed address."},
    {"n": 4, "title": "First LAN", "blurb": "The ports your own devices go on, the address this box "
                                            "takes on them, and whether it hands out addresses."},
    {"n": 5, "title": "Management", "blurb": "Keep the console on its own port, or move it onto the "
                                             "LAN you just made."},
    {"n": 6, "title": "Review and apply", "blurb": "Everything the wizard staged, as the Changes page "
                                                   "shows it — and the Apply that makes it real."},
]

# The review page's links: which step writes which part of the config. A section changed on one of the
# normal pages has no step of its own, so it is listed without a link. The wizard's own extras (the first-LAN step's
# `dns-dhcp-lan` rule, say) are part of the diff below the list, not sections.
STEP_OF_SECTION = {"system": 1, "ssh_key": 2, "wan": 3, "dns": 3,
                   "lan": 4, "dhcp": 4, "ntp": 4, "forwarding": 4, "mgmt": 5}
# `[network]`/`[zone]` entries are named for their own network, so the review can point a changed
# `wan`, `lan` or `mgmt` at the step that touches it; a list without names (a forwarding, a rule)
# is listed under its own section name.
NAMED_SECTIONS = ("network", "zone")


def _changed_names(before, after) -> list[str]:
    """The names of the networks or zones that differ between the running and the staged file."""
    b = {x.get("name"): x for x in before if isinstance(x, dict)}
    a = {x.get("name"): x for x in after if isinstance(x, dict)}
    return [n for n in sorted(set(b) | set(a)) if b.get(n) != a.get(n)]


def staged_sections(stage) -> list[dict]:
    """Which parts of the config the staged copy changes, each with the step that writes it.
    The running and staged files are compared as TOML tables, so this says what changed without
    re-reading the diff; a part no step writes (a rule added on the Firewall page) comes with no
    step, and the review page lists it without a link."""
    # Both sides in the written form (staging.canonical): defaults spelled out on one side only are
    # not a change.
    running = tomllib.loads(canonical(stage.running_text() or ""))
    staged = tomllib.loads(canonical(stage.text() or ""))
    found: dict[str, int | None] = {}
    for key in sorted(set(running) | set(staged)):
        if running.get(key) == staged.get(key):
            continue
        if key in NAMED_SECTIONS:
            for name in _changed_names(running.get(key, []), staged.get(key, [])):
                found.setdefault(name, STEP_OF_SECTION.get(name))
        else:
            found.setdefault(key, STEP_OF_SECTION.get(key))
    return [{"name": name, "step": found[name]} for name in found]


def register(app: FastAPI) -> None:
    h = app.state.helpers
    stage = app.state.staging
    admin, get_conn, check_origin, page = h["admin"], h["get_conn"], h["check_origin"], h["page"]
    edit = editor(app)

    def welcome_page(request: Request, session: users.Session, status_code: int = 200,
                     error: str | None = None):
        """The wizard's front door: what it covers and a link to each step."""
        return page(request, "welcome.html", session, status_code, steps=STEPS, error=error)

    def step_page(request: Request, session: users.Session, step: dict, form_partial: str,
                  vals: dict, status_code: int = 200, error: str | None = None, **context):
        """One step: welcome_step.html wraps the form, whose fields come from the step's own partial.
        `vals` are the values to show: the config's, or what was just typed when a refusal sends the step
        back with the field marked, like the other forms."""
        return page(request, "welcome_step.html", session, status_code, step=step, steps=STEPS,
                    form_partial=form_partial, vals=vals, error=error, **context)

    def done(session: users.Session, conn: sqlite3.Connection, what: str) -> HTMLResponse:
        db.set_setting(conn, db.WELCOME_DONE, "1")
        audit.record(conn, session.user.username, what)
        return h["back"]("/")


    @app.get("/welcome", response_class=HTMLResponse)
    def welcome_view(request: Request, session: users.Session = Depends(admin)):
        return welcome_page(request, session)

    @app.post("/welcome/skip", dependencies=[Depends(check_origin)])
    def welcome_skip(csrf: str = Form(""), session: users.Session = Depends(admin),
                     conn: sqlite3.Connection = Depends(get_conn)):
        """Skip leaves the staged config exactly as it is and records that the wizard is over."""
        h["check_csrf"](session, csrf)
        return done(session, conn, "welcome.skip")

    @app.post("/welcome/again", dependencies=[Depends(check_origin)])
    def welcome_again(csrf: str = Form(""), session: users.Session = Depends(admin),
                      conn: sqlite3.Connection = Depends(get_conn)):
        """System → General offers this: unset the flag, so the hint and the wizard are back.
        What the last run staged is untouched — the wizard edits the staged config like any page."""
        h["check_csrf"](session, csrf)
        db.set_setting(conn, db.WELCOME_DONE, "")
        audit.record(conn, session.user.username, "welcome.again")
        return h["back"]("/welcome")

    # Step 1: this box (name, clock, keyboard), the same three fields as System → General, prefilled from the
    # staged config. The time zone starts empty on purpose: a router whose clock is wrong logs its time
    # rules and its blocks at the wrong hours, so it is the one field the wizard insists on.

    def step1_page(request: Request, session: users.Session, status_code: int = 200,
                   error: str | None = None, keep: dict | None = None):
        cfg, _ = stage.load()
        vals = {"hostname": cfg.system.hostname or "", "timezone": cfg.system.timezone or "",
                "keymap": cfg.system.keymap or ""}
        vals.update(keep or {})
        return step_page(request, session, STEPS[0], "welcome_step1.html", vals, status_code,
                         error=error, zones=zone_names(cfg.system.timezone),
                         keymaps=keymap_names(cfg.system.keymap))

    def step1_stage(cfg: Config, hostname: str, timezone: str, keymap: str) -> None:
        if not timezone.strip():
            raise FormError("Pick a time zone: the wizard sets the clock this box runs on.")
        # Host name and keyboard may stay as the box has them, like the General page.
        cfg.system.hostname = hostname.strip() or None
        cfg.system.timezone = timezone.strip() or None
        cfg.system.keymap = keymap.strip() or None

    # Step 2: the SSH key for swirlgateadmin. One optional textarea, checked by swirlgate/sshkeys.py as the
    # Security page checks a key; empty stages nothing.

    def step2_page(request: Request, session: users.Session, status_code: int = 200,
                   error: str | None = None, keep: dict | None = None):
        cfg, _ = stage.load()
        vals = {"key": (keep or {}).get("key", "")}
        return step_page(request, session, STEPS[1], "welcome_step2.html", vals, status_code,
                         error=error, existing=cfg.ssh_keys, user=WIZARD_SSH_USER)

    def step2_stage(cfg: Config, key: str) -> None:
        if not key.strip():
            return
        try:
            line = sshkeys.normalize(key)
        except sshkeys.SshKeyError as e:
            raise FormError(f"SSH key: {e}") from None
        cfg.ssh_keys.append(SshKey(user=WIZARD_SSH_USER, key=line))

    # Step 3: the internet link (WAN). The port faces the provider; the network and the zone are both named
    # `wan`, in the shape the docs use: input drop, forward drop, masquerade on. They are built with the same
    # helpers as the Networks and Firewall pages, so those pages edit the result like any network they made.
    # An existing `wan` network is edited: the step never adds a second network or zone with the same name.
    #
    # PPPoE's password is the one answer on this step that is not staged: its own button sends it to the root
    # helper's stdin (the same `store_pppoe_password` the Networks page uses), so it never reaches the
    # config, the staged file, the audit log or a backup. The login does.

    def pppoe_password_set(cfg: Config) -> bool | None:
        """Asks the helper only when a staged network actually dials PPPoE, like the Networks page."""
        if not any(n.proto == "pppoe" for n in cfg.networks):
            return None
        code, out = stage.priv("pppoe-status")
        return bool(out.get("password_set")) if not code and isinstance(out, dict) else None

    def step3_page(request: Request, session: users.Session, status_code: int = 200,
                   error: str | None = None, keep: dict | None = None):
        cfg, _ = stage.load()
        wan = cfg.network(WAN_NETWORK)
        vals = {"port": wan.ports[0] if wan else "",
                "proto": wan.proto if wan else "",
                "address": (wan.address or "") if wan else "",
                "gateway": (wan.gateway or "") if wan else "",
                "username": (wan.username or "") if wan else "",
                "dns": " ".join(cfg.dns.upstream) if wan and wan.proto == "static" else ""}
        vals.update(keep or {})
        return step_page(request, session, STEPS[2], "welcome_step3.html", vals, status_code,
                         error=error, ports=port_choices(cfg, wan), protos=WAN_PROTOS,
                         password_set=pppoe_password_set(cfg))


    def step3_stage(cfg: Config, port: str, proto: str, address: str, gateway: str,
                    dns: str, username: str) -> None:
        if proto not in WAN_PROTOS:
            raise FormError(f"how should it get its address? one of {', '.join(WAN_PROTOS)}")
        if port not in {p.name for p in cfg.ports} | {v.name for v in cfg.vlans}:
            raise FormError("pick the port your provider's cable is plugged into")
        owner = next((n.name for n in cfg.networks if port in n.ports), None)
        if owner is not None and owner != WAN_NETWORK:
            if owner == MGMT_NETWORK:
                raise FormError(f"'{port}' is the management port — this console is reached through "
                                "it, so the internet link cannot go there")
            raise FormError(f"'{port}' is already in network '{owner}'")
        set_network(cfg, WAN_NETWORK, [port], WAN_NETWORK,
                    net_fields(proto, address, gateway, username, ""))
        set_zone(cfg, WAN_NETWORK, zone_fields("drop", "accept", "drop", True))
        # A fixed address usually comes with the provider's DNS servers, so the wizard asks for them. A
        # DHCP or PPPoE uplink learns its own, and with [dns] upstream empty dnsmasq uses those
        # (swirlgate/uplink_dns.py), so it is not asked. The list and the addresses are the DNS page's own.
        if proto == "static" and dns.strip():
            cfg.dns.upstream = _list(dns)

    # Step 4: the first LAN. One or more free ports; several become one bridged network, as on the Networks
    # page. The network and the zone are both named `lan`, the address is always static (this box is the
    # gateway of its own segment), and DHCP is the DHCP page's own `[dhcp.lan]` with its `Dhcp` defaults.
    #
    # A `lan` zone with input `reject` needs its own segment's DHCP, DNS and NTP traffic let in by name:
    # `lan_access` adds one `dns-dhcp-lan` rule and this network in `[ntp] serve`, so running the step again
    # never adds a second one. The `lan → wan` forwarding only goes in when a `wan` zone exists; until then
    # the page says it comes with the internet-link step.

    LAN_RULE = "dns-dhcp-lan"

    def lan_access(cfg: Config) -> None:
        """What a LAN whose input is `reject` still needs from its own devices: DHCP and DNS reach
        the box (the rule the reference's LAN zones carry), and the box answers that network's NTP
        questions (the NTP page's own list). Both by name: adding twice changes nothing."""
        if not any(r.name == LAN_RULE for r in cfg.rules):
            cfg.rules.append(Rule(name=LAN_RULE, src=LAN_NETWORK, target="accept",
                                  proto="udp", dest_port="53,67"))
        if cfg.ntp is None:
            cfg.ntp = Ntp()
        if LAN_NETWORK not in cfg.ntp.serve:
            cfg.ntp.serve = [*cfg.ntp.serve, LAN_NETWORK]

    def lan_forwarding(cfg: Config) -> None:
        """`lan → wan`, once, and only when the internet link's zone is there to point at."""
        if cfg.zone(WAN_NETWORK) is None:
            return
        if not any(f.src == LAN_NETWORK and f.dest == WAN_NETWORK for f in cfg.forwardings):
            cfg.forwardings.append(Forwarding(src=LAN_NETWORK, dest=WAN_NETWORK))

    def step4_page(request: Request, session: users.Session, status_code: int = 200,
                   error: str | None = None, keep: dict | None = None):
        cfg, _ = stage.load()
        lan = cfg.network(LAN_NETWORK)
        pool = cfg.dhcp.get(LAN_NETWORK) or Dhcp()
        vals = {"ports": lan.ports if lan else [],
                "address": (lan.address or "") if lan else LAN_ADDRESS,
                "dhcp": "on" if LAN_NETWORK in cfg.dhcp else "",
                "start": str(pool.start), "end": str(pool.start + pool.limit - 1)}
        vals.update(keep or {})
        return step_page(request, session, STEPS[3], "welcome_step4.html", vals, status_code,
                         error=error, ports=port_choices(cfg, lan, "this LAN today"),
                         lan_address=LAN_ADDRESS, pool=pool,
                         has_wan=cfg.zone(WAN_NETWORK) is not None)

    def step4_stage(cfg: Config, ports: list[str], address: str, dhcp_on: str,
                    start: str, end: str) -> None:
        wanted = list(dict.fromkeys(p.strip() for p in ports if p.strip()))
        if not wanted:
            raise FormError("pick the port your devices go on (more than one becomes one bridge)")
        known = {p.name for p in cfg.ports} | {v.name for v in cfg.vlans}
        for port in wanted:
            if port not in known:
                raise FormError(f"no port named '{port}' on this box")
            owner = next((n.name for n in cfg.networks if port in n.ports), None)
            if owner in (None, LAN_NETWORK):
                continue
            if owner == MGMT_NETWORK:
                raise FormError(f"'{port}' is the management port — this console is reached through "
                                "it; the last step moves it, this one does not")
            if owner == WAN_NETWORK:
                raise FormError(f"'{port}' is your internet link's port — the LAN cannot share it")
            raise FormError(f"'{port}' is already in network '{owner}'")
        set_network(cfg, LAN_NETWORK, wanted, LAN_NETWORK, net_fields("static", address, "", "", ""))
        # A `lan` zone that is already there keeps its policy: on the factory config (nic1, input accept)
        # it is the zone the console is reached through, and `reject` would lock the administrator out at
        # the confirm. A new one gets the reference's `reject` + lan_access.
        if cfg.zone(LAN_NETWORK) is None:
            set_zone(cfg, LAN_NETWORK, zone_fields("reject", "accept", "reject", False))
        lan_access(cfg)
        lan_forwarding(cfg)
        # The DHCP page's own object: on means the pool with this page's numbers, off means no
        # `[dhcp.lan]` at all, so nothing hands out addresses (devices set their own).
        if dhcp_on:
            s, n = dhcp_numbers(start, end)
            cfg.dhcp[LAN_NETWORK] = Dhcp(start=s, limit=n)
        else:
            cfg.dhcp.pop(LAN_NETWORK, None)

    # Step 5: where the console is reached. By default nothing changes: the installer's port stays its own
    # `mgmt` network and zone, so the console answers there whatever the LAN becomes. Ticked, the management
    # port joins the LAN network and `mgmt` disappears with it, with every forwarding, rule or port forwarding
    # that names it, as the Firewall page's delete does. The page warns that the console then answers on the
    # LAN address.

    def step5_page(request: Request, session: users.Session, status_code: int = 200,
                   error: str | None = None, keep: dict | None = None):
        cfg, _ = stage.load()
        lan, mgmt = cfg.network(LAN_NETWORK), cfg.network(MGMT_NETWORK)
        vals = {"move": (keep or {}).get("move", "")}
        return step_page(request, session, STEPS[4], "welcome_step5.html", vals, status_code,
                         error=error, lan=lan, mgmt=mgmt, lan_address=lan.address if lan else None)

    def step5_stage(cfg: Config, move: str) -> None:
        if not move:
            return
        lan = cfg.network(LAN_NETWORK)
        if lan is None:
            raise FormError("there is no LAN to move onto: the first LAN step has not staged one yet")
        mgmt = cfg.network(MGMT_NETWORK)
        if mgmt is None:
            return                                   # already moved: the step edits, it does not repeat
        for port in mgmt.ports:
            if port in lan.ports:
                continue
            owner = next((n.name for n in cfg.networks if port in n.ports and n.name != MGMT_NETWORK), None)
            if owner is not None:
                raise FormError(f"'{port}' is the management port but it is already in network "
                                f"'{owner}': move it back to its own network first, or leave this "
                                "unticked")
            lan.ports.append(port)
        cfg.networks = [n for n in cfg.networks if n.name != MGMT_NETWORK]
        cfg.zones = [z for z in cfg.zones if z.name != MGMT_NETWORK]
        cfg.forwardings = [f for f in cfg.forwardings
                           if MGMT_NETWORK not in (f.src, f.dest)]
        cfg.rules = [r for r in cfg.rules if MGMT_NETWORK not in (r.src, r.dest)]
        cfg.redirects = [r for r in cfg.redirects if r.src != MGMT_NETWORK]
        cfg.dhcp.pop(MGMT_NETWORK, None)
        if cfg.ntp is not None:
            cfg.ntp.serve = [x for x in cfg.ntp.serve if x != MGMT_NETWORK]
        if cfg.mdns is not None:
            cfg.mdns.networks = [x for x in cfg.mdns.networks if x != MGMT_NETWORK]

    # Step 6: review, then apply. The review is the Changes page's own diff (`stage.diff()`, the same
    # changes_diff.html partial), with one line per changed section pointing back at the step that writes it.
    # Apply sends the same `apply` verb as /changes/apply and the Pending page's countdown takes over; a
    # successful Apply is the wizard's finish (`welcome_done` set), a refused one stays on this step with the
    # helper's reason. With nothing staged the step offers Finish, which only closes the wizard.

    def step6_page(request: Request, session: users.Session, status_code: int = 200,
                   error: str | None = None):
        staged = stage.has_changes()
        return page(request, "welcome_step6.html", session, status_code, step=STEPS[5], steps=STEPS,
                    error=error, staged=staged, diff=stage.diff() if staged else [],
                    sections=staged_sections(stage) if staged else [],
                    errors=stage.load()[1] if staged else [])

    @app.post("/welcome/6/apply", dependencies=[Depends(check_origin)])
    def welcome_apply(request: Request, csrf: str = Form(""), session: users.Session = Depends(admin),
                      conn: sqlite3.Connection = Depends(get_conn)):
        """The review step's Apply: the same `apply` verb, the same countdown and the same audit
        wording as /changes/apply — from here the Pending page takes over. A successful one is also
        the wizard's end, so the flag goes in on the way to /changes/pending."""
        h["check_csrf"](session, csrf)
        if not stage.has_changes():
            return h["back"]("/welcome/6")
        code, out = stage.priv("apply")
        audit.record(conn, session.user.username, "welcome.apply",
                     ("refused: " if code == 2 else "timeout: " if code == 124 else "")
                     + (out.get("error", "") if code in (2, 124) else "pending")[:500])
        if code == 2:
            return step6_page(request, session, 400, out.get("error", "refused"))
        db.set_setting(conn, db.WELCOME_DONE, "1")
        return h["back"]("/changes/pending")

    # The step routes: one GET and one POST for every entry in STEPS. Next stages that step's part and moves
    # to the next step; Skip finishes the wizard where it stands, keeping what was staged.

    def render_step(request: Request, session: users.Session, n: int, status_code: int = 200,
                    error: str | None = None, keep: dict | None = None):
        if n == 1:
            return step1_page(request, session, status_code, error, keep)
        if n == 2:
            return step2_page(request, session, status_code, error, keep)
        if n == 3:
            return step3_page(request, session, status_code, error, keep)
        if n == 4:
            return step4_page(request, session, status_code, error, keep)
        if n == 5:
            return step5_page(request, session, status_code, error, keep)
        if n == 6:
            return step6_page(request, session, status_code, error)
        return welcome_page(request, session, 404)

    def stage_step(n: int, form: dict):
        """The step's change to the Config, and the values to show again if it is refused."""
        if n == 1:
            return (lambda cfg: step1_stage(cfg, form["hostname"], form["timezone"], form["keymap"]),
                    {k: form[k] for k in ("hostname", "timezone", "keymap")})
        if n == 2:
            return lambda cfg: step2_stage(cfg, form["key"]), {"key": form["key"]}
        if n == 3:
            return (lambda cfg: step3_stage(cfg, form["port"], form["proto"], form["address"],
                                            form["gateway"], form["dns"], form["username"]),
                    {k: form[k] for k in ("port", "proto", "address", "gateway", "dns", "username")})
        if n == 4:
            return (lambda cfg: step4_stage(cfg, form["ports"], form["address"], form["dhcp"],
                                            form["start"], form["end"]),
                    {"ports": form["ports"], "address": form["address"], "dhcp": form["dhcp"],
                     "start": form["start"], "end": form["end"]})
        if n == 5:
            return lambda cfg: step5_stage(cfg, form["move"]), {"move": form["move"]}
        return None, {}

    @app.get("/welcome/{n}", response_class=HTMLResponse)
    def welcome_step(request: Request, n: int, session: users.Session = Depends(admin)):
        return render_step(request, session, n)

    @app.post("/welcome/{n}", dependencies=[Depends(check_origin)])
    def welcome_step_next(request: Request, n: int, csrf: str = Form(""),
                          hostname: str = Form(""), timezone: str = Form(""), keymap: str = Form(""),
                          key: str = Form(""), port: str = Form(""), proto: str = Form(""),
                          address: str = Form(""), gateway: str = Form(""), dns: str = Form(""),
                          username: str = Form(""), ports: list[str] = Form(default=[]),
                          dhcp: str = Form(""), start: str = Form(""), end: str = Form(""),
                          move: str = Form(""), session: users.Session = Depends(admin),
                          conn: sqlite3.Connection = Depends(get_conn)):
        if n not in [s["n"] for s in STEPS]:
            return welcome_page(request, session, 404)
        if n == 6:
            # The review step stages nothing: its Next is the Finish that closes the wizard.
            h["check_csrf"](session, csrf)
            return done(session, conn, "welcome.finish")
        form = {"hostname": hostname, "timezone": timezone, "keymap": keymap, "key": key,
                "port": port, "proto": proto, "address": address, "gateway": gateway,
                "dns": dns, "username": username, "ports": ports, "dhcp": dhcp,
                "start": start, "end": end, "move": move}
        fn, keep = stage_step(n, form)
        # The next step, or the front door after the last one: every Next stages its part at once, so
        # the work survives leaving halfway and Changes already shows it.
        ok_url = f"/welcome/{n + 1}" if n + 1 in [s["n"] for s in STEPS] else "/welcome"
        return edit(request, session, conn, csrf, f"welcome.step{n}", fn, ok_url,
                    lambda e: render_step(request, session, n, 400, e, keep))

    # The internet-link form's PPPoE password button posts here instead of to Next: the secret goes straight to the
    # root helper (never into the staged config), and the step comes back with the rest of the answer kept.

    @app.post("/welcome/3/pppoe-password", dependencies=[Depends(check_origin)])
    def welcome_pppoe_password(request: Request, csrf: str = Form(""), password: str = Form(""),
                               port: str = Form(""), proto: str = Form("pppoe"), address: str = Form(""),
                               gateway: str = Form(""), dns: str = Form(""), username: str = Form(""),
                               session: users.Session = Depends(admin),
                               conn: sqlite3.Connection = Depends(get_conn)):
        h["check_csrf"](session, csrf)
        keep = {"port": port, "proto": proto, "address": address, "gateway": gateway,
                "dns": dns, "username": username}
        if not password:
            return step3_page(request, session, 400, "type the PPPoE password", keep)
        problem = store_pppoe_password(stage, conn, session.user.username, password)
        if problem:
            return step3_page(request, session, 400, f"password not stored: {problem}", keep)
        # Stored: show the step again with what was typed (not yet staged — that is Next's job).
        return step3_page(request, session, 200, None, keep)
