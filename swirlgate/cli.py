"""swirlgate: the config from a shell.

  swirlgate validate [FILE]   check a config (default /etc/swirlgate/swirlgate.toml)
  swirlgate render [FILE]     print every file the config renders to
  swirlgate ports             ports, their segment and link state
  swirlgate apply FILE        (root) try FILE; confirm within the window or it is rolled back
  swirlgate confirm|rollback  (root)
  swirlgate setup-code        the code that unlocks the console's first account
  swirlgate users             the console's accounts, one per line
  swirlgate reset-password USER   a new password for an account; its sessions end
  swirlgate pppoe-password  (root) the PPPoE password, asked for or from stdin
  swirlgate factory-config [--mgmt NIC] [--hostname H] [--keymap LAYOUT]   (installer) the first config, to stdout
  swirlgate doctor [--json]   (root) is the box still hardened the way swirlgate ships it
  swirlgate wg-psk IFACE PEER (root) print one peer's WireGuard preshared key, to hand to that peer
  swirlgate openvpn-profile NAME  (root) print one OpenVPN client's .ovpn (its key inside: hand it over privately)
  swirlgate crowdsec-enroll   (root) enroll the box in the CrowdSec Console (key asked for, or stdin)
  swirlgate crowdsec-reload   (root) reload crowdsec once the Console accepted the instance
  swirlgate suricata-source-secret NAME  (root) a paid rule source's secret code, asked for or from stdin
  swirlgate ipsec-psk NAME  (root) the pre-shared key of an IPsec tunnel, asked for or from stdin;
                             --generate makes a random one and prints it once (the peer needs it)
  swirlgate snapshots         (root or swirlgate) the btrfs root, snapper's snapshots, the space left
  swirlgate rollback N        (root) OS rollback to snapshot N; --cancel undoes a staged one, --yes
                             skips the question. A reboot finishes it; nothing here reboots.
  swirlgate action list|block|isolate|release   (root) timed actions: block an address or isolate a device for
                             minutes to hours, with no apply; the kernel ends them (docs/reference/cli.md)
  swirlgate brain pair-code   (root) a pairing code for the brain (valid 10 minutes, once; docs/guides/brain.md)
  swirlgate brain online|offline|status   (root) switch the paired brain online or offline, or print its state
  swirlgate brain proxy-install   (root) install the update proxy (Debian's squid) a direct-link brain's apt goes through
  swirlgate backup [--out FILE] | --scheduled   (root) the box's state in one tar.gz (docs/guides/backup.md)
  swirlgate updates           (root) what is pending, what the nightly run did, is a reboot needed
  swirlgate upgrade           (root) the whole system, in a unit, and wait for it

The three console account commands need no config file and no web dependencies.
"""
import argparse
import json
import os
import sys
import tomllib
from pathlib import Path

from swirlgate import apply, config


def _need_root(cmd: str) -> bool:
    """A verb the help marks (root) says so before it asks for a secret. Run as a normal user
    these verbs would ask for a password or a key with no echo, then fail on the write: the secret
    typed for nothing. Checked first in each root branch, so nothing is read from stdin."""
    if os.geteuid() == 0:
        return True
    print(f"swirlgate {cmd} needs root: sudo swirlgate {cmd} …", file=sys.stderr)
    return False


def _openvpn_profile(name: str) -> int:
    import subprocess
    from swirlgate.modules import openvpn, openvpn_pki
    paths = apply.Paths()
    cfg, errors = config.load(paths.running)
    st = openvpn.settings(cfg) if not errors else None
    if st is None:
        print("openvpn-profile: no [openvpn] in the running config", file=sys.stderr)
        return 2

    def run(argv):
        return subprocess.run(argv, capture_output=True, text=True, timeout=10)
    remote = openvpn_pki.remote_address(cfg, st, run)
    if remote is None:
        print("openvpn-profile: the box's public address is unknown: set [openvpn] host", file=sys.stderr)
        return 2
    trial = openvpn_pki.removed_on_trial(paths.pending, name)
    if trial is not None:
        print(f"openvpn-profile: {trial}", file=sys.stderr)
        return 2
    try:
        print(openvpn_pki.client_profile(st, paths.root, name, remote), end="")
    except (openvpn_pki.PkiError, OSError) as e:
        print(f"openvpn-profile: {e}", file=sys.stderr)
        return 2
    return 0


def _action(args) -> int:
    """`swirlgate action list|block|isolate|release`: the root helper's verbs, asked as root. The
    actor is `root`; --force is only here, never in the console."""
    from swirlgate import privsock
    if args.verb == "list":
        code, out, err = privsock.request(["actions-status"])
    elif args.verb == "release":
        code, out, err = privsock.request(["action-release", str(args.id)], input="root\n")
    else:
        req = {"kind": "block_ip" if args.verb == "block" else "isolate_device", "target": args.target,
               "minutes": args.minutes, "reason": args.reason, "actor": "root"}
        if args.force:
            req["force"] = True
        code, out, err = privsock.request(["action-add"], input=json.dumps(req))
    sys.stderr.write(err)
    try:
        doc = json.loads(out)
    except ValueError:
        sys.stdout.write(out)
        return code or 1
    if code != 0:
        print(doc.get("error") or out.strip(), file=sys.stderr)
        return code or 2
    if args.verb == "list":
        for title, key in (("running", "live"), ("ended", "recent")):
            rows = doc.get(key) or []
            print(f"{title}: {len(rows)}" if rows else f"{title}: none")
            for a in rows:
                if key == "live":
                    left = f"{a['seconds_left'] // 60}m{a['seconds_left'] % 60:02d}s left"
                else:
                    left = "released by " + a["released_by"] if a.get("released_at") else "expired"
                print(f"  {a['id']:>4}  {a['kind']:<14} {a['target']:<20} {left}  by {a['actor']}"
                      + (f" - {a['reason']}" if a["reason"] else ""))
        return 0
    a = doc["action"]
    if args.verb == "release":
        print(f"released action {a['id']}: {a['target']} is back")
    else:
        what = "blocked" if args.verb == "block" else "isolated (DHCP only)"
        print(f"action {a['id']}: {a['target']} {what} for {max(1, round(a['seconds_left'] / 60))} minutes; "
              f"the kernel ends it, or `swirlgate action release {a['id']}`")
    if doc.get("audit"):
        print(doc["audit"], file=sys.stderr)
    return 0


def _load(path: str | None) -> config.Config | None:
    where = Path(path) if path else config.DEFAULT_PATH
    try:
        cfg, errors = config.load(where)
    except tomllib.TOMLDecodeError as e:             # one line, not a traceback
        print(config.syntax_error(e, str(where)), file=sys.stderr)
        return None
    except OSError as e:
        print(f"cannot read {where}: {e.strerror or e}", file=sys.stderr)
        return None
    for e in errors:
        print(e, file=sys.stderr)
    return None if errors else cfg


def _brain_config(config_path: Path | None):
    """The config the `swirlgate brain` verbs read: (config, errors), or None after one plain line when the box has
    none (a box that was never set up has no /etc/swirlgate/swirlgate.toml)."""
    path = config_path or config.DEFAULT_PATH
    try:
        return config.load(path)
    except FileNotFoundError:
        print(f"no configuration: {path} does not exist", file=sys.stderr)
    except OSError as e:
        print(f"cannot read {path}: {e.strerror or e}", file=sys.stderr)
    return None


def _brain_pair_code(conn, config_path: Path | None = None) -> int:
    """`swirlgate brain pair-code`: the pairing code of Add-ons → Brain, made from a shell. The code
    goes to stdout and nowhere else (not the audit row, not a log); the expiry to stderr."""
    import time
    from swirlgate import brain
    loaded = _brain_config(config_path)
    if loaded is None:
        return 2
    cfg, errors = loaded
    if errors:
        print("the running configuration does not parse: " + "; ".join(str(e) for e in errors[:3]), file=sys.stderr)
        return 2
    try:
        code, expires = brain.make_code(conn, cfg, actor="root")
    except brain.BrainError as e:
        print(e, file=sys.stderr)
        return 2
    print(code)
    print(f"valid until {time.strftime('%H:%M', time.localtime(expires))}, once", file=sys.stderr)
    return 0


def _brain_switch(conn, verb: str, config_path: Path | None = None) -> int:
    """`swirlgate brain online|offline|status`: what System > Brain's switch does, from a shell (a cron, a
    home-automation call over SSH), as actor `cli`; `status` prints the state line. Nothing secret is printed."""
    import time
    from swirlgate import brain
    loaded = _brain_config(config_path)
    if loaded is None:
        return 2
    cfg, errors = loaded
    if errors:
        cfg = None
    row = brain.get(conn)
    if row is None:
        print("no brain is paired", file=sys.stderr)
        return 2
    if verb in ("online", "offline"):
        try:
            out = brain.set_online(conn, cfg, verb == "online", actor="cli", reason="swirlgate brain " + verb)
        except brain.BrainError as e:
            print(e, file=sys.stderr)
            return 2
        if not out["changed"]:
            print(f"the brain is already {verb}", file=sys.stderr)
        row = brain.get(conn)
    now = time.time()
    st = brain.state(row, cfg, now)
    seen = row["last_seen_at"]
    if st == "silent":
        # Since its last heartbeat (one that never came up: since it was switched online, or
        # paired), and nobody switched it silent, so no actor.
        when, by = (seen if row["came_up"] and seen else (row["online_since"] or row["paired_at"])), ""
    else:
        when = row["online_since"] if row["online"] else row["offline_at"]
        by = f" by {row['online_by']}" if row["online_by"] else ""
    since = f" since {time.strftime('%Y-%m-%d %H:%M', time.localtime(when))}" if when else ""
    beat = f"last heartbeat {time.strftime('%Y-%m-%d %H:%M', time.localtime(seen))}" if seen else "no heartbeat yet"
    # The page's words when [brain] has left the running configuration.
    gone = ("; paired, but the link is gone from the config: its credential is refused until a [brain] section is "
            "applied again" if cfg is not None and cfg.brain is None else "")
    print(f"{row['name']}: {st}{since}{by}; mode {row['mode']}; {beat}{gone}")
    return 0


def _accounts(args, state, conn) -> int:
    if args.cmd == "brain":
        if args.verb in ("online", "offline", "status"):
            return _brain_switch(conn, args.verb)
        return _brain_pair_code(conn)
    if args.cmd == "setup-code":
        from swirlgate import setup_code, users
        if users.count(conn):
            print("already set up: the console has accounts; sign in instead", file=sys.stderr)
            return 2
        print(setup_code.ensure(state))
        return 0
    if args.cmd == "users":
        for row in conn.execute("SELECT username, role FROM users ORDER BY username"):
            print(f"{row['username']}  {row['role']}")
        return 0
    # reset-password: a generated password, printed once. set_password ends the account's sessions
    # and writes the audit row; the actor is the console itself because nobody typed the password.
    import secrets
    from swirlgate import users
    row = conn.execute("SELECT id FROM users WHERE username = ?", (args.user,)).fetchone()
    if row is None:
        print(f"no user named {args.user}", file=sys.stderr)
        return 2
    password = secrets.token_urlsafe(12)
    try:
        users.set_password(conn, row["id"], password, actor="console")
    except users.UserError as e:
        print(e, file=sys.stderr)
        return 2
    print(f"new password for {args.user}:")
    print(password)
    return 0


def _os_rollback(args) -> int:
    """`swirlgate rollback <n>` / `--cancel`: what will happen, one question, then the verb.

    The status read is the same one `swirlgate snapshots` does, so the warning is built from what the
    box actually looks like (which snapshot, which root it will leave behind, whether one is already
    staged) instead of from what was typed. Nothing reboots here: the owner does.
    """
    from swirlgate import privsock
    code, out, err = privsock.request(["snapshots-status"])
    st = {}
    if code == 0:
        try:
            st = json.loads(out)
        except ValueError:
            st = {}
    rb = st.get("rollback") or {}
    if args.cancel and args.number:
        print("rollback: --cancel takes no snapshot number", file=sys.stderr)
        return 2

    if args.cancel:
        what = "cancel the staged rollback"
        if rb.get("staged"):
            what += f" (to snapshot #{rb['staged'].get('number')})"
        what += ": the current system goes back to being @rootfs and the copy is deleted"
    else:
        if not args.number.isdigit() or int(args.number) < 1:
            print("rollback: a snapshot number (see swirlgate snapshots)", file=sys.stderr)
            return 2
        # A post snapshot is refused by the helper; say only that, before any staging text.
        snap = next((x for x in st.get("snapshots") or [] if isinstance(x, dict)
                     and x.get("number") == int(args.number)), None)
        if snap is not None and snap.get("type") == "post":
            pre = f" (its pre is #{snap['pre_number']})" if snap.get("pre_number") else ""
            print(f"rollback: #{args.number} is a post snapshot{pre}: roll back to the pre, not the post",
                  file=sys.stderr)
            return 2
        what = (f"roll the operating system back to snapshot #{args.number} "
                f"(and /etc with it: the config the box had then)")
        if rb.get("staged"):
            what += f" — note: a rollback to #{rb['staged'].get('number')} is already staged"
        if rb.get("done"):
            what += (f" — note: this box already rolled back to #{rb['done'].get('number')} "
                     f"({rb['done'].get('snapshot_date') or '?'})")

    print(what)
    print("logs, config history and console accounts do not go back; a reboot is needed to finish,")
    print("and until then it can be cancelled with `swirlgate rollback --cancel`.")
    if not args.yes:
        try:
            answer = input("proceed? [y/N] ").strip().lower()
        except EOFError:
            answer = ""           # no terminal to answer with: that is a no, not a yes
        if answer not in ("y", "yes"):
            print("left as it was")
            return 2
    verb = "snapshots-rollback-cancel" if args.cancel else "snapshots-rollback"
    argv = [verb] if args.cancel else [verb, args.number]
    import getpass
    code, out, err = privsock.request(argv, input=getpass.getuser() + "\n")
    sys.stderr.write(err)
    try:
        doc = json.loads(out)
    except ValueError:
        sys.stdout.write(out)
        return code
    if code != 0:
        print(doc.get("error") or out.strip(), file=sys.stderr)
        return code or 2
    if args.cancel:
        print("cancelled: the box boots the system it was running before the stage")
    else:
        print(f"staged: snapshot #{doc.get('number')} will boot in place of the current system")
        if doc.get("old_root"):
            print(f"the system you are leaving is kept as {doc['old_root']}")
        print("reboot to finish it (`sudo systemctl reboot`), or `swirlgate rollback --cancel` until then")
    if doc.get("audit"):
        print(doc["audit"], file=sys.stderr)
    return 0


def build_parser() -> argparse.ArgumentParser:
    """The whole command line. A function of its own so the docs' CLI reference is made from it
    (tools/gen_docs.py) instead of a copy that drifts."""
    ap = argparse.ArgumentParser(prog="swirlgate", description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("validate", help="check a config: the file's own rules and every module's, judged against "
                                    "the running config as apply judges it (default /etc/swirlgate/swirlgate.toml)").add_argument("file", nargs="?")
    sub.add_parser("render", help="print every file the config renders to, and the module that owns "
                                  "it").add_argument("file", nargs="?")
    sub.add_parser("ports", help="the ports, the network each is in, its zone and link state")
    ap_apply = sub.add_parser("apply", help="(root) apply FILE; confirm within the window or it is "
                                            "rolled back")
    ap_apply.add_argument("file")
    ap_apply.add_argument("--window", type=int, default=apply.DEFAULT_WINDOW, help="seconds to confirm")
    sub.add_parser("confirm", help="(root) keep the config that was just applied")
    ap_rollback = sub.add_parser("rollback",
                                 help="put the running config back while an apply waits for its confirmation "
                                      "(no arguments), or roll the OS back to a snapshot (N / --cancel)")
    ap_rollback.add_argument("number", nargs="?",
                             help="the snapshot to boot again instead of the current system")
    ap_rollback.add_argument("--cancel", action="store_true",
                             help="undo a staged OS rollback before the reboot")
    ap_rollback.add_argument("--yes", action="store_true", help="do not ask")
    ap_brain = sub.add_parser("brain", help="(root) the brain: pair-code prints a one-time pairing code (the console's "
                                            "Add-ons > Brain makes the same one; needs the AI add-on); online and offline switch the "
                                            "paired brain as the page's switch does; status prints its state")
    ap_brain.add_argument("verb", choices=["pair-code", "online", "offline", "status", "proxy-install"],
                          help="one of: pair-code (a pairing code, valid 10 minutes, once); online, offline (switch the paired "
                               "brain, audited as cli; online also sends the Wake-on-LAN packet when [brain] wake_mac "
                               "is set); status (one line: its state, since when and by whom (silent: since its last heartbeat, no one), the mode and the "
                               "last heartbeat); proxy-install (squid for a direct link's update proxy, Debian's own "
                               "squid.service masked first)")
    sub.add_parser("setup-code", help="print the console's setup code (no users yet)")
    sub.add_parser("users", help="list the console's accounts")
    ap_reset = sub.add_parser("reset-password",
                              help="give an account a new password and sign it out everywhere")
    ap_reset.add_argument("user")
    sub.add_parser("pppoe-password", help="(root) store the PPPoE password (asked for, or read from stdin)")
    sub.add_parser("crowdsec-enroll", help="(root) enroll this box in the CrowdSec Console "
                                           "(the key is asked for, or read from stdin)")
    sub.add_parser("crowdsec-reload", help="(root) reload crowdsec after the Console accepted this box")
    ap_src = sub.add_parser("suricata-source-secret",
                            help="(root) store a paid Suricata rule source's secret code "
                                 "(the code is asked for, or read from stdin)")
    ap_src.add_argument("name", help="the source, as suricata-update list-sources names it (et/pro, scwx/ti)")
    ap_ipsec = sub.add_parser("ipsec-psk", help="(root) store an IPsec tunnel's pre-shared key "
                                                "(asked for, or read from stdin)")
    ap_ipsec.add_argument("name", help="the tunnel, as in [[ipsec]] (e.g. office)")
    ap_ipsec.add_argument("--generate", action="store_true",
                          help="make a random key and print it once: the other end needs it")
    ap_ipsec.add_argument("--replace", action="store_true",
                          help="change a key that is already stored (the peer has to be told)")
    ap_factory = sub.add_parser("factory-config", help="print the factory config (the installer runs this)")
    ap_factory.add_argument("--mgmt", help="the NIC the box was installed through (only checked: it must be wired)")
    ap_factory.add_argument("--hostname", default="swirlgate")
    ap_factory.add_argument("--keymap", help="the keyboard layout the install was typed on (us, de, tr:f …)")
    sub.add_parser("doctor", help="check the box's hardening (run as root)").add_argument("--json", action="store_true")
    ap_psk = sub.add_parser("wg-psk", help="(root) print a peer's WireGuard preshared key")
    ap_psk.add_argument("interface", help="the WireGuard interface, e.g. wg0")
    ap_psk.add_argument("peer", help="the peer's name, as in [[wireguard_peer]]")
    ap_ovpn = sub.add_parser("openvpn-profile", help="(root) print an OpenVPN client's inline .ovpn")
    ap_ovpn.add_argument("name", help="the client, as in [openvpn] clients")
    sub.add_parser("snapshots", help="the btrfs root, snapper's snapshots and the space left (read-only)")
    ap_backup = sub.add_parser("backup", help="(root) swirlgate.toml, history, secrets and accounts in one tar.gz")
    ap_backup.add_argument("--out", help="the archive to write (default ./swirlgate-<host>-<time>.tar.gz)")
    ap_backup.add_argument("--scheduled", action="store_true", help="the nightly run: into [backup] dir, keep pruned")
    ap_priv = sub.add_parser("priv", help="ask the root helper what the console would ask (as root or swirlgate)")
    ap_priv.add_argument("verb")
    ap_priv.add_argument("args", nargs="*", metavar="ARG", help="the verb's arguments (journal takes three)")
    ap_action = sub.add_parser("action", help="(root) timed actions, no apply: list; block ADDRESS; isolate MAC; "
                                              "release ID. Block and isolate take --minutes (1-1440, default 30), "
                                              "--reason and --force (past [actions] protected)")
    act = ap_action.add_subparsers(dest="verb", required=True, metavar="list|block|isolate|release",
                                    help="list (what runs and what ended), block ADDRESS, isolate MAC, release ID")
    act.add_parser("list", help="the running actions with the time they have left, and the last ones that ended")
    for name, what in (("block", "an IP address or prefix, dropped both ways (never wider than /16, or /32 in IPv6)"),
                       ("isolate", "a MAC address: DHCP only, like a [[quarantine]]")):
        ap_add = act.add_parser(name, help=what)
        ap_add.add_argument("target", metavar="ADDRESS" if name == "block" else "MAC")
        ap_add.add_argument("--minutes", type=int, default=30, help="how long, 1 to 1440 (default 30)")
        ap_add.add_argument("--reason", default="", help="a note for the audit log (200 characters)")
        ap_add.add_argument("--force", action="store_true", help="also a target in [actions] protected")
    act.add_parser("release", help="end an action now").add_argument("id", type=int)
    sub.add_parser("updates", help="(root) what is pending, what the nightly run did, is a reboot needed")
    sub.add_parser("upgrade", help="(root) update the whole system in a unit and wait for it (no package names)")
    return ap


def main(argv: list[str] | None = None) -> int:
    """The entry point. A reader that went away (`... | head`, `... | grep -q`) is not a traceback."""
    try:
        code = _main(argv)
        if sys.stdout is not None:
            sys.stdout.flush()              # here, not at the interpreter's exit, where it cannot be caught
        return code
    except BrokenPipeError:
        _closed_pipe()
        return 1


def _closed_pipe() -> None:
    """stdout's reader is gone: point stdout at /dev/null, so the interpreter's last flush cannot raise again."""
    try:
        fd = os.open(os.devnull, os.O_WRONLY)
        os.dup2(fd, sys.stdout.fileno())
    except (OSError, ValueError):
        pass


def _main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.cmd == "validate":
            # The same checks apply runs: the config's own and every module's ([suricata], [crowdsec]
            # ...), so a config apply refuses cannot pass `validate`.
            cfg = _load(args.file)
            if not cfg:
                return 2
            from swirlgate.addons import ai
            # Judged against the running config, as apply judges it, so a box upgraded with a direct
            # link already applied validates its own config (the missing squid is the doctor's to say there).
            try:
                running = apply._running_config(apply.Paths())
            except apply.ApplyError:
                running = None
            from swirlgate import brain_host            # a new quarantine of the brain's own host
            errors = ai.config_errors(cfg, running=running) + brain_host.config_errors(cfg, running=running) + \
                [e for m in apply.all_modules() for e in m.validate(cfg)]
            for e in errors:
                print(e, file=sys.stderr)
            for w in config.brain_limit_warnings(cfg):         # valid, but it weakens defense
                print(f"warning: {w}", file=sys.stderr)
            return 2 if errors else 0
        if args.cmd == "render":
            cfg = _load(args.file)
            if not cfg:
                return 2
            files, owner = apply.render(cfg)
            for path in sorted(files):
                print(f"### {path}  ({owner[path].name})\n{files[path]}")
            return 0
        if args.cmd == "ports":
            from swirlgate import status
            cfg = _load(None)
            if not cfg:
                return 2
            for r in status.ports(Path("/"), cfg):
                i = r.iface
                link = "missing" if not i.present else (f"{i.speed} Mb/s" if i.carrier else "no link")
                print(f"{r.port:6} {r.network or '-':8} {r.zone or '-':8} {link}")
            return 0
        if args.cmd == "apply":
            try:
                text = Path(args.file).read_text()
                tomllib.loads(text)
            except tomllib.TOMLDecodeError as e:     # one line, not a traceback
                print(config.syntax_error(e, args.file), file=sys.stderr)
                return 2
            except (OSError, UnicodeDecodeError) as e:
                print(f"cannot read {args.file}: {getattr(e, 'strerror', None) or e}", file=sys.stderr)
                return 2
            out = apply.apply(text, apply.Paths(), window=args.window)
            print(f"applied; confirm within {args.window}s with `swirlgate confirm` or it rolls back")
            for f in out["failures"]:
                print(f"reload failed: {f}", file=sys.stderr)
            return 1 if out["failures"] else 0
        if args.cmd == "pppoe-password":
            if not _need_root(args.cmd):
                return 2
            from swirlgate import pppoe_secret
            if sys.stdin.isatty():
                import getpass
                password = getpass.getpass("PPPoE password: ")
            else:
                password = sys.stdin.readline().rstrip("\n")
            try:
                out = pppoe_secret.set_and_restart(Path("/"), password, apply.system_run)
            except pppoe_secret.SecretError as e:
                print(e, file=sys.stderr)
                return 2
            print("stored" + ("; swirlgate-pppoe restarted" if out["restarted"] else ""))
            return 0
        if args.cmd == "suricata-source-secret":
            # (root) the code for one paid source. Asked for with no echo, or read from stdin,
            # never an argument, so it is not in `ps` or the shell history, and never printed back.
            if not _need_root(args.cmd):
                return 2
            from swirlgate import suricata_sources
            if sys.stdin.isatty():
                import getpass
                code = getpass.getpass(f"secret code for {args.name}: ")
            else:
                code = sys.stdin.readline().rstrip("\n")
            try:
                out = suricata_sources.set_secret(Path("/"), args.name, code)
            except suricata_sources.SecretError as e:
                print(e, file=sys.stderr)
                return 2
            print(f"stored for {out['source']} (0600); swirlgate apply enables it")
            return 0
        if args.cmd == "ipsec-psk":
            # (root) the tunnel's key. Asked for with no echo, or read from stdin, never an
            # argument, and only a freshly generated one is ever printed.
            if not _need_root(args.cmd):
                return 2
            from swirlgate import ipsec_psk
            root = apply.Paths().root        # the same root the rest of the CLI writes to
            try:
                if args.generate:
                    out = ipsec_psk.generate_psk(root, args.name, replace=args.replace)
                else:
                    if sys.stdin.isatty():
                        import getpass
                        key = getpass.getpass(f"pre-shared key for {args.name}: ")
                    else:
                        key = sys.stdin.readline().rstrip("\n")
                    out = ipsec_psk.set_psk(root, args.name, key, replace=args.replace)
            except ipsec_psk.PskError as e:
                print(f"ipsec-psk: {e}", file=sys.stderr)
                return 2
            if not out["set"]:
                print(f"ipsec-psk: {out['why']}", file=sys.stderr)
                return 2
            if out.get("key"):
                print(out["key"])
                print("(give this to the other end; it is not stored anywhere else)", file=sys.stderr)
            else:
                print(f"stored for {args.name} (0600); swirlgate apply brings the tunnel up")
            return 0
        if args.cmd in ("crowdsec-enroll", "crowdsec-reload"):
            # (root) the Console enrollment: the key is asked for or read from stdin, never an
            # argument, and nothing here prints it back. Same path swirlgate-priv uses.
            if not _need_root(args.cmd):
                return 2
            from swirlgate import crowdsec_console
            key = ""
            if args.cmd == "crowdsec-enroll":
                if sys.stdin.isatty():
                    import getpass
                    key = getpass.getpass("CrowdSec Console enrollment key: ")
                else:
                    key = sys.stdin.readline().rstrip("\n")
                out = crowdsec_console.enroll(Path("/"), key, apply.system_run)
            else:
                out = crowdsec_console.reload(apply.system_run)
            if out.get("error"):
                print(out["error"], file=sys.stderr)
                return 2
            print("enrolled: accept the instance in the Console, then swirlgate crowdsec-reload"
                  if args.cmd == "crowdsec-enroll" else "crowdsec reloaded")
            return 0
        if args.cmd == "factory-config":
            from swirlgate import factory
            try:
                print(factory.factory_config(factory.wired(Path("/")), args.mgmt, args.hostname,
                                            args.keymap), end="")
            except factory.FactoryError as e:
                print(e, file=sys.stderr)
                return 2
            return 0
        if args.cmd == "doctor":
            from swirlgate import doctor
            text, code = doctor.report(doctor.run_all(), as_json=args.json)
            print(text)
            return code
        if args.cmd == "wg-psk":
            # (root) one peer's preshared key, printed so the owner can hand it to that peer. Read
            # straight from the file rather than the root helper's socket: this verb is deliberately
            # not a console verb, so nothing may ask for it over that socket (privsock.CONSOLE_VERBS).
            if not _need_root(args.cmd):
                return 2
            from swirlgate import wireguard_secrets
            paths = apply.Paths()
            try:
                print(wireguard_secrets.read(paths.root, paths.running, args.interface, args.peer))
            except wireguard_secrets.PskError as e:
                print(f"wg-psk: {e}", file=sys.stderr)
                return 2
            return 0
        if args.cmd == "openvpn-profile":
            # (root) the one place a client key leaves the box: printed, never logged, not a console verb.
            if not _need_root(args.cmd):
                return 2
            return _openvpn_profile(args.name)
        if args.cmd == "backup":
            if not _need_root(args.cmd):
                return 2
            import socket
            import time
            from swirlgate import backup
            try:
                if args.scheduled:
                    out = backup.scheduled()
                    print(out["archive"])
                    for p in out["pruned"]:
                        print(f"pruned {p}")
                else:
                    print(backup.make(Path("/"), Path(args.out or backup.name(socket.gethostname(), time.time()))))
            except (backup.BackupError, OSError) as e:
                print(f"backup failed: {e}", file=sys.stderr)
                return 1
            return 0
        if args.cmd == "action":
            if not _need_root(args.cmd):
                return 2
            return _action(args)
        if args.cmd == "snapshots":
            # Read-only, and like the console it goes through the root helper's socket: snapper's
            # list needs root, and this way swirlgate asks the same verb the console would.
            from swirlgate import privsock, snapshots
            code, out, err = privsock.request(["snapshots-status"])
            sys.stderr.write(err)
            if code != 0:
                return code
            try:
                print(snapshots.table(json.loads(out)))
            except ValueError:
                sys.stdout.write(out)          # not JSON: give the admin what the helper said
            return 0
        if args.cmd == "priv":
            # The console's own path to root, for the admin: same socket, same checks.
            from swirlgate import privsock
            text = sys.stdin.read() if args.verb in ("pppoe-password", "crowdsec-enroll", "acme-secret",
                                                     "brain-model-key") else ""
            if args.verb == "brain-model-key" and not text:
                # No input at all is not "an empty line": the helper would take it as "remove the key". Removing
                # stays possible with an explicit empty line (`echo | swirlgate priv brain-model-key`).
                sys.stderr.write("swirlgate: brain-model-key reads the key from stdin and got none (nothing was "
                                 "changed); to remove the stored key send an empty line: echo | swirlgate priv "
                                 "brain-model-key\n")
                return 2
            code, out, err = privsock.request([args.verb] + args.args, input=text)
            sys.stdout.write(out)
            sys.stderr.write(err)
            return code
        if args.cmd == "updates":
            # (root) what is pending, what the nightly run did, a reboot?
            if not _need_root(args.cmd):
                return 2
            from swirlgate import updates
            st = updates.status(apply.system_run)
            if st.get("unfinished"):
                what = ", ".join(f"{p['name']}{' ' + p['version'] if p['version'] else ''} ({p['state']})"
                                 for p in st["unfinished"])
                print(f"error: dpkg has not finished: {what}. Every update run fails until it is finished: "
                      f"run `{updates.FINISH_CMD}`")
            n, sec = len(st["pending"]), st["security_count"]
            ages = f"lists {st['lists_age'] / 86400:.1f} days old" if st["lists_age"] is not None else "lists unknown"
            if st.get("pending_skipped"):
                print(f"the pending list is not shown while an upgrade runs; {ages}")
            else:
                print(f"{n} updates pending ({sec} security); {ages}")
            for p in st["pending"]:
                mark = " [security]" if p["security"] else ""
                print(f"  {p['name']}: {p['from'] or '-'} -> {p['to']}{mark}")
            for key, label in (("kept_back", "kept back"), ("held", "held")):
                if st[key]:
                    print(f"  {label}: {' '.join(st[key])}")
            if st["new"]:
                print(f"  new: {' '.join(st['new'])}")
            if st["last_auto"]:
                a = st["last_auto"]
                print(f"last automatic run: {a['started']} ({a['outcome']})"
                      + (f" {', '.join(a['packages'])}" if a["packages"] else "")
                      + (f" {a['error']}" if a["error"] else ""))
            if st["last_manual"]:
                m = st["last_manual"]
                print(f"last manual run ({m.get('outcome')}): " + "\n".join(updates.describe_run(m)))
            if st["upgrade"]["interrupted"]:
                print(f"an upgrade started at {updates.fmt_time(st['upgrade']['interrupted'])} ended without a record")
            if st["busy"]["busy"]:
                print("apt is busy: " + "; ".join(st["busy"]["reasons"]))
            if st["reboot"]["required"]:
                pkgs = ", ".join(st["reboot"]["packages"])
                print("a reboot is needed" + (f" ({pkgs})" if pkgs else "")
                      + "; the network is down for about a minute")
            for e in st["errors"]:
                print(e, file=sys.stderr)
            return 0
        if args.cmd == "upgrade":
            # (root) the whole system, in a transient unit, and wait for it. No package names: an
            # upgrade is always the whole set.
            if not _need_root(args.cmd):
                return 2
            from swirlgate import updates
            out = updates.start_upgrade(apply.system_run)
            if not out.get("started"):
                print(out.get("refused") or out.get("error") or "the upgrade did not start", file=sys.stderr)
                return 2
            print("started swirlgate-upgrade.service; waiting for it (its own log: journalctl -u swirlgate-upgrade)")
            done = updates.wait(apply.system_run)
            if not done.get("finished"):
                print(done["error"], file=sys.stderr)
                return 1
            res = done["result"]
            for line in (done.get("log") or "").splitlines()[-10:]:
                print(line)
            print(f"outcome: {res['outcome']}")
            for line in updates.describe_run(res):
                print(line)
            if res.get("reboot_required"):
                print("a reboot is needed now; the network is down for about a minute")
            return 0 if updates.run_succeeded(res) else 1
        if args.cmd == "confirm":
            from swirlgate import priv
            out = apply.confirm(apply.Paths(), audit=priv._secret_audit)
            for gone in out.get("removed", []):
                print(gone)
            for f in out.get("failures", []):
                print(f"kept, but: {f}", file=sys.stderr)
            return 1 if out.get("failures") else 0
        if args.cmd == "rollback":
            if args.number or args.cancel:
                return _os_rollback(args)
            from swirlgate import priv
            paths = apply.Paths()
            # Only a settled state refuses; "pending" with its file gone (an apply that died) still recovers.
            if apply.read_state(paths)["state"] == "idle" and not paths.pending.exists():
                # Without this it would re-activate the running config silently (rc 0), so a person
                # undoing a confirmed change would believe it undone; refused like `confirm` with
                # nothing pending.
                raise apply.ApplyError(NOTHING_TO_ROLL_BACK)
            out = apply.rollback(paths, audit=priv._secret_audit)
            for gone in out.get("removed", []):
                print(gone)
            for f in out.get("failures", []):
                print(f"rolled back, but: {f}", file=sys.stderr)
            print("rolled back: the running config is the one before the last apply")
            return 0
        # Root re-runs the account commands as the console's user (below), so the re-run process is
        # that user and must pass this check too: refusing it would break `sudo swirlgate brain
        # pair-code`. The console's user may make a code on the page anyway.
        if args.cmd == "brain":                  # no add-on, no brain verbs
            from swirlgate.addons import ai
            if not ai.installed():
                print(ai.NOT_INSTALLED + " (install it on the console's Add-ons page)", file=sys.stderr)
                return 2
        if args.cmd == "brain" and args.verb == "proxy-install":
            # What Add-ons → Brain's button does, as root at a shell: the same install path, no console DB.
            if not _need_root("brain proxy-install"):
                return 2
            from swirlgate.addons import install
            try:
                out = install.install_brain_proxy(apply.system_run)
            except install.AddonError as e:
                print(e, file=sys.stderr)
                return 2
            print("squid " + (out["versions"].get("squid") or "?") + " installed; Debian's squid.service is masked")
            if out.get("warning"):
                print(out["warning"], file=sys.stderr)
            return 0
        if args.cmd == "brain" and not _is_console_user() and not _need_root(f"brain {args.verb}"):
            return 2
        if args.cmd in ("setup-code", "users", "reset-password", "brain"):
            # Imported here, not at the top of the file: these account commands run on a box whose
            # console has nothing configured yet, and must not drag in the web dependencies.
            from swirlgate import db, users
            state = db.state_dir()
            # The console's DB belongs to its own user (`swirlgate`, mode 0700 directory). Root runs the
            # command as that user: a root-owned journal file next to the DB would lock the console
            # out; anyone else is told how.
            if os.geteuid() == 0 and _console_user() is not None and state == Path(db.DEFAULT_STATE_DIR):
                os.execvp("runuser", ["runuser", "-u", _console_user(), "--", sys.executable, "-m",
                                      "swirlgate.cli", *(argv if argv is not None else sys.argv[1:])])
            try:
                conn = db.connect(state)
            except Exception as e:                              # sqlite3.OperationalError and friends
                print(f"cannot open the console's accounts ({state}): {e}\n"
                      f"run it with sudo: sudo swirlgate {args.cmd}", file=sys.stderr)
                return 2
            try:
                return _accounts(args, state, conn)
            finally:
                conn.close()
    except apply.ApplyError as e:
        print(e, file=sys.stderr)
        return 2
    return 2


NOTHING_TO_ROLL_BACK = ("nothing is waiting for confirmation, so there is nothing to roll back: a confirmed change "
                        "stays. To go back to an earlier config, apply it again (every confirmed one is in "
                        "/var/lib/swirlgate/history; on the console, History copies one back into the staged copy)")


def _is_console_user() -> bool:
    """True when this process runs as the console's own user (root's runuser re-run lands here)."""
    import pwd
    name = _console_user()
    if name is None:
        return False
    try:
        return pwd.getpwuid(os.geteuid()).pw_name == name
    except KeyError:
        return False


def _console_user() -> str | None:
    """The console's own system user, when the box has one (the package makes `swirlgate`)."""
    import pwd
    try:
        return pwd.getpwnam("swirlgate").pw_name
    except KeyError:
        return None


if __name__ == "__main__":
    sys.exit(main())
