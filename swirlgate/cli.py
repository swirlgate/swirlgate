"""swirlgate: the config from a shell.

  swirlgate validate [FILE]   check a config (default /etc/swirlgate/swirlgate.toml)
  swirlgate render [FILE]     print every file the config renders to
  swirlgate ports [--json]    the ports the config names, then the wired NICs it does not (with no config: the NICs alone)
  swirlgate apply FILE        (root) try FILE; confirm within the window or it is rolled back
  swirlgate confirm|rollback  (root)
  swirlgate config repair [--check]  (root) write the config in /etc in its plain form, or name each value this version refuses
  swirlgate setup-code        the code that unlocks the console's first account
  swirlgate users             the console's accounts, one per line
  swirlgate reset-password USER   a new password for an account; its sessions end
  swirlgate signin-wait [clear [ADDRESS]]   the addresses the console makes wait after wrong passwords; let one (or all) in again
  swirlgate pppoe-password  (root) the PPPoE password, asked for or from stdin; --network NAME for one of several
  swirlgate factory-config [--mgmt NIC] [--hostname H] [--keymap LAYOUT]   (installer) the first config, to stdout
  swirlgate doctor [--json]   (root) is the box still hardened the way swirlgate ships it
  swirlgate wg-psk IFACE PEER (root) print one peer's WireGuard preshared key, to hand to that peer
  swirlgate openvpn-profile NAME  (root) print one OpenVPN client's .ovpn (its key inside: hand it over privately)
  swirlgate crowdsec-enroll   (root) enroll the box in the CrowdSec Console (key asked for, or stdin)
  swirlgate crowdsec-reload   (root) reload crowdsec once the Console accepted the instance
  swirlgate suricata-source-secret NAME  (root) a paid rule source's secret code, asked for or from stdin
  swirlgate block-feed-secret NAME  (root) the credential of a [[block_feed]] with auth, asked for or from stdin
  swirlgate zeek-intel-secret NAME  (root) the credential of a [[zeek.intel]] feed with auth, asked for or from stdin
  swirlgate suricata-stats    (root) the newest inline counters and the reasons for dropped packets, from eve.json
  swirlgate ipsec-psk NAME  (root) the pre-shared key of an IPsec tunnel, asked for or from stdin;
                             --generate makes a random one and prints it once (the peer needs it)
  swirlgate snapshots         (root or swirlgate) the btrfs root, snapper's snapshots, the space left
  swirlgate uplinks           (root or swirlgate) the uplinks used together ([multiwan]): state, since when, address, probe, share
  swirlgate rollback N        (root) OS rollback to snapshot N; --cancel undoes a staged one, --yes
                             skips the question. A reboot finishes it; nothing here reboots.
  swirlgate addon-remove NAME   (root) remove an add-on; --delete-data also deletes its data (asks first, or --yes)
  swirlgate action list|block|pair|isolate|release   (root) timed actions: block an address, close one path or
                             isolate a device for minutes to hours, with no apply; the kernel ends them
                             (docs/reference/cli.md)
  swirlgate brain online|offline|status   (root) switch the paired brain online or offline, or print its state
  swirlgate brain reports [--limit N] [--kind K] | report ID   (root) the brain's stored reports, one line each; one in full
  swirlgate backup [--out FILE] | --scheduled | --after-restore FILE   (root) the box's state in one tar.gz (docs/guides/backup.md)
  swirlgate updates           (root) what is pending, what the nightly run did, is a reboot needed
  swirlgate upgrade           (root) the whole system, in a unit, and wait for it

The console account commands (setup-code, users, reset-password, signin-wait) need no config file and no web
dependencies.
"""
import argparse
import json
import os
import sys
import tomllib
from pathlib import Path

from swirlgate import __version__, apply, config


def _ports_off_this_machine(cfg) -> list[str]:
    """One line for each `[[port]]` whose MAC is no wired NIC's permanent address on this machine. `validate` checks the file, not the
    hardware, so this is a warning: a config is often checked on another machine than the box it is for."""
    from swirlgate import factory
    return [f"port {p.name}: no NIC with MAC {p.mac.lower()} on this machine: on the box it is meant for this is "
            "fine; `swirlgate ports` lists this machine's NICs"
            for p in factory.unmatched_ports(cfg, factory.wired(Path("/")))]


def _need_root(cmd: str) -> bool:
    """A verb the help marks (root) says so before it asks for a secret. Run as a normal user
    these verbs would ask for a password or a key with no echo, then fail on the write: the secret
    typed for nothing. Checked first in each root branch, so nothing is read from stdin."""
    if os.geteuid() == 0:
        return True
    print(f"swirlgate {cmd} needs root: sudo swirlgate {cmd} …", file=sys.stderr)
    return False


def _who() -> str:
    """The account this process runs as: `root` for a shell (the actor of every change made there) or the
    console's own user for `swirlgate priv` run as that user."""
    import pwd
    try:
        return pwd.getpwuid(os.geteuid()).pw_name
    except KeyError:
        return str(os.geteuid())


def _audit_change(action: str, detail: str = "", actor: str = "root") -> None:
    """The console's audit row for a change made from a shell, as the console's own buttons write it. The
    actor is `root`, as for `swirlgate action`. A row that cannot be written is said,
    not hidden: the change itself has been made.

    The row is written as root, through the same helper the root helper's own verbs use. That cannot leave
    root-owned files that lock the console out: SQLite, when it runs as root, gives a new `-wal` or `-shm`
    file the owner and group of the database file, and both are removed when the last connection closes. The
    detail keeps 500 characters, as the console's own rows do."""
    from swirlgate import priv
    if not priv._audit(action, detail, actor, limit=500):
        print(f"warning: the audit row {action} could not be written to the console's database", file=sys.stderr)


def _doctor_accepting(args) -> int:
    """`swirlgate doctor accept|withdraw CHECK`: the same refusals and audit rows as the console's buttons
    (actor `root`). Exit 2 when nothing was changed, as for the other verbs."""
    from swirlgate import accepted, doctor
    if not args.check:
        print(f"swirlgate doctor {args.verb} needs a check name (the first word of a line of `swirlgate doctor`)",
              file=sys.stderr)
        return 2

    def row(action: str, detail: str) -> None:
        _audit_change(action, detail)

    try:
        if args.verb == "accept":
            checks = doctor.run_all()
            found = next((c for c in checks if c.name == args.check), None)
            # the finding read on this run: an acceptance always names what it accepts
            out = accepted.accept(None, checks, args.check, doctor.finding(found) if found else "x", args.reason,
                                  "root", audit=row)
            print(f"accepted {out['check']}: {out['detail']}")
            print("it stays listed as ACCEPT and is a warning again when what the check finds changes")
        else:
            out = accepted.withdraw(None, args.check, "root", audit=row)
            print(f"withdrawn: {out['check']} is listed as a warning again")
    except (accepted.AcceptError, OSError) as e:
        print(f"swirlgate doctor {args.verb}: {e}", file=sys.stderr)
        return 2
    return 0


def _priv_input(verb: str) -> str | None:
    """What `swirlgate priv` sends the helper on stdin for `verb`, by the verb table (swirlgate/verbs.py); None
    after a refusal was printed. A verb the table does not mark as reading stdin, or that the console may
    not ask for (the socket will say so), gets nothing and reads nothing. A secret is read from stdin and
    never from the arguments; no input at all is refused, and so is an empty line where the verb cannot clear
    the stored secret, so a pipe that came up empty never removes or replaces a secret by nothing."""
    from swirlgate import verbs
    v = verbs.VERBS.get(verb)
    if v is None or not v.console or not v.stdin:
        return ""
    if v.stdin == verbs.STDIN_ACTOR:
        return _who() + "\n"
    if v.stdin == verbs.STDIN_BASE:
        return ""                  # only the console knows which running config its staged copy was made from
    if v.stdin == verbs.STDIN_CURSOR and sys.stdin.isatty():
        return ""
    text = sys.stdin.read()
    if v.stdin != verbs.STDIN_SECRET:
        return text
    if text == "":
        why = f"{verb} reads the secret from stdin and got none"
        if v.clears:
            why += f"; to remove the stored one send an empty line: echo | swirlgate priv {verb}"
    elif text.removesuffix("\n") == "" and not v.clears:
        why = f"{verb} was given an empty value; it cannot be stored"
    else:
        return text
    sys.stderr.write(f"swirlgate: {why} (nothing was changed)\n")
    return None


def _priv_change_row(verb: str, code: int, stdout: str, stderr: str) -> tuple[str, str] | None:
    """The audit row (action, detail) for `swirlgate priv apply|confirm|rollback`, worded as the console's
    buttons word theirs; None when the helper did not answer, which means nothing ran. Only a timeout is a row without an answer:
    the change may have started."""
    try:
        doc = json.loads(stdout.strip().splitlines()[-1]) if stdout.strip() else {}
    except ValueError:
        doc = {}
    if not isinstance(doc, dict):
        doc = {}
    if not doc and code != 124:
        return None                  # the socket refused the caller or the helper is down: nothing ran
    error = str(doc.get("error") or stderr or stdout or f"swirlgate-priv exited {code}").strip()
    if verb == "apply":
        return "changes.apply", ("refused: " + error if code == 2 else "timeout: " + error if code == 124
                                 else "pending")[:500]
    if verb == "confirm":
        kept = doc.get("state") == "idle"
        return "changes.confirm", ("kept" if code == 0 else "; ".join(["kept", *doc.get("failures", [])]) if kept
                                   else error)[:500]
    return "changes.rollback", (error if code in (2, 124) else "")[:500]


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
    """`swirlgate action list|block|pair|isolate|release`: the root helper's verbs, asked as root. The
    actor is `root`; --force is only here, never in the console."""
    from swirlgate import privsock
    if args.verb == "list":
        code, out, err = privsock.request(["actions-status"])
    elif args.verb == "release":
        code, out, err = privsock.request(["action-release", str(args.id)], input="root\n")
    else:
        kind = {"block": "block_ip", "pair": "block_pair", "isolate": "isolate_device"}[args.verb]
        target = f"{args.inside},{args.outside}" if args.verb == "pair" else args.target
        req = {"kind": kind, "target": target,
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
        if (apply.read_state(apply.Paths()).get("boot_fallback") or {}).get("locked"):
            print("this box is locked: nothing is enforced, so these actions are not in force until it is repaired "
                  "(the time shown is what will be put back)")
        for title, key in (("running", "live"), ("ended", "recent")):
            rows = doc.get(key) or []
            print(f"{title}: {len(rows)}" if rows else f"{title}: none")
            for a in rows:
                if key == "live":
                    left = (("up to " if a.get("time_is_a_ceiling") else "")
                            + f"{a['seconds_left'] // 60}m{a['seconds_left'] % 60:02d}s left")
                else:
                    left = "released by " + a["released_by"] if a.get("released_at") else "expired"
                print(f"  {a['id']:>4}  {a['kind']:<14} {a['target']:<20} {left}  by {a['actor']}"
                      + (f" - {a['reason']}" if a["reason"] else ""))
        return 0
    a = doc["action"]
    if args.verb == "release":
        print(f"released action {a['id']}: {a['target']} is back")
    else:
        what = "isolated (DHCP only)" if args.verb == "isolate" else "blocked"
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
        print(f"cannot read {where}: {e.strerror or e}"
              + (" (run it with sudo)" if isinstance(e, PermissionError) else ""), file=sys.stderr)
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


def _brain_switch(conn, verb: str, config_path: Path | None = None) -> int:
    """`swirlgate brain online|offline|status`: what Add-ons → Brain's switch does, from a shell (a cron, a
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
    gone = ("; paired, but [brain] is not in the config: its credential is refused until a [brain] section is "
            "applied again" if cfg is not None and cfg.brain is None else "")
    model = {"up": "; the model answers", "waiting": "; waiting for the model", "down": "; the model does not answer"}
    print(f"{row['name']}: {st}{since}{by}; mode {row['mode']}; {beat}"
          f"{model.get(brain.model_state(conn, row, cfg, now), '')}{gone}")
    return 0


def _brain_reports(conn, args) -> int:
    """`swirlgate brain reports` lists what the brain's `report` tool stored, newest first, one line each;
    `swirlgate brain report ID` prints one in full. Read only: the same rows Add-ons → Brain → Reports shows."""
    import time
    from swirlgate import brain_reports

    def when(at: int) -> str:
        return time.strftime("%Y-%m-%d %H:%M", time.localtime(at))
    if args.verb == "report":
        if args.id is None:
            print("swirlgate brain report needs a report id (see `swirlgate brain reports`)", file=sys.stderr)
            return 2
        row = brain_reports.one(conn, args.id)
        if row is None:
            print(f"no report {args.id}", file=sys.stderr)
            return 2
        print(f"report {row['id']}: {brain_reports.plain(row['title'])}")
        print(f"{when(row['at'])}  {row['kind']}  {row['severity']}  by {row['actor']}"
              + (f"  incident {row['incident']}" if row["incident"] else ""))
        print()
        print(brain_reports.plain(row["body"]))
        return 0
    if args.id is not None:
        print("swirlgate brain reports takes no id: use `swirlgate brain report ID` for one", file=sys.stderr)
        return 2
    if not 1 <= args.limit <= brain_reports.KEEP:
        print(f"--limit: 1-{brain_reports.KEEP}", file=sys.stderr)
        return 2
    rows = brain_reports.listing(conn, args.limit, args.kind)
    if not rows:
        print("no reports" + (f" of kind {args.kind}" if args.kind else ""), file=sys.stderr)
        return 0
    for r in rows:
        print(f"{r['id']:>6}  {when(r['at'])}  {r['severity']:<6}  {r['kind']:<8}  {brain_reports.plain(r['title'])}"
              + (f"  [{r['incident']}]" if r["incident"] else ""))
    return 0


def _accounts(args, state, conn) -> int:
    if args.cmd == "brain":
        if args.verb in ("reports", "report"):
            return _brain_reports(conn, args)
        return _brain_switch(conn, args.verb)
    if args.cmd == "setup-code":
        from swirlgate import setup_code, users
        if users.count(conn):
            print("already set up: the console has accounts; sign in instead", file=sys.stderr)
            return 2
        print(setup_code.ensure(state))
        return 0
    if args.cmd == "signin-wait":
        from swirlgate.web import signin_wait
        ladder = signin_wait.Ladder(state)
        if args.action == "clear":
            n = ladder.clear(args.address)
            print(f"{n} entr{'y' if n == 1 else 'ies'} cleared")
            return 0
        rows = ladder.waiting()
        for source, kind, rounds, left in rows:
            print(f"{source}  {kind}  round {rounds}  " + (f"waits {left} s more" if left else "may try again"))
        if not rows:
            print("no address is waiting")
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


def _addon_remove(args) -> int:
    """`swirlgate addon-remove NAME [--delete-data [--yes]]`. Without the option it is the helper's plain removal,
    which keeps every setting and data path. With it, the helper is asked first what exists here and whether the
    configuration still uses the add-on, the list is printed, and nothing is deleted without `--yes` or a typed
    yes on a terminal: no terminal and no `--yes` is a refusal, never a yes."""
    from swirlgate import privsock
    if args.yes and not args.delete_data:
        print("addon-remove: --yes belongs to --delete-data", file=sys.stderr)
        return 2
    if not args.delete_data:
        code, out, err = privsock.request(["addon-remove", args.name], input=_who() + "\n")
        sys.stdout.write(out)
        sys.stderr.write(err)
        return code
    code, out, err = privsock.request(["addon-data", args.name])
    try:
        plan = json.loads(out)
    except ValueError:
        plan = {}
    if code != 0 or not isinstance(plan, dict):
        print(plan.get("error") if isinstance(plan, dict) and plan.get("error") else (err.strip() or out.strip()
              or "the root helper did not answer"), file=sys.stderr)
        return code or 2
    if plan.get("blocked"):
        print(f"addon-remove: {plan['blocked']}", file=sys.stderr)
        return 2
    print(f"remove the {args.name} add-on and delete its data: its packages are purged and these are deleted"
          + (":" if plan.get("paths") else ", but none of its data folders exist on this box"))
    for path in plan.get("paths") or []:
        print(f"  {path}")
    print("what is deleted includes the keys, certificates, secret codes and enrolments stored for it;")
    print("it cannot be brought back from here (a backup or a snapshot has it).")
    if not args.yes:
        if not sys.stdin.isatty():
            print("addon-remove: no terminal to ask on: pass --yes to delete the data", file=sys.stderr)
            return 2
        try:
            answer = input("delete it? [y/N] ").strip().lower()
        except EOFError:
            answer = ""
        if answer not in ("y", "yes"):
            print("left as it was")
            return 2
    code, out, err = privsock.request(["addon-remove-data", args.name], input=_who() + "\n")
    sys.stderr.write(err)
    try:
        doc = json.loads(out)
    except ValueError:
        sys.stdout.write(out)
        return code or 2
    if code != 0:
        print(doc.get("error") or out.strip(), file=sys.stderr)
        return code or 2
    print(f"{args.name} is removed")
    for path in doc.get("deleted") or []:
        print(f"deleted: {path}")
    for x in doc.get("left") or []:
        print(f"NOT deleted: {x.get('path')} ({x.get('why')})", file=sys.stderr)
    if doc.get("left_more"):
        print(f"and {doc['left_more']} more not deleted", file=sys.stderr)
    if doc.get("audit"):
        print(doc["audit"], file=sys.stderr)
    return 1 if doc.get("left") else 0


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
        if doc.get("warning"):
            print(f"warning: {doc['warning']}", file=sys.stderr)
        print("reboot to finish it (`sudo systemctl reboot`), or `swirlgate rollback --cancel` until then")
    if doc.get("audit"):
        print(doc["audit"], file=sys.stderr)
    return 0


def build_parser() -> argparse.ArgumentParser:
    """The whole command line. A function of its own so the docs' CLI reference is made from it
    (tools/gen_docs.py) instead of a copy that drifts."""
    ap = argparse.ArgumentParser(prog="swirlgate", description=__doc__.split("\n")[0])
    ap.add_argument("-V", "--version", action="version", version=f"swirlgate {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("validate", help="check a config: the file's own rules and every module's, judged against "
                                    "the running config as apply judges it (default /etc/swirlgate/swirlgate.toml); a port whose MAC no NIC of "
                                    "this machine carries is a warning, not a refusal").add_argument(
        "file", nargs="?", help="the config to check (default /etc/swirlgate/swirlgate.toml)")
    sub.add_parser("render", help="print every file the config renders to, and the module that owns "
                                  "it").add_argument(
        "file", nargs="?", help="the config to render (default /etc/swirlgate/swirlgate.toml)")
    ap_ports = sub.add_parser("ports", help="the ports the config names (MAC, network, zone, link) and, below them, "
                                            "the wired NICs it does not; with no config, the wired NICs alone")
    ap_ports.add_argument("--json", action="store_true", help="the same, as JSON")
    ap_apply = sub.add_parser("apply", help="(root) apply FILE; confirm within the window or it is "
                                            "rolled back")
    ap_apply.add_argument("file", help="the config to apply")
    ap_apply.add_argument("--window", type=int, default=apply.DEFAULT_WINDOW, help="seconds to confirm")
    ap_apply.add_argument("--allow-unmatched-ports", action="store_true",
                          help="apply even when no [[port]] of the file is a wired NIC of this machine (without it "
                               "that is refused: the file was made for another machine); a port that is missing "
                               "while others are here only warns")
    sub.add_parser("confirm", help="(root) keep the config that was just applied")
    ap_config = sub.add_parser("config", help="(root) `repair`: rewrite the config in /etc in its plain form (a line "
                                              "break around a value, 9.0 for 9, 0 for false: the forms an earlier "
                                              "release accepted) and name every value this version refuses, with its "
                                              "line; nothing is guessed")
    ap_config.add_argument("action", choices=["repair"], help="what to do: repair is the only one")
    ap_config.add_argument("--check", action="store_true", help="only say what would be done")
    ap_rollback = sub.add_parser("rollback",
                                 help="(root) put the running config back while an apply waits for its confirmation "
                                      "(no arguments), or roll the OS back to a snapshot (N / --cancel)")
    ap_rollback.add_argument("number", nargs="?",
                             help="the snapshot to boot again instead of the current system")
    ap_rollback.add_argument("--cancel", action="store_true",
                             help="undo a staged OS rollback before the reboot")
    ap_rollback.add_argument("--yes", action="store_true", help="do not ask (an edited file nobody applied is replaced by the confirmed text)")
    ap_brain = sub.add_parser("brain", help="(root) the brain (needs the AI add-on): online and offline switch the "
                                            "paired brain as the page's switch does; status prints its state")
    ap_brain.add_argument("verb", choices=["online", "offline", "status", "reports", "report"],
                          help="one of: online, offline (switch the paired "
                               "brain, audited as cli; online also sends the Wake-on-LAN packet when [brain] wake_mac "
                               "is set); status (one line: its state, since when and by whom (silent: since its last heartbeat, no one), the mode and the "
                               "last heartbeat); "
                               "reports (the brain's stored reports, newest first, one line each: id, time, severity, kind, "
                               "title; --limit and --kind narrow it); report ID (one report in full)")
    ap_brain.add_argument("id", nargs="?", type=int, help="report: the id `reports` printed in its first column")
    ap_brain.add_argument("--limit", type=int, default=20, help="reports: how many, newest first (1-200, default 20)")
    ap_brain.add_argument("--kind", choices=["checkup", "incident", "digest", "note"],
                          help="reports: only this kind")
    sub.add_parser("setup-code", help="print the console's setup code (no users yet)")
    sub.add_parser("users", help="list the console's accounts")
    ap_reset = sub.add_parser("reset-password",
                              help="give an account a new password and sign it out everywhere")
    ap_reset.add_argument("user", help="the account's username, as `swirlgate users` lists it")
    ap_wait = sub.add_parser("signin-wait",
                             help="list the addresses the console makes wait after wrong passwords, or let them in again")
    ap_wait.add_argument("action", nargs="?", choices=["list", "clear"], default="list",
                         help="list (the default) or clear")
    ap_wait.add_argument("address", nargs="?",
                         help="clear: the address to let in (an IPv6 address stands for its /64); without it, every address")
    ap_pw = sub.add_parser("pppoe-password", help="(root) store the PPPoE password (asked for, or read from stdin); "
                                                  "--network NAME for one of several PPPoE uplinks")
    ap_pw.add_argument("--network", default=None, help="the PPPoE network (only when several are used together)")
    sub.add_parser("crowdsec-enroll", help="(root) enroll this box in the CrowdSec Console "
                                           "(the key is asked for, or read from stdin)")
    sub.add_parser("crowdsec-reload", help="(root) reload crowdsec after the Console accepted this box")
    ap_src = sub.add_parser("suricata-source-secret",
                            help="(root) store a paid Suricata rule source's secret code "
                                 "(the code is asked for, or read from stdin)")
    ap_src.add_argument("name", help="the source, as suricata-update list-sources names it (et/pro, scwx/ti)")
    ap_feed = sub.add_parser("block-feed-secret",
                             help="(root) store the credential of a [[block_feed]] with `auth`: user:password for basic, "
                                  "the token for bearer (asked for, or read from stdin)")
    ap_feed.add_argument("name", help="the feed, as in [[block_feed]] (its `auth` applied first)")
    ap_intel = sub.add_parser("zeek-intel-secret",
                              help="(root) store the credential of a [[zeek.intel]] feed with `auth`: user:password for "
                                   "basic, the token for bearer (asked for, or read from stdin)")
    ap_intel.add_argument("name", help="the feed, as in [[zeek.intel]] (its `auth` applied first)")
    sub.add_parser("suricata-stats", help="(root) the newest inline packet counters of Suricata (ips mode) and why "
                                          "packets were dropped, read from its eve.json")
    ap_ipsec = sub.add_parser("ipsec-psk", help="(root) store an IPsec tunnel's pre-shared key "
                                                "(asked for, or read from stdin)")
    ap_ipsec.add_argument("name", help="the tunnel, as in [[ipsec]] (e.g. office)")
    ap_ipsec.add_argument("--generate", action="store_true",
                          help="make a random key and print it once: the other end needs it")
    ap_ipsec.add_argument("--replace", action="store_true",
                          help="change a key that is already stored (the peer has to be told)")
    ap_factory = sub.add_parser("factory-config", help="print the factory config (the installer runs this)")
    ap_factory.add_argument("--mgmt", help="the NIC the box was installed through (only checked: it must be wired). Its current name (eth0), its MAC address, or its place in the order factory-config names the NICs in (nic0 is the first); run without it to see them")
    ap_factory.add_argument("--hostname", default="swirlgate", help="the box's name, for [system] hostname (default swirlgate)")
    ap_factory.add_argument("--keymap", help="the keyboard layout the install was typed on (us, de, tr:f …)")
    ap_doctor = sub.add_parser("doctor", help="(root) check the box's hardening; `accept CHECK` marks the warning "
                                              "a check has now as one you live with, `withdraw CHECK` takes that back")
    ap_doctor.add_argument("verb", nargs="?", choices=["accept", "withdraw"],
                           help="accept: a warning you have read and decided to keep (never a failing check; it "
                                "stays listed, marked ACCEPT, and is a warning again when the finding changes); "
                                "withdraw: list it as a warning again")
    ap_doctor.add_argument("check", nargs="?", help="accept and withdraw: the check's name, as doctor prints it")
    ap_doctor.add_argument("--reason", default="", help="accept: why, in plain words (200 characters; shown with it)")
    ap_doctor.add_argument("--json", action="store_true", help="print the checks as JSON")
    ap_psk = sub.add_parser("wg-psk", help="(root) print a peer's WireGuard preshared key")
    ap_psk.add_argument("interface", help="the WireGuard interface, e.g. wg0")
    ap_psk.add_argument("peer", help="the peer's name, as in [[wireguard_peer]]")
    ap_ovpn = sub.add_parser("openvpn-profile", help="(root) print an OpenVPN client's inline .ovpn")
    ap_ovpn.add_argument("name", help="the client, as in [openvpn] clients")
    sub.add_parser("snapshots", help="the btrfs root, snapper's snapshots and the space left (read-only)")
    sub.add_parser("uplinks", help="the uplinks used together ([multiwan]): each one's state, since when, address, "
                                   "last probe and share of the new connections (read-only)")
    ap_backup = sub.add_parser("backup", help="(root) swirlgate.toml, history, secrets and accounts in one tar.gz")
    ap_backup.add_argument("--out", help="the archive to write (default ./swirlgate-<host>-<time>.tar.gz)")
    ap_backup.add_argument("--scheduled", action="store_true", help="the nightly run: to the place [backup] names, keep pruned")
    ap_backup.add_argument("--after-restore", metavar="FILE",
                           help="after extracting FILE over the box: give the configuration's files the owner and mode they "
                                "need on this box, and make the restored config what a rollback returns to when the archive "
                                "(made by an older version) has no confirmed copy of its own")
    ap_addon = sub.add_parser("addon-remove", help="(root) remove an add-on; its settings and data stay unless "
                                                   "--delete-data")
    ap_addon.add_argument("name", help="the add-on, as `swirlgate priv addons` lists it")
    ap_addon.add_argument("--delete-data", action="store_true",
                          help="also delete the add-on's data (keys, certificates, rules, logs, databases): lists "
                               "what exists, then asks")
    ap_addon.add_argument("--yes", action="store_true", help="with --delete-data: do not ask")
    ap_priv = sub.add_parser("priv", help="ask the root helper what the console would ask (as root or swirlgate)")
    ap_priv.add_argument("verb", help="what to ask for, by the helper's own name for it (e.g. addons)")
    ap_priv.add_argument("args", nargs="*", metavar="ARG", help="the verb's arguments (journal takes three)")
    ap_action = sub.add_parser("action", help="(root) timed actions, no apply: list; block ADDRESS; pair INSIDE OUTSIDE; "
                                              "isolate MAC; release ID. Block, pair and isolate take --minutes (1-1440, default 30), "
                                              "--reason and --force (past [actions] protected)")
    act = ap_action.add_subparsers(dest="verb", required=True, metavar="list|block|pair|isolate|release",
                                    help="list (what runs and what ended), block ADDRESS, pair INSIDE OUTSIDE, "
                                         "isolate MAC, release ID")
    act.add_parser("list", help="the running actions with the time they have left, and the last ones that ended")
    for name, what in (("block", "an IP address or prefix, dropped both ways (never wider than /16, or /32 in IPv6)"),
                       ("pair", "one inside address and one outside address or prefix: only the traffic between the two "
                                "is dropped, both ways"),
                       ("isolate", "a MAC address: DHCP only, like a [[quarantine]]")):
        ap_add = act.add_parser(name, help=what)
        if name == "pair":
            ap_add.add_argument("inside", metavar="INSIDE", help="the device's address")
            ap_add.add_argument("outside", metavar="OUTSIDE", help="an address outside, or a prefix (never wider than "
                                                                   "/16, or /32 in IPv6)")
        else:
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
            # Judged against the running config, as apply judges it.
            try:
                running = apply._running_config(apply.Paths())
            except apply.ApplyError:
                running = None
            errors = ai.config_errors(cfg, running=running) + \
                [e for m in apply.all_modules() for e in m.validate(cfg)]
            for e in errors:
                print(e, file=sys.stderr)
            for w in config.brain_limit_warnings(cfg):         # valid, but it weakens defense
                print(f"warning: {w}", file=sys.stderr)
            if not errors:
                for w in _ports_off_this_machine(cfg):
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
            # The first thing a new box is asked for: which NIC is which, to write the [[port]] entries. So it needs
            # no config at all: without a valid one it lists the NICs alone.
            from swirlgate import status
            cfg = None
            try:
                loaded, errors = config.load(config.DEFAULT_PATH)
                cfg = loaded if not errors else None
                if errors:
                    print(f"note: {config.DEFAULT_PATH} is not a valid config (swirlgate validate says why); "
                          "showing the NICs only", file=sys.stderr)
            except FileNotFoundError:
                pass
            except (OSError, tomllib.TOMLDecodeError) as e:
                print(f"note: {config.DEFAULT_PATH} could not be read ({getattr(e, 'strerror', None) or e}); "
                      + ("showing the NICs only, sudo shows its ports too" if isinstance(e, PermissionError)
                         else "showing the NICs only"), file=sys.stderr)
            from swirlgate import factory
            rows = status.nic_rows(Path("/"), cfg, factory.wired(Path("/")))
            named = [r for r in rows if r["port"] or not r["present"]]
            named.sort(key=lambda r: [p.name for p in cfg.ports].index(r["port"]))
            others = [r for r in rows if r["present"] and not r["port"]]
            if args.json:
                print(json.dumps({"config": cfg is not None, "ports": named, "unassigned": others}, indent=2))
                return 0
            if cfg is None:
                print("No config names these NICs yet; `swirlgate factory-config` writes a starting config for them.")
                print(f"{'NIC':12} {'MAC':17} {'LINK':10} {'FACTORY NAME':12} DRIVER")
                for r in others:
                    print(f"{r['nic']:12} {r['mac']:17} {status.link_text(r):10} {'nic' + str(r['position']):12} "
                          f"{r['driver'] or '-'}")
                if not others:
                    print("(this machine has no wired NIC)")
                return 0
            print(f"{'PORT':10} {'MAC':17} {'NETWORK':10} {'ZONE':10} {'NIC':12} {'LINK':10} DRIVER")
            for r in named:
                print(f"{r['port']:10} {r['mac']:17} {r['network'] or '-':10} {r['zone'] or '-':10} "
                      f"{r['nic'] or '-':12} {status.link_text(r):10} {r['driver'] or '-'}")
            if others:
                print("\nNot in the config:")
                print(f"{'NIC':12} {'MAC':17} {'LINK':10} DRIVER")
                for r in others:
                    print(f"{r['nic']:12} {r['mac']:17} {status.link_text(r):10} {r['driver'] or '-'}")
            return 0
        if args.cmd == "apply":
            if not _need_root(args.cmd):
                return 2
            try:
                text = Path(args.file).read_text()
                tomllib.loads(text)
            except tomllib.TOMLDecodeError as e:     # one line, not a traceback
                print(config.syntax_error(e, args.file), file=sys.stderr)
                return 2
            except (OSError, UnicodeDecodeError) as e:
                print(f"cannot read {args.file}: {getattr(e, 'strerror', None) or e}", file=sys.stderr)
                return 2
            try:
                out = apply.apply(text, apply.Paths(), window=args.window,
                                  allow_unmatched_ports=args.allow_unmatched_ports,
                                  tell=lambda line: print(f"warning: {line}", file=sys.stderr, flush=True))
            except apply.ApplyError as e:
                _audit_change("changes.apply", f"refused: {e}"[:500])
                raise
            _audit_change("changes.apply", "pending")
            for p in out.get("port_warnings", []):
                print(f"warning: port {p['name']}: no NIC with MAC {p['mac']} on this machine, so it does nothing "
                      "until that NIC is fitted (`swirlgate ports` lists this machine's NICs)", file=sys.stderr)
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
                out = (pppoe_secret.set_and_restart(Path("/"), password, apply.system_run, args.network)
                       if args.network else pppoe_secret.set_and_restart(Path("/"), password, apply.system_run))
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
        if args.cmd in ("block-feed-secret", "zeek-intel-secret"):
            if not _need_root(args.cmd):
                return 2
            from swirlgate import source_secret
            cfg = _load(None)
            if cfg is None:
                return 2
            if sys.stdin.isatty():
                import getpass
                line = getpass.getpass(f"credential for {args.name} (user:password for basic, the token for bearer): ")
            else:
                line = sys.stdin.readline().rstrip("\n")
            kind = next(k for k, command in source_secret.COMMANDS.items() if command == args.cmd)
            try:
                source_secret.set_feed_secret(Path("/"), cfg, args.name, line, kind)
            except source_secret.SecretError as e:
                print(e, file=sys.stderr)
                return 2
            print(f"stored for {args.name} (0640); the feed is fetched with it within a minute")
            return 0
        if args.cmd == "suricata-stats":
            if not _need_root(args.cmd):
                return 2
            from swirlgate import suricata_stats
            for line in suricata_stats.report(suricata_stats.EVE):
                print(line)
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
        if args.cmd == "config":
            if not _need_root(args.cmd):
                return 2
            from swirlgate import configcheck
            out = configcheck.repair(apply.Paths(), check_only=args.check)
            if out["state"] == "none":
                print("there is no config in /etc/swirlgate/swirlgate.toml")
                return 0
            if out["state"] == "refused":
                print("this version refuses the config in /etc/swirlgate/swirlgate.toml; nothing is guessed:")
                for p in out["problems"]:
                    print(f"  {p}")
                print("correct those values in the file (sudoedit /etc/swirlgate/swirlgate.toml), then run "
                      "this again")
                return 2
            for n in out["notes"]:
                print(n)
            if out["state"] == "waiting":
                print("a change waits for confirmation: confirm or roll it back first, then run this again")
                return 2
            if out["state"] == "ok":
                print("the config is already in its plain form")
            elif args.check:
                print("would rewrite the config in its plain form (the file as it is stays in the history)")
            else:
                print(f"rewrote the config in its plain form; the file as it was is in the history ({out['history']})")
            if out.get("activation_refused"):
                print("the configuration could not be activated; the box still runs its boot fallback and its "
                      "network cards keep their names:")
                print(f"  {out['activation_refused']}")
                print("fix what is named, then run this again")
                return 2
            if out.get("activated"):
                print("the repaired configuration is running now, without a trial window: it is the one you confirmed "
                      "before. If you are connected through the management network of the fallback, its address is "
                      "gone: reconnect at the address of your usual network.")
                for f in out.get("failures", []):
                    print(f"  {f}")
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
            if not _need_root(args.cmd):
                return 2
            from swirlgate import accepted, doctor
            if args.verb:
                return _doctor_accepting(args)
            if args.check or args.reason:
                print("swirlgate doctor: a check name or --reason goes with accept or withdraw", file=sys.stderr)
                return 2
            text, code = doctor.report(accepted.mark(doctor.run_all(), accepted.load()), as_json=args.json)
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
            import tarfile
            import time
            from swirlgate import backup
            try:
                if args.after_restore:
                    with tarfile.open(args.after_restore) as tar:
                        done = backup.after_restore(Path("/"), tar.getnames())
                    for name in done["settled"]:
                        print(f"{name}: mode and owner set")
                    if not done["settled"] and not done["problems"]:
                        print("the configuration's files already had their owner and mode")
                    print("the box's own confirmed copy was removed: the restored config is the confirmed one"
                          if done["copy_removed"] else
                          "no confirmed copy to remove: the archive has its own, or the box had none")
                    for line in done["problems"]:
                        print(f"mode and owner not set: {line}", file=sys.stderr)
                    if done["problems"]:
                        return 1
                elif args.scheduled:
                    out = backup.run_scheduled()
                    print(out["archive"])
                    for p in out["pruned"]:
                        print(f"pruned {p}")
                    if out.get("warning"):
                        print(out["warning"], file=sys.stderr)
                else:
                    print(backup.make(Path("/"), Path(args.out or backup.name(socket.gethostname(), time.time()))))
            except (backup.BackupError, OSError, tarfile.TarError) as e:
                print(f"backup failed: {e}", file=sys.stderr)
                return 1
            return 0
        if args.cmd == "action":
            if not _need_root(args.cmd):
                return 2
            return _action(args)
        if args.cmd == "uplinks":
            # Read-only, through the same helper verb the console's Multi-WAN page asks
            from swirlgate import multiwan_status, privsock
            code, out, err = privsock.request(["multiwan-status"])
            sys.stderr.write(err)
            if code != 0:
                return code
            try:
                print(multiwan_status.table(json.loads(out)))
            except ValueError:
                sys.stdout.write(out)
            return 0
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
        if args.cmd == "addon-remove":
            if not _need_root(args.cmd):
                return 2
            return _addon_remove(args)
        if args.cmd == "priv":
            # The console's own path to root, for the admin: same socket, same checks.
            from swirlgate import privsock
            text = _priv_input(args.verb)
            if text is None:
                return 2
            code, out, err = privsock.request([args.verb] + args.args, input=text)
            sys.stdout.write(out)
            sys.stderr.write(err)
            if args.verb in ("apply", "confirm", "rollback"):
                # The console's buttons leave a row for each; the same verbs asked from a shell do too.
                row = _priv_change_row(args.verb, code, out, err)
                if row:
                    _audit_change(*row, actor=_who())
            return code
        if args.cmd == "updates":
            # (root) what is pending, what the nightly run did, a reboot?
            if not _need_root(args.cmd):
                return 2
            from swirlgate import updates
            st = updates.status(apply.system_run)
            if st.get("unfinished"):
                what = updates.describe_unfinished(st["unfinished"])
                print(f"error: dpkg has not finished: {what}. Every update run fails until it is finished: "
                      f"run `{updates.FINISH_CMD}`")
            n, sec = len(st["pending"]), st["security_count"]
            ages = f"lists {st['lists_age'] / 86400:.1f} days old" if st["lists_age"] is not None else "lists unknown"
            if st.get("lists_clock_behind"):
                ages = updates.AHEAD_TEXT
            elif st.get("lists_failed"):
                ages = f"lists incomplete, a source failed ({st['lists_failed']})"
            if st.get("pending_skipped"):
                print(f"the pending list is not shown while an upgrade runs; {ages}")
            else:
                more = "at least " if st.get("lists_failed") and not st.get("lists_clock_behind") else ""
                print(f"{more}{n} updates pending ({sec} security); {ages}")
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
                when = st["upgrade"]["interrupted"]
                print(updates.describe_interrupted(when))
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
            import time

            from swirlgate import updates
            began = time.time()
            out = updates.start_upgrade(apply.system_run)
            if not out.get("started"):
                print(out.get("refused") or out.get("error") or "the upgrade did not start", file=sys.stderr)
                return 2
            print("started swirlgate-upgrade.service; waiting for it (its own log: journalctl -u swirlgate-upgrade)")
            done = updates.wait(apply.system_run, since=began)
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
            if not _need_root(args.cmd):
                return 2
            from swirlgate import priv
            try:
                out = apply.confirm(apply.Paths(), audit=priv._secret_audit)
            except apply.ApplyError as e:
                _audit_change("changes.confirm", str(e)[:500])
                raise
            _audit_change("changes.confirm", "; ".join(["kept", *out.get("failures", [])]))
            for gone in out.get("removed", []):
                print(gone)
            for f in out.get("failures", []):
                print(f"kept, but: {f}", file=sys.stderr)
            return 1 if out.get("failures") else 0
        if args.cmd == "rollback":
            if args.number or args.cancel:
                return _os_rollback(args)
            if not _need_root(args.cmd):
                return 2
            from swirlgate import priv
            paths = apply.Paths()
            try:
                # Only a settled state refuses; "pending" with its file gone (an apply that died) still recovers.
                idle = apply.read_state(paths)["state"] == "idle" and not paths.pending.exists()
                edited = idle and apply.edited_in_place(paths)
                if idle and not edited:
                    # Without this it would re-activate the running config silently (rc 0), so a person
                    # undoing a confirmed change would believe it undone; refused like `confirm` with
                    # nothing pending.
                    raise apply.ApplyError(nothing_to_roll_back(paths))
                if edited and not _ask_to_restore_the_file(args.yes):
                    return 2
                out = apply.rollback(paths, audit=priv._secret_audit, restore_file=edited)
            except apply.ApplyError as e:
                _audit_change("changes.rollback", str(e)[:500])
                raise
            _audit_change("changes.rollback")
            for gone in out.get("removed", []):
                print(gone)
            for f in out.get("failures", []):
                print(f"rolled back, but: {f}", file=sys.stderr)
            if not idle:
                print("rolled back: the change on trial was rolled back, and the running config is the last confirmed one")
            else:
                print("the file in /etc/swirlgate/swirlgate.toml was not applied: the confirmed text is back in it and "
                      "the box runs it" + (f"; yours is kept in {out['set_aside']}" if out.get("set_aside") else ""))
            if note := apply.rollback_note(out):
                print(note)
            return EXIT_FILE_RESTORED if idle else 0
        # Root re-runs the account commands as the console's user (below), so the re-run process is
        # that user and must pass this check too: refusing it would break `sudo swirlgate brain
        # status`.
        if args.cmd == "brain":                  # no add-on, no brain verbs
            from swirlgate.addons import ai
            if not ai.installed():
                print(ai.NOT_INSTALLED + " (install it on the console's Add-ons page)", file=sys.stderr)
                return 2
        if args.cmd == "brain" and not _is_console_user() and not _need_root(f"brain {args.verb}"):
            return 2
        if args.cmd in ("setup-code", "users", "reset-password", "signin-wait", "brain"):
            # Imported here, not at the top of the file: these account commands run on a box whose
            # console has nothing configured yet, and must not drag in the web dependencies.
            from swirlgate import db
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


EXIT_FILE_RESTORED = 3        # `swirlgate rollback` with nothing on trial: it replaced a file nobody had applied, not a change

RESTORE_FILE_ASK = ("nothing is on trial, but /etc/swirlgate/swirlgate.toml differs from the last confirmed config: it was "
                    "edited and never applied. Rolling back puts the confirmed text over it; what it holds now is kept "
                    "under /var/lib/swirlgate/set-aside")


def _ask_to_restore_the_file(yes: bool) -> bool:
    """The question before `swirlgate rollback` overwrites an edited file with nothing on trial: `--yes`, or a typed yes on a
    terminal; no terminal and no `--yes` is a refusal, never a yes."""
    print(RESTORE_FILE_ASK)
    if yes:
        return True
    if not sys.stdin.isatty():
        print("rollback: no terminal to ask on: pass --yes to replace the file", file=sys.stderr)
        return False
    try:
        answer = input("replace it? [y/N] ").strip().lower()
    except EOFError:
        answer = ""
    if answer not in ("y", "yes"):
        print("left as it was")
        return False
    return True


_NOTHING_TO_ROLL_BACK = "nothing is waiting for confirmation, so there is nothing to roll back: "
_EARLIER_CONFIG = ("To go back to an earlier config, apply it again (every confirmed one is in /var/lib/swirlgate/history; "
                   "on the console, History copies one back into the staged copy)")


def nothing_to_roll_back(paths: "apply.Paths") -> str:
    """The refusal of a rollback with nothing on trial, saying only what holds on this box: that the file in /etc is the
    last confirmed config is true only when the private copy is there and reads, and not on a boot fallback or after a
    refused config."""
    st = apply.read_state(paths)
    if st.get("boot_fallback") or st.get("config_refused"):
        head = ("this box runs a boot fallback, or its config was refused after an upgrade, so what runs may not be what "
                "/etc/swirlgate/swirlgate.toml holds: mend that file and run `sudo swirlgate config repair`. ")
    elif (un := st.get("unsettled")) and isinstance(un, dict):
        head = ("the box runs something other than its confirmed config (`sudo swirlgate doctor` says what), and "
                + ("`sudo swirlgate-priv boot-fallback-rest` starts the add-ons that are left. " if un.get("rest")
                   else "`sudo swirlgate-priv reactivate` activates what /etc/swirlgate/swirlgate.toml holds now. "))
    else:
        copy = apply._probe(paths.confirmed, "the copy of the last confirmed config")
        if copy.kind == "ok":
            head = ("/etc/swirlgate/swirlgate.toml is the last confirmed config and a confirmed change stays. ")
        elif copy.kind == "absent":
            head = ("this box keeps no copy of a confirmed config yet, so the file in /etc/swirlgate/swirlgate.toml counts "
                    "as the last confirmed one and a confirmed change stays. ")
        else:
            head = (f"{copy.why}, so it cannot be told whether /etc/swirlgate/swirlgate.toml is the last confirmed config "
                    "(`sudo swirlgate doctor` says what failed). ")
    return _NOTHING_TO_ROLL_BACK + head + _EARLIER_CONFIG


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
