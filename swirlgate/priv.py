"""swirlgate-priv: the only thing that runs as root on behalf of the console.

The console (user `swirlgate`) reaches this program only through the root helper's socket
(`swirlgate/privsock.py`: `swirlgate-priv.socket` → `swirlgate-priv@.service` → `swirlgate-priv serve`, which runs
`swirlgate-priv <verb>`), and it accepts a fixed set of verbs, each with a fixed number of short arguments. `apply` reads the console's staged config from a fixed path; that file
is untrusted input and goes through the same validation as anything else.

The verbs, one line each:

{verbs}
Exit 0 on success; 2 = refused (nothing changed); 1 = applied but some reloads failed.
"""
import json
import re
import subprocess
import sys
import time
from pathlib import Path

from swirlgate import apply, config, safefs, textclean, verbs

# The verb lines come from the table (swirlgate/verbs.py), which also decides what the helper accepts.
USAGE = (__doc__ or "").replace("{verbs}", verbs.usage()).strip()
__doc__ = USAGE

STAGED = Path("/var/lib/swirlgate/console/staged.toml")
MAX_CONFIG = 256 * 1024

# The three verbs that change the filesystem's names. Each writes one audit line of its own: the
# console's audit table is the console user's, and the root helper is the one acting here (an admin
# at a shell has no console session), so the line is written here, not by the caller.
ROLLBACK_VERBS = {"snapshots-rollback": "system.rollback",
                  "snapshots-rollback-cancel": "system.rollback_cancel",
                  "snapshots-drop-old-root": "system.drop_old_root"}


def _stdin(verb: str, limit: int = 1024, line: bool = False, tty: bool = True) -> str:
    """Standard input for `verb`, the only place the helper reads it. A verb the table (swirlgate/verbs.py)
    does not mark as reading stdin may not ask: that table is what `swirlgate priv` hands the caller's input on
    by, so a read it does not know of would be lost on the admin's path. `tty=False`: a terminal gives
    nothing instead of waiting for the end of input. `line`: one line only."""
    if not verbs.VERBS[verb].stdin:
        raise RuntimeError(f"{verb} reads stdin but swirlgate/verbs.py does not say so")
    if not tty and sys.stdin.isatty():
        return ""
    return sys.stdin.readline(limit) if line else sys.stdin.read(limit)


def _actor(verb: str) -> str:
    """Who asked, as the caller put it on stdin; `root` for a shell that put nothing."""
    return textclean.clean(_stdin(verb, 256, line=True, tty=False), 64) or "root"


def _pairing_actor(verb: str, name: str) -> str:
    """`_actor` for the one add-on whose install and removal write rows of their own. For the others nothing is read:
    a script on stdin that installs an add-on keeps its next line."""
    return _actor(verb) if name == "brain" else "root"


def _secret(verb: str) -> str | None:
    """The one line a secret verb reads from stdin, without its newline; None after the refusal was printed.
    No input at all is refused, as is an empty line for a verb that cannot clear: a caller whose input was
    lost on the way must never end with the stored secret gone or replaced by nothing. An empty line is the
    way to remove one only where the table says the verb clears."""
    text = _stdin(verb)
    line = text[:-1] if text.endswith("\n") else text
    if text == "":
        why = f"{verb} reads the secret from stdin and got no input"
        if verbs.VERBS[verb].clears:
            why += "; to remove the stored one send an empty line"
    elif line == "" and not verbs.VERBS[verb].clears:
        why = f"{verb} was given an empty value; it cannot be stored"
    else:
        return line
    print(json.dumps({"error": why + " (nothing was changed)"}))
    return None


def _holder(paths: apply.Paths, staged: Path, has) -> "config.Config | None":
    """The configuration a secret may be stored against: the running one if `has(cfg)` finds the record in it,
    else the console's staged copy if that does, else None. A record that is only staged takes its secret at
    once (the form that adds it carries the secret) and is listed as pending (swirlgate/pending_secrets.py)."""
    from swirlgate import pending_secrets
    running = pending_secrets.load(paths.running)
    if running is not None and has(running):
        return running
    stage = pending_secrets.load(staged)
    return stage if stage is not None and has(stage) else None


def _note(paths: apply.Paths, staged: Path, kind: str, name: str) -> None:
    """After a secret was stored: remember it as pending when its record is in the staged copy and not yet in the
    running configuration. A secret stored with no staged record behind it (from a shell, ahead of the change)
    is the owner's own doing and is never swept."""
    from swirlgate import pending_secrets
    if (kind, name) in pending_secrets.records(pending_secrets.load(staged)):
        pending_secrets.note(paths.root, kind, name, pending_secrets.load(paths.running))


def _accept(verb: str, paths: apply.Paths) -> int:
    """Accept, or take back, a doctor warning. One JSON object on stdin (check, key and reason for an accept, and the
    actor of both: the console's signed-in user). The audit row is written here, as for the rollback verbs."""
    from swirlgate import accepted, doctor
    try:
        req = json.loads(_stdin(verb, 4096))
        if not isinstance(req, dict) or not isinstance(req.get("check"), str):
            raise ValueError
    except ValueError:
        print(json.dumps({"error": f"{verb} reads one JSON object on stdin with a check name"}))
        return 2
    actor = textclean.clean(req.get("actor"), 64) or "root"

    def row(action: str, detail: str) -> bool:
        return _audit(action, detail, actor, limit=500)

    try:
        if verb == "doctor-accept":
            out = accepted.accept(paths.root, doctor.run_all(), req["check"], str(req.get("key") or ""),
                                  str(req.get("reason") or ""), actor, audit=row)
        else:
            out = accepted.withdraw(paths.root, req["check"], actor, audit=row)
    except (accepted.AcceptError, OSError) as e:
        print(json.dumps({"error": str(e)}))
        return 2
    print(json.dumps(out))
    return 0


def _audit(action: str, detail: str, actor: str, limit: int = 200) -> bool:
    """One line in the console's audit log. The database is the console user's, so the helper writes
    it through sqlite3 (which runs as the file's owner either way) and lets db.connect run the
    migrations first. False = it could not be written, which the caller reports rather than hides. `limit` is
    how much of the detail is kept."""
    import sqlite3
    import time
    from swirlgate import db
    try:
        conn = db.connect()
        try:
            conn.execute("INSERT INTO audit (at, actor, action, detail) VALUES (?, ?, ?, ?)",
                         (int(time.time()), actor[:64], action, detail[:limit]))
        finally:
            conn.close()
        return True
    except (OSError, ValueError, sqlite3.Error):
        return False


def _secret_audit(action: str, detail: str) -> None:
    """The row of a secret a confirmed change took with it (apply.prune_secrets), and of an OpenVPN
    certificate revoked at confirm, rollback or reactivate (apply.revoke_openvpn); actor `swirlgate`."""
    _audit(action, detail, "swirlgate")


def _rollback(verb: str, argv: list[str], paths: apply.Paths, run: apply.Run) -> int:
    """The three verbs that rename subvolumes. Nothing here reboots: the owner reboots with
    `systemctl reboot` (shell) or the console's reboot button, and until then the box runs on
    the subvolume we renamed, which is why a staged rollback can still be cancelled.

    The audit line is written here, not by the caller: an admin at a shell has no console session,
    and the console passes its signed-in username down on stdin so the line says who clicked."""
    from swirlgate import snapshots

    actor = _actor(verb)
    try:
        if verb == "snapshots-rollback":
            out = snapshots.stage(run, argv[1], root=paths.root)
            detail = f"#{out['number']} ({out['snapshot_date'] or '?'}) old root {out['old_root']}" + (
                f" (warning: {out['warning']})" if out.get("warning") else "")
        elif verb == "snapshots-rollback-cancel":
            out = snapshots.cancel(run, root=paths.root)
            number = out.get("cancelled")
            detail = (f"#{number} " if number is not None else "") + f"old root {out['old_root']}"
        else:
            out = snapshots.drop_old_root(run, argv[1], root=paths.root)
            detail = out["deleted"]
    except snapshots.RollbackError as e:
        print(json.dumps({"error": str(e)}))
        return 2
    action = ROLLBACK_VERBS[verb]
    if not _audit(action, detail, actor):
        out["audit"] = "the audit line could not be written"
    print(json.dumps(out))
    return 0


def _notify(verb: str, argv: list[str], paths: apply.Paths, run: apply.Run, staged: Path = STAGED) -> int:
    """The notification verbs, all against the applied configuration. The secret arrives on stdin and is
    never printed back."""
    from swirlgate import config, notify, notify_secret, pending_secrets
    try:
        cfg, _ = config.loads(paths.running.read_text())
    except (OSError, ValueError):
        print(json.dumps({"error": "no applied configuration"}))
        return 2
    if verb == "notify-status":
        # A channel that is only staged shows too: its secret may be stored already (the add form takes it).
        import dataclasses
        mine = {c.name for c in cfg.notify}
        queued = pending_secrets.load(staged)
        if queued is not None:
            cfg = dataclasses.replace(cfg, notify=[*cfg.notify, *(c for c in queued.notify if c.name not in mine)])
        print(json.dumps(notify.status(cfg, state=paths.real(notify.STATE_PATH), spool=paths.real(notify.SPOOL_DIR),
                                       secrets_dir=paths.real(notify.SECRET_DIR))))
        return 0
    name = argv[1]
    if verb == "notify-secret":
        # The running configuration's channels, and the staged copy's: the add form stores the secret with the channel.
        holder = _holder(paths, staged, lambda c: name in {n.name for n in c.notify})
        if holder is None:
            print(json.dumps({"error": f"no notification channel {name!r} in the applied or the staged configuration"}))
            return 2
        line = _secret("notify-secret")
        if line is None:
            return 2
        try:
            out = notify_secret.set_secret(paths.root, holder, name, line)
        except notify_secret.SecretError as e:
            print(json.dumps({"error": str(e)}))
            return 2
        if out["set"]:
            _note(paths, staged, "notify", name)
        print(json.dumps(out))
        return 0
    if name not in {c.name for c in cfg.notify}:
        print(json.dumps({"error": f"no notification channel {name!r} in the applied configuration"}))
        return 2
    queued = notify.emit("system", "info", "Swirlgate test", "This is a test message sent from the console.",
                         only=name, spool=paths.real(notify.SPOOL_DIR), state=paths.real(notify.STATE_PATH))
    if not queued:
        print(json.dumps({"error": "the message could not be queued (is the spool full?)"}))
        return 2
    run(["systemctl", "start", "--no-block", "swirlgate-notify.service"])
    print(json.dumps({"queued": True, "channel": name}))
    return 0


def _cert(verb: str, argv: list[str], paths: apply.Paths, run: apply.Run, staged: Path = STAGED) -> int:
    """The console's certificate. The API token arrives on stdin, is never printed back, and the
    answers never carry it (console_cert redacts it from certbot's output too)."""
    from swirlgate import acme_secret, console_cert
    if verb == "cert-status":
        print(json.dumps(console_cert.status(paths.root, run)))
        return 0
    if verb == "acme-secret":
        line = _secret("acme-secret")
        if line is None:
            return 2
        try:
            if line == "":
                if argv[1] not in config.ACME_PROVIDERS:
                    raise acme_secret.SecretError("provider: " + " | ".join(config.ACME_PROVIDERS))
                print(json.dumps({"set": False, "removed": acme_secret.remove(paths.root)}))
            else:
                acme_secret.write(paths.root, argv[1], line)
                _note(paths, staged, "acme", argv[1])
                print(json.dumps({"set": True, "provider": argv[1]}))
        except (acme_secret.SecretError, OSError) as e:
            print(json.dumps({"error": str(e)}))     # SecretError's messages never carry the token
            return 2
        return 0
    if verb == "cert-activate":
        out = console_cert.deploy(paths.root, run)
        print(json.dumps(out))
        return 1 if out["error"] else 0
    out = console_cert.renew(paths.root, run)
    print(json.dumps(out))
    return 0 if out["ok"] else 2


def _actions(verb: str, argv: list[str], paths: apply.Paths, run: apply.Run) -> int:
    """Timed actions. The helper trusts nothing it is handed: the request's shape is checked here
    and actions.add validates the action again against the running config. `force` comes only from root's
    command line (`swirlgate action --force`): the socket refuses it from the console's user (privsock.serve). The audit line is written here, with
    the actor the caller put in the request."""
    from swirlgate import actions, config, db, notify
    nft = actions.nft_run if run is apply.system_run else run      # a test's runner takes `input` too
    now = time.time()
    bridged = actions.bridge_table(paths.real(actions.RENDERED))  # isolates go into both tables then
    netdev = actions.netdev_table(paths.real(actions.RENDERED))   # and into the netdev one
    pairs = actions.pair_sets(paths.real(actions.RENDERED))

    def refuse(msg: str) -> int:
        print(json.dumps({"error": msg}))
        return 2

    def audit(name: str, a: actions.Action, out: dict, peer: str | None = None, reason: str | None = None) -> None:
        if name == "action.extend":
            ends = " -> ".join(time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t)) for t in (a.end_before, a.expires_at))
            detail, actor = f"action {a.id}: {a.kind} {a.target}, end {ends} \u2014 {reason}", a.extended_by
        else:
            detail, actor = f"{a.kind} {a.target} {a.minutes} \u2014 {a.reason}", a.released_by or a.actor
        if not _audit(name, detail, actor):
            out["audit"] = "the audit line could not be written"
        # The same helper tells the owner, so the CLI, the console and the brain say the same thing.
        # An action that ran out says nothing (the helper is not running then). Never raises.
        # An action the brain started is the brain's news too: a channel that wants only `brain` gets it as well.
        notify.emit("actions", actions.severity(name, a), *actions.announcement(name, a, peer, reason),
                    also=("brain",) if actions.by_brain(a) else (),
                    source="actions", spool=paths.real(notify.SPOOL_DIR), state=paths.real(notify.STATE_PATH))

    conn = db.connect()
    try:
        if verb == "actions-status":
            print(json.dumps({"live": [a.as_dict(now) for a in actions.live(conn, now)],
                              "recent": [a.as_dict(now) for a in actions.recent(conn, 50, now)]}))
            return 0
        try:
            if verb == "action-release":
                if not argv[1].isdigit():
                    return refuse("an action id is a number")
                actor = _actor("action-release")
                a = actions.release(conn, int(argv[1]), actor=actor, run=nft, now=now, bridged=bridged, netdev=netdev)
                out = {"action": a.as_dict(now)}
                audit("action.release", a, out)
                print(json.dumps(out))
                return 0
            try:
                req = json.loads(_stdin(verb, 4096))
            except ValueError:
                return refuse("the request is not one JSON object")
            if verb == "action-extend":
                types = {"id": int, "minutes": int, "reason": str, "actor": str, "max_total_minutes": int}
                if not isinstance(req, dict) or set(req) - set(types) or not {"id", "minutes"} <= set(req) \
                        or any(not isinstance(v, types[k]) or isinstance(v, bool) for k, v in req.items()):
                    return refuse("the request is {id, minutes, reason, actor, max_total_minutes} "
                                  "(id and minutes required)")
                a = actions.extend(conn, req["id"], req["minutes"], reason=req.get("reason", ""),
                                   actor=textclean.clean(req.get("actor"), 64) or "root",
                                   max_total_minutes=req.get("max_total_minutes", actions.MAX_MINUTES), run=nft,
                                   now=now, bridged=bridged, netdev=netdev)
                out = {"action": a.as_dict(now)}
                try:                        # the device's address is for the message: without a config it goes without
                    cfg = config.loads(paths.running.read_text())[0]
                    peer = actions.peer_of(a.kind, a.target, cfg, paths.root)
                except (OSError, ValueError):
                    peer = None
                audit("action.extend", a, out, peer, req.get("reason", ""))
                print(json.dumps(out))
                return 0
            types = {"kind": str, "target": str, "minutes": int, "reason": str, "actor": str, "force": bool}
            if not isinstance(req, dict) or set(req) - set(types) or not {"kind", "target"} <= set(req) \
                    or any(not isinstance(v, types[k]) or (k == "minutes" and isinstance(v, bool))
                           for k, v in req.items()):
                return refuse("the request is {kind, target, minutes, reason, actor, force} "
                              "(kind and target required)")
            try:
                cfg, errors = config.loads(paths.running.read_text())
            except OSError:
                return refuse("there is no running config: apply one first")
            if errors:
                return refuse("the running config has errors; run swirlgate validate")
            a = actions.add(conn, cfg, req["kind"], req["target"], req.get("minutes", actions.DEFAULT_MINUTES),
                            actor=textclean.clean(req.get("actor"), 64) or "root", reason=req.get("reason", ""), run=nft,
                            force=req.get("force", False), now=now, root=paths.root, bridged=bridged, netdev=netdev,
                            on_trial=_config_on_trial(paths), pairs=pairs)
        except actions.ActionError as e:
            return refuse(str(e))
        out = {"action": a.as_dict(now)}
        audit("action.add", a, out, actions.peer_of(a.kind, a.target, cfg, paths.root))
        print(json.dumps(out))
        return 0
    finally:
        conn.close()


def _expected(cfg, paths: apply.Paths, run: apply.Run):
    """The reader's side of `[[actions.expected]]` for one read of Suricata's log (swirlgate/expected.py), None without
    such an entry. It never costs the caller the alerts: whatever goes wrong here, they are answered without marks."""
    if cfg is None or cfg.actions is None or not cfg.actions.expected:
        return None
    from swirlgate import expected, neighbours, status

    def holders(macs: set[str]) -> dict[str, str]:
        inside = {n.device for n in cfg.networks if not (n.proto in ("dhcp", "pppoe") or n.gateway)}
        table = [r for r in neighbours.status(run).get("neighbours") or [] if r["dev"] in inside]
        return expected.holders(status.leases(paths.root, cfg), cfg.hosts, table, macs, time.time())
    try:
        return expected.Seen(cfg, holders)
    except Exception:                       # noqa: BLE001 — see above
        return None


def _config_on_trial(paths: apply.Paths):
    """The config of a change that is applied and waits for its confirmation, or None. A timed action reads
    `[actions] protected` from it as well as from the running config, so a device the owner has just protected is
    not isolated in the window before the confirm."""
    from swirlgate import config
    try:
        if apply.read_state(paths).get("state") != "pending" or not paths.pending.exists():
            return None
        cfg, errors = config.loads(paths.pending.read_text())
    except (OSError, ValueError):
        return None
    return None if errors else cfg


def _configs_that_may_run(paths: apply.Paths) -> tuple[tuple[str, Path], ...]:
    """The configurations besides the running and the staged one that can come to run: the change on trial (a confirm
    makes it the running one) and the config a boot fell back to (what a rollback restores while /etc cannot be
    read)."""
    out = [("on trial", paths.pending)]
    used = (apply.read_state(paths).get("boot_fallback") or {}).get("used")
    if isinstance(used, str) and apply.HISTORY_NAME.match(used):
        out.append(("boot fallback", paths.history / used))
    return tuple(out)


def main(argv: list[str] | None = None, paths: apply.Paths | None = None, run: apply.Run = apply.system_run,
         staged: Path = STAGED) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv in (["serve"], ["serve-ro"]):
        from swirlgate import privsock
        return privsock.serve_stdin(read_only=argv == ["serve-ro"])
    paths = paths or apply.Paths()
    if verbs.check_args(argv) is None:
        print(USAGE, file=sys.stderr)
        return 2
    verb = argv[0]
    if verb in ("actions-status", "action-add", "action-extend", "action-release"):
        return _actions(verb, argv, paths, run)
    if verb == "secrets-sweep":
        # After the console discarded its staged copy (and after a staged record was deleted): the secrets stored
        # for a record that is now in no configuration go. One audit row each, none for a secret that stays.
        from swirlgate import pending_secrets
        removed = pending_secrets.sweep(paths, _secret_audit, staged)
        apply._restart_brain_without_key(removed, run)
        print(json.dumps({"removed": removed}))
        return 0
    if verb == "doctor":
        # read-only: what `swirlgate doctor` prints, as data. A failing check is data too (exit 0).
        from dataclasses import asdict

        from swirlgate import accepted, doctor
        # Every check carries its finding key; a warning the owner accepted carries who/when/why. The level is unchanged.
        print(json.dumps({"checks": [asdict(c) for c in accepted.mark(doctor.run_all(), accepted.load(paths.root))]}))
        return 0
    if verb in ("doctor-accept", "doctor-withdraw"):
        return _accept(verb, paths)
    if verb == "snapshots-status":
        # read-only: the layout, the snapshot list and the space, as the console reads them
        from swirlgate import snapshots
        print(json.dumps(snapshots.status(run, paths.root)))
        return 0
    if verb == "updates-status":
        # read-only: the pending list, the nightly run, the reboot marker, whether apt is busy.
        # A part that failed is one line in `errors`, so the page still renders: exit 0 either way.
        from swirlgate import updates
        print(json.dumps(updates.status(run, paths.root)))
        return 0
    if verb == "updates-running":
        from swirlgate import updates
        print(json.dumps(updates.running(run)))
        return 0
    if verb in ("updates-refresh", "updates-run"):
        # Both refuse while apt is busy and say why; neither takes a package name: an upgrade
        # is always the whole set. Exit 2 means refused (nothing started).
        from swirlgate import updates
        if verb == "updates-refresh":
            # apt-get update gets its own 120 s ceiling; an injected runner (tests) is
            # used as it is, and refresh() turns its TimeoutExpired into an answer.
            r_run = updates.capped(updates.REFRESH_TIMEOUT) if run is apply.system_run else run
            out = updates.refresh(r_run, paths.root)
            ok = bool(out.get("ok"))
        else:
            out = updates.start_upgrade(run, paths.root)
            ok = bool(out.get("started"))
        print(json.dumps(out))
        return 0 if ok else 2
    if verb == "logs-tune":
        from swirlgate import storage
        failures = storage.tune(run)
        print(json.dumps({"failures": failures}))
        return 1 if failures else 0
    if verb == "addon-summary":
        from swirlgate import addon_summary
        addon_summary.update()          # silent: no journal line a minute
        return 0
    if verb == "logs-trim":
        from swirlgate import storage
        print(json.dumps(storage.trim(run)))
        return 0
    if verb == "reboot":
        # The owner's reboot, admin only and audited by whoever asked. Refused while an
        # upgrade or dpkg is busy. Exit 2 = refused, the box is still up.
        from swirlgate import updates
        out = updates.reboot(run, paths.root)
        print(json.dumps(out))
        return 0 if out.get("ok") else 2
    if verb == "poweroff":
        # The owner's shut down, same rules as reboot. Exit 2 = refused, the box is still up; the
        # box only comes back when someone presses its power button.
        from swirlgate import updates
        out = updates.poweroff(run, paths.root)
        print(json.dumps(out))
        return 0 if out.get("ok") else 2
    if verb in ROLLBACK_VERBS:
        return _rollback(verb, argv, paths, run)
    if verb == "suricata-alerts":
        from swirlgate.addons import suricata_alerts
        print(json.dumps({"alerts": suricata_alerts.recent()}))
        return 0
    if verb == "suricata-window":
        # The window's alerts, filtered by time and host while reading, with honest cuts.
        from swirlgate.addons import suricata_alerts
        parsed = suricata_alerts.window_args(argv[1:])
        if parsed is None:
            print(json.dumps({"error": "minutes: 1-1440, host: an address or any"}))
            return 2
        # The caps keep inside sources and protected destinations before outside noise (the running
        # config says which those are; without one, the plain order).
        from swirlgate import config
        try:
            cfg, _ = config.loads(paths.running.read_text())
            rank = suricata_alerts.ranker(cfg)
        except Exception:                   # noqa: BLE001 — an odd config: the plain order, never no answer
            cfg = rank = None
        print(json.dumps(suricata_alerts.window(*parsed, rank=rank, seen=_expected(cfg, paths, run))))
        return 0
    if verb == "suricata-host":
        from swirlgate.addons import suricata_alerts
        parsed = suricata_alerts.window_args(argv[1:])
        if parsed is None or parsed[1] is None:
            print(json.dumps({"error": "minutes: 1-1440, host: an address"}))
            return 2
        from swirlgate import config
        try:
            cfg, _ = config.loads(paths.running.read_text())
        except Exception:                   # noqa: BLE001 — as above: an answer without the marks
            cfg = None
        print(json.dumps(suricata_alerts.host_window(*parsed, seen=_expected(cfg, paths, run))))
        return 0
    if verb == "zeek-status":
        from swirlgate.addons import zeek_status
        print(json.dumps(zeek_status.status(run)))
        return 0
    if verb == "zeek-intel":
        from swirlgate import config
        from swirlgate.addons import zeek_matches
        try:
            cfg, _ = config.loads(paths.running.read_text())
        except (OSError, ValueError):
            print(json.dumps({"error": "no applied configuration"}))
            return 2
        print(json.dumps(zeek_matches.status(cfg, paths.root)))
        return 0
    if verb == "zeek-scans":
        # The minute timer's window of inside connections per local origin (activity data: 0640).
        from swirlgate import addon_summary
        print(json.dumps(addon_summary.read_scans(paths.real(addon_summary.SCANS))))
        return 0
    if verb == "zeek-conns":
        from swirlgate import config
        from swirlgate.addons import suricata_alerts, zeek_conns
        wanted = zeek_conns.main_args(argv[1:])
        if wanted is None:
            print(json.dumps({"error": f"an address, and minutes: 1-{zeek_conns.MINUTES_MAX}"}))
            return 2
        try:
            inside = suricata_alerts.inside_networks(config.loads(paths.running.read_text())[0])
        except (OSError, ValueError):
            # without the networks every inside host would be called an outside peer
            print(json.dumps({"error": "no applied configuration"}))
            return 2
        print(json.dumps(zeek_conns.origin(*wanted, inside, logs=paths.real(zeek_conns.ZEEK_LOGS))))
        return 0
    if verb in ("crowdsec-status", "crowdsec-capi-check"):
        from swirlgate.addons import crowdsec_status
        # The capi/console answer is kept in a file under this root, so a test's tmp dir is where it
        # lands and nothing is written to the real /run.
        cache = paths.real(Path(crowdsec_status.CAPI_CACHE))
        # Each cscli call gets a 30 s ceiling (the calls run in parallel, so it is also the page's): a
        # Local API that dies mid-call must not hold the helper until its socket's 120 s cut. An
        # injected runner (tests) is used as it is; _attempt turns the TimeoutExpired into an error line.
        from swirlgate import updates
        c_run = updates.capped(30) if run is apply.system_run else run
        # crowdsec-capi-check is the page's "check now": the same answer, the kept Central API one
        # skipped unless it was read less than a minute ago (crowdsec_status.CHECK_NOW_EVERY).
        print(json.dumps(crowdsec_status.status(c_run, cache=cache, fresh=verb == "crowdsec-capi-check")))
        return 0
    if verb == "crowdsec-unban":
        from swirlgate.addons import crowdsec_status
        try:
            out = crowdsec_status.unban(argv[1], run)
        except crowdsec_status.BadAddress as e:
            print(json.dumps({"error": str(e)}))
            return 2
        print(json.dumps(out))
        return 0 if out.get("ok") else 2
    if verb == "crowdsec-enroll":
        # The enrollment key comes from STDIN, never argv (not in `ps`, not in the sudo log),
        # and the answer never repeats it.
        from swirlgate import crowdsec_console
        from swirlgate.addons import crowdsec_status
        key = _secret("crowdsec-enroll")
        if key is None:
            return 2
        out = crowdsec_console.enroll(paths.root, key, run,
                                      marker=paths.real(crowdsec_console.MARKER),
                                      state_file=paths.real(crowdsec_console.STATE),
                                      capi_cache=paths.real(crowdsec_status.CAPI_CACHE))
        print(json.dumps(out))
        return 0 if out.get("enrolled") else 2
    if verb == "crowdsec-reload":
        from swirlgate import crowdsec_console
        from swirlgate.addons import crowdsec_status
        out = crowdsec_console.reload(run, capi_cache=paths.real(crowdsec_status.CAPI_CACHE))
        print(json.dumps(out))
        return 0 if out.get("reloaded") else 2
    if verb == "brain-model-key":
        from swirlgate import brain_model, config
        line = _secret("brain-model-key")
        if line is None:
            return 2
        # The model of the running configuration, or of the staged copy: the form that stages the model takes its key.
        holder = _holder(paths, staged, lambda c: c.brain is not None and c.brain.model is not None)
        try:
            out = brain_model.set_key(paths.root, holder or config.loads(paths.running.read_text())[0], line)
        except OSError:
            print(json.dumps({"error": "no applied configuration"}))
            return 2
        except brain_model.SecretError as e:
            print(json.dumps({"error": str(e)}))
            return 2
        if out["set"]:
            _note(paths, staged, "brain-model", "")
        from swirlgate.addons import install
        if not install.restart_brain(run):
            out["warning"] = "the agent was not restarted, so it still has the key from before: systemctl status swirlagent"
        print(json.dumps(out))
        return 0
    if verb in ("cert-status", "acme-secret", "cert-renew", "cert-activate"):
        return _cert(verb, argv, paths, run, staged)
    if verb == "pppoe-password":
        from swirlgate import pppoe_secret
        password = _secret("pppoe-password")
        if password is None:
            return 2
        try:
            out = pppoe_secret.set_and_restart(paths.root, password, run)
        except pppoe_secret.SecretError as e:
            print(json.dumps({"error": str(e)}))
            return 2
        _note(paths, staged, "pppoe", "")
        print(json.dumps(out))
        return 0
    if verb == "pppoe-network-password":
        from swirlgate import config, pending_secrets, pppoe_secret
        password = _secret("pppoe-network-password")
        if password is None:
            return 2
        # a PPPoE network of the running configuration or of the staged copy: the password of a second session is
        # stored before the change that adds it is applied
        known = set()
        for source in (paths.running, staged):
            cfg = pending_secrets.load(source)
            known |= {n.name for n in cfg.networks if n.proto == "pppoe"} if cfg is not None else set()
        if argv[1] not in known:
            print(json.dumps({"error": "no PPPoE network of that name: use pppoe-password for a single PPPoE uplink"}))
            return 2
        try:
            out = pppoe_secret.set_and_restart(paths.root, password, run, argv[1])
        except pppoe_secret.SecretError as e:
            print(json.dumps({"error": str(e)}))
            return 2
        _note(paths, staged, "pppoe", argv[1])
        print(json.dumps(out))
        return 0
    if verb == "brain-alert-watch":
        from swirlgate import alert_stamp
        why = alert_stamp.follow(run, paths.root)
        print(json.dumps({"error": why} if why else {"ok": True}))
        return 2 if why else 0
    if verb == "suricata-source-secret":
        # The source name is the argument, the code comes from STDIN (never argv, never printed
        # back), the way the PPPoE password and the Console key arrive.
        from swirlgate import suricata_sources
        code = _secret("suricata-source-secret")
        if code is None:
            return 2
        try:
            print(json.dumps(suricata_sources.set_secret(paths.root, argv[1], code)))
        except suricata_sources.SecretError as e:
            print(json.dumps({"error": str(e)}))
            return 2
        return 0
    if verb in ("notify-status", "notify-secret", "notify-test"):
        return _notify(verb, argv, paths, run, staged)
    if verb == "pppoe-status":
        from swirlgate import config, pending_secrets, pppoe_secret
        nets = []
        try:
            cfg, _ = config.loads(paths.running.read_text())
            nets = [n for n in cfg.networks if n.proto == "pppoe"]
        except OSError:
            pass
        out = pppoe_secret.status(paths.root, nets[0].device if nets else None, run)
        if len(nets) > 1:
            # several sessions: each with its own password file and device
            out["sessions"] = [{"network": n.name, "device": n.device,
                                **{k: v for k, v in pppoe_secret.status(paths.root, n.device, run, n.name).items()
                                   if k != "device"}} for n in nets]
        # what an Apply of the staged copy would find: the PPPoE networks in it that would have no password
        stage = pending_secrets.load(staged)
        if stage is not None:
            running = pending_secrets.load(paths.running)
            copies = pppoe_secret.plan(paths.root, running, stage, pending_secrets.typed_pppoe(paths.root))
            out["staged_without"] = pppoe_secret.warnings(paths.root, stage, copies)
        print(json.dumps(out))
        return 0
    if verb == "dns-queries":
        from swirlgate import dns_queries
        parsed = dns_queries.main_args(argv[1:])
        if parsed is None:
            print(json.dumps({"error": "minutes: 1-1440"}))
            return 2
        print(json.dumps(dns_queries.status(run, parsed[0])))
        return 0
    if verb == "ssh-failures":
        # sshd's failures from inside addresses, for the brain's login.failures (inside filter first).
        from swirlgate import config, ssh_failures
        # The cursor on stdin (empty: none yet), never as an argument the socket would have to accept.
        cursor = ssh_failures.main_input(_stdin("ssh-failures", tty=False))
        if cursor is False:
            print(json.dumps({"error": "cursor: one journal cursor on stdin, or nothing"}))
            return 2
        try:
            cfg, _ = config.loads(paths.running.read_text())
        except OSError:
            print(json.dumps({"error": "no applied configuration"}))
            return 2
        print(json.dumps(ssh_failures.status(run, cursor, ssh_failures.inside_networks(cfg))))
        return 0
    if verb == "journal":
        from swirlgate import journal_log
        parsed = journal_log.main_args(argv[1:])
        if parsed is None:
            print(json.dumps({"error": "journal BOOT PRIORITY SOURCE: boot this|previous, priority "
                                       "warning|info|all, source swirlgate|uplink|kernel|all"}))
            return 2
        print(json.dumps(journal_log.status(run, *parsed)))
        return 0
    if verb == "sources-status":
        from swirlgate import config, sources
        try:
            cfg, _ = config.loads(paths.running.read_text())
        except (OSError, ValueError):
            print(json.dumps({"error": "no applied configuration"}))
            return 2
        print(json.dumps({"sources": sources.rows(cfg, paths.root, run)}))
        return 0
    if verb == "blockfeed-status":
        from swirlgate import blockfeed
        from swirlgate import geoip
        print(json.dumps({"feeds": blockfeed.read_state(paths.real(blockfeed.STATE)),
                          "geoip": blockfeed.read_state(paths.real(geoip.STATE))}))
        return 0
    if verb == "blockfeed-update":
        from swirlgate import blockfeed, geoip
        try:
            r = run(["python3", "-m", "swirlgate.blockfeed", "update", "--force"])
        except subprocess.TimeoutExpired:
            print(json.dumps({"error": "the update is still running; check the status in a minute"}))
            return 2
        print(json.dumps({"ok": r.returncode == 0, "feeds": blockfeed.read_state(paths.real(blockfeed.STATE)),
                          "geoip": blockfeed.read_state(paths.real(geoip.STATE))}))
        return 0
    if verb == "ipv6-status":
        from swirlgate import ipv6_status
        print(json.dumps(ipv6_status.status(run)))
        return 0
    if verb == "neighbours":
        from swirlgate import neighbours
        print(json.dumps(neighbours.status(run)))
        return 0
    if verb == "neighbour-probe":
        from swirlgate import config, neighbours, ssh_failures
        try:
            cfg, _ = config.loads(paths.running.read_text())
        except OSError:
            print(json.dumps({"error": "no applied configuration"}))
            return 2
        inside = [n for n in cfg.networks if not (n.proto in ("dhcp", "pppoe") or n.gateway)]
        out = neighbours.probe(argv[1], run, nets=ssh_failures.inside_networks(cfg),
                               devices={n.device for n in inside if n.device})
        print(json.dumps(out))
        return 2 if out.get("error") else 0
    if verb == "counters":
        from swirlgate import counters
        print(json.dumps(counters.status(run)))
        return 0
    if verb == "ddns-status":
        from swirlgate import ddns
        print(json.dumps(ddns.status(paths.root, run)))
        return 0
    if verb == "ddns-secret":
        from swirlgate import ddns_secret
        line = _secret("ddns-secret")
        if line is None:
            return 2
        try:
            if line == "":
                print(json.dumps({"set": False, "removed": ddns_secret.remove(paths.root)}))
            else:
                ddns_secret.write(paths.root, line)
                print(json.dumps({"set": True}))
        except (ddns_secret.SecretError, OSError) as e:
            print(json.dumps({"error": str(e)}))     # SecretError's message never carries the token
            return 2
        return 0
    if verb == "ddns-update":
        from swirlgate import ddns
        if ddns.read_settings(paths.real(ddns.SETTINGS)) is None:
            print(json.dumps({"error": "no dynamic DNS is applied: apply the [ddns] settings first"}))
            return 2
        force = paths.real(ddns.FORCE)
        force.parent.mkdir(parents=True, exist_ok=True)
        force.write_text("")
        run(["systemctl", "start", ddns.UNIT])          # waits for the oneshot; its result is in the state it wrote
        print(json.dumps(ddns.status(paths.root, run)))
        return 0
    if verb == "multiwan-status":
        from swirlgate import multiwan_status
        print(json.dumps(multiwan_status.status(paths.root, run)))
        return 0
    if verb == "ntp-status":
        from swirlgate import ntp_status
        print(json.dumps(ntp_status.status(run)))
        return 0
    if verb == "doh-status":
        from swirlgate import doh_status
        print(json.dumps(doh_status.status(run)))
        return 0
    if verb == "unbound-status":
        from swirlgate.addons import unbound_status
        print(json.dumps(unbound_status.status(run)))
        return 0
    if verb == "upnp-mappings":
        from swirlgate import upnp_mappings
        from swirlgate.modules import upnp
        print(json.dumps(upnp_mappings.status(run, paths.real(upnp.LEASES))))
        return 0
    if verb == "upnp-remove":
        from swirlgate import upnp_mappings
        from swirlgate.modules import upnp
        try:
            out = upnp_mappings.remove(argv[1], run, paths.real(upnp.LEASES))
        except upnp_mappings.BadMapping as e:
            print(json.dumps({"error": str(e)}))
            return 2
        print(json.dumps(out))
        return 0 if out.get("ok") else 2
    if verb == "netflow-status":
        from swirlgate import netflow_status
        from swirlgate.modules.netflow import PATH
        from swirlgate.netflow import RUN_DIR
        print(json.dumps(netflow_status.status(run, paths.real(PATH), paths.real(RUN_DIR))))
        return 0
    if verb == "services-status":
        from swirlgate import services_status
        print(json.dumps(services_status.status(run, paths.root)))
        return 0
    if verb == "journal-status":
        from swirlgate import journal_status
        print(json.dumps(journal_status.status(run)))
        return 0
    if verb == "wg-status":
        from swirlgate import wireguard_status
        print(json.dumps(wireguard_status.status(paths.root, apply._key_runner(run), paths.running)))
        return 0
    if verb == "metrics-status":
        from swirlgate.addons import metrics_status
        print(json.dumps(metrics_status.status(paths.root, run)))
        return 0
    if verb == "openvpn-status":
        from swirlgate.addons import openvpn_status
        print(json.dumps(openvpn_status.status(paths.root, paths.running, run)))
        return 0
    if verb == "ups-status":
        from swirlgate.addons import ups_status
        print(json.dumps(ups_status.status(paths.root, paths.running, run)))
        return 0
    if verb == "ups-secret":
        from swirlgate import ups_secret
        from swirlgate.modules import ups
        line = _secret("ups-secret")
        if line is None:
            return 2
        try:
            if line == "":
                out = {"set": False, "removed": ups_secret.remove(paths.root)}
            else:
                ups_secret.write(paths.root, line)
                out = {"set": True}
        except (ups_secret.SecretError, OSError) as e:
            print(json.dumps({"error": str(e)}))     # SecretError's message never carries the password
            return 2
        # A running monitor signs in again with it; one that is off stays off.
        run(["systemctl", "try-restart", "--no-block", ups.MONITOR_UNIT])
        print(json.dumps(out))
        return 0
    if verb == "ipsec-status":
        from swirlgate.addons import ipsec_status
        out = ipsec_status.status(paths.root, paths.running, run)
        # A tunnel that is only staged has no live state, but its key may be stored already (the add form takes it):
        # the names, never a key.
        from swirlgate import ipsec_psk, pending_secrets
        queued = pending_secrets.load(staged)
        out["stored"] = sorted(t.name for t in queued.ipsec if ipsec_psk.path(t.name, paths.root).is_file()) if queued else []
        print(json.dumps(out))
        return 0
    if verb == "openvpn-profile":
        # The console's download. The key leaves the box here, so the page asks only for an
        # admin and audits the name; nothing here logs the text. The name is checked against the
        # running config's clients (client_profile), the remote is resolved as the CLI does.
        from swirlgate.config import load as load_config
        from swirlgate.modules import openvpn, openvpn_pki
        cfg, errors = load_config(paths.running) if paths.running.exists() else (None, ["no running config"])
        st = openvpn.settings(cfg) if cfg is not None and not errors else None
        if st is None:
            print(json.dumps({"error": "no [openvpn] in the running config: apply it first"}))
            return 2
        remote = openvpn_pki.remote_address(cfg, st, run)
        if remote is None:
            print(json.dumps({"error": "the box's public address is unknown: set the host field"}))
            return 2
        trial = openvpn_pki.removed_on_trial(paths.pending, argv[1])     # not a client the trial removes
        if trial is not None:
            print(json.dumps({"error": trial}))
            return 2
        try:
            text = openvpn_pki.client_profile(st, paths.root, argv[1], remote)
        except (openvpn_pki.PkiError, OSError) as e:
            print(json.dumps({"error": str(e)}))
            return 2
        print(json.dumps({"name": argv[1], "profile": text}))
        return 0
    if verb == "backup-download":
        # The console's "Download a backup": the same archive as `swirlgate backup`, every secret in it, so
        # the page asks an admin for the password again and audits it. No argument and no path: the helper
        # reads the fixed state directories and builds the archive in memory (backup.make_bytes), so no
        # copy ever exists on a disk. One JSON line: the file name, the size, the bytes in base64.
        import base64
        import socket
        import sqlite3

        from swirlgate import backup
        try:
            data = backup.make_bytes(paths.root)
        except (backup.BackupError, OSError, sqlite3.Error) as e:
            print(json.dumps({"error": f"the backup could not be made: {e}"}))
            return 2
        print(json.dumps({"name": backup.name(socket.gethostname(), time.time()), "size": len(data),
                          "data": base64.b64encode(data).decode("ascii")}))
        return 0
    if verb == "backup-status":
        import socket
        from swirlgate import backup, backup_target
        r = run(["systemctl", "is-active", backup.UNIT])
        place = backup.applied_id(paths.root)
        print(json.dumps({"applied": place is not None,
                          "state": backup.read_state(paths.root, place) if place else {}, "running": r.stdout.strip() == "activating",
                          "disks": backup_target.disks(run), "nfs_client": backup_target.nfs_client(paths.root),
                          "folder": backup_target.default_folder(socket.gethostname())}))
        return 0
    if verb == "backup-run":
        from swirlgate import backup
        if not paths.real(backup.PATH).exists():
            print(json.dumps({"error": "no nightly backup is applied: apply the [backup] settings first"}))
            return 2
        r = run(["systemctl", "start", "--no-block", backup.UNIT])
        if r.returncode != 0:
            print(json.dumps({"error": f"the backup could not be started: {(r.stderr or r.stdout).strip()[-200:]}"}))
            return 2
        print(json.dumps({"started": True}))
        return 0
    if verb == "ipsec-psk":
        # The console's "Set key". The key arrives on STDIN like the PPPoE password and the
        # CrowdSec Console key (never argv: not in `ps`, not in the sudo log) and ipsec_psk.write
        # runs its own checks (length, plain alphabet). The answer says set or refused, never the key.
        # The name is checked against the running config and the staged copy: the form that adds a tunnel
        # takes its key, and a key for a tunnel that never gets applied is removed again (pending_secrets).
        from swirlgate import config, ipsec_psk
        key = _secret("ipsec-psk")
        if key is None:
            return 2
        try:
            ipsec_psk.check_name(argv[1])          # argv holds only a tunnel name, never a key
        except ipsec_psk.PskError:
            print(json.dumps({"error": "a tunnel name as in [[ipsec]] (a-z, 0-9, '-', at most 10)"}))
            return 2
        try:
            if _holder(paths, staged, lambda c: any(t.name == argv[1] for t in c.ipsec)) is None:
                print(json.dumps({"error": f"no tunnel named '{argv[1]}' in the running or the staged config"}))
                return 2
            ipsec_psk.write(paths.root, argv[1], key)      # 0600, its own checks, nothing printed
            _note(paths, staged, "ipsec", argv[1])
        except (ipsec_psk.PskError, OSError, ValueError) as e:
            print(json.dumps({"error": str(e)}))           # ipsec_psk's messages never carry the key
            return 2
        print(json.dumps({"set": True, "name": argv[1],
                          "reload": f"apply to (re)load the tunnel {argv[1]}"}))
        return 0
    if verb == "wg-psk":
        # Root only, and not a console verb in swirlgate/verbs.py: the console never asks for a preshared key.
        # `swirlgate wg-psk` runs this from a root shell. One line, or one reason.
        from swirlgate import wireguard_secrets
        try:
            print(wireguard_secrets.read(paths.root, paths.running, argv[1], argv[2]))
        except wireguard_secrets.PskError as e:
            print(f"wg-psk: {e}", file=sys.stderr)
            return 2
        return 0
    if verb == "blocklist-update":
        from swirlgate import blocklist
        try:
            r = run(["systemctl", "start", "swirlgate-blocklist.service"])
        except subprocess.TimeoutExpired:            # the unit outlived our wait; it keeps running
            print(json.dumps({"error": "the update is still running; check the status in a minute",
                              "state": blocklist.read_state(paths.root)}))
            return 2
        state = blocklist.read_state(paths.root)
        if r.returncode != 0:
            print(json.dumps({"error": (r.stderr or r.stdout).strip() or "the update unit failed",
                              "state": state}))
            return 2
        print(json.dumps(state))
        return 0
    if verb == "ai-upgrade":
        from swirlgate.addons import ai
        print(json.dumps(ai.upgrade(paths.root)))
        return 0
    if verb == "addon-keys":
        from swirlgate.addons import install
        try:
            print(json.dumps({"refreshed": install.refresh_keys(run)}))
        except install.AddonError as e:
            print(json.dumps({"error": str(e)}))
            return 2
        return 0
    if verb in ("addons", "addon-install", "addon-remove", "addon-data", "addon-remove-data"):
        from swirlgate.addons import REGISTRY, install
        try:
            if verb == "addon-data":
                out = install.data_plan(argv[1], paths.root, paths.running, staged, *_configs_that_may_run(paths))
            elif verb == "addon-remove-data":
                actor = _actor("addon-remove-data")
                # The data of an add-on that a configuration still names is not deleted. Today's removal rules
                # (the AI add-on in use) come first and are the same ones `remove` applies.
                if install.get(argv[1]).builtin:
                    raise install.AddonError(f"the {install.get(argv[1]).title} add-on has no data of its own to delete")
                blocked = install.data_blocked(argv[1], paths.running, staged, *_configs_that_may_run(paths))
                if blocked:
                    raise install.AddonError(blocked)
                out = install.remove(argv[1], run, paths.root, delete=True, actor=actor)
                detail = f"{argv[1]}: deleted " + (", ".join(out["deleted"]) or "nothing") + (
                    "; left " + ", ".join(x["path"] for x in out["left"]) if out["left"] else "")
                if not _audit("addon.remove_data", detail, actor, limit=500):
                    out["audit"] = "the audit line could not be written"
            elif verb == "addons":
                out = {"addons": [install.status(n, run, paths.root) | {"title": a.title, "summary": a.summary,
                                                                        "page": a.page or f"/{n}"}
                                  for n, a in REGISTRY.items()]}
            elif verb == "addon-install":
                out = install.install(argv[1], run, paths.root, actor=_pairing_actor(verb, argv[1]))
            else:
                blocked = install.removal_blocked(argv[1], paths.running, *_configs_that_may_run(paths))
                if blocked:
                    raise install.AddonError(blocked)
                out = install.remove(argv[1], run, paths.root, actor=_pairing_actor(verb, argv[1]))
        except install.AddonError as e:
            print(json.dumps({"error": str(e)}))
            return 2
        print(json.dumps(out))
        return 0
    try:
        if verb == "apply":
            # The file is in the console user's directory: read as data from a plain file of its own, never through
            # a link (a parse error that quotes a line would otherwise show a root-only file to that user).
            try:
                text = safefs.read_path(staged, limit=MAX_CONFIG).decode()
            except (OSError, UnicodeDecodeError):
                raise apply.ApplyError(f"{staged} is missing, not a plain file, not text or larger than {MAX_CONFIG} bytes") from None
            try:
                base = _stdin("apply", 128, line=True, tty=False).strip()
            except OSError:                  # no standard input at all: nothing says what the copy was made from
                base = ""
            if base and not re.fullmatch(r"[0-9a-f]{64}", base):
                raise apply.ApplyError("the fingerprint of the configuration the change was made from is not one")
            out = apply.apply(text, paths, run, base=base or None)
        elif verb == "confirm":
            out = apply.confirm(paths, run, audit=_secret_audit)
        elif verb == "rollback":
            out = apply.rollback(paths, run, audit=_secret_audit)
        elif verb == "rollback-due":
            out = apply.rollback(paths, run, only_if_due=True, audit=_secret_audit)
        elif verb == "boot":
            notes: list[str] = []
            out = {"failures": apply.boot(paths, run=run, notes=notes)}
            if notes:
                out["notes"] = notes
        elif verb == "reactivate":
            out = apply.reactivate(paths, run, audit=_secret_audit)
        elif verb == "boot-state":
            out = {"state": "idle", "failures": apply.boot_state(paths, run)}
        elif verb == "boot-fallback-rest":
            out = {"failures": apply.finish_fallback(paths, run)}
        else:
            out = apply.read_state(paths)
    except apply.RunningMoved as e:
        print(json.dumps({"error": str(e), "moved": True}))
        return 2
    except apply.NoPortMatches as e:
        print(json.dumps({"error": str(e), "unmatched": {"ports": e.ports, "nics": e.nics}}))
        return 2
    except apply.ApplyError as e:
        print(json.dumps({"error": str(e)}))
        return 2
    except (OSError, ValueError, RuntimeError) as e:
        # a failure of the box (a full disk, a file that vanished) is an answer, not a traceback: the verbs that
        # keep their own state in order (boot-state) have done so already
        print(json.dumps({"error": f"{type(e).__name__}: {e}"}))
        return 2
    print(json.dumps(out))
    return 1 if out.get("failures") else 0


if __name__ == "__main__":
    sys.exit(main())
