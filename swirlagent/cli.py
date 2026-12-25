"""`swirlagent`: status / checkup / run (docs/guides/brain-install.md → Installing the agent).

  swirlagent status       (group swirlagent) the service, the last heartbeat and the firewall's mode
  swirlagent checkup      (sudo, with the service running) the first-contact health check now; exit 0/1/2 by the
                          worst finding
  swirlagent doctor       (root) is this box fit to be a brain; exit 0/1/2 by the worst check (doctor.py)
  swirlagent apply-allow  (root, systemd) the unit's address allow-list from the agent's request
  swirlagent apply-apt    (root, systemd) apt's proxy through the firewall from the agent's request
  swirlagent run          what the systemd unit starts

The pairing is made and ended by the firewall's root helper, when the brain is switched on and off in the console;
the token reaches the agent as a credential of its unit and is in no file of the agent's. `status` never opens it.

`status` and `checkup` started by root give root up for the agent's user before they open anything (`_become_agent`):
they read and write a directory the agent can write, and the console talks to the agent's user alone."""
from __future__ import annotations

import argparse
import contextlib
import grp
import io
import json
import os
import pwd
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path

from . import __version__, allow, aptproxy, channel, loop, modelcfg, paths, selfupgrade
from . import words as _words

UNIT_CREDENTIALS = f"/run/credentials/{paths.UNIT}"      # where systemd keeps them while the unit runs


class Terminal:
    """The operator's terminal. The tests put a fake in its place."""

    def say(self, text: str) -> None:
        print(text, flush=True)


def systemctl(*args: str) -> tuple[int, str]:
    try:
        p = subprocess.run(["systemctl", *args], capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as e:
        return 1, type(e).__name__
    return p.returncode, (p.stdout or p.stderr).strip()


def _group_id() -> int | None:
    try:
        return grp.getgrnam(paths.USER).gr_gid
    except KeyError:
        return None


def _write(path: Path, text: str, mode: int, *, group: bool = False) -> None:
    """Atomic write, created with its final mode (no byte lands in a file more open than that). When root,
    `group` gives it to root:swirlagent."""
    path.parent.mkdir(parents=True, exist_ok=True)
    uid = gid = None
    if os.geteuid() == 0 and group and (gid := _group_id()) is not None:
        uid = 0
    paths.write_atomic(path, text, mode, uid=uid, gid=gid)


def _become_agent() -> str | None:
    """Root becomes the agent's user, for good, with the unit's credentials to read; anybody else stays who they are.
    A sentence when it cannot be done. The groups go first: only root can drop them."""
    if os.geteuid() != 0:
        return None
    try:
        user = pwd.getpwnam(paths.USER)
    except KeyError:
        return f"this box has no user '{paths.USER}': the package swirlagent is not installed completely"
    os.setgroups([])
    os.setgid(user.pw_gid)
    os.setuid(user.pw_uid)
    os.environ["CREDENTIALS_DIRECTORY"] = UNIT_CREDENTIALS
    return None


def _ago(seconds: float) -> str:
    seconds = max(0, int(seconds))
    if seconds < 90:
        return f"{seconds} s ago"
    if seconds < 5400:
        return f"{seconds // 60} min ago"
    return f"{seconds // 3600} h ago"


def _online_line(st: dict, now: float) -> str | None:
    """Online or offline as the last heartbeat said, since when on this box's clock (HH:MM today, else with
    the date); None before any answered heartbeat."""
    from .digest import parse_iso

    def at(key) -> str:
        ts = parse_iso(st.get(key))
        if ts is None:
            return ""
        fmt = "%H:%M" if time.strftime("%Y-%m-%d", time.localtime(ts)) == time.strftime("%Y-%m-%d", time.localtime(now)) \
            else "%Y-%m-%d %H:%M"
        return " since " + time.strftime(fmt, time.localtime(ts))
    if st.get("online") is True:
        return "online" + at("online_since")
    if st.get("online") is False:
        return "offline" + at("offline_at") + " (switched off on the firewall — nothing to fix here)"
    return None


def cmd_status(args, term: Terminal, ctl: Callable) -> int:
    _rc, active = ctl("is-active", paths.UNIT)
    term.say(f"Service:         {active or 'unknown'}")
    try:
        st = json.loads(paths.state_file().read_text())
    except FileNotFoundError:
        term.say("Last heartbeat:  none yet")
        return 0
    except (OSError, ValueError) as e:
        term.say(f"Last heartbeat:  unknown ({type(e).__name__} reading {paths.state_file()}; "
                 f"the group '{paths.USER}' may read it)")
        return 0
    now = time.time()
    last_ok = st.get("last_ok") if isinstance(st.get("last_ok"), (int, float)) else None
    if last_ok is not None:
        term.say(f"Last heartbeat:  {_ago(now - last_ok)}")
    else:
        term.say("Last heartbeat:  none answered yet")
    # After a failed heartbeat the mode and the online state are the last answer's, not now's
    failed_at = st.get("last_error_at") if isinstance(st.get("last_error_at"), (int, float)) else None
    stale = ""
    if st.get("last_error") and failed_at is not None and (last_ok is None or failed_at >= last_ok):
        stale = (f" (as of {time.strftime('%H:%M', time.localtime(last_ok))}, not connected)" if last_ok is not None
                 else " (not connected)")
    term.say(f"Firewall mode:   {st.get('mode') or 'unknown'}{stale if st.get('mode') else ''}")
    says = _online_line(st, now)
    if says:
        term.say(f"Firewall says:   {says}{stale}")
    if st.get("last_error"):
        at = f" ({_ago(now - failed_at)})" if failed_at is not None else ""
        term.say(f"Last problem:    {loop.shorten(str(st['last_error']), 300)}{at}")
    return 0


def cmd_run(args, term: Terminal, ctl: Callable) -> int:
    from . import daemon
    try:
        channel.unit_token()                # the pairing is the unit's token: without one there is nothing to run
    except channel.TokenUnreadable as e:
        print(str(e), file=sys.stderr)
        return 1
    model = modelcfg.ModelState()
    d = daemon.Daemon(_channel(), jobs=daemon.default_jobs(model, mode=lambda: d.state.get("mode"), period=lambda: d.state,
                                                           own_refused=lambda: list(d.refused_periods)),
                      beat_args=model.heartbeat_args, on_config=model.stale)
    return d.run()


def _channel() -> channel.Channel:
    return channel.Channel(channel.unit_token)


def cmd_checkup(args, term: Terminal, ctl: Callable) -> int:
    """The checkup now, through the same code the daemon runs. Exit 0 nothing or notes only, 1 a warning,
    2 something urgent, 3 it could not run (no token, console unreachable)."""
    from . import checkup
    events = None
    try:
        ch = _channel()
        model = modelcfg.ModelState()
        words = None
        if not args.no_send:                    # the model's words only go with what is told; --no-send is plain
            words = _words.provider(model)      # (it fetches brain_config itself, and only when there is a warning)
        events = io.StringIO()                  # the log lines the run writes (stderr), shown after the list, not in it
        with contextlib.redirect_stderr(events):
            try:
                result, delta = checkup.cycle(ch, send=not args.no_send, words=words)
            except checkup.NotDone as e:            # told what it could, not remembered as done
                result, delta = e.checkup, e.delta
                print(f"not counted as done: {e} (the next checkup tells it again)", file=sys.stderr)
    except channel.ChannelDown as e:
        term.say(f"The checkup could not run: {e}")
        if events is not None:
            sys.stderr.write(events.getvalue())
        return 3
    if result.nothing_read:
        # Every read was refused, so this run says nothing about the firewall
        why = next(iter(result.unread.values()), "no answer")
        term.say(f"The firewall refused the reads: {why}. Nothing was told, and the last checkup's findings are kept.")
        if events is not None:
            for logged in events.getvalue().splitlines():
                if not logged.startswith("checkup"):
                    print(logged, file=sys.stderr, flush=True)
        return 3
    for f in result.findings:
        term.say(checkup.line(f))
    if not result.findings:
        term.say("Nothing found: every rule passed.")
    if delta.resolved:
        term.say("Resolved since the last checkup: " + "; ".join(delta.resolved))
    if delta.kept:
        term.say("Not read this time, so still open from the last checkup: " + "; ".join(delta.kept))
    term.say(_told(delta) if not args.no_send else "Not sent (--no-send).")
    for logged in events.getvalue().splitlines():
        if not (logged.startswith("checkup ") and sys.stdout.isatty()):    # the routine line is the daemon's, for the journal
            print(logged, file=sys.stderr, flush=True)
    return result.exit_code()


def _told(delta) -> str:
    """What the checkup really told the firewall, never more."""
    told = delta.told or {}
    done = [w for w, k in (("report", "reported"), ("notification", "notified")) if told.get(k)]
    lost = [w for w, k in (("report", "reported"), ("notification", "notified"))
            if not told.get(k) and (k == "reported" or delta.new)]
    out = ("Told the firewall (" + ", ".join(done) + ").") if done else "Nothing was told to the firewall."
    if lost:
        out += " Not taken: " + ", ".join(lost) + " (refused or not delivered: swirlagent's log says why)."
    return out


def cmd_doctor(args, term: Terminal, ctl: Callable) -> int:
    """Is this box fit to be a brain (doctor.py)? Prints the checks, keeps them in doctor.json for the daemon's
    checkup, exits 0 ok, 1 a warning, 2 a failure."""
    from . import doctor
    checks = doctor.run_all()
    text, code = doctor.report(checks, as_json=args.json)
    term.say(text)
    try:
        _write(paths.doctor_file(), doctor.saved(checks), 0o640, group=True)
    except OSError as e:
        if not args.json:
            term.say(f"(not kept for the checkup: {type(e).__name__} writing {paths.doctor_file()})")
    return code


def cmd_apply_allow(args, term: Terminal, ctl: Callable) -> int:
    """(root, run by swirlagent-allow.service) the unit's drop-in from the firewall's address and the model entry
    the agent asked for (allow.py): validated, written only when it changed, then the agent is restarted."""
    entry = allow.read_request_untrusted(allow.request_file())
    if entry is None:
        term.say("No valid allow-list request: the drop-in is unchanged.")
        return 1
    try:
        p = paths.load_pairing()
    except paths.PairingError as e:
        term.say(str(e))
        return 1
    text = allow.render(allow.firewall_address(p["url"]), entry)
    try:
        if paths.dropin_file().read_text() == text:
            return 0
    except OSError:
        pass
    _write(paths.dropin_file(), text, 0o644)
    ctl("daemon-reload")
    ctl("try-restart", paths.UNIT)
    term.say(f"The agent may now reach the firewall and '{entry}'; it was restarted.")
    return 0


def cmd_apply_apt(args, term: Terminal, ctl: Callable) -> int:
    """(root, run by swirlagent-apt.service) apt's proxy file from the agent's request word (aptproxy.py): `off` removes
    it, a port writes it with the firewall's address from the root-owned pairing.json, never from the request. Then
    swirlagent's own upgrade origin (selfupgrade.py); `--origin-only` (the package's postinst) does only that."""
    if args.origin_only:
        return _apply_origin(term)
    rc = _apply_proxy(term)
    _apply_origin(term)
    return rc


def _apply_origin(term: Terminal) -> int:
    try:
        done = selfupgrade.apply(lambda path, text: _write(path, text, 0o644))
    except OSError as e:
        term.say(f"swirlagent's upgrade origin could not be written ({type(e).__name__}).")
        return 1
    if done == "failed":
        term.say("apt-cache policy did not answer: swirlagent's upgrade origin is unchanged.")
        return 1
    site = selfupgrade.site_of_file()
    term.say(f"New swirlagent versions install by themselves from {site} ({done})." if site else
             "No package source offers swirlagent: new versions need a hand install.")
    return 0


def _apply_proxy(term: Terminal) -> int:
    word = aptproxy.read_request_untrusted(aptproxy.request_file())
    if word is None:
        term.say("No valid apt request: apt's proxy is unchanged.")
        return 1
    if word == aptproxy.OFF:
        done = aptproxy.apply(word, "", lambda p, text: None)
        term.say("apt's proxy through the firewall is off." if done == "removed" else "apt's proxy is already off.")
        return 0
    try:
        p = paths.load_pairing()
    except paths.PairingError as e:
        term.say(str(e))
        return 1
    done = aptproxy.apply(word, p["url"], lambda path, text: _write(path, text, 0o644))
    if done == "unchanged" and aptproxy.render(p["url"], int(word)) is None:
        term.say("The pairing's URL holds no address: apt's proxy is unchanged.")
        return 1
    term.say(f"apt reaches its package sources through the firewall's update proxy ({done}).")
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="swirlagent", description="the brain's agent for a swirlgate firewall")
    ap.add_argument("--version", action="version", version=f"swirlagent {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status", help="the service, the last heartbeat and the firewall's mode "
                                  "(any user in the group swirlagent, or with sudo)")
    p = sub.add_parser("checkup", help="look the firewall over now, print what is found, tell the firewall (report and "
                                       "notification of what is new); exit 0 fine, 1 warnings, 2 urgent, 3 could not run")
    p.add_argument("--no-send", action="store_true", help="only print: no report, no notification, nothing remembered")
    p = sub.add_parser("doctor", help="(root) is this box fit to be a brain: the pairing, the channel, the unit's sandbox, "
                                      "listeners, routes, SSH, sudo, updates, the disk, the model, the clock; exit 0 "
                                      "fine, 1 a warning, 2 a failure")
    p.add_argument("--json", action="store_true", help="print the checks as JSON")
    sub.add_parser("apply-allow", help="(root, run by systemd) write the unit's address allow-list from the agent's "
                                       "validated request and restart the agent")
    p = sub.add_parser("apply-apt", help="(root, run by systemd) point apt at the firewall's update proxy, or stop, "
                                         "from the agent's validated request; then swirlagent's own upgrade origin")
    p.add_argument("--origin-only", action="store_true", help="only swirlagent's upgrade origin for unattended-upgrades "
                   "(the package's postinst)")
    sub.add_parser("run", help="run the agent (what the systemd unit starts)")
    return ap


COMMANDS = {"status": cmd_status, "run": cmd_run, "checkup": cmd_checkup,
            "apply-allow": cmd_apply_allow, "apply-apt": cmd_apply_apt, "doctor": cmd_doctor}
ROOT_ONLY = {"apply-allow", "apply-apt", "doctor"}
AS_AGENT = {"status", "checkup"}


def main(argv: list[str] | None = None, *, term: Terminal | None = None, ctl: Callable | None = None,
         euid: int | None = None) -> int:
    """The entry point. A reader that went away (`… | head`, `… | grep -q`) is not a traceback."""
    try:
        code = _main(argv, term=term, ctl=ctl, euid=euid)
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


def _main(argv: list[str] | None = None, *, term: Terminal | None = None, ctl: Callable | None = None,
         euid: int | None = None) -> int:
    args = build_parser().parse_args(argv)
    term, ctl = term or Terminal(), ctl or systemctl
    if args.cmd in ROOT_ONLY and (os.geteuid() if euid is None else euid) != 0:
        term.say(f"`swirlagent {args.cmd}` needs root: run it with sudo.")
        return 1
    if args.cmd in AS_AGENT and (problem := _become_agent()) is not None:
        term.say(problem)
        return 1
    return COMMANDS[args.cmd](args, term, ctl)
