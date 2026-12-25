"""`swirlagent`: status / checkup / run.

  swirlagent status       (group swirlagent) whether the brain is switched on and how the last heartbeat went
  swirlagent checkup      (needs the token: sudo) the first-contact health check now; exit 0/1/2 by the worst finding
  swirlagent apply-allow  (root, systemd) the unit's address allow-list from the agent's request
  swirlagent run          what the systemd unit starts

The firewall's root helper makes and ends the pairing (swirlgate/brain_local.py): /etc/swirlagent/token
(swirlagent:swirlagent 0400, so only the daemon's user reads it) and pairing.json (root:swirlagent 0640) with the url,
key pin and name, which is all `status` opens. `status` never prints a token."""
from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
import subprocess
import sys
import time
from collections.abc import Callable

from . import __version__, allow, channel, log, loop, modelcfg, paths
from . import words as _words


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
    try:
        p = paths.load_pairing()
    except paths.NotPaired as e:
        term.say(str(e)[:1].upper() + str(e)[1:] + ".")
        return 0
    except paths.PairingError as e:
        term.say(str(e))
        return 1
    _rc, active = ctl("is-active", paths.UNIT)
    term.say(f"Paired with:     {p['url']} as '{p['name']}'")
    key, cert = paths.pins(p)
    term.say(f"Console key:     {paths.show_fingerprint(key)}" if key else
             f"Certificate:     {paths.show_fingerprint(cert)} (the key's pin replaces it at the next connection)")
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
    if st.get("model_ok") is not None:
        unlisted = f"answers, but does not list the model {st['model_unlisted']}: calls may fail" if st.get("model_unlisted") else "answers"
        term.say(f"Model:           {unlisted if st['model_ok'] else 'does not answer'}")
    if st.get("last_error"):
        at = f" ({_ago(now - failed_at)})" if failed_at is not None else ""
        term.say(f"Last problem:    {loop.shorten(str(st['last_error']), 300)}{at}")
    return 0


def cmd_run(args, term: Terminal, ctl: Callable) -> int:
    from . import daemon
    try:
        p = paths.load_pairing()
    except paths.PairingError as e:
        print(str(e), file=sys.stderr)
        return 1
    model = modelcfg.ModelState()
    d = daemon.Daemon(_channel(p), jobs=daemon.default_jobs(model, mode=lambda: d.state.get("mode"), period=lambda: d.state,
                                                            own_refused=lambda: list(d.refused_periods)),
                      beat_args=model.heartbeat_args, on_config=model.stale)
    return d.run()


def _channel(pairing: dict, *, upgrade: bool = True) -> channel.Channel:
    """The pinned channel. `upgrade` False (`checkup`, which root runs): a pairing from before key pins is checked
    against its certificate but its pin is not swapped: only the daemon does that, as its own user, with its
    `pin_upgraded` line, so `pin.json` is never root's."""
    def token() -> str:                     # read at each call: a missing or loose file is a failed beat, not a crash
        try:
            return paths.load_token()
        except paths.PairingError as e:
            raise channel.TokenUnreadable(str(e)) from None

    def upgraded(pin: str) -> None:
        paths.save_key_pin(pin)
        log.event("pin_upgraded", pin=pin[:16])

    key, cert = paths.pins(pairing)
    return channel.Channel(pairing["url"], key, token, cert_pin=cert, on_upgrade=upgraded if upgrade else None)


def cmd_checkup(args, term: Terminal, ctl: Callable) -> int:
    """The checkup now, through the same code the daemon runs. Exit 0 nothing or notes only, 1 a warning,
    2 something urgent, 3 it could not run (not paired, token unreadable, firewall unreachable)."""
    from . import checkup
    events = None
    try:
        p = paths.load_pairing()
        ch = _channel(p, upgrade=False)       # only the daemon swaps an old pin (as its own user)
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
    except (paths.PairingError, channel.ChannelDown) as e:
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
    paths.dropin_file().parent.mkdir(parents=True, exist_ok=True)
    paths.write_atomic(paths.dropin_file(), text, 0o644)
    ctl("daemon-reload")
    ctl("try-restart", paths.UNIT)
    term.say(f"The agent may now reach the firewall and '{entry}'; it was restarted.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="swirlagent", description="the brain's agent for a swirlgate firewall")
    ap.add_argument("--version", action="version", version=f"swirlagent {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status", help="whether the brain is switched on, the service, the last heartbeat, the firewall's mode "
                                  "(any user in the group swirlagent, or with sudo)")
    p = sub.add_parser("checkup", help="look the firewall over now, print what is found, tell the firewall (report and "
                                       "notification of what is new); exit 0 fine, 1 warnings, 2 urgent, 3 could not run")
    p.add_argument("--no-send", action="store_true", help="only print: no report, no notification, nothing remembered")
    sub.add_parser("apply-allow", help="(root, run by systemd) write the unit's address allow-list from the agent's "
                                       "validated request and restart the agent")
    sub.add_parser("run", help="run the agent (what the systemd unit starts)")
    return ap


COMMANDS = {"status": cmd_status, "run": cmd_run, "checkup": cmd_checkup, "apply-allow": cmd_apply_allow}
ROOT_ONLY = {"apply-allow"}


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
    return COMMANDS[args.cmd](args, term, ctl)
