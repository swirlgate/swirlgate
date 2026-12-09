"""`swirlagent`: pair / unpair / status / run (docs/guides/brain.md → Installing the agent).

  swirlagent pair URL     (root) meet the firewall: show its key's fingerprint, ask for the
                          pairing code on the terminal, exchange it for this box's token, enable the unit
  swirlagent unpair       (root) stop the unit, delete the pairing
  swirlagent status       (group swirlagent) who this box is paired with and how the last heartbeat went
  swirlagent checkup      (needs the token: sudo) the first-contact health check now; exit 0/1/2 by the worst finding
  swirlagent doctor       (root) is this box fit to be a brain; exit 0/1/2 by the worst check (doctor.py)
  swirlagent apply-allow  (root, systemd) the unit's address allow-list from the agent's request
  swirlagent apply-apt    (root, systemd) apt's proxy through the firewall from the agent's request
  swirlagent run          what the systemd unit starts

The pairing code is asked on the terminal (or read from `--code-file`), never taken from the command line;
the token goes into /etc/swirlagent/token (swirlagent:swirlagent 0400, so only the daemon's user reads it)
and nowhere else; pairing.json (root:swirlagent 0640) holds the url, key pin and name, which is all
`status` opens, and `status` never prints a token."""
from __future__ import annotations

import argparse
import contextlib
import getpass
import grp
import io
import ipaddress
import json
import os
import pwd
import socket
import subprocess
import sys
import time
import urllib.parse
from collections.abc import Callable
from pathlib import Path

from . import __version__, allow, aptproxy, channel, log, loop, modelcfg, paths, selfupgrade
from . import words as _words

DEFAULT_PORT = 8443


class Terminal:
    """The operator's terminal. The tests put a fake in its place."""

    def say(self, text: str) -> None:
        print(text, flush=True)

    def ask(self, prompt: str) -> str:
        return input(prompt)

    def secret(self, prompt: str) -> str:
        return getpass.getpass(prompt)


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


def _user_id() -> int | None:
    try:
        return pwd.getpwnam(paths.USER).pw_uid
    except KeyError:
        return None


def _write(path: Path, text: str, mode: int, *, group: bool = False, owner: bool = False) -> None:
    """Atomic write, created with its final mode (no byte lands in a file more open than that). When root:
    `group` gives it to root:swirlagent, `owner` to swirlagent:swirlagent."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        with os.fdopen(fd, "w") as f:
            os.fchmod(f.fileno(), mode)
            f.write(text)
        if os.geteuid() == 0 and (group or owner) and (gid := _group_id()) is not None:
            os.chown(tmp, (_user_id() if owner else 0) or 0, gid)
        os.replace(tmp, path)
    except OSError:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _remove(path: Path) -> None:
    try:
        path.unlink()
    except FileNotFoundError:
        pass


def _normal_url(raw: str) -> str:
    """The URL as stored: https://<address>:<port>. The host must be an address: the unit's sandbox has no DNS."""
    host, _port, _ = channel.split_url(raw)
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        raise channel.ChannelDown("give the firewall's address, not a name: the agent's sandbox allows no DNS "
                                  "(for example https://192.0.2.1:8443)") from None
    try:
        port = urllib.parse.urlsplit(raw).port or DEFAULT_PORT      # the console's port when none is written
    except ValueError:
        raise channel.ChannelDown("the firewall's address has a bad port") from None
    return f"https://[{ip}]:{port}" if ip.version == 6 else f"https://{ip}:{port}"


def _yes(answer: str) -> bool:
    return answer.strip().lower() in ("y", "yes")


def _read_code(args, term) -> str | None:
    if args.code_file:
        p = Path(args.code_file)
        try:
            if p.stat().st_mode & 0o077:
                term.say(f"{p} is readable by others: a pairing code file must be mode 0600 (chmod 600).")
                return None
            return p.read_text().strip()
        except OSError as e:
            term.say(f"cannot read {p}: {type(e).__name__}")
            return None
    return term.secret("Pairing code (from the console's Brain page; not shown as you type): ").strip()


def _default_name() -> str:
    raw = "".join(c if c.isalnum() or c in "_.-" else "-" for c in socket.gethostname().split(".")[0])
    return raw[:32] or "brain"


def cmd_pair(args, term: Terminal, ctl: Callable) -> int:
    if paths.pairing_file().exists():
        term.say("This box is already paired. Run `sudo swirlagent unpair` first.")
        return 1
    name = args.name or _default_name()
    if not paths.NAME_RE.fullmatch(name):
        term.say("--name: 1-32 letters, digits, '_', '.', '-'.")
        return 2
    try:
        url = _normal_url(args.url)
        fingerprint, address = channel.peek(url)
    except channel.ChannelDown as e:
        term.say(f"Cannot pair: {e}")
        return 1
    term.say(f"The firewall at {url} presents a certificate whose public key has the SHA-256 fingerprint:")
    term.say("")
    term.say("  " + paths.show_fingerprint(fingerprint))
    term.say("")
    if args.fingerprint:
        if paths.normalize_fingerprint(args.fingerprint) != fingerprint:
            term.say("That is NOT the fingerprint you gave with --fingerprint. Nothing was sent. If you copied it "
                     "from the console's Brain page, something is between this box and the firewall; if the "
                     "console's key was replaced, copy the new one.")
            return 1
        term.say("It matches --fingerprint.")
    elif not _yes(term.ask("Is it the same as the one on the console's Add-ons → Brain page? [y/N] ")):
        term.say("Not paired. Compare the fingerprints and run the command again.")
        return 1
    code = _read_code(args, term)
    if not code:
        term.say("No pairing code: not paired.")
        return 1
    try:
        status, answer = channel.pair_request(url, fingerprint, {"code": code, "name": name,
                                                                  "agent_version": __version__})
    except channel.PinMismatch:
        # The channel's text is for a paired box; here the key changed between the look and the request
        term.say("Cannot pair: the console presented another key for the request than the one shown above. Nothing "
                 "was sent. Run the command again and compare the fingerprint once more.")
        return 1
    except channel.ChannelDown as e:
        term.say(f"Cannot pair: {e}")
        return 1
    if status == 403:
        term.say("The firewall refused: the code is wrong, used or expired, no brain link is configured, or this "
                 "box's address is not the one in the firewall's [brain] section. Make a new code and try again.")
        return 1
    if status != 200 or not isinstance(answer.get("token"), str) or not answer["token"]:
        reason = str(answer.get("error", ""))[:120]
        term.say(f"The firewall answered HTTP {status}" + (f": {reason}" if reason else "") + ". Not paired.")
        return 1
    pairing = {"url": url, "key_pin": fingerprint, "name": name}
    _remove(paths.doctor_file())            # a doctor run before pairing saw an unpaired box; the checkup must not
    _remove(paths.checkup_file())           # report it, and the first checkup counts everything as new
    # What an older `unpair` left behind belongs to the pairing that is gone. A stale
    # allow-request would keep the agent from asking for its model's address (the drop-in below holds only the
    # firewall), and an old incident book would carry the last pairing's incidents into this one.
    _remove(allow.request_file())
    _remove(paths.incidents_file())
    _remove(paths.reports_written_file())  # its ledger goes with the book
    try:
        _write(paths.token_file(), answer["token"] + "\n", 0o400, owner=True)
        _write(paths.pairing_file(), json.dumps(pairing, indent=2) + "\n", 0o640, group=True)
        _write(paths.dropin_file(), f"# written by `swirlagent pair`: the firewall is the only address the agent may reach\n"
                                    f"[Service]\nIPAddressAllow={address}\n", 0o644, group=False)
    except OSError as e:
        term.say(f"Paired, but the files could not be written ({type(e).__name__}: {e.strerror or e}). The firewall "
                 "now holds a brain named " + name + ": unpair it on its console, then try again.")
        return 1
    # Apt through the firewall's update proxy, when it runs one (an older firewall sends no key: none)
    word = aptproxy.word_of(answer.get("updates"))
    apt_note = ""
    if word != aptproxy.OFF:
        try:
            done = aptproxy.apply(word, url, lambda p, text: _write(p, text, 0o644))
            apt_note = f" apt reaches its package sources through the firewall's update proxy ({done} {paths.apt_proxy_file()})."
        except OSError as e:
            apt_note = (f" The apt proxy file could not be written ({type(e).__name__}); the agent asks again within "
                        "10 minutes.")
    ctl("daemon-reload")
    rc, out = ctl("enable", "--now", paths.UNIT)
    if rc != 0:
        term.say(f"Paired with {url}, but the unit did not start: {out[:200]}. Try `systemctl enable --now swirlagent`.")
        return 1
    term.say(f"Paired with {url} as '{name}'. The agent is running; see `swirlagent status`." + apt_note)
    return 0


def cmd_unpair(args, term: Terminal, ctl: Callable) -> int:
    if not any(f.exists() for f in (paths.pairing_file(), paths.token_file(), paths.dropin_file())):
        term.say("This box is not paired.")
        return 0
    ctl("disable", "--now", paths.UNIT)
    # `disable --now` of the service stops only the service: the units it Wants= stay up until reboot otherwise
    ctl("stop", "swirlagent-doctor.timer", "swirlagent-allow.path", "swirlagent-apt.path")
    _remove(paths.pairing_file())
    _remove(paths.token_file())
    _remove(paths.dropin_file())
    _remove(paths.pin_file())
    _remove(paths.checkup_file())           # the next pairing's first checkup counts everything as new
    _remove(paths.doctor_file())
    _remove(paths.state_file())             # the last heartbeat of a pairing that is gone
    # The model's allow-list word (else the next pairing's agent sees no change and never asks
    # for its model's address), the incident book and the model runs' lines: all of this pairing, none of the next
    _remove(allow.request_file())
    _remove(paths.incidents_file())
    _remove(paths.reports_written_file())  # the book's ledger of written reports
    _remove(paths.state_dir() / "runs.jsonl")
    _remove(paths.state_dir() / "runs.jsonl.1")
    try:
        paths.dropin_dir().rmdir()          # empty now; a directory with anything else in it is not ours to remove
    except OSError:
        pass
    aptproxy.remove()                       # apt no longer goes through a firewall this box left
    ctl("daemon-reload")
    term.say("Unpaired: the agent is stopped and its credential is deleted here. The firewall's side is "
             "unpaired from its console (Add-ons → Brain).")
    return 0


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
    except paths.PairingError as e:
        term.say(str(e))
        return 0 if "not paired" in str(e) else 1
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
    """The pinned channel. `upgrade` False (the doctor): a pairing from before key pins is checked
    against its certificate but its pin is not swapped: only the daemon does that, as its own user, with its
    `pin_upgraded` line, so `pin.json` is never root's and the doctor can still say the pairing is an old one."""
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
    p = sub.add_parser("pair", help="(root) pair this box with a firewall: compare the certificate's fingerprint, "
                                    "enter the pairing code, start the agent")
    p.add_argument("url", help="the firewall's console address on the link, an IP address, e.g. https://192.0.2.1:8443")
    p.add_argument("--fingerprint", metavar="HEX", help="the console's key fingerprint (SHA-256 of its public key, from its "
                   "Brain page or login screen); when it matches, the question is skipped (unattended installs)")
    p.add_argument("--code-file", metavar="PATH", help="read the pairing code from this file (mode 0600) instead of "
                   "asking on the terminal")
    p.add_argument("--name", help="the name this brain has on the firewall (default: this box's host name)")
    sub.add_parser("unpair", help="(root) stop the agent and delete this box's pairing (unpair the firewall's side "
                                  "from its console)")
    sub.add_parser("status", help="who this box is paired with, the service, the last heartbeat and the firewall's mode "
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


COMMANDS = {"pair": cmd_pair, "unpair": cmd_unpair, "status": cmd_status, "run": cmd_run, "checkup": cmd_checkup,
            "apply-allow": cmd_apply_allow, "apply-apt": cmd_apply_apt, "doctor": cmd_doctor}
ROOT_ONLY = {"pair", "unpair", "apply-allow", "apply-apt", "doctor"}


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
