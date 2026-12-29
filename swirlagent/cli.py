"""`swirlagent`: status / checkup / score / run.

  swirlagent status       (group swirlagent) the service, the last heartbeat, the model, the firewall's mode and the
                          time from the first evidence to an action
  swirlagent checkup      (sudo, with the service running) the first-contact health check now; exit 0/1/2 by the
                          worst finding
  swirlagent score        (sudo, with the service running) ask the model about the incidents with known answers now, print
                          the table and keep the result; with --url any endpoint is measured, from any machine: nothing is
                          kept, and neither the firewall nor root is needed
  swirlagent run          what the systemd unit starts

The pairing is made and ended by the firewall's root helper, when the brain is switched on and off in the console;
the token reaches the agent as a credential of its unit and is in no file of the agent's. `status` never opens it.

`status`, `checkup` and `score` started by root give root up for the agent's user before they open anything (`_become_agent`):
they read and write a directory the agent can write, and the console talks to the agent's user alone."""
from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
import pwd
import socket
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path

from . import __version__, boxclock, channel, loop, modelcfg, paths, powers, score, timing
from . import model as model_mod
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
    if st.get("model_ok") is not None:
        unlisted = f"answers, but does not list the model {st['model_unlisted']}: calls may fail" if st.get("model_unlisted") else "answers"
        term.say(f"Model:           {unlisted if st['model_ok'] else 'does not answer'}")
    if (line := _level_line(now)) is not None:
        term.say(f"Model's level:   {line}")
    if st.get("last_error"):
        at = f" ({_ago(now - failed_at)})" if failed_at is not None else ""
        term.say(f"Last problem:    {loop.shorten(str(st['last_error']), 300)}{at}")
    try:
        took = timing.summary(now)
    except OSError as e:
        took = [f"unknown ({type(e).__name__} reading {timing.incidents_log()})"]
    for n, line in enumerate(took):
        term.say(f"{'' if n else 'Time to action:':<17}{line}")
    return 0


def _level_line(now: float) -> str | None:
    """The model's level (powers.py) and the date of its measurement, None before the agent knew a model."""
    kept = score.load()
    level, last = kept.get("now") or {}, kept.get("last")
    if level.get("level") not in powers.LEVELS:
        return None
    when = "not measured yet" if not last else f"measured {time.strftime('%Y-%m-%d %H:%M', time.localtime(last['at']))}"
    if last and last["level"] != kept.get("level"):
        when += f", that time as {last['level']}: it changes when the next one says the same"
    return f"{level['level']} (" + (f"set by hand in [brain.model] powers; {when}" if level.get("by") == "hand" else when) + ")"


def _table(r: score.Result) -> list[str]:
    base, strict = score.missed(r)
    out = [f"{'Group':<22}{'Asked':>6}{'Right':>7}{'False alarm':>13}"]
    out += [f"{score.GROUP_WORDS[g]:<22}{n['asked']:>6}{n['right']:>7}{n['false_alarm']:>13}" for g, n in r.groups.items()]
    out += [f"Fit at the first try: {r.first_try} of {r.answers}",
            f"{r.calls} calls, {r.tokens['input']} tokens in, {r.tokens['output']} out, {round(r.seconds)} s",
            f"This measurement says: {score.level_of(r)}"]
    out += [f"  missed for judges: {x}" for x in base] + [f"  missed for full: {x}" for x in strict]
    groups = {c.name: c.group for c in score.load_cases()}
    for name, conditions in sorted(r.failed.items(), key=lambda kv: (score.GROUPS.index(groups[kv[0]]), kv[0])):
        times = score.REPEATS.get(groups[name], 1)
        out += [f"  not right: {name}: {text}" + (f" ({n} of {times})" if times > 1 else "") for text, n in conditions.items()]
    return out


def cmd_score(args, term: Terminal, ctl: Callable) -> int:
    """Measure the model now. Exit 0 measured, 1 not."""
    n = len(score.questions(score.load_cases()))
    if args.url:
        settings = {"api": args.api, "url": args.url, "model": args.model, "context_tokens": args.context_tokens,
                    "temperature": args.temperature}
        try:
            if args.request is not None:
                fields = json.loads(args.request)
                if not isinstance(fields, dict) or set(fields) & model_mod.RESERVED:
                    raise ValueError
                settings["request"] = fields
        except ValueError:
            term.say("--request takes a JSON object of the model server's own fields, such as "
                     "'{\"reasoning_budget_tokens\": 1024}', and none of the fields the brain sets itself ("
                     + ", ".join(sorted(model_mod.RESERVED)) + ").")
            return 1
        try:
            key = Path(args.key_file).read_text().strip() if args.key_file else None
            raw = {**settings, **({"addresses": found} if (found := _addresses(args.url)) else {})}
            model = model_mod.Model.from_config(raw, key)
        except (OSError, UnicodeDecodeError, model_mod.ModelError) as e:
            term.say(f"The model cannot be asked: {type(e).__name__ if isinstance(e, UnicodeDecodeError) else e}")
            return 1
        ch = ms = None
    else:
        if (problem := _become_agent()) is not None:
            term.say(problem)
            return 1
        ch, ms = _channel(), modelcfg.ModelState()
        ms.fetch(ch)
        settings, model = ms.settings, ms.model
        if model is None:
            term.say("There is no model to measure: none is set, or the firewall did not say (its settings are read from the "
                     "console, with the service running).")
            return 1
        if ms.outside is not False and not args.paid:
            term.say(f"This model is not known to be on your own network, and a measurement is about {n} calls that may be paid. "
                     "To make them: swirlagent score --paid")
            return 1
    term.say(f"Measuring {settings['model']} at {settings['url']} with set {score.SET_VERSION}: {n} questions.")

    def progress(done: int, of: int) -> None:
        if done % 10 == 0 or done == of:
            print(f"{done} of {of}", file=sys.stderr, flush=True)
    try:
        r = score.measure(model, progress=progress)
    except score.Stopped as e:
        term.say(f"Not measured: {e}. Nothing was kept.")
        return 1
    for line in _table(r):
        term.say(line)
    if ms is None or args.no_keep:
        term.say("Not kept.")
        return 0
    score.record(r)
    st, now = score.load(), time.time()
    score.take(st, settings, r, now)
    score.settle(st, score.reasons_now(st, settings, ms.outside, None, now), now)
    score.save(st)
    term.say(f"The model's level by its measurements: {st['level']}. The running agent tells the firewall within a minute.")
    return 0


def _addresses(url: str) -> list[str]:
    """What the name in an endpoint typed by hand resolves to; [] for an address, or when nothing answers."""
    host = model_mod.host_of(url)
    if not host or model_mod.is_address(host):
        return []
    try:
        return list(dict.fromkeys(i[4][0] for i in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)))
    except OSError:
        return []


def cmd_run(args, term: Terminal, ctl: Callable) -> int:
    from . import daemon, incidents
    try:
        channel.unit_token()                # the pairing is the unit's token: without one there is nothing to run
    except channel.TokenUnreadable as e:
        print(str(e), file=sys.stderr)
        return 1
    boxclock.CLOCK.resume(incidents.Book.load().fw_offset)      # the clock the book's times were kept on
    model = modelcfg.ModelState()
    d = daemon.Daemon(_channel(), jobs=daemon.default_jobs(model, mode=lambda: d.state.get("mode"), period=lambda: d.state,
                                                           own_refused=lambda: list(d.refused_periods)),
                      beat_args=model.heartbeat_args, on_config=model.stale, on_period=model.new_period)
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


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="swirlagent", description="the brain's agent for a swirlgate firewall")
    ap.add_argument("--version", action="version", version=f"swirlagent {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status", help="the service, the last heartbeat, the model, the firewall's mode and the "
                                  "time from the first evidence to an action (any user in the group swirlagent, or with sudo)")
    p = sub.add_parser("checkup", help="look the firewall over now, print what is found, tell the firewall (report and "
                                       "notification of what is new); exit 0 fine, 1 warnings, 2 urgent, 3 could not run")
    p.add_argument("--no-send", action="store_true", help="only print: no report, no notification, nothing remembered")
    p = sub.add_parser("score", help="ask the model about the incidents with known answers now, print how it did and keep the "
                                     "result; exit 0 measured, 1 not")
    p.add_argument("--no-keep", action="store_true", help="only print: the model's level does not change")
    p.add_argument("--paid", action="store_true", help="go on with a model outside your network, whose calls may cost money")
    hand = p.add_argument_group("another endpoint", "measured from here and never kept; needs no firewall and no root")
    hand.add_argument("--url", help="the endpoint's base URL, as in [brain.model]")
    hand.add_argument("--api", choices=("openai", "anthropic"), default="openai",
                      help="the endpoint's API, as in [brain.model]: openai or anthropic (default openai)")
    hand.add_argument("--model", default="", help="the model's name")
    hand.add_argument("--context-tokens", type=int, default=32768,
                      help="how much one request may hold, in tokens (default 32768)")
    hand.add_argument("--temperature", type=float, default=0.2,
                      help="the sampling temperature the model is asked with (default 0.2)")
    hand.add_argument("--request", metavar="JSON",
                      help="fields of the model server's own to add to every request, as in [brain.model] request: a JSON "
                           "object, such as '{\"reasoning_budget_tokens\": 1024}'")
    hand.add_argument("--key-file", help="a file that holds the API key")
    sub.add_parser("run", help="run the agent (what the systemd unit starts)")
    return ap


COMMANDS = {"status": cmd_status, "run": cmd_run, "checkup": cmd_checkup, "score": cmd_score}
AS_AGENT = {"status", "checkup"}


def main(argv: list[str] | None = None, *, term: Terminal | None = None, ctl: Callable | None = None) -> int:
    """The entry point. A reader that went away (`… | head`, `… | grep -q`) is not a traceback."""
    try:
        code = _main(argv, term=term, ctl=ctl)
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


def _main(argv: list[str] | None = None, *, term: Terminal | None = None, ctl: Callable | None = None) -> int:
    args = build_parser().parse_args(argv)
    term, ctl = term or Terminal(), ctl or systemctl
    if args.cmd in AS_AGENT and (problem := _become_agent()) is not None:
        term.say(problem)
        return 1
    return COMMANDS[args.cmd](args, term, ctl)


if __name__ == "__main__":
    raise SystemExit(main())
