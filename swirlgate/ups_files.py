"""NUT's configuration directory of one service, put together as the service starts (its ExecStartPre=):

  python3 -I -m swirlgate.ups_files upsd | upsmon

NUT reads all its files from one directory (NUT_CONFPATH) and cannot take a password from anywhere else. The rendered
files in /run/swirlgate/ups have a placeholder where the password goes, so this copies the ones the service reads into
its own runtime directory, 0600, with the password from the unit's credentials. It runs as the service's user, inside
its sandbox: no step of this needs root.

A password that is not stored is no reason not to start: NUT lets anybody read a UPS's state, so the box still sees the
power go and still shuts down. It is only not counted by the server, which then does not wait for it before it switches
the UPS off. `swirlgate doctor` (ups) says so.

For `upsmon` it then waits, at most WAIT_S, until the UPS answers. The monitor reports a UPS it cannot reach at its first
look as lost, and at boot the driver is still finding it, so every boot would send "lost" and "back". What the UPS
then says is left as an event: the monitor is silent about a UPS that answers and is on mains power at its first look,
and after a power cut that switched the box off that is the news (swirlgate/ups_events.py, which drops it when nothing
was open).

With the UPS on another machine the monitor starts only at an answer it can live with, or the box could be switched off
seconds after every boot with no way in over the network: upsmon obeys a server's "shut down" (FSD) at its first look
too, and a NUT server that was not restarted after a power cut goes on saying it, with the power long back. While it says
so on mains power, or says nothing, this ends as a failure, systemd tries again (Restart=), and the owner is told once.
Nothing is lost by it: there is nothing to shut down for on mains power, and with "FSD" on battery the monitor starts."""
from __future__ import annotations

import os
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path

from swirlgate import ups_secret
from swirlgate.modules import ups

WAIT_S = 30
NOT_YET = 75                           # EX_TEMPFAIL, for the journal: not started, tried again
HELD = "held"                          # in ups.STATE: the event that said why the monitor is not started yet
UPSC = "/usr/bin/upsc"
# service -> its directory (RuntimeDirectory= and NUT_CONFPATH in its unit) and the files it reads
SERVICES = {
    "upsd": (Path("/run/swirlgate-upsd"), (ups.UPS_CONF, ups.UPSD_CONF, ups.UPSD_USERS)),
    "upsmon": (Path("/run/swirlgate-upsmon"), (ups.UPSMON_CONF, ups.UPSSCHED_CONF)),
}


def monitor_line(text: str) -> tuple[str, bool]:
    """(the UPS, is this box its primary) from the rendered upsmon.conf."""
    for line in text.splitlines():
        f = line.split()
        if f[:1] == ["MONITOR"] and len(f) == 6:
            return f[1], f[5] == "primary"
    return "", True


def password(credentials: Path | None, name: str) -> str | None:
    """`name` from the unit's credentials: a file of that name, or, where the unit loads the directory as `ups`,
    ups_<name>. None when it is not there or is not a password NUT can carry."""
    if credentials is None:
        return None
    for path in (credentials / name, credentials / f"ups_{name}"):
        try:
            line = path.read_text().strip()
        except (OSError, UnicodeDecodeError):
            continue
        return line if ups_secret.SECRET_RE.match(line) else None
    return None


def build(service: str, root: Path = Path("/"), credentials: Path | None = None) -> tuple[str, bool]:
    """Write the service's files. Returns (the UPS to ask, was the password there)."""
    directory, wanted = SERVICES[service]
    texts = {}
    for path in wanted:
        try:
            texts[path.name] = (root / path.relative_to("/")).read_text()
        except FileNotFoundError:
            continue                          # upssched.conf is there only with shutdown_after
    target, primary = monitor_line(texts.get("upsmon.conf", ""))
    secret = password(credentials, ups_secret.MONITOR if primary else ups_secret.SERVER)
    out = root / directory.relative_to("/")
    for name in (p.name for p in wanted):
        (out / name).unlink(missing_ok=True)
    for name, text in texts.items():
        fd = os.open(out / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(text.replace(ups.PASSWORD, secret or "not-stored"))
    return target, secret is not None


def ask_ups(target: str, run=subprocess.run) -> str | None:
    """NUT's status words (`OL CHRG`), or None when the UPS does not answer."""
    try:
        r = run([UPSC, target, "ups.status"], capture_output=True, text=True, timeout=5)
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    return r.stdout.strip() if r.returncode == 0 else None


def leave_events(said: str, directory: Path = Path(ups.EVENTS)) -> None:
    """The names /usr/lib/swirlgate/ups-notify would leave for a UPS that answers, and is on mains power."""
    words = said.split()
    for kind in ("COMMOK", *(["ONLINE"] if "OL" in words and "FSD" not in words else [])):
        try:
            (directory / f"{time.time_ns()}-{os.getpid()}.{kind}").touch()
        except OSError as e:
            print(f"the event {kind} could not be left: {e.strerror or e}", file=sys.stderr)


def leave_once(kind: str, state: Path, events: Path) -> None:
    """The event `kind`, unless it is what the last start left too (HELD in the monitor's own directory says so)."""
    note = state / HELD
    try:
        if note.read_text() == kind:
            return
    except OSError:
        pass
    try:
        (events / f"{time.time_ns()}-{os.getpid()}.{kind}").touch()
        note.write_text(kind)
    except OSError as e:
        print(f"the event {kind} could not be left: {e.strerror or e}", file=sys.stderr)


def wait(target: str, ask: Callable[[str], str | None] = ask_ups, sleep: Callable[[float], None] = time.sleep,
         clock: Callable[[], float] = time.monotonic, primary: bool = True) -> str | None:
    """What the UPS says, as soon as the monitor can start on it, or else what it said last."""
    end = clock() + WAIT_S
    while True:
        said = ask(target)
        if clock() >= end or said is not None and (primary or not ups.told_to_stop(said.split())):
            return said
        sleep(1)


def start(target: str, primary: bool, said: str | None, state: Path = Path(ups.STATE), events: Path = Path(ups.EVENTS)) -> int:
    """Is the monitor to start on this answer? The exit status of the ExecStartPre=, and the events that go with it."""
    if not primary and said is None:
        print(f"{target} does not answer; the monitor starts when it does", file=sys.stderr)
        leave_once("COMMBAD", state, events)
        return NOT_YET
    if not primary and ups.told_to_stop(said.split()):
        print(f"{target} tells its clients to shut down (FSD) while it is on mains power; the monitor starts when it stops "
              "saying so, or when the power goes. A restart of the NUT server there ends it", file=sys.stderr)
        leave_once("HELD", state, events)
        return NOT_YET
    (state / HELD).unlink(missing_ok=True)
    if said is None:
        print(f"{target} does not answer yet; watching it all the same", file=sys.stderr)
    else:
        leave_events(said, events)
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 1 or argv[0] not in SERVICES:
        print("usage: python3 -I -m swirlgate.ups_files upsd | upsmon", file=sys.stderr)
        return 2
    cred = os.environ.get("CREDENTIALS_DIRECTORY")
    target, stored = build(argv[0], credentials=Path(cred) if cred else None)
    if not stored:
        print("no password is stored: the UPS is watched without signing in to its server", file=sys.stderr)
    if argv[0] == "upsmon":
        _, primary = monitor_line(ups.UPSMON_CONF.read_text())
        return start(target, primary, wait(target, primary=primary))
    return 0


if __name__ == "__main__":
    sys.exit(main())
