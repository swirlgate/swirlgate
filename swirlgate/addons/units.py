"""The services of the installed add-ons around a package run.

A package run (the console's Install now, `swirlgate upgrade`, Debian's unattended upgrades) can leave an add-on's
service in two states nobody asked for:

- stopped: a package's post-install step failed after the package's own script had stopped the service (CrowdSec's
  hub update does this when its download is refused), and nothing starts it again;
- running the old program: swirlgate's own unit for an add-on (Zeek's, Suricata's, OpenVPN's) is not the package's
  unit, so the package's scripts never restart it, and it keeps the replaced binary in memory.

`active` lists the add-on services that run now, `settle <file>` starts those of that list which stopped and
restarts those that run a replaced program, `restart-stale` does the second part alone (apt calls it after every
dpkg run). Each prints one line per unit it touched: `started <unit>`, `restarted <unit>` or `failed <unit>: <why>`.

A restart that the apt hook above did during the run is not seen by `settle` (the program is no longer replaced
by then). `stamps` prints `<unit> <when it became active>` for every service that runs, and `moved <file>` takes
such a list from before the run and prints `restarted <unit>` for each unit that is active again with another
time: the run's record names a restart whoever did it.
Nothing here fails a package run: every error is a line, and the exit status is 0.
"""
from __future__ import annotations

import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

from swirlgate.addons import REGISTRY

Run = Callable[[list[str]], subprocess.CompletedProcess]
PROC = Path("/proc")
CGROUPS = Path("/sys/fs/cgroup")


def addon_units() -> list[str]:
    """Every service an add-on's install enables or its package ships, once, in registry order. Timers are not
    services that hold a program in memory."""
    out: list[str] = []
    for a in REGISTRY.values():
        for u in (*a.units, *a.package_units):
            if u.endswith(".service") and u not in out:
                out.append(u)
    return out


def _system_run(argv: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(argv, capture_output=True, text=True, timeout=120)


def is_active(unit: str, run: Run) -> bool:
    try:
        r = run(["systemctl", "is-active", unit])
    except (OSError, subprocess.SubprocessError):
        return False
    return r.returncode == 0 and r.stdout.strip() == "active"


def active(run: Run = _system_run) -> list[str]:
    return [u for u in addon_units() if is_active(u, run)]


def started_at(unit: str, run: Run) -> str:
    """When the unit last became active, as systemd counts it (microseconds since boot): another value after a
    restart, whoever asked for it. Empty when it cannot be read."""
    try:
        r = run(["systemctl", "show", "--value", "-p", "ActiveEnterTimestampMonotonic", unit])
    except (OSError, subprocess.SubprocessError):
        return ""
    return r.stdout.strip() if r.returncode == 0 else ""


def stamps(run: Run = _system_run) -> list[str]:
    """`<unit> <time it became active>` for each add-on service that runs now."""
    return [f"{u} {started_at(u, run)}".rstrip() for u in addon_units() if is_active(u, run)]


def moved(before: list[str], run: Run = _system_run) -> list[str]:
    """`restarted <unit>` for each add-on service that was active in `before` (a `stamps` list) and is active now
    with another time. A unit whose time could not be read on either side is not claimed."""
    was = {}
    for line in before:
        name, _, when = line.partition(" ")
        was[name] = when.strip()
    mine = addon_units()
    return [f"restarted {u}" for u in mine
            if u in was and was[u] and is_active(u, run) and started_at(u, run) not in ("", was[u])]


def runs_replaced_program(unit: str, run: Run, proc: Path = PROC, cgroups: Path = CGROUPS) -> bool:
    """Does any process of the unit run a program file that was replaced since it started? The kernel marks such a
    process's /proc/<pid>/exe link "(deleted)" (dpkg unpacks a new file and drops the old one). The unit's
    processes are the ones in its control group, which covers a service that forks away from its start command."""
    try:
        r = run(["systemctl", "show", "--value", "-p", "ControlGroup", unit])
        group = r.stdout.strip().lstrip("/")
        pids = (cgroups / group / "cgroup.procs").read_text().split() if group else []
    except (OSError, subprocess.SubprocessError):
        return False
    for pid in pids:
        try:
            if str(Path(proc / pid / "exe").readlink()).endswith(" (deleted)"):
                return True
        except OSError:
            continue
    return False


def _why(r: subprocess.CompletedProcess) -> str:
    text = " ".join((r.stderr or r.stdout or "").split())
    return text[-200:] or f"exit {r.returncode}"


def _start(unit: str, verb: str, run: Run) -> str:
    try:
        run(["systemctl", "reset-failed", unit])         # a start limit left by the package's own restarts
        r = run(["systemctl", verb, unit])
    except (OSError, subprocess.SubprocessError) as e:
        return f"failed {unit}: {e}"
    if r.returncode != 0:
        return f"failed {unit}: {_why(r)}"
    # `systemctl start` exits 0 for a unit whose Condition...= is not met (Zeek without its marker file, a unit
    # that is switched off by the config): it was skipped, not started, and must not be reported as running
    if not is_active(unit, run):
        return f"not running {unit}: systemctl {verb} succeeded but the unit is not active (a condition of the unit is not met)"
    return f"{'started' if verb == 'start' else 'restarted'} {unit}"


def settle(was_active: list[str], run: Run = _system_run, proc: Path = PROC, cgroups: Path = CGROUPS) -> list[str]:
    """Start the units of `was_active` that stopped, and restart the add-on units that run a replaced program.
    Only units an add-on owns are touched: a name in `was_active` that is not one is ignored."""
    mine = addon_units()
    lines = []
    for unit in mine:
        if is_active(unit, run):
            if runs_replaced_program(unit, run, proc, cgroups):
                lines.append(_start(unit, "restart", run))
        elif unit in was_active:
            lines.append(_start(unit, "start", run))
    return lines


def main(argv: list[str], run: Run = _system_run, out=None) -> int:
    out = out or sys.stdout
    cmd = argv[0] if argv else ""
    if cmd == "active":
        lines = active(run)
    elif cmd == "settle" and len(argv) == 2:
        try:
            was = Path(argv[1]).read_text().split()
        except OSError:
            was = []
        lines = settle(was, run)
    elif cmd == "stamps" and len(argv) == 1:
        lines = stamps(run)
    elif cmd == "moved" and len(argv) == 2:
        try:
            before = Path(argv[1]).read_text().splitlines()
        except OSError:
            before = []
        lines = moved(before, run)
    elif cmd == "restart-stale":
        lines = settle([], run)
    else:
        print("usage: python3 -I -m swirlgate.addons.units active | stamps | moved <file> | settle <file> | restart-stale", file=sys.stderr)
        return 2
    for line in lines:
        print(line, file=out)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
