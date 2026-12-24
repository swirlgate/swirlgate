"""swirlgate-netflow's state for the console (via `swirlgate-priv netflow-status`).

pmacctd keeps its counters to itself and speaks them only when its core process is sent SIGUSR1; the
answer goes to stderr, which for this unit is the journal. So the verb pokes each instance's core
(`/usr/bin/kill -USR1 <pid>`, the PID being in the pidfile under RUN_DIR) and then reads the
newest stats line for that interface out of the unit's journal. The console's user can do neither, which
is why this is a root verb.

Because it is root doing the signalling, the PID is not taken on trust: `core_pid` only returns one that
belongs to a process whose `/proc/<pid>/exe` is pmacctd. A killed core leaves its pidfile behind, PIDs
get reused, and SIGUSR1 is a fatal signal for most daemons.

What pmacctd answers (pmacctd 1.7.8):

    NOTICE ( default/core ): stats [eth0,0] time=1795253471 received_packets=18966 dropped_packets=0

`received_packets` is what the interface handed pmacctd, `dropped_packets` what the kernel threw away
before pmacctd saw it. A box keeping up with its own traffic shows 0 dropped; a number that grows means it
cannot. How many flows it exported is not answered (the stats formats that count datagrams belong to the
collector daemons), so those figures stay None rather than being derived from something else.

The line is read newest-first, so after a restart the numbers shown are the new core's: the poke is what
makes a barely started core write one. A unit that is down gets the reason in its own words, the last
lines of its journal, not a stack trace.
"""
from __future__ import annotations

import json
import os
import re
import stat
import subprocess
import time
from collections.abc import Callable
from pathlib import Path

from swirlgate.modules.netflow import PATH
from swirlgate.netflow import RUN_DIR

STATS = re.compile(r"\[([\w.:\-]+),\d+\].*?received_packets=(\d+)\s+dropped_packets=(\d+)")
UNIT = "swirlgate-netflow.service"
PMACCTD = "/usr/sbin/pmacctd"
# pmacctd writes a couple of lines per start and one per poke, so 1000 is far more than a healthy
# unit produces between two page loads; it is only a ceiling on what the read costs.
JOURNAL_LINES = 1000


def _exe_of(pid: int) -> str:
    return os.readlink(f"/proc/{pid}/exe")


def core_pid(text: str, exe: Callable[[int], str] = _exe_of) -> int | None:
    """The PID pmacctd wrote, and only when that PID really is a pmacctd core right now.

    This verb runs as root. A core that was SIGKILLed leaves its pidfile behind,
    PIDs are reused, and `kill -USR1` on a recycled PID signals — and for
    most daemons kills — an unrelated process. A pid of 0 would signal this helper's own process
    group, and digits outside ASCII pass `str.isdigit()` but are not a PID at all. So the file's
    contents are not enough: the process has to say what it is."""
    text = text.strip()
    if not (text.isascii() and text.isdigit()) or int(text) == 0:
        return None
    try:
        # an apt upgrade of pmacct leaves the running core's exe reading "(deleted)" until the unit
        # restarts; that is still the process the pidfile wrote.
        return int(text) if exe(int(text)) in (PMACCTD, PMACCTD + " (deleted)") else None
    except OSError:
        return None



def _read_pidfile(path: Path) -> str:
    """The pidfile's text. Its directory belongs to the unprivileged pmacctd and this reads as root: no link is followed,
    a FIFO cannot block, only a regular file counts, and only as much as a pid takes is read."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(f"{path} is not a regular file")
        return os.read(fd, 32).decode("ascii", "replace")
    finally:
        os.close(fd)


def parse_stats(text: str, interface: str) -> dict | None:
    """The newest stats line for `interface`. pmacctd may word things differently later; a figure
    it does not give is None, which is honest, rather than a number someone would go hunting for."""
    found = None
    for line in text.splitlines():
        if (m := STATS.search(line)) and m.group(1) == interface:
            found = m
    if found is None:
        return None
    return {"received_by_interface": int(found.group(2)), "dropped_by_interface": int(found.group(3)),
            "flows_exported": None, "records": None, "packets": None, "export_failures": None}


def last_lines(run: Callable[[list[str]], subprocess.CompletedProcess], unit: str = UNIT) -> list[str]:
    try:
        r = run(["journalctl", "-u", unit, "-n", "3", "-o", "cat"])
    except (OSError, subprocess.SubprocessError):
        return []
    return [line for line in r.stdout.splitlines() if line.strip()][:3] if r.returncode == 0 else []


def _journal(run: Callable[[list[str]], subprocess.CompletedProcess]) -> tuple[str, bool]:
    """The unit's recent lines, and whether journalctl answered at all. A rotated or vacuumed journal
    can make it fail for a moment; an empty answer and a failed one are different things to tell an
    operator, and the second is not pmacctd's fault."""
    try:
        r = run(["journalctl", "-u", UNIT, "-n", str(JOURNAL_LINES), "-o", "cat"])
    except (OSError, subprocess.SubprocessError):
        return "", False
    return (r.stdout, True) if r.returncode == 0 else ("", False)


def status(run: Callable[[list[str]], subprocess.CompletedProcess], json_path: Path = PATH,
           run_dir: Path = RUN_DIR, pause: Callable[[float], None] = time.sleep,
           exe: Callable[[int], str] = _exe_of) -> dict:
    try:
        doc = json.loads(json_path.read_text())
    except (OSError, ValueError):
        return {"configured": False, "active": False, "collector": None, "instances": []}
    instances = [{"network": i.get("network"), "interface": i.get("interface"),
                  "stats": None, "error": None} for i in doc.get("instances", [])]
    try:
        active = run(["systemctl", "is-active", "-q", UNIT]).returncode == 0
    except (OSError, subprocess.SubprocessError):
        active = False
    if not active:
        for i in instances:
            i["error"] = "swirlgate-netflow is not running"
        return {"configured": True, "active": False, "collector": doc.get("collector"),
                "instances": instances, "lines": last_lines(run)}

    poked = []
    for i in instances:
        try:
            written = _read_pidfile(run_dir / f"{i['network']}.pid")
        except OSError:
            # no pidfile means the core is not running: the journal lines below will say why.
            i["error"] = "pmacctd wrote no pidfile for this network"
            continue
        pid = core_pid(written, exe)
        if pid is None:
            i["error"] = "that pidfile does not name a running pmacctd core"
            continue
        try:
            answered = run(["/usr/bin/kill", "-USR1", str(pid)]).returncode == 0
        except (OSError, subprocess.SubprocessError):
            answered = False
        if not answered:
            i["error"] = "that pmacctd core did not answer"
            continue
        poked.append(i)
    pause(0.2)                                  # the answer is a line in the journal, not a reply
    journal, answered = _journal(run)
    if any(parse_stats(journal, i["interface"]) is None for i in poked):
        pause(0.5)                              # a core under load answers late; read once more
        journal, answered = _journal(run)
    for i in poked:
        i["stats"] = parse_stats(journal, i["interface"])
        if i["stats"] is None:
            i["error"] = ("pmacctd has not written a stats line yet" if answered
                          else "the journal did not answer for this unit")
    out = {"configured": True, "active": True, "collector": doc.get("collector"), "instances": instances}
    if any(i["error"] for i in instances):      # a healthy unit's log lines are not worth reading
        out["lines"] = last_lines(run)
    return out
