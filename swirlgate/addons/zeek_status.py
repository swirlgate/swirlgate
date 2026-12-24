"""Zeek's state for the console (via `swirlgate-priv zeek-status`): node states from `zeekctl status`
and the current log files with their sizes. Log contents never leave the box this way."""
from __future__ import annotations

import os
import pwd
import stat
import subprocess
from collections.abc import Callable
from pathlib import Path

from swirlgate import safefs

ZEEKCTL = "/opt/zeek/bin/zeekctl"
CURRENT = Path("/opt/zeek/logs/current")
USER = "swirlgate-zeek"


def command() -> list[str]:
    """`zeekctl status` as Zeek's own user: zeekctl writes into the spool and its shell helpers source
    a file there, so as root it would run whatever a taken-over Zeek had put in it. Without the user,
    Zeek has not run unprivileged yet and nothing in the spool is its.

    The sourced shell gets nothing of root's: no capability in the bounding or inheritable set, no new
    privileges. The callers give it no input and a session of its own, so it has no terminal to type into."""
    argv = [ZEEKCTL, "status"]
    try:
        pwd.getpwnam(USER)
    except KeyError:
        return argv
    return ["setpriv", f"--reuid={USER}", f"--regid={USER}", "--init-groups", "--no-new-privs",
            "--bounding-set=-all", "--inh-caps=-all", *argv]


def parse_status(text: str) -> list[dict]:
    """`zeekctl status` table → [{name, type, status, pid}]."""
    out = []
    for line in text.splitlines():
        f = line.split()
        if len(f) >= 4 and f[0] != "Name" and f[1] in ("logger", "manager", "proxy", "worker", "standalone"):
            out.append({"name": f[0], "type": f[1], "status": f[3],
                        "pid": int(f[4]) if len(f) > 4 and f[4].isdigit() else None})
    return out


def open_current(current: Path) -> tuple[int, bool]:
    """A descriptor for the directory of the logs being written, and whether `current` is a link: zeekctl makes it one
    to a node's directory in the spool beside `logs`. Both directories are Zeek's own user's, so nothing else is
    accepted (FileNotFoundError)."""
    return safefs.open_linked_dir(current.parent, current.name, current.parent.parent / "spool")


def log_sizes(current: Path) -> list[dict]:
    try:
        fd, _ = open_current(current)
    except OSError:
        return []
    logs = []
    try:
        for name in sorted(n for n in os.listdir(fd) if n.endswith(".log")):
            try:
                st = os.stat(name, dir_fd=fd, follow_symlinks=False)
            except OSError:
                continue
            if stat.S_ISREG(st.st_mode):
                logs.append({"name": Path(name).stem, "bytes": st.st_size})
    finally:
        os.close(fd)
    return logs


def status(run: Callable[[list[str]], subprocess.CompletedProcess], current: Path = CURRENT) -> dict:
    try:
        r = run(command())
        nodes = parse_status(r.stdout)
    except FileNotFoundError:
        nodes = []
    return {"nodes": nodes, "logs": log_sizes(current)}
