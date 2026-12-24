"""swirlgate-netflow: one pmacctd per watched interface (see swirlgate/modules/netflow.py).

The package depends on pmacct and its postinst enables this unit; the unit's
`ConditionPathExists` keeps it down on a box with no `[netflow]` section.

    python3 -m swirlgate.netflow run        (what swirlgate-netflow.service runs)

Reads /run/swirlgate/netflow.json and starts one `pmacctd -z -f <rendered config>` per instance, after
checking that each instance's `config` is the file this module renders for that network, so a hand-edited
JSON cannot
point pmacctd at a config swirlgate did not write. If any child exits, the others
are stopped and the runner exits non-zero, so systemd restarts the whole set: a set with one
interface missing is a feed with a hole in it, and a hole is worse than a restart. SIGTERM stops
every child and the runner exits 0.

The unit runs unprivileged with CAP_NET_RAW (`-z` lets pmacctd start as a user other than root), and the
pidfiles go to its runtime directory, /run/swirlgate-netflow/.

What pmacctd 1.7.8 does with those signals, which this runner assumes:

    -z                    run without being root: the capability to capture is all it needs
    -f <file>             the rendered config: everything else is in it
    -F <file>             where the core process writes its PID, for the status verb
    SIGTERM               pmacctd is in the foreground (`daemonize: false`), so SIGTERM works like
                          SIGINT: the core stops capture, tells the nfprobe plugin to leave the
                          exit lane, and the flows still in the table are exported first. An Apply
                          therefore does not lose the last five minutes.
    SIGKILL               would leave the nfprobe plugin child running on its own, still exporting;
                          inside the unit KillMode=control-group catches it, which is one more
                          reason the runner is only ever started by systemd.
    SIGUSR1               the counters, to stderr and so to the journal — but only to the core PID
                          from the pidfile. The plugin has no handler for it and dies, which takes
                          the feed down with it.

The collector, the interface and the filter are not passed on the command line at all:
they are in the config the module rendered, which is also what the status verb reads.
"""
from __future__ import annotations

import json
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Protocol

from swirlgate.modules.netflow import CONF_DIR, PATH, PID_DIR, conf_path

RUN_DIR = PID_DIR
PMACCTD = "/usr/sbin/pmacctd"
POLL = 1.0


class Child(Protocol):
    """What the runner asks of a started pmacctd — subprocess.Popen answers all of it."""
    def poll(self) -> int | None: ...
    def terminate(self) -> None: ...
    def wait(self, timeout: float | None = ...) -> int: ...
    def kill(self) -> None: ...


Spawn = Callable[[list[str]], Child]


def child_argv(instance: dict, run_dir: Path = RUN_DIR) -> list[str]:
    """One pmacctd, reading the config this module rendered for this instance.

    The path is checked rather than trusted: the JSON is root-owned and rendered by swirlgate, but this is
    the line where a hand-edited file would turn into a pmacctd reading something else.

    `-F` puts the pidfile where this runner made room for it, whatever the config says: after an upgrade that did not
    render again, the config still names a directory this unit cannot write."""
    want = conf_path(instance["network"])
    if not want.resolve().is_relative_to(CONF_DIR.resolve()) or instance["config"] != str(want):
        raise ValueError(f"{instance['network']}: config is {instance['config']}, expected {want}")
    return [PMACCTD, "-z", "-f", str(want), "-F", str(run_dir / f"{instance['network']}.pid")]


def _stop_all(procs: list[Child]) -> None:
    """SIGTERM each child (pmacctd's own graceful exit, which flushes the table) and wait; only a
    stuck one is killed."""
    for p in procs:
        if p.poll() is None:
            p.terminate()
    for p in procs:
        try:
            p.wait(timeout=10)
        except subprocess.TimeoutExpired:
            p.kill()


def supervise(instances: list[dict], run_dir: Path = RUN_DIR,
              spawn: Spawn = subprocess.Popen, poll: float = POLL,
              stopping: Callable[[], bool] = lambda: False) -> int:
    """One pmacctd per instance, then wait. A child that exits stops the set and gives 1; a stop
    request (SIGTERM) stops the set and gives 0."""
    try:                                    # nothing starts if one instance names the wrong config
        argvs = [child_argv(inst, run_dir) for inst in instances]
    except (ValueError, KeyError) as exc:
        # a KeyError's own text is only the missing key's name, which on its own reads like a bug in
        # the runner rather than a corrupt file.
        print(f"{type(exc).__name__} ({exc}): a rendered instance is wrong: not starting the set",
              file=sys.stderr)
        return 1
    run_dir.mkdir(parents=True, exist_ok=True)      # pmacctd writes its pidfile here, at start
    procs: list[Child] = []
    try:
        for argv in argvs:
            procs.append(spawn(argv))
    except OSError:
        # a pmacctd that will not start (the package is missing, the interface is gone): the ones
        # that did start must not be left running without anyone watching them.
        _stop_all(procs)
        raise
    code = 0
    while not stopping():
        if any(p.poll() is not None for p in procs):
            code = 1
            break
        time.sleep(poll)
    _stop_all(procs)
    return code


def run(json_path: Path = PATH, run_dir: Path = RUN_DIR,
        spawn: Spawn = subprocess.Popen, poll: float = POLL) -> int:
    """The unit's whole job: read the JSON, make the directory the pidfiles live in, supervise."""
    doc = json.loads(json_path.read_text())
    if not doc["instances"]:
        # config.load needs at least one network, so this is a hand-edited or half-written file.
        # Spinning here would look like a working unit to systemd.
        print(f"{json_path} names no instances: nothing to watch", file=sys.stderr)
        return 1
    stop = threading.Event()
    # signal handlers may only be installed by the main thread, which is what systemd signals.
    previous = {s: signal.signal(s, lambda *_: stop.set()) for s in (signal.SIGTERM, signal.SIGINT)}
    try:
        return supervise(doc["instances"], run_dir, spawn, poll, stop.is_set)
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv != ["run"]:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    return run()


if __name__ == "__main__":
    sys.exit(main())
