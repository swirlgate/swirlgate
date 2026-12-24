"""packaging/lib/pppd-stop, the PPPoE units' ExecStop=: with a stand-in for pppd and for the unit's cgroup."""
import os
import signal
import subprocess
import threading
import time
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "packaging/lib/pppd-stop"
# the kernel names a script's process after the file: `pppd`
PPPD = """#!/usr/bin/python3
import os, signal, sys, time
left = int(sys.argv[1])
def term(*_):
    global left
    left -= 1
    os.write(1, b"asked\\n")
    if left < 0:
        sys.exit(5)
signal.signal(signal.SIGTERM, term)
os.write(1, b"ready\\n")
while True:
    time.sleep(0.05)
"""


@pytest.fixture
def unit(tmp_path):
    """start(name, ignored) → the process; stop() → (the script's exit status, seconds). cgroup.procs lists who lives."""
    procs, running, done = tmp_path / "cgroup.procs", [], threading.Event()
    script = SCRIPT.read_text()
    line = next(ln for ln in script.splitlines() if ln.startswith("procs="))
    (tmp_path / "stop").write_text(script.replace(line, f"procs={procs}"))

    one = threading.Lock()

    def write():
        with one:                                        # both threads write it
            new = tmp_path / "procs.new"
            new.write_text("".join(f"{p.pid}\n" for p in running if p.poll() is None))
            os.replace(new, procs)

    def keep():
        while not done.wait(0.03):
            write()

    def start(name: str, ignored: int = 0) -> subprocess.Popen:
        (tmp_path / name).write_text(PPPD)
        (tmp_path / name).chmod(0o755)
        p = subprocess.Popen([tmp_path / name, str(ignored)], stdout=subprocess.PIPE, text=True)
        assert p.stdout.readline() == "ready\n"
        running.append(p)
        return p

    def stop(timeout: float = 15) -> tuple[int, float]:
        write()
        t = time.monotonic()
        p = subprocess.Popen(["sh", tmp_path / "stop"])
        running.append(p)
        return p.wait(timeout), time.monotonic() - t

    thread = threading.Thread(target=keep)
    write()
    thread.start()
    yield start, stop
    done.set()
    thread.join()
    for p in running:
        if p.poll() is None:
            p.kill()
        p.wait()


def test_it_asks_pppd_once_and_waits_for_it(unit):
    start, stop = unit
    pppd = start("pppd")
    status, _ = stop()
    assert status == 0 and pppd.poll() == 5
    assert pppd.stdout.read() == "asked\n"


def test_a_pppd_that_misses_the_first_signal_is_asked_again(unit):
    start, stop = unit
    pppd = start("pppd", ignored=1)
    status, seconds = stop()
    assert status == 0 and pppd.poll() == 5 and seconds > 1.5
    assert pppd.stdout.read() == "asked\nasked\n"


def test_a_pppd_that_is_gone_already_costs_nothing(unit):
    start, stop = unit
    pppd = start("pppd")
    pppd.send_signal(signal.SIGKILL)
    pppd.wait()
    status, seconds = stop()
    assert status == 0 and seconds < 1.5


def test_it_waits_for_a_hook_that_still_runs_and_signals_only_pppd(unit):
    start, stop = unit
    pppd, hook = start("pppd"), start("ip-down")
    threading.Timer(1, hook.kill).start()
    status, seconds = stop()
    assert status == 0 and pppd.poll() == 5 and seconds > 0.8
    assert hook.wait() == -signal.SIGKILL and hook.stdout.read() == ""
