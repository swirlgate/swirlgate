"""Why did the box come up? `python3 -m swirlgate.bootmark start|stop` (swirlgate-boot-mark.service).

/var/lib/swirlgate/boot.json holds the id of the boot that wrote it, `ended` (that boot was shut down in order) and
`restart`, how this boot came about:

  null         a boot somebody asked for, or nothing is known (the first one with this unit)
  "watchdog"   the boot before did not end in order, and the watchdog's driver says it reset the box
  "unasked"    the boot before did not end in order, and no driver says why: a power cut, a reset, a crash or a hang

`start` compares and tells the `system` channel once; `stop` leaves the mark. Both act only when the box itself comes up
or goes down (systemd says "starting" or "stopping"): the unit restarted by a person or by a package says nothing about
the box. Whether a driver tells of its reset depends on the hardware, so the claim is the weaker one unless it does."""
from __future__ import annotations

import json
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path

from swirlgate import bootclock, fsio, notify

RECORD = Path("/var/lib/swirlgate/boot.json")
CLASS = Path("/sys/class/watchdog")
CARD_RESET = 0x20                 # WDIOF_CARDRESET (linux/watchdog.h): the last reset was the watchdog's
DRIVER_WAIT = 5                   # seconds for the watchdog's driver, which udev loads beside the units
SOURCE = "swirlgate-boot-mark"

# (a journal on disk is synced every 15 minutes: swirlgate/storage.py)
LOOK = ("sudo journalctl -b -1 -n 100 shows the journal before it, when the box keeps its journal on disk; its last "
        "minutes may be missing.")
TOLD = {
    "watchdog": ("The box hung and its watchdog restarted it",
                 "The box stopped answering, and its hardware watchdog reset it. If it happens again, look at the "
                 "memory, the temperature and the power supply. " + LOOK),
    "unasked": ("The box restarted without being asked",
                "It was not shut down in order before this start: a power cut, a reset, a crash or a hang. "
                "The hardware does not say which. " + LOOK),
}

Run = Callable[[list[str]], subprocess.CompletedProcess]


def _system_run(argv: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(argv, capture_output=True, text=True, timeout=10)


def system_state(run: Run) -> str:
    """systemd's word for the whole box: starting, running, degraded, stopping, ... ("" when it does not answer). The
    exit status is not 0 for most of them."""
    try:
        return run(["systemctl", "is-system-running"]).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def read(path: Path = RECORD) -> dict | None:
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) and isinstance(data.get("boot"), str) else None


def _write(path: Path, boot: str, ended: bool, restart: str | None) -> None:
    fsio.atomic_write(path, json.dumps({"boot": boot, "ended": ended, "restart": restart}) + "\n")


def reset_by_watchdog(class_dir: Path = CLASS) -> bool:
    for f in class_dir.glob("watchdog*/bootstatus"):
        try:
            if int(f.read_text().strip(), 0) & CARD_RESET:
                return True
        except (OSError, ValueError):
            continue
    return False


def _wait_for_driver(class_dir: Path, sleep: Callable[[float], None]) -> None:
    for _ in range(DRIVER_WAIT):
        if any(class_dir.glob("watchdog*")):
            return
        sleep(1)


def start(run: Run = _system_run, path: Path = RECORD, class_dir: Path = CLASS, boot: str | None = None,
          emit: Callable[..., bool] = notify.emit, sleep: Callable[[float], None] = time.sleep) -> str | None:
    """Record this boot. Returns `restart`, having told it when it is news."""
    boot = bootclock.boot_id() if boot is None else boot
    before = read(path)
    if not boot or (before is not None and before["boot"] == boot):
        return None                                  # this boot is recorded already
    restart = None
    if before is not None and before.get("ended") is not True and system_state(run) in ("initializing", "starting"):
        _wait_for_driver(class_dir, sleep)
        restart = "watchdog" if reset_by_watchdog(class_dir) else "unasked"
    _write(path, boot, False, restart)
    if restart is not None:
        emit("system", "warn", *TOLD[restart], source=SOURCE)
    return restart


def stop(run: Run = _system_run, path: Path = RECORD, boot: str | None = None) -> bool:
    """The mark of an orderly end, when the box is going down."""
    boot = bootclock.boot_id() if boot is None else boot
    if not boot or system_state(run) != "stopping":
        return False
    before = read(path)
    _write(path, boot, True, before.get("restart") if before is not None and before["boot"] == boot else None)
    return True


def restart_of(root: Path = Path("/")) -> str | None:
    """How the running boot came about, for the Status page: "watchdog", "unasked" or None."""
    data = read(root / RECORD.relative_to("/"))
    try:
        boot = (root / bootclock.BOOT_ID.relative_to("/")).read_text().strip()
    except OSError:
        return None
    return data["restart"] if data is not None and data["boot"] == boot and data.get("restart") in TOLD else None


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv not in (["start"], ["stop"]):
        print("usage: python3 -m swirlgate.bootmark start|stop", file=sys.stderr)
        return 2
    try:
        start() if argv == ["start"] else stop()
    except OSError as e:
        print(f"swirlgate: the boot record could not be written: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
