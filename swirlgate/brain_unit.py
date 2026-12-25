"""What systemd says about the agent's service, for the message that calls the brain silent.

`look` reads the unit's state, `explain` turns it into the sentences the notification carries: what was found and what
to do about it. The minute watch asks (swirlgate/brain.py `watch`), as the user `swirlgate`: a unit's properties are
readable by anybody over the system bus. No answer is an answer too: the message then says only what the heartbeats
say."""
from __future__ import annotations

import subprocess
import time
from collections.abc import Callable

UNIT = "swirlagent.service"
PROPS = "LoadState,ActiveState,SubState,Result,NRestarts,ExecMainStartTimestampMonotonic"
YOUNG = 90                        # seconds: a silent agent whose process is younger than the silence was started during it
JOURNAL = f"journalctl -u {UNIT.removesuffix('.service')} -n 50"
STATUS = f"systemctl status {UNIT.removesuffix('.service')}"

Run = Callable[[list[str]], subprocess.CompletedProcess]


def _system_run(argv: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(argv, capture_output=True, text=True, timeout=15)


def look(run: Run = _system_run) -> dict[str, str]:
    """The unit's properties, {} when systemd did not answer."""
    try:
        r = run(["systemctl", "show", UNIT, "-p", PROPS])
    except (OSError, subprocess.SubprocessError):
        return {}
    if r.returncode != 0:
        return {}
    return dict(line.split("=", 1) for line in r.stdout.splitlines() if "=" in line)


def _number(props: dict[str, str], key: str) -> int:
    value = props.get(key, "")
    return int(value) if value.isdigit() else 0


def kind(props: dict[str, str], monotonic: float | None = None) -> str:
    """absent | masked | failed | restarting | stopped | running | unknown.

    One restart is not "again and again": systemd counts them (NRestarts) since the unit was last started by hand, so
    two are asked for, and a process that began during the silence."""
    load, active, sub = (props.get(k, "") for k in ("LoadState", "ActiveState", "SubState"))
    if load == "not-found":
        return "absent"
    if load == "masked" and active != "active":
        return "masked"
    if active == "failed":
        return "failed"
    restarts, began = _number(props, "NRestarts"), _number(props, "ExecMainStartTimestampMonotonic")
    monotonic = time.monotonic() if monotonic is None else monotonic
    if restarts >= 2 and (sub.startswith("auto-restart") or (began and monotonic - began / 1e6 < YOUNG)):
        return "restarting"
    if active == "inactive":
        return "stopped"
    return "running" if active in ("active", "activating", "reloading", "deactivating") else "unknown"


# systemd's word for how the last run ended -> ours; the ones not here are printed as they are
RESULTS = {"watchdog": "it hung and was killed", "oom-kill": "the kernel killed it for want of memory",
           "timeout": "it did not start or stop in time", "exit-code": "it ended with an error",
           "signal": "it was killed", "core-dump": "it crashed", "start-limit-hit": "it was started too often"}


def explain(props: dict[str, str], monotonic: float | None = None) -> str:
    """What was found and what to do, one or two sentences."""
    result = props.get("Result", "")
    ended = f" (last end: {RESULTS.get(result, result)})" if result not in ("", "success") else ""
    match kind(props, monotonic):
        case "absent":
            return f"Its service ({UNIT}) is not on this box. Install the agent again under Add-ons."
        case "masked":
            return (f"Its service ({UNIT}) is not running: it is masked, so nothing can start it. "
                    f"Run sudo systemctl unmask {UNIT}, then sudo systemctl start {UNIT}.")
        case "failed":
            return (f"Its service ({UNIT}) is not running: it failed and systemd has given up starting it{ended}. "
                    f"Read why with {JOURNAL}, then run sudo systemctl restart {UNIT}.")
        case "stopped":
            return (f"Its service ({UNIT}) is not running: it was stopped or has nothing to start with. "
                    f"Look with {STATUS}, then run sudo systemctl start {UNIT}.")
        case "restarting":
            return (f"Its service ({UNIT}) is started again and again ({_number(props, 'NRestarts')} times){ended}. "
                    f"Read why with {JOURNAL}.")
        case "running":
            return (f"Its service ({UNIT}) runs but does not reach the console. Check the console with systemctl "
                    f"status swirlgate-web, and what the agent says with {JOURNAL}.")
    return f"systemd did not say how its service is. Look with {STATUS}."
