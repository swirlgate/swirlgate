"""What the Status card, the UPS page and doctor show: `swirlgate-priv ups-status`.

NUT's own client asks (`upsc`): at this box's upsd, or at the other machine's NUT server. Reading needs no password, so
one that is wrong or missing does not show there. The monitor's journal does: it signs in once per connection and
logs a refusal, then goes on watching without being signed in.

What the UPS or its server says is text from a device or another machine: figures are parsed, names are cut to
printable characters, and an error becomes one of a few fixed words. No password is read here. The client that parses it
first is NUT's C code, so root (the helper, `swirlgate doctor`) runs it as the user `nut`, like the monitor, and with
nothing of root's to regain; and at most ANSWER_MAX bytes of what it prints are taken, or a server that never stops
would fill the memory."""
from __future__ import annotations

import os
import subprocess
from collections.abc import Callable
from pathlib import Path

from swirlgate import config, textclean, ups_secret
from swirlgate.addons.units import is_active
from swirlgate.modules import ups

Run = Callable[[list[str]], subprocess.CompletedProcess]
ASK_S = 4                    # the Status page waits for this: a server that is switched off must not hold it long
ANSWER_MAX = 65536           # bytes; a UPS has a few dozen variables of some 50 bytes
# An answer that is cut off ends upsc with SIGPIPE, which pipefail makes a failure: half an answer is none.
ASK = f'upsc "$1" 2>&1 | head -c {ANSWER_MAX}'
AS_NUT = ["setpriv", f"--reuid={ups.USER}", f"--regid={ups.USER}", "--clear-groups", "--no-new-privs",
          "--bounding-set=-all", "--inh-caps=-all"]
# upsc's words for what is wrong -> ours
ERRORS = (("Data stale", "stale"), ("Driver not connected", "no-driver"), ("Unknown UPS", "unknown-ups"),
          ("Access denied", "denied"), ("Connection refused", "no-server"), ("Connection failure", "no-server"),
          ("No such host", "no-server"), ("No route to host", "no-server"))
# The monitor's journal: a refused sign-in, and what a lost connection looks like (the next sign-in may be fine, and
# nothing is logged then). The newest of the two decides.
REFUSED = (r"(Can't login to UPS|Set password on|Login on UPS|Primary managerial privileges unavailable on UPS) \[")
LOST = r"(Poll UPS \[.*\] failed|connect failed)"


def system_run(argv: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(argv, capture_output=True, text=True, timeout=15)


def _number(text: str | None) -> float | None:
    try:
        n = float(text or "")
    except ValueError:
        return None
    return n if 0 <= n < 1e7 else None             # also drops nan


def state_of(words: list[str]) -> str:
    """One word for NUT's status flags (`OL CHRG`, `OB LB`): battery-low, battery, online, off or unknown."""
    if "FSD" in words and "OL" not in words or ("OB" in words and "LB" in words):
        return "battery-low"
    if "OB" in words:
        return "battery"
    if "OL" in words:
        return "online"
    return "off" if "OFF" in words else "unknown"


def parse(text: str) -> dict:
    v = {}
    for line in text.splitlines():
        key, sep, value = line.partition(": ")
        if sep:
            v[key.strip()] = value.strip()
    words = v.get("ups.status", "").split()
    return {"state": state_of(words), "charging": "CHRG" in words, "told_to_stop": ups.told_to_stop(words),
            "replace_battery": "RB" in words,
            "charge": _number(v.get("battery.charge")), "runtime": _number(v.get("battery.runtime")),
            "load": _number(v.get("ups.load")), "simulated": v.get("driver.name") == ups.SIMULATED,
            "model": textclean.clean(" ".join(x for x in (v.get("device.mfr") or v.get("ups.mfr"),
                                                          v.get("device.model") or v.get("ups.model")) if x), 64)}


def command(target: str) -> list[str]:
    """What asks the UPS. As root it needs CAP_SETUID, CAP_SETGID and CAP_SETPCAP, which the read-only helper has. There is no
    way round the user: without it (the add-on is not installed) nothing is asked."""
    ask = ["timeout", "-k", "1", str(ASK_S), "bash", "-o", "pipefail", "-c", ASK, "upsc", target]
    return [*AS_NUT, *ask] if os.geteuid() == 0 else ask


def read(target: str, run: Run) -> dict:
    """What the UPS says now, with `error` None; or only `error`: one of the words of ERRORS, `timeout` or `failed`."""
    try:
        r = run(command(target))
    except (OSError, subprocess.SubprocessError):
        return {"error": "failed"}
    if r.returncode == 124:
        return {"error": "timeout"}
    if r.returncode != 0:
        said = f"{r.stderr or ''}\n{r.stdout or ''}"
        return {"error": next((word for text, word in ERRORS if text in said), "failed")}
    return {"error": None, **parse(r.stdout)}


def refused(run: Run) -> bool:
    """Did the server refuse the monitor's sign-in, as far as the monitor that runs now has logged?"""
    try:
        r = run(["systemctl", "show", "-p", "InvocationID", "--value", ups.MONITOR_UNIT])
        invocation = r.stdout.strip()
        if r.returncode != 0 or len(invocation) != 32 or not invocation.isalnum():
            return False
        r = run(["journalctl", "-q", "--no-pager", "-o", "cat", "-n", "1", "--grep", f"{REFUSED}|{LOST}",
                 f"_SYSTEMD_INVOCATION_ID={invocation}"])
    except (OSError, subprocess.SubprocessError):
        return False
    line = r.stdout.strip()
    return bool(line) and any(w in line for w in ("Can't login", "Set password on", "Login on UPS", "privileges unavailable"))


def status(root: Path | str, running: Path, run: Run) -> dict:
    root = Path(root)
    cfg, errors = config.load(running) if running.exists() else (None, ["no running config"])
    st = ups.settings(cfg) if cfg is not None and not errors else None
    if st is None:
        return {"configured": False, "secret_set": ups_secret.is_set(root)}
    units = {"driver": ups.DRIVER_UNIT, "server": ups.UPSD_UNIT} if st.on_box else {}
    units["monitor"] = ups.MONITOR_UNIT
    active = {k: is_active(u, run) for k, u in units.items()}
    # What carries out the monitor's requests; it is not asked for while there is no monitor to make any.
    deaf = [u for u in (ups.EVENT_PATH, ups.SHUTDOWN_PATH) if not is_active(u, run)] if active["monitor"] else []
    return {"configured": True, "on_box": st.on_box, "driver": st.driver if st.on_box else None,
            "target": st.target, "shutdown_after": st.shutdown_after,
            "units": active, "deaf": deaf,
            "refused": refused(run), "secret_set": ups_secret.is_set(root), "ups": read(st.target, run)}
