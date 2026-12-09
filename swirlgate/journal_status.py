"""systemd-journal-upload's state for the console (via `swirlgate-priv journal-status`).

Three properties from systemctl and the unit's last words from journalctl. The console's user is not
in systemd-journal and cannot read the journal itself, and when the uploader is down those last lines
are the reason in plain words ("Required --url=/-u option missing", a refused connection, a 403 from
the collector) — which is what the Export page should show rather than a bare "inactive".

`NRestarts` is the interesting one: it climbing while the unit stays active means the collector is
being lost and found again, which is what Restart=always and the saved cursor are there for.
"""
from __future__ import annotations

import subprocess
from collections.abc import Callable

UNIT = "systemd-journal-upload.service"
PROPS = "ActiveState,SubState,NRestarts"


def status(run: Callable[[list[str]], subprocess.CompletedProcess], unit: str = UNIT) -> dict:
    try:
        r = run(["systemctl", "show", unit, "-p", PROPS])
    except (OSError, subprocess.SubprocessError):
        return {"configured": None, "active": False, "state": None, "substate": None,
                "restarts": None, "lines": [], "error": "systemctl did not answer"}
    if r.returncode != 0:
        return {"configured": None, "active": False, "state": None, "substate": None, "restarts": None,
                "lines": [], "error": (r.stderr or r.stdout or "systemctl refused").strip()}
    # `systemctl show` of a unit that does not exist answers with nothing and exits 0.
    props = dict(line.split("=", 1) for line in r.stdout.splitlines() if "=" in line)
    state, sub = props.get("ActiveState"), props.get("SubState")
    restarts = int(props["NRestarts"]) if props.get("NRestarts", "").isdigit() else None
    lines: list[str] = []
    try:
        j = run(["journalctl", "-u", unit, "-n", "3", "-o", "cat"])
        if j.returncode == 0:
            lines = [line for line in j.stdout.splitlines() if line.strip()][:3]
    except (OSError, subprocess.SubprocessError):
        pass
    return {"configured": bool(props), "active": state == "active", "state": state, "substate": sub,
            "restarts": restarts, "lines": lines, "error": None}
