"""CrowdSec Console enrollment: the enrollment key as a secret file, and the two root commands that need it.

The Console (app.crowdsec.net) is where the owner subscribes to blocklists; the box reaches it
through the Central API, and enrolling is one `cscli console enroll` with the enrollment key the
Console shows. That key is a secret: never in swirlgate.toml, the history, a log line or an error
message, so it is read from stdin (swirlgate-priv, like the PPPoE password) and written to a root-0600
file. The console page never reads the file; it only asks whether one is stored.

Everything that touches the machine goes through the injected `run`, so the order and the arguments
are tested without root, network or CrowdSec."""
from __future__ import annotations

import json
import re
import subprocess
from collections.abc import Callable
from pathlib import Path

from swirlgate import fsio
from swirlgate.addons import crowdsec_status
from swirlgate.modules.crowdsec import MARKER, STATE

SECRET = "etc/swirlgate/sources/crowdsec/console.secret"
KEY_RE = re.compile(r"^[A-Za-z0-9]{10,64}$")
KEY_MESSAGE = "10-64 letters and digits, as the Console shows it"
RELOAD_UNIT = "crowdsec.service"

Run = Callable[[list[str]], subprocess.CompletedProcess]


class SecretError(ValueError):
    pass


def check(key: str) -> None:
    if not isinstance(key, str) or not KEY_RE.match(key):
        raise SecretError(KEY_MESSAGE)


def write(root: Path | str, key: str) -> Path:
    check(key)
    path = Path(root) / SECRET
    path.parent.mkdir(parents=True, exist_ok=True)
    fsio.atomic_write(path, f"{key}\n", mode=0o600)
    return path


def is_set(root: Path | str) -> bool:
    return (Path(root) / SECRET).is_file()


def _state(state_file: Path) -> dict | None:
    """What the last apply rendered (community, blocklists), None if there is none to read."""
    try:
        data = json.loads(state_file.read_text())
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _one_line(text: str, key: str) -> str:
    """What cscli said, on one line and with the key gone: it echoes the arguments back when it
    dislikes them, and the key must not end up in the console's answer or the journal."""
    return " ".join((text or "").replace(key, "…").split())


def enroll(root: Path | str, key: str, run: Run, marker: Path | None = None,
           state_file: Path | None = None,
           capi_cache: Path | str | None = None) -> dict:
    """Enroll this box with the Console's enrollment key (from stdin, never argv). The marker and
    the state are the ones this root's last apply left in /run/swirlgate/crowdsec. The kept
    capi/console answer goes with the enrollment: the page has to show the new state at once."""
    capi_cache = Path(crowdsec_status.CAPI_CACHE) if capi_cache is None else Path(capi_cache)
    base = Path(root)
    marker = base / str(MARKER) if marker is None else marker
    state_file = base / str(STATE) if state_file is None else state_file
    try:
        check(key)
    except SecretError as e:
        return {"error": str(e)}
    if not marker.exists():
        return {"error": "turn on [crowdsec] and apply first"}
    st = _state(state_file)
    community = st.get("community", "off") if st else "off"
    if community == "off":
        return {"error": "enrollment goes through the Central API: set community to share or receive"}
    write(root, key)
    argv = ["cscli", "--error", "console", "enroll", "--overwrite",
            "--disable", "console_management"]
    if community == "receive":
        # a receive-only box shares nothing with the community, so it shares nothing with the
        # Console either: everything the Console could otherwise push back is switched off
        argv += ["--disable", "custom", "--disable", "manual", "--disable", "tainted",
                 "--disable", "context"]
    argv.append(key)
    try:
        r = run(argv)
    except (OSError, subprocess.SubprocessError) as e:
        return {"error": _one_line(f"cscli console enroll could not run: {e}", key)}
    if r.returncode != 0:
        return {"error": _one_line(r.stderr or r.stdout or "cscli console enroll failed", key)}
    crowdsec_status.clear_cache(capi_cache)
    return {"enrolled": True}


def reload(run: Run, capi_cache: Path | str | None = None) -> dict:
    """Pick up what the Console accepted (the owner clicked accept, the hub timer would do this
    itself within its interval). The kept capi/console answer goes with it."""
    capi_cache = Path(crowdsec_status.CAPI_CACHE) if capi_cache is None else Path(capi_cache)
    try:
        r = run(["systemctl", "reload", RELOAD_UNIT])
    except (OSError, subprocess.SubprocessError) as e:
        return {"error": f"systemctl reload {RELOAD_UNIT} could not run: {e}"}
    if r.returncode != 0:
        return {"error": " ".join((r.stderr or r.stdout or f"reload {RELOAD_UNIT} failed").split())}
    crowdsec_status.clear_cache(capi_cache)
    return {"reloaded": True}
