"""The port mappings devices have asked for (`swirlgate-priv upnp-mappings`, `upnp-remove`), for the console and doctor.

The engine (modules/upnp.py) records every mapping it makes in its lease file, one line each:

    <tcp|udp>:<external port>:<internal address>:<internal port>:<expiry>:<description>

The engine writes the protocol in capitals (`TCP:20050:…`); it is read in either case and shown in small letters.
`<expiry>` is a Unix time (seconds, a value of a billion or more), or the seconds left in a build that stores
those, and 0 for a mapping that does not expire. The description is whatever the device sent, so it is text
from the network: it is cut to printable characters and a length limit before anything shows it, and a line that
is not exactly this shape is skipped.

Remove has no way to ask the engine: it has no control channel in this build, and a rule deleted behind its back
is still in its cache. So the unit is stopped, the line is taken out of the lease file, and the unit is started
again; the engine reads the lease file at start and adds back every line that is left. Every other mapping is
down for those few seconds and comes back with the time it had left.

The file is `upnp.LEASES`, under /var/lib/swirlgate: it survives a reboot, and the engine decides at start which of its
lines still count (expired ones and ones the current permission lines refuse are dropped).
"""
from __future__ import annotations

import ipaddress
import re
import subprocess
import time
from collections.abc import Callable
from pathlib import Path

from swirlgate import fsio, textclean
from swirlgate.modules import upnp

Run = Callable[[list[str]], subprocess.CompletedProcess]
DESCRIPTION_MAX = 64
LINE_MAX = 400
UNIX_TIME_FLOOR = 1_000_000_000          # an expiry below this is "seconds left", not a Unix time
KEY = re.compile(r"(tcp|udp):([0-9]{1,5})")


class BadMapping(ValueError):
    """The argument of `upnp-remove` is not `tcp:<port>` or `udp:<port>`."""


def _port(text: str) -> int | None:
    if not text.isascii() or not text.isdigit():
        return None
    value = int(text)
    return value if 1 <= value <= 65535 else None


def parse(text: str, now: float | None = None) -> list[dict]:
    """The mappings in a lease file's text, in file order. Each: proto, external, address, internal, left
    (seconds, None when it does not expire), description."""
    now = time.time() if now is None else now
    out = []
    for line in text.splitlines():
        if len(line) > LINE_MAX:
            continue
        f = line.split(":", 5)
        if len(f) != 6 or f[0] not in ("tcp", "udp", "TCP", "UDP"):
            continue
        f[0] = f[0].lower()
        external, internal = _port(f[1]), _port(f[3])
        try:
            addr = ipaddress.IPv4Address(f[2])
            expiry = int(f[4]) if f[4].isascii() and f[4].isdigit() else None
        except ValueError:
            continue
        if external is None or internal is None or expiry is None:
            continue
        if expiry == 0:
            left = None
        else:
            left = expiry - int(now) if expiry >= UNIX_TIME_FLOOR else expiry
            if left <= 0:
                continue                    # past its time: the engine drops it when it next looks
        out.append({"proto": f[0], "external": external, "address": str(addr), "internal": internal,
                    "left": left, "description": textclean.clean(f[5], DESCRIPTION_MAX)})
    return out


def _read(path: Path) -> str:
    try:
        return path.read_text(errors="replace")
    except OSError:
        return ""


def status(run: Run, leases: Path = upnp.LEASES, now: float | None = None) -> dict:
    """{"running": the unit is active, "mappings": [...]}. Read-only."""
    try:
        r = run(["systemctl", "is-active", upnp.UNIT])
        running = r.returncode == 0 and r.stdout.strip() == "active"
    except (OSError, subprocess.SubprocessError):
        running = False
    return {"running": running, "mappings": parse(_read(leases), now)}


def key_of(arg: str) -> tuple[str, int]:
    """`tcp:27015` → ("tcp", 27015); BadMapping for anything else."""
    m = KEY.fullmatch(arg) if isinstance(arg, str) else None
    port = _port(m[2]) if m else None
    if m is None or port is None:
        raise BadMapping("a mapping is tcp:<port> or udp:<port>")
    return m[1], port


def remove(arg: str, run: Run, leases: Path = upnp.LEASES) -> dict:
    """Remove the mapping `arg` (`tcp:27015`): stop the engine, drop its line from the lease file, start it again."""
    proto, port = key_of(arg)
    text = _read(leases)
    prefixes = (f"{proto}:{port}:", f"{proto.upper()}:{port}:")
    kept = [ln for ln in text.splitlines(keepends=True) if not ln.startswith(prefixes)]
    if len(kept) == len(text.splitlines(keepends=True)):
        return {"ok": False, "error": f"no {proto} mapping of external port {port}"}
    stopped = run(["systemctl", "stop", upnp.UNIT])
    if stopped.returncode != 0:
        return {"ok": False, "error": "could not stop the engine: " + (stopped.stderr or stopped.stdout).strip()[:200]}
    # re-read after the stop: an engine that rewrites the file as it exits has had its say
    text = _read(leases)
    kept = [ln for ln in text.splitlines(keepends=True) if not ln.startswith(prefixes)]
    try:
        fsio.atomic_write(leases, "".join(kept), 0o600)
    except OSError as e:
        run(["systemctl", "start", upnp.UNIT])
        return {"ok": False, "error": f"could not rewrite the lease file: {e.strerror or e}"}
    started = run(["systemctl", "start", upnp.UNIT])
    if started.returncode != 0:
        return {"ok": False, "error": "the mapping is removed but the engine did not start again: "
                                      + (started.stderr or started.stdout).strip()[:200]}
    return {"ok": True}
