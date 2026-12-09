"""The PPPoE password: /etc/swirlgate/pppoe.secret, root 0600, one line `password "<pw>"` that the rendered
pppd options pull in with `file`. Never in swirlgate.toml, the history, a backup or the console's pages.

set() takes the password from the caller (swirlgate-priv reads it from stdin, never argv, so it is not
in `ps` or the sudo log) and refuses what could break out of pppd's quoted string.
"""
from __future__ import annotations

import re
import subprocess
from collections.abc import Callable
from pathlib import Path

from swirlgate import fsio

SECRET = "etc/swirlgate/pppoe.secret"
OPTIONS = "run/swirlgate/pppoe.options"
PASSWORD_RE = re.compile(r'^[\x20-\x7e]{1,128}$')


class SecretError(ValueError):
    pass


def check(password: str) -> None:
    if not PASSWORD_RE.match(password) or '"' in password or "\\" in password:
        raise SecretError("1-128 printable ASCII characters, without \" or \\")


def write(root: Path | str, password: str) -> Path:
    check(password)
    path = Path(root) / SECRET
    path.parent.mkdir(parents=True, exist_ok=True)
    fsio.atomic_write(path, f'password "{password}"\n', mode=0o600)
    return path


def is_set(root: Path | str) -> bool:
    return (Path(root) / SECRET).is_file()


def set_and_restart(root: Path | str, password: str,
                    run: Callable[[list[str]], subprocess.CompletedProcess]) -> dict:
    write(root, password)
    restarted = False
    if (Path(root) / OPTIONS).is_file():           # a PPPoE network is applied: dial with the new one
        run(["systemctl", "restart", "swirlgate-pppoe.service"])
        restarted = True
    return {"set": True, "restarted": restarted}


def status(root: Path | str, device: str | None,
           run: Callable[[list[str]], subprocess.CompletedProcess]) -> dict:
    """Is a password stored, is the ppp device up, and with which address and peer."""
    out = {"password_set": is_set(root), "device": device, "up": False, "address": None, "peer": None}
    if not device:
        return out
    import json
    try:
        r = run(["ip", "-j", "-4", "addr", "show", "dev", device])
    except (OSError, subprocess.SubprocessError):
        return out
    if r.returncode != 0:
        return out
    try:
        data = json.loads(r.stdout or "[]")
    except ValueError:
        return out
    for link in data:
        for a in link.get("addr_info", []):
            if a.get("family") == "inet":
                out.update(up=True, address=a.get("local"), peer=a.get("address") if a.get("address") != a.get("local") else None)
    return out
