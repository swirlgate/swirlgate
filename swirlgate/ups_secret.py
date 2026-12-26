"""The passwords of the UPS add-on, one line each, root:root 0600, in /etc/swirlgate/ups/ (root only):

  monitor.secret   between this box's own upsd and upsmon ([ups] with a driver). Made here at apply time; nobody
                   types it and nothing shows it
  server.secret    this box's account at another machine's NUT server ([ups] with a server). The owner sets it:
                   `swirlgate-priv ups-secret` reads it from stdin

Neither is in swirlgate.toml, the history, an audit row, a log line or a page. The console learns only whether the
second one is stored. The services, which run as `nut`, do not read the files: systemd copies them into the unit's
credentials directory (LoadCredential=), and swirlgate/ups_files.py puts them into NUT's own files from there."""
from __future__ import annotations

import os
import re
import secrets
import shutil
from collections.abc import Callable
from pathlib import Path

from swirlgate import fsio

DIR = "etc/swirlgate/ups"
MONITOR = "monitor.secret"
SERVER = "server.secret"
# What NUT can carry: its files and its network protocol split a line at spaces and give " \ # and = a meaning, and
# upsmon sends the password as it is, without quoting.
SECRET_RE = re.compile(r"(?:(?![\"#=\\])[!-~]){1,128}\Z")
MESSAGE = "1-128 printable characters without a space, a quote (\"), a backslash, # or = (NUT cannot carry those)"


class SecretError(ValueError):
    pass


def _chown(p: Path) -> None:
    if os.geteuid() == 0:                  # a test (or a dev checkout) is not root
        shutil.chown(p, user="root", group="root")


def check(secret: str) -> None:
    if not SECRET_RE.match(secret):
        raise SecretError(MESSAGE)


def _write(root: Path | str, name: str, secret: str, chown: Callable[[Path], None]) -> Path:
    path = Path(root) / DIR / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.parent.chmod(0o700)
    fsio.atomic_write(path, secret + "\n", mode=0o600, prepare=chown)
    return path


def write(root: Path | str, secret: str, chown: Callable[[Path], None] = _chown) -> Path:
    """Store the password for the other machine's NUT server."""
    check(secret)
    return _write(root, SERVER, secret, chown)


def remove(root: Path | str) -> bool:
    try:
        (Path(root) / DIR / SERVER).unlink()
        return True
    except FileNotFoundError:
        return False


def is_set(root: Path | str = "/") -> bool:
    return (Path(root) / DIR / SERVER).is_file()


def ensure(root: Path | str, chown: Callable[[Path], None] = _chown) -> bool:
    """The directory (the monitor's unit loads it whole) and the box's own password, made once. True when it was made
    now."""
    if (Path(root) / DIR / MONITOR).is_file():
        return False
    _write(root, MONITOR, secrets.token_urlsafe(32), chown)
    return True
