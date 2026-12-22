"""The DNS provider's API token for dynamic DNS: /etc/swirlgate/ddns.secret, root:root 0600, one line holding
the token, as the ACME token is. Never in swirlgate.toml, the history, an audit row, a log line or a page: the
console (user `swirlgate`) cannot read the file and learns only *whether* it exists.

The updater (swirlgate-ddns.service, user `swirlgate`) does not read the file either: systemd, as root, copies it
into the unit's credentials directory (`LoadCredential=ddns-token:`), and the updater reads
`$CREDENTIALS_DIRECTORY/ddns-token`. Outside systemd (a test, or someone running `python3 -m swirlgate.ddns update`
by hand as root) `CREDENTIALS_DIRECTORY` is unset and read_token() opens the file itself, which works only where
the file is readable. No other code reads it. write() takes the token from the caller (swirlgate-priv reads it
from stdin, never argv, so it is not in `ps` or the sudo log), refuses what could break out of the one-line file,
and never leaves an empty file: a stored token and an existing file are the same thing."""
from __future__ import annotations

import os
import re
import shutil
from collections.abc import Callable
from pathlib import Path

from swirlgate import fsio

SECRET = "etc/swirlgate/ddns.secret"
TOKEN_RE = re.compile(r"^[A-Za-z0-9._~+/=-]{8,256}\Z")     # what API tokens look like; no space, no quote
MESSAGE = "8-256 characters: letters, digits and . _ ~ + / = - (no spaces, no quotes)"
CREDENTIAL = "ddns-token"                 # the id in the unit's LoadCredential=


class SecretError(ValueError):
    pass


def _chown(p: Path) -> None:
    if os.geteuid() == 0:                  # a test (or a dev checkout) is not root
        shutil.chown(p, user="root", group="root")


def check(token: str) -> None:
    if not TOKEN_RE.match(token):
        raise SecretError(MESSAGE)


def write(root: Path | str, token: str, chown: Callable[[Path], None] = _chown) -> Path:
    check(token)
    path = Path(root) / SECRET
    path.parent.mkdir(parents=True, exist_ok=True)
    fsio.atomic_write(path, token + "\n", mode=0o600, prepare=chown)
    return path


def remove(root: Path | str) -> bool:
    try:
        (Path(root) / SECRET).unlink()
        return True
    except FileNotFoundError:
        return False


def read_token(root: Path | str = "/") -> str | None:
    """The token, for the updater alone; None when no usable token is stored. Under systemd the unit's credential
    (a copy made as root); otherwise the file itself."""
    cred = os.environ.get("CREDENTIALS_DIRECTORY")
    path = Path(cred) / CREDENTIAL if cred else Path(root) / SECRET
    try:
        line = path.read_text().strip()
    except OSError:
        return None
    return line if TOKEN_RE.match(line) else None


def is_set(root: Path | str = "/") -> bool:
    """Whether a token file exists: stat() needs no read permission, and write() never leaves an empty file."""
    return (Path(root) / SECRET).is_file()
