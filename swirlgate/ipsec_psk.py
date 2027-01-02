"""The pre-shared key of an IPsec tunnel: /etc/swirlgate/ipsec/<name>.psk, root 0600.

Like the WireGuard keys and the PPPoE password, the key is not configuration: it never goes in
swirlgate.toml, so it is not in the history and not in the console's staged config (the box's backup
does hold it). `swirlgate ipsec-psk NAME` reads it from stdin (or asks with no echo), never an argument,
so it is not in `ps` or the sudo log, and nothing here prints a stored key back.

--generate makes a random key (32 bytes, base64 on one line) and prints it once: the other end needs
it to match, and this is the only moment it is visible anywhere. A generated key is a fresh one: a
tunnel that already has a key keeps it, because regenerating would lock the peer out.

A key shorter than 20 characters is refused: with a PSK, an offline dictionary attack is the threat
model, and a passphrase typed for a site-to-site tunnel has to be long enough to survive one."""
from __future__ import annotations

import base64
import re
import secrets
from pathlib import Path

from swirlgate import fsio
from swirlgate.config import IPSEC_NAME_RE

DIR_MODE = 0o750
KEY_MODE = 0o600
MIN_LEN = 20
# What is accepted in a key: printable ASCII without spaces (a trailing newline is stripped). strongSwan
# reads the file with `ipsec <name> <secret>`-style parsing through swirlgate-secrets.conf, where we
# quote it; keeping the alphabet plain means nothing else has to be escaped.
KEY_RE = re.compile(r"[!-~]{20,256}")


class PskError(ValueError):
    pass


def check_name(name: str) -> None:
    if not isinstance(name, str) or not IPSEC_NAME_RE.match(name):
        raise PskError("a tunnel name as in [[ipsec]] (a-z, 0-9, '-', at most 10)")


def check_key(key: str) -> None:
    if not isinstance(key, str) or not KEY_RE.fullmatch(key):
        raise PskError(f"{MIN_LEN}-256 printable characters, without a space")


def path(name: str, root: Path | str = Path("/")) -> Path:
    check_name(name)
    return Path(root) / "etc/swirlgate/ipsec" / f"{name}.psk"


def generate() -> str:
    """A fresh key: 32 random bytes, base64 on one line — what strongSwan and the peer both read."""
    return base64.b64encode(secrets.token_bytes(32)).decode()


def write(root: Path | str, name: str, key: str) -> Path:
    check_name(name)
    check_key(key)
    target = path(name, root)
    target.parent.mkdir(parents=True, exist_ok=True, mode=DIR_MODE)
    target.parent.chmod(DIR_MODE)           # mkdir's mode is cut by the umask; insist on 0750
    # Created 0600 and never widened: a key must not exist world-readable even for a moment.
    fsio.atomic_write(target, key + "\n", mode=KEY_MODE)
    return target


def set_psk(root: Path | str, name: str, key: str, replace: bool = False) -> dict:
    """Store one tunnel's key. An existing key is kept unless replace is set: a tunnel that is
    running would stop matching its peer the moment its key changed."""
    check_name(name)
    target = path(name, root)
    if target.exists() and not replace:
        return {"set": False, "exists": True,
                "why": f"{name} already has a key; pass --replace to change it"}
    write(root, name, key)
    return {"set": True, "exists": False}


def generate_psk(root: Path | str, name: str, replace: bool = False) -> dict:
    """Make and store a random key, returning it exactly once (the other end needs it)."""
    check_name(name)
    target = path(name, root)
    if target.exists() and not replace:
        return {"set": False, "exists": True, "key": None,
                "why": f"{name} already has a key; pass --replace to change it"}
    key = generate()
    write(root, name, key)
    return {"set": True, "exists": False, "key": key}
