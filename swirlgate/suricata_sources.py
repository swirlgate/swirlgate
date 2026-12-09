"""Suricata rule-source secret codes: /etc/swirlgate/sources/suricata/<vendor>_<name>.secret.

A paid source (`et/pro`, any `scwx/*`) is only fetchable with the code the vendor sold. That code is
never in swirlgate.toml (the config is kept in the history, shown to the console and carried in a
backup), so it lives in its own root-0600 file, one per source, named after the source with `/` turned
into `_`. `swirlgate suricata-source-secret <name>` reads the code from stdin (or asks for it with no
echo), never an argument, so it is not in `ps` or the sudo log, and nothing here prints it back: the
same shape as the CrowdSec enrollment key and the PPPoE password.

The code is read by exactly one thing: `/usr/lib/swirlgate/suricata-sources`, which hands it to
`suricata-update enable-source <name>` on its stdin (never as secret-code=… on argv). The render only
records which sources want a code and whether the file is there."""
from __future__ import annotations

import re
from pathlib import Path

from swirlgate import fsio
from swirlgate.modules import suricata

# The code as the vendor shows it: an ET Pro activation is a URL-ish string, a Secureworks feed key is
# letters and digits. Everything printable except a space, a single quote and a backslash: the helper
# reads the first line of the file and pipes it to suricata-update, and a vendor code never has those.
CODE_RE = re.compile(r"[!-~]{1,256}")
CODE_MESSAGE = "1-256 printable characters, without a space, a quote or a backslash"


class SecretError(ValueError):
    pass


def check_code(code: str) -> None:
    if not isinstance(code, str) or not CODE_RE.fullmatch(code) or "'" in code or "\\" in code:
        raise SecretError(CODE_MESSAGE)


def check_name(name: str) -> None:
    """The source name must be one suricata-update could enable: the config's own shape, so a name
    the config would refuse is refused here too."""
    if not isinstance(name, str) or not suricata.SOURCE_NAME.match(name):
        raise SecretError(suricata.SOURCE_MESSAGE)


def path(name: str, root: Path | str = Path("/")) -> Path:
    check_name(name)
    return Path(root) / str(suricata.SECRET_DIR).lstrip("/") / suricata.secret_name(name)


def write(root: Path | str, name: str, code: str) -> Path:
    check_name(name)
    check_code(code)
    target = path(name, root)
    target.parent.mkdir(parents=True, exist_ok=True)
    fsio.atomic_write(target, f"{code}\n", mode=0o600)
    return target


def is_set(name: str, root: Path | str = Path("/")) -> bool:
    """Is a code stored for this source? (Never what it is.)"""
    return path(name, root).is_file()


def set_secret(root: Path | str, name: str, code: str) -> dict:
    """The verb's answer: which source now has a code, never the code itself."""
    write(root, name, code)
    return {"set": True, "source": name}
