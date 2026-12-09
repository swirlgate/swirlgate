"""ssh_keys: [[ssh_key]] → /run/swirlgate/ssh/<user>.keys, one file per user.

sshd reads these next to each user's own ~/.ssh/authorized_keys (packaging/ssh/09-swirlgate-keys.conf
sets `AuthorizedKeysFile .ssh/authorized_keys .ssh/authorized_keys2 /run/swirlgate/ssh/%u.keys`).
sshd reads the file at each login, so nothing is reloaded: a key added through Apply works on the next
login, and a key removed stops working there. The confirm window applies as to any change, so removing the
key you are logged in with is undone if you do not confirm.

Lines are normalised (swirlgate/sshkeys.py) and sorted, so the file only changes when the keys do.
"""
from __future__ import annotations

from pathlib import Path

from swirlgate import sshkeys
from swirlgate.config import Config, ConfigError

DIR = Path("/run/swirlgate/ssh")
HEADER = "# rendered by swirlgate from [[ssh_key]] in /etc/swirlgate/swirlgate.toml — edit there, not here\n"


class SshKeys:
    name = "ssh_keys"

    def validate(self, cfg: Config) -> list[ConfigError]:
        return []

    def render(self, cfg: Config) -> dict[Path, str]:
        by_user: dict[str, set[str]] = {}
        for k in cfg.ssh_keys:
            try:
                by_user.setdefault(k.user, set()).add(sshkeys.normalize(k.key))
            except (sshkeys.SshKeyError, AttributeError, TypeError):
                continue                    # config.validate refuses it; a preview must not crash
        return {DIR / f"{user}.keys": HEADER + "".join(line + "\n" for line in sorted(lines))
                for user, lines in sorted(by_user.items())}

    def reload(self, changed: set[Path]) -> list[list[str]]:
        return []


MODULE = SshKeys()
