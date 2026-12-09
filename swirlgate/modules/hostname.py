"""hostname: [system] hostname → the box's own host name.

Without the key nothing happens: a box that got swirlgate with apt keeps the name it has. With it,
/etc/hostname holds the name and /usr/lib/swirlgate/hostname makes it live: the kernel's host name and
Debian's `127.0.1.1` line in /etc/hosts (sudo and the mail tools look the name up there). The installer
writes `hostname = "swirlgate"` into the factory config, so an installed box gets a host name change from
the console like any other setting, with the same confirm window.

/etc/hostname is the one file here outside /run: systemd reads the static host name nowhere else.
It is never removed — taking the key out leaves the last name in place.
"""
from __future__ import annotations

from pathlib import Path

from swirlgate.config import Config, ConfigError

HOSTNAME = Path("/etc/hostname")
HELPER = "/usr/lib/swirlgate/hostname"


class Hostname:
    name = "hostname"

    def validate(self, cfg: Config) -> list[ConfigError]:
        return []

    def render(self, cfg: Config) -> dict[Path, str]:
        if cfg.system.hostname is None:
            return {}
        return {HOSTNAME: cfg.system.hostname + "\n"}

    def reload(self, changed: set[Path]) -> list[list[str]]:
        return [[HELPER]] if HOSTNAME in changed else []


MODULE = Hostname()
