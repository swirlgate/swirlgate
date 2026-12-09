"""console_tls: [console] → /run/swirlgate/console-tls.json, read by swirlgate/console_cert.py.

`tls = "self-signed"` (or no section) renders nothing: no file is what the certificate code reads as the
install-time certificate. For `acme` and `file` the file carries the settings and nothing secret (the DNS
API token is /etc/swirlgate/acme.secret, written by `swirlgate-priv acme-secret`).

Reload: a changed or removed file starts swirlgate-cert.service without waiting for it (getting a
certificate from Let's Encrypt takes up to a minute or two; apply must not wait, and the console keeps
serving what it has until a valid new pair exists). With the file gone (the box went back to self-signed)
the same unit puts the install-time certificate back.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

from swirlgate import console_cert
from swirlgate.config import Config, ConfigError

PATH = console_cert.SETTINGS


def _judges() -> bool:
    """The files named by `cert` and `key` are the admin's, wherever they keep them; only root sees them all.
    The console stages as the `swirlgate` user under ProtectHome, where a file in /home looks missing, so it
    leaves the judgement to apply (which runs this same check as root and refuses)."""
    return os.geteuid() == 0


class ConsoleTls:
    name = "console_tls"

    def validate(self, cfg: Config) -> list[ConfigError]:
        c = cfg.console
        if not _judges() or c is None or c.tls != "file" or not isinstance(c.cert, str) or not isinstance(c.key, str):
            return []      # (a missing path is config.validate's to say)
        problem = console_cert.check_pair(Path(c.cert), Path(c.key))
        return [ConfigError("console.cert", problem)] if problem else []

    def render(self, cfg: Config) -> dict[Path, str]:
        c = cfg.console
        if c is None or c.tls == "self-signed":
            return {}
        doc = {"tls": c.tls, "name": c.name}
        if c.tls == "acme":
            doc |= {"provider": c.provider, "staging": c.staging, "email": c.email}
        else:
            doc |= {"cert": c.cert, "key": c.key}
        return {PATH: json.dumps(doc, indent=2, sort_keys=True) + "\n"}

    def reload(self, changed: set[Path]) -> list[list[str]]:
        return [["systemctl", "start", "--no-block", console_cert.UNIT]] if PATH in changed else []


MODULE = ConsoleTls()
