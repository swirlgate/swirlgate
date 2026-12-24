"""console_tls: [console] → /run/swirlgate/console-tls.json, and the names of a self-signed certificate →
/run/swirlgate/console-names.json; both are read by swirlgate/console_cert.py.

`tls = "self-signed"` (or no section) renders nothing: no file is what the certificate code reads as the
install-time certificate. For `acme` and `file` the file carries the settings and nothing secret (the DNS
API token is /etc/swirlgate/acme.secret, written by `swirlgate-priv acme-secret`).

console-names.json is rendered in every mode, so that a box that goes back to its self-signed certificate finds the
names of the day. `addresses` are the ones the config itself gives the box; an address that comes from outside (DHCP,
PPPoE, a delegated prefix) can change without an apply and is not in it. `host` is null when the config sets no host
name: the box keeps the one it has, which the certificate code reads when it runs (a render depends on the config alone).

Reload: a changed or removed file starts swirlgate-cert.service without waiting for it (getting a
certificate from Let's Encrypt takes up to a minute or two; apply must not wait, and the console keeps
serving what it has until a valid new pair exists). With the file gone (the box went back to self-signed)
the same unit puts the install-time certificate back.
"""
from __future__ import annotations

import ipaddress
import json
import os
from pathlib import Path

from swirlgate import console_cert
from swirlgate.config import Config, ConfigError

PATH = console_cert.SETTINGS
NAMES = console_cert.NAMES


def _judges() -> bool:
    """The files named by `cert` and `key` are the admin's, wherever they keep them; only root sees them all.
    The console stages as the `swirlgate` user under ProtectHome, where a file in /home looks missing, so it
    leaves the judgement to apply (which runs this same check as root and refuses)."""
    return os.geteuid() == 0


def addresses_of(cfg: Config) -> list[str]:
    """Every address the config gives the box, in the config's order, each once."""
    out: list[str] = []
    for text in [a for x in (*cfg.networks, *cfg.wireguard) for a in (x.address, x.address6) if a]:
        ip = str(ipaddress.ip_interface(text).ip)
        if ip not in out:
            out.append(ip)
    return out


class ConsoleTls:
    name = "console_tls"

    def validate(self, cfg: Config) -> list[ConfigError]:
        c = cfg.console
        if not _judges() or c is None or c.tls != "file" or not isinstance(c.cert, str) or not isinstance(c.key, str):
            return []      # (a missing path is config.validate's to say)
        problem = console_cert.check_pair(Path(c.cert), Path(c.key))
        return [ConfigError("console.cert", problem)] if problem else []

    def render(self, cfg: Config) -> dict[Path, str]:
        names = {"host": cfg.system.hostname, "addresses": addresses_of(cfg)[:console_cert.MAX_ADDRESSES]}
        files = {NAMES: json.dumps(names, indent=2, sort_keys=True) + "\n"}
        c = cfg.console
        if c is None or c.tls == "self-signed":
            return files
        doc = {"tls": c.tls, "name": c.name}
        if c.tls == "acme":
            doc |= {"provider": c.provider, "staging": c.staging, "email": c.email}
        else:
            doc |= {"cert": c.cert, "key": c.key}
        return files | {PATH: json.dumps(doc, indent=2, sort_keys=True) + "\n"}

    def reload(self, changed: set[Path]) -> list[list[str]]:
        return [["systemctl", "start", "--no-block", console_cert.UNIT]] if changed & {PATH, NAMES} else []


MODULE = ConsoleTls()
