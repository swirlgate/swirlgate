"""ddns: [ddns] → /run/swirlgate/ddns.json, read by swirlgate/ddns.py (swirlgate-ddns.service).

The file carries the provider, the name, the zone if one was given, and the kernel device of the uplink whose
address is published; nothing secret (the API token is /etc/swirlgate/ddns.secret, written by
`swirlgate-priv ddns-secret`). No [ddns] section → no file, and the unit's condition skips every run.

Reload: a changed or removed file starts the updater without waiting for it (apply must not wait for a provider);
the unit decides from its own state whether anything has to be sent."""
from __future__ import annotations

import json
from pathlib import Path

from swirlgate import config, ddns
from swirlgate.config import Config, ConfigError

PATH = ddns.SETTINGS


def uplink_of(cfg: Config) -> config.Network | None:
    """The network whose address is published: the named one, or the box's only uplink."""
    d = cfg.ddns
    ups = config.wan_uplinks(cfg)
    if d is None:
        return None
    if d.network is not None:
        return next((n for n in ups if n.name == d.network), None)
    return ups[0] if len(ups) == 1 else None


class Ddns:
    name = "ddns"

    def validate(self, cfg: Config) -> list[ConfigError]:
        return []

    def render(self, cfg: Config) -> dict[Path, str]:
        net = uplink_of(cfg)
        if cfg.ddns is None or net is None:
            return {}
        doc = {"provider": cfg.ddns.provider, "name": cfg.ddns.name, "network": net.name, "device": net.device}
        if cfg.ddns.zone:
            doc["zone"] = cfg.ddns.zone
        return {PATH: json.dumps(doc, indent=2, sort_keys=True) + "\n"}

    def reload(self, changed: set[Path]) -> list[list[str]]:
        return [["systemctl", "start", "--no-block", ddns.UNIT]] if PATH in changed else []


MODULE = Ddns()
