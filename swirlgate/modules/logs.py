"""logs: [system] logs + the add-ons that are on → /run/swirlgate/logs.json, the policy
swirlgate/storage.py puts in place as root (journald, mount options, the add-ons' log caps).

Rendering stays a pure function of the config: the facts that finish the decision (how much RAM,
whether the root disk is flash) are read by `swirlgate-priv logs-tune`, at boot (boot-state) and
when this file changes.
"""
from __future__ import annotations

import json
from pathlib import Path

from swirlgate import storage
from swirlgate.config import Config, ConfigError

PRIV = "/usr/sbin/swirlgate-priv"

# The add-ons whose logs grow with the traffic. reopen_on_hup: the unit reopens its log files on
# SIGHUP, so trim may rotate a live file (Suricata does; zeekctl rotates its own hourly).
# user: who the add-on runs as and so who owns the directories.
# logs: which files of the directories are logs, where they hold other things too (storage._is_log). Zeek's spool is
# also zeekctl's working directory; its logs end in .log (live, and rotated in the logger's directory) or .log.gz
# (archived), and what a crashed node leaves lies below spool/tmp.
ADDON_LOGS = {
    "suricata": {"dirs": ["/var/log/suricata"], "unit": "swirlgate-suricata.service", "user": "suricata",
                 "reopen_on_hup": True},
    "zeek": {"dirs": ["/opt/zeek/logs", "/opt/zeek/spool"], "unit": "swirlgate-zeek.service",
             "user": "swirlgate-zeek", "reopen_on_hup": False,
             "logs": {"suffixes": [".log", ".log.gz"], "under": ["tmp"]}},
}


def policy(cfg: Config) -> dict:
    addons = [{"name": name, **spec} for name, spec in ADDON_LOGS.items()
              if isinstance(cfg.extra.get(name), dict) and cfg.extra[name].get("enabled")]
    return {"mode": cfg.system.logs or "auto", "addons": addons}


class Logs:
    name = "logs"

    def validate(self, cfg: Config) -> list[ConfigError]:
        return []                                # system.logs is checked in config.validate

    def render(self, cfg: Config) -> dict[Path, str]:
        return {storage.POLICY: json.dumps(policy(cfg), indent=2, sort_keys=True) + "\n"}

    def reload(self, changed: set[Path]) -> list[list[str]]:
        return [[PRIV, "logs-tune"]] if storage.POLICY in changed else []


MODULE = Logs()
