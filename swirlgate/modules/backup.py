"""backup: [backup] → /run/swirlgate/backup.json, read by swirlgate-backup.service (swirlgate backup
--scheduled) from swirlgate-backup.timer. No section, no file: the unit's ConditionPathExists keeps the
timer's runs empty."""
from __future__ import annotations

import json
from pathlib import Path

from swirlgate.backup import PATH
from swirlgate.config import Config, ConfigError


class Backup:
    name = "backup"

    def validate(self, cfg: Config) -> list[ConfigError]:
        return []

    def render(self, cfg: Config) -> dict[Path, str]:
        if cfg.backup is None:
            return {}
        return {PATH: json.dumps({"dir": cfg.backup.dir, "keep": cfg.backup.keep}) + "\n"}

    def reload(self, changed: set[Path]) -> list[list[str]]:
        return []


MODULE = Backup()
