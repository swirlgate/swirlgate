"""timezone: [system] timezone → the box's clock.

The installer pins `Etc/UTC` (installer/preseed.cfg) and nothing changes it afterwards, so a time
rule "after 22:00" fires at 22:00 UTC and every log line carries UTC hours. With the key, the name
goes into /etc/swirlgate/timezone and /usr/lib/swirlgate/timezone hands it to `timedatectl
set-timezone`; the firewall table is loaded again right after, because nft turns `meta hour` into
UTC seconds when the table is loaded — the rules in effect must be re-read on the new clock.

config.validate answers "is this a zone" by looking for the tzdata file (config.zone_ok); this
module renders the marker that makes apply call the helper, and nothing else. Like /etc/hostname,
the marker is never removed: taking the key out leaves the box on the zone it has.
"""
from __future__ import annotations

import os
from pathlib import Path

from swirlgate.config import Config, ConfigError
from swirlgate.modules import firewall

MARKER = Path("/etc/swirlgate/timezone")
HELPER = "/usr/lib/swirlgate/timezone"
ROOT = Path("/")


def os_zone(root: Path) -> str | None:
    """The zone this box runs on: the /etc/localtime link's target (tzdata's path after `zoneinfo/` is the
    name), which is what timedatectl writes and the clock follows. timedatectl no longer writes
    /etc/timezone, and tzdata only rewrites one that exists, so a box upgraded from an older Debian can keep
    a stale one: it is read only when /etc/localtime is no link (a copied file). None when neither says."""
    try:
        target = os.readlink(root / "etc/localtime")
    except OSError:
        target = None
    if target is not None:
        return target.rpartition("zoneinfo/")[2] if "zoneinfo/" in target else None
    try:
        return (root / "etc/timezone").read_text().strip() or None
    except OSError:
        return None


def drifted(root: Path) -> bool:
    """The marker says one zone and the box runs on another (a power cut soon after the zone was set,
    before /etc/localtime reached the disk; or timedatectl run by hand). Apply then sets it again."""
    try:
        want = (root / MARKER.relative_to("/")).read_text().strip()
    except OSError:
        return False
    running = os_zone(root)
    # A zone that cannot be read is no drift (a reload at every apply would not fix it; doctor
    # `timezone` says so)
    return bool(want) and running is not None and running != want


class Timezone:
    name = "timezone"

    def validate(self, cfg: Config) -> list[ConfigError]:
        return []                        # the name is checked in config.validate (zone_ok on this box)

    want: str | None = None              # the zone the configuration being applied sets

    def render(self, cfg: Config) -> dict[Path, str]:
        self.want = cfg.system.timezone
        if cfg.system.timezone is None:
            return {}
        return {MARKER: cfg.system.timezone + "\n"}

    def reload(self, changed: set[Path]) -> list[list[str]]:
        # Drift only when the configuration sets a zone; with `[system] timezone` removed an old
        # marker is inert (a zone set by hand is not turned back at every apply)
        if MARKER not in changed and not (self.want and drifted(ROOT)):
            return []
        # The firewall module's own reload (check modules/firewall.py) re-reads the ruleset; it only
        # runs when the ruleset file itself changed. A zone change alone must still put the time
        # rules on the new clock, so ask for the same load here — and not twice when both changed.
        if firewall.PATH in changed:
            return [[HELPER]]
        # The whole firewall reload, not only `nft -f`: loading the file empties every set, so the feeds
        # and the running timed actions go back in after it.
        return [[HELPER], *firewall.MODULE.reload({firewall.PATH})]


MODULE = Timezone()
