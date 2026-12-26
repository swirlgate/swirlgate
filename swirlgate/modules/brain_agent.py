"""brain_agent: `[brain.model]` → the unit's half of where the brain's agent may connect (swirlgate/brain_egress.py; the
ruleset's half is modules/firewall.py), and the name to look up when the model is given by name.

systemd has read its units before the early boot renders the drop-in, so it also needs the reload of apply.boot_state."""
from __future__ import annotations

from pathlib import Path

from swirlgate import brain_egress
from swirlgate.config import Config, ConfigError


class BrainAgent:
    name = "brain_agent"

    def validate(self, cfg: Config) -> list[ConfigError]:
        return []

    def render(self, cfg: Config) -> dict[Path, str]:
        if cfg.brain is None:
            return {}                   # the unit alone denies every address
        files = {brain_egress.DROPIN: brain_egress.dropin(cfg)}
        name = brain_egress.name_file(cfg)
        return files if name is None else files | {brain_egress.NAME_FILE: name}

    def reload(self, changed: set[Path]) -> list[list[str]]:
        cmds = []
        if brain_egress.DROPIN in changed:
            # try-restart leaves an agent that is stopped down, but fails where its package is not installed
            cmds += [["systemctl", "daemon-reload"],
                     ["sh", "-c", f"if systemctl cat {brain_egress.AGENT_UNIT} >/dev/null 2>&1; then "
                                  f"systemctl try-restart {brain_egress.AGENT_UNIT}; fi"]]
        if brain_egress.NAME_FILE in changed:
            # Not waited for: an apply does not wait for a name server. Without the file the unit's condition skips it.
            cmds.append(["systemctl", "start", "--no-block", brain_egress.UNIT])
        return cmds


MODULE = BrainAgent()
