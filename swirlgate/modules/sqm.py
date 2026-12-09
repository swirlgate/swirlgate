"""sqm: [sqm] → /run/swirlgate/sqm.env for swirlgate-sqm.service (packaging/lib/sqm).

The model: cake on the uplink network's layer-2 device (its port, or bridge) for upload, and the
port's ingress redirected to ifb-<network> with a second cake for download. On a PPPoE uplink the
port carries the PPPoE frames, so the shaper sits below ppp-<network>: it is there from boot and
survives every redial. The flags: besteffort, triple-isolate, nat, split-gso; `wash` only on the
way in.

tc is not something networkd can do whole (no mirred filter), so a oneshot unit runs the script; it
remembers what it set up in /run/swirlgate-sqm.active, so a stop still finds the old device after the
section is gone.
"""
from __future__ import annotations

from pathlib import Path

from swirlgate.config import Config, ConfigError

PATH = Path("/run/swirlgate/sqm.env")
UNIT = "swirlgate-sqm.service"


class SqmModule:
    name = "sqm"

    def validate(self, cfg: Config) -> list[ConfigError]:
        return []

    def render(self, cfg: Config) -> dict[Path, str]:
        q = cfg.sqm
        if q is None or cfg.network(q.network) is None:
            return {}
        net = cfg.network(q.network)
        env = (f"DEV={net.link}\nIFB=ifb-{net.name}\nDOWN={q.download}\nUP={q.upload}\n"
               f"OVERHEAD={'' if q.overhead is None else q.overhead}\n")
        return {PATH: env}

    def reload(self, changed: set[Path]) -> list[list[str]]:
        # restart = stop (from the remembered state) + start (skipped by the unit's condition when
        # the section is gone).
        return [["systemctl", "restart", UNIT]] if PATH in changed else []


MODULE = SqmModule()
