"""sqm: [sqm] → /run/swirlgate/sqm.env for swirlgate-sqm.service (packaging/lib/sqm).

With several uplinks ([multiwan]) `[[sqm.also]]` shapes each further one the same way, with its own rates: a
`sqm-<network>.env` beside the first file, one shaper (and one ifb-<network>) each.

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
        out = {PATH: _env(cfg, q)}
        # one more shaper per further uplink (swirlgate-sqm starts one for each sqm-<network>.env beside the first)
        for x in q.also:
            if cfg.network(x.network) is not None:
                out[extra_path(x.network)] = _env(cfg, x)
        return out

    def reload(self, changed: set[Path]) -> list[list[str]]:
        # restart = stop (from the remembered state) + start (skipped by the unit's condition when
        # the section is gone); a further uplink's file changing or going away is the same restart.
        mine = PATH in changed or any(p.parent == PATH.parent and p.name.startswith("sqm-") and p.suffix == ".env"
                                      for p in changed)
        return [["systemctl", "restart", UNIT]] if mine else []


def extra_path(network: str) -> Path:
    return PATH.parent / f"sqm-{network}.env"


def _env(cfg: Config, q) -> str:
    net = cfg.network(q.network)
    return (f"DEV={net.link}\nIFB=ifb-{net.name}\nDOWN={q.download}\nUP={q.upload}\n"
            f"OVERHEAD={'' if q.overhead is None else q.overhead}\n")


MODULE = SqmModule()
