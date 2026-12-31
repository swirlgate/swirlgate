"""multiwan: [multiwan] and the uplinks' own keys → /run/swirlgate/multiwan-settings.json for swirlgate-multiwan.service.

The file is a pure function of the config: the uplinks (device, routing table, mark, weight, rank), the networks
pinned to one, the mode and the probe settings. What depends on which uplink is alive (the nft table, the rules,
the main table's defaults) is the service's and is rebuilt from this file, the kernel and the probes every time it
starts (swirlgate/multiwan.py); nothing of it is part of an apply or a rollback. The unit is restarted when this file
changes or goes away, and its ExecStopPost removes what it made only in the second case.

The other files a multi-uplink box needs are the ordinary modules' own: the uplinks' tables in modules/network.py
and modules/pppoe.py, the reverse-path check in modules/firewall.py."""
from __future__ import annotations

import json
from pathlib import Path

from swirlgate import config, multiwan, netparse
from swirlgate.config import Config, ConfigError

PATH = Path("/run/swirlgate/multiwan-settings.json")
UNIT = "swirlgate-multiwan.service"


def settings(cfg: Config) -> dict | None:
    if not config.multiwan_on(cfg):
        return None
    mw = cfg.multiwan
    order = {n.name: rank for rank, n in enumerate(config.uplink_order(cfg))}
    doc = {
        "format": multiwan.SETTINGS_FORMAT,
        "mode": mw.mode, "sticky": mw.sticky,
        "probe": {"targets": list(mw.probe_targets), "interval": mw.probe_interval,
                  "down_after": mw.down_after, "up_after": mw.up_after,
                  **({"restricted_interval": mw.restricted_probe_interval} if any(n.restricted for n in config.uplinks(cfg)) else {})},
        "mask": config.MULTIWAN_MASK, "block_mark": config.MULTIWAN_BLOCK_MARK,
        "uplinks": [{"name": n.name, "device": n.device, "link": n.link, "kind": n.proto if n.proto in ("pppoe", "dhcp") else "static",
                     "table": config.uplink_table(cfg, n.name), "mark": config.uplink_mark(cfg, n.name),
                     "weight": config.uplink_weight(n), "priority": order[n.name],
                     **({"restricted": True} if n.restricted else {})}
                    for n in config.uplinks(cfg)],
        "pins": [{"network": n.name, "device": n.device, "uplink": n.uplink, "fallback": n.fallback or "any"}
                 for n in cfg.networks if n.uplink is not None],
    }
    # A tunnel's own uplink comes first: it is about one connection of the box's, and no rule of the admin's is meant
    # to catch that one (validation refuses a rule that would send it elsewhere).
    rules = [{**_rule(cfg, r), "own": True, "label": config.tunnel_rule_label(cfg, r.name)}
             for r in config.multiwan_tunnel_rules(cfg)] + [_rule(cfg, r) for r in mw.rule]
    if rules:
        doc["rules"] = rules
    return doc


def _rule(cfg: Config, r: config.MultiwanRule) -> dict:
    """One rule as the service reads it: a network is its device, a [[host]] its MAC (a device is its MAC, so a new
    lease changes nothing), the fallback is settled."""
    out: dict = {"name": r.name, "uplinks": config.multiwan_rule_uplinks(r), "fallback": config.multiwan_rule_fallback(r)}
    if r.network is not None:
        out["src_dev"] = cfg.network(r.network).device
    mac = r.src_mac if r.host is None else next(h.mac for h in cfg.hosts if h.name == r.host)
    if mac is not None:
        out["src_mac"] = mac.lower()
    # The addresses as validation read them and not as they were written: nft reads the prefix length /024 as octal
    for key, values in (("src_ip", [r.src_ip] if r.src_ip else None), ("dest", config.multiwan_dests(r.dest))):
        if values:
            out[key] = ", ".join(netparse.net_text(netparse.parse_net(v)) for v in values)
    for key in ("proto", "dest_port"):
        if getattr(r, key) is not None:
            out[key] = getattr(r, key)
    if r.domains:
        out["domains"] = list(r.domains)
    return out


class Multiwan:
    name = "multiwan"

    def validate(self, cfg: Config) -> list[ConfigError]:
        return []

    def render(self, cfg: Config) -> dict[Path, str]:
        doc = settings(cfg)
        return {PATH: json.dumps(doc, indent=2, sort_keys=True) + "\n"} if doc is not None else {}

    def reload(self, changed: set[Path]) -> list[list[str]]:
        # restart also covers removal: the unit's ConditionPathExists keeps it from coming back, and its
        # ExecStopPost takes away what it made once the file is gone
        # The servers file dnsmasq reads belongs to this feature: made again after the settings changed, whatever swept or
        # rewrote what it stood next to.
        return [["systemctl", "restart", UNIT], ["python3", "-m", "swirlgate.uplink_dns"]] if PATH in changed else []


MODULE = Multiwan()
