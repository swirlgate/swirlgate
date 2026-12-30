"""The module protocol and registry.

The core knows nothing about ports, zones or DHCP. A module owns some config sections and turns
them into files the system reads. Rendering is a pure function of the config — no reads of the
running system — so every renderer is tested against golden files without root.
"""
from __future__ import annotations

from pathlib import Path
from typing import Protocol

from swirlgate.config import Config, ConfigError


class Module(Protocol):
    name: str

    def validate(self, cfg: Config) -> list[ConfigError]:
        """Problems only this module knows about (the shared schema is checked in config.py)."""

    def render(self, cfg: Config) -> dict[Path, str]:
        """Absolute path → file content. Paths live under /run; the core installs them."""

    def reload(self, changed: set[Path]) -> list[list[str]]:
        """Commands (argv lists) that make the running system pick up the changed files."""


def all_modules() -> list[Module]:
    # Imported here so a broken module does not break `import swirlgate.modules`.
    from swirlgate.modules import (alert_stamp, backup, brain_agent, console_tls, crowdsec, ddns, dhcp, doh, firewall, hostname, ipsec,
                                   journal_export, keymap, logs, metrics, module_lock, multiwan, network, netflow, mdns, ntp,
                                   openvpn, pppoe, sqm, ssh_keys, suricata, timezone, unbound, upnp, ups, zeek)
    # doh before dhcp: when both files change, the proxy is up before dnsmasq sends it the first query.
    # unbound before dhcp for the same reason.
    # hostname first: services restarted below (dnsmasq, avahi) pick up the new name.
    # timezone right after: the clock changes before anything reads it (the firewall reload it asks
    # for re-reads the time rules on the new zone). keymap next: nothing depends on it.
    # ipsec after network: the xfrm interfaces must exist before strongSwan is started with
    # start_action = start, and networkctl reload comes first in the command list.
    # multiwan after network, firewall and pppoe: its service reads the units' devices and tables, and it replaces the
    # table it owns without waiting for them.
    # upnp after firewall: its restart runs once the rule set is loaded and its chains are empty again
    # (the engine reads its lease file at start).
    # metrics after firewall: the exporters restart once the rules that say who may ask them are loaded.
    # brain_agent after firewall: the agent restarts once the rules that hold it are loaded; and after dhcp, whose
    # dnsmasq answers for the model's name.
    # alert_stamp after suricata: what it starts follows the log of an engine that is up already.
    return [hostname.MODULE, timezone.MODULE, keymap.MODULE, network.MODULE, ipsec.MODULE, firewall.MODULE, doh.MODULE, unbound.MODULE, dhcp.MODULE, ntp.MODULE, brain_agent.MODULE, pppoe.MODULE,
            sqm.MODULE, multiwan.MODULE, netflow.MODULE, mdns.MODULE, upnp.MODULE, journal_export.MODULE, ssh_keys.MODULE, suricata.MODULE, alert_stamp.MODULE,
            zeek.MODULE, crowdsec.MODULE, openvpn.MODULE, ups.MODULE, backup.MODULE, console_tls.MODULE, ddns.MODULE, metrics.MODULE,
            # logs after every add-on: its tune restarts journald and may stop/start them. module_lock last of all: nothing
            # that comes after it could have the kernel load a module
            logs.MODULE, module_lock.MODULE]
