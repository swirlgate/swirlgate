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
    from swirlgate.modules import (backup, brain_proxy, console_tls, crowdsec, dhcp, doh, firewall, hostname, ipsec,
                                   journal_export, keymap, logs, network, netflow, mdns, ntp,
                                   openvpn, pppoe, sqm, ssh_keys, suricata, timezone, zeek)
    # doh before dhcp: when both files change, the proxy is up before dnsmasq sends it the first query.
    # hostname first: services restarted below (dnsmasq, avahi) pick up the new name.
    # timezone right after: the clock changes before anything reads it (the firewall reload it asks
    # for re-reads the time rules on the new zone). keymap next: nothing depends on it.
    # ipsec after network: the xfrm interfaces must exist before strongSwan is started with
    # start_action = start, and networkctl reload comes first in the command list.
    # brain_proxy after network and firewall: squid binds the link's address, and the rule that lets
    # the brain in comes first.
    return [hostname.MODULE, timezone.MODULE, keymap.MODULE, network.MODULE, ipsec.MODULE, firewall.MODULE, doh.MODULE, dhcp.MODULE, ntp.MODULE, brain_proxy.MODULE, pppoe.MODULE,
            sqm.MODULE, netflow.MODULE, mdns.MODULE, journal_export.MODULE, ssh_keys.MODULE, suricata.MODULE,
            zeek.MODULE, crowdsec.MODULE, openvpn.MODULE, backup.MODULE, console_tls.MODULE,
            logs.MODULE]   # logs last: its tune restarts journald and may stop/start the add-ons
