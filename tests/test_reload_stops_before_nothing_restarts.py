"""A unit that the apply stops because its config file is gone is not restarted first: a restart of a unit whose start
condition just stopped holding is a second, pointless transition, and it shows in the journal as a start that failed."""
from pathlib import Path

import pytest

from swirlgate import apply
from swirlgate.modules import dhcp, doh, suricata, zeek

UNITS = [
    (Path("/run/swirlgate/dnsmasq.conf"), "swirlgate-dnsmasq.service", dhcp.MODULE),
    (Path("/run/swirlgate/dnscrypt-proxy.toml"), "swirlgate-doh.service", doh.MODULE),
    (Path("/run/swirlgate/suricata.yaml"), "swirlgate-suricata.service", suricata.MODULE),
    (Path("/run/swirlgate/zeek/on"), "swirlgate-zeek.service", zeek.MODULE),
]


@pytest.mark.parametrize("path,unit,module", UNITS)
def test_a_unit_whose_file_goes_is_stopped_and_not_restarted(path, unit, module):
    cmds = apply.reload_commands(set(), {path}, modules=[module])
    assert ["systemctl", "stop", unit] in cmds
    assert not [c for c in cmds if c[:2] in (["systemctl", "restart"], ["systemctl", "try-restart"]) and c[-1] == unit]


def test_a_unit_whose_file_changes_is_still_restarted():
    cmds = apply.reload_commands({Path("/run/swirlgate/dnsmasq.conf")}, set(), modules=[dhcp.MODULE])
    assert ["systemctl", "restart", "swirlgate-dnsmasq.service"] in cmds
    assert ["systemctl", "stop", "swirlgate-dnsmasq.service"] not in cmds
