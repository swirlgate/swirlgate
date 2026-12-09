"""[[vlan]]: 802.1Q VLANs as virtual ports."""
from pathlib import Path

from swirlgate import config
from swirlgate.modules import firewall, network

D = Path("/run/systemd/network")
BASE = '''
[[port]]
name = "lan1"
mac = "02:00:00:00:00:01"
[[port]]
name = "lan2"
mac = "02:00:00:00:00:02"
[[zone]]
name = "lan"
[[zone]]
name = "guest"
'''
TRUNK = BASE + '''
[[vlan]]
name = "guest"
port = "lan1"
id = 20
[[vlan]]
name = "cams"
port = "lan1"
id = 30
[[network]]
name = "guest"
ports = ["guest"]
address = "10.20.0.1/24"
zone = "guest"
'''


def _cfg(text):
    cfg, errors = config.loads(text)
    assert errors == [], errors
    return cfg


def _errs(text):
    return {e.path: e.message for e in config.loads(text)[1]}


def test_trunk_only_port():
    out = network.MODULE.render(_cfg(TRUNK))
    assert out[D / "25-swirlgate-guest.netdev"].endswith("[NetDev]\nName=guest\nKind=vlan\n\n[VLAN]\nId=20\n")
    trunk = out[D / "30-swirlgate-lan1.network"]
    assert "VLAN=guest\nVLAN=cams\n" in trunk and "ActivationPolicy=down" not in trunk
    assert "Address=" not in trunk
    assert "Name=guest" in out[D / "40-swirlgate-guest.network"] and "Address=10.20.0.1/24" in out[D / "40-swirlgate-guest.network"]
    assert "ActivationPolicy=down" in out[D / "30-swirlgate-cams.network"]      # a VLAN in no network is down


def test_untagged_network_plus_vlans_on_the_same_port():
    text = TRUNK + '[[network]]\nname = "lan"\nports = ["lan1"]\naddress = "100.64.0.1/24"\nzone = "lan"\n'
    out = network.MODULE.render(_cfg(text))
    assert D / "30-swirlgate-lan1.network" not in out
    lan = out[D / "40-swirlgate-lan.network"]
    assert "Address=100.64.0.1/24" in lan and "VLAN=guest\nVLAN=cams" in lan


def test_vlan_bridged_with_a_port():
    text = TRUNK.replace('ports = ["guest"]', 'ports = ["guest", "lan2"]')
    out = network.MODULE.render(_cfg(text))
    assert "Kind=bridge" in out[D / "20-swirlgate-br-guest.netdev"]
    assert "Bridge=br-guest" in out[D / "30-swirlgate-guest.network"]
    assert "Bridge=br-guest" in out[D / "30-swirlgate-lan2.network"]


def test_firewall_sees_the_vlan_device():
    nft = firewall.MODULE.render(_cfg(TRUNK))[firewall.PATH]
    assert 'iifname "guest" jump input_guest' in nft


def test_round_trip():
    cfg = _cfg(TRUNK)
    again = _cfg(config.dumps(cfg))
    assert again.vlans == cfg.vlans


def test_validation():
    bad = TRUNK.replace("id = 20", "id = 4095")
    assert "vlan[0].id" in _errs(bad)
    assert "vlan[0].port" in _errs(TRUNK.replace('port = "lan1"\nid = 20', 'port = "lan9"\nid = 20'))
    assert "vlan[1].name" in _errs(TRUNK.replace('name = "cams"', 'name = "lan2"'))
    assert any("twice" in m for m in _errs(TRUNK.replace("id = 30", "id = 20")).values())
    bridged_trunk = TRUNK + '[[network]]\nname = "lan"\nports = ["lan1", "lan2"]\naddress = "100.64.0.1/24"\nzone = "lan"\n'
    assert "cannot be bridged" in _errs(bridged_trunk).get("network[1].ports", "")
    two_nets = TRUNK + '[[network]]\nname = "g2"\nports = ["guest"]\nzone = "lan"\nproto = "none"\n'
    assert "already in network" in _errs(two_nets).get("network[1].ports", "")
    wg = TRUNK + '[[wireguard]]\nname = "wg0"\naddress = "10.9.0.1/24"\nzone = "lan"\n'
    assert _errs(wg.replace('name = "cams"', 'name = "wg0"')).get("wireguard[0].name") == "already a port or network device"
