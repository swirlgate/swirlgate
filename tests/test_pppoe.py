"""proto = "pppoe": pppd options, the port without addresses, MSS clamping, one default route."""
from pathlib import Path

from swirlgate import config
from swirlgate.modules import firewall, network, pppoe

D = Path("/run/systemd/network")
BASE = '''
[[port]]
name = "lan1"
mac = "02:00:00:00:00:01"
[[port]]
name = "lan2"
mac = "02:00:00:00:00:02"
[[zone]]
name = "wan"
masquerade = true
[[zone]]
name = "lan"
[[forwarding]]
src = "lan"
dest = "wan"
[[network]]
name = "lan"
ports = ["lan2"]
address = "192.168.9.1/24"
zone = "lan"
'''
WAN = '[[network]]\nname = "wan"\nports = ["lan1"]\nproto = "pppoe"\nusername = "user@isp.example"\nzone = "wan"\n'


def _cfg(text):
    cfg, errors = config.loads(text)
    assert errors == [], errors
    return cfg


def _errs(text):
    cfg, errors = config.loads(text)
    from swirlgate.modules import all_modules
    return [str(e) for e in errors + [e for m in all_modules() for e in m.validate(cfg)]]


def test_options():
    text = pppoe.MODULE.render(_cfg(BASE + WAN))[pppoe.PATH]
    lines = text.splitlines()
    for want in ("plugin pppoe.so", "nic-lan1", "ifname ppp-wan", 'user "user@isp.example"',
                 "file /etc/swirlgate/pppoe.secret", "defaultroute", "replacedefaultroute", "persist",
                 "maxfail 0", "mtu 1492", "mru 1492", "noipv6", "hide-password"):
        assert want in lines, want
    assert "password" not in text.replace("hide-password", "").replace("pppoe.secret", "")


def test_mtu_and_vlan():
    text = BASE + WAN.replace('zone = "wan"', 'zone = "wan"\nmtu = 1480').replace('["lan1"]', '["isp"]') + \
        '[[vlan]]\nname = "isp"\nport = "lan1"\nid = 35\n'
    cfg = _cfg(text)
    opts = pppoe.MODULE.render(cfg)[pppoe.PATH]
    assert "nic-isp" in opts and "mtu 1480" in opts
    out = network.MODULE.render(cfg)
    assert "VLAN=isp" in out[D / "30-swirlgate-lan1.network"]                 # lan1 is the trunk
    port = out[D / "40-swirlgate-wan.network"]
    assert "Name=isp" in port and "Address=" not in port and "DHCP" not in port


def test_network_unit_has_no_address():
    unit = network.MODULE.render(_cfg(BASE + WAN))[D / "40-swirlgate-wan.network"]
    assert "Name=lan1" in unit and "Name=ppp-wan" not in unit
    assert "Address=" not in unit and "IPv4Forwarding" not in unit


# --- IPv6 over PPPoE  ----------------------------------------------------

WAN6 = WAN.replace('zone = "wan"', 'zone = "wan"\nipv6 = "dhcpv6"\n')


def test_pppoe_with_ipv6_lets_pppd_negotiate_v6():
    lines = pppoe.MODULE.render(_cfg(BASE + WAN6))[pppoe.PATH].splitlines()
    assert "+ipv6" in lines and "ipv6cp-accept-local" in lines
    assert "noipv6" not in lines
    # the rest of the file is untouched
    for want in ("defaultroute", "replacedefaultroute", "persist", "hide-password"):
        assert want in lines


def test_pppoe_ppp_device_unit_carries_the_dhcpv6_lines():
    out = network.MODULE.render(_cfg(BASE + WAN6))
    unit = out[D / "40-swirlgate-ppp-wan.network"]
    assert "Name=ppp-wan\n" in unit
    assert "DHCP=ipv6\n" in unit and "IPv6AcceptRA=yes\n" in unit and "IPv6Forwarding=yes\n" in unit
    assert "PrefixDelegationHint=::/56\n" in unit and "UseDelegatedPrefix=yes\n" in unit
    assert "DHCPv6Client=always\n" in unit
    assert "KeepConfiguration=static\n" in unit          # pppd owns the v4 address on that device
    assert "UseDNS=no\n" in unit                          # twice: [DHCPv6] and [IPv6AcceptRA]
    assert unit.count("UseDNS=no") == 2
    # the port's own unit stays the PPPoE carrier unit
    port = out[D / "40-swirlgate-wan.network"]
    assert "Name=lan1" in port and "LinkLocalAddressing=no\nIPv6AcceptRA=no\n" in port
    assert "40-swirlgate-ppp-wan.network" not in [p.name for p in
                                              network.MODULE.render(_cfg(BASE + WAN))]


def test_pppoe_pd_length_and_the_delegated_inside_points_at_ppp():
    text = BASE.replace('name = "lan"\nports = ["lan2"]',
                        'name = "lan"\nports = ["lan2"]\nipv6 = "delegated"\nsubnet_id = 3') + \
        WAN6.replace('zone = "wan"\n', 'zone = "wan"\npd_length = 52\n')
    out = network.MODULE.render(_cfg(text))
    assert "PrefixDelegationHint=::/52\n" in out[D / "40-swirlgate-ppp-wan.network"]
    lan = out[D / "40-swirlgate-lan.network"]
    assert "UplinkInterface=ppp-wan\n" in lan          # Config.v6_uplink().device is the ppp device



def test_firewall_uses_the_ppp_device_and_clamps_mss():
    nft = firewall.MODULE.render(_cfg(BASE + WAN))[firewall.PATH]
    assert 'iifname "ppp-wan" jump input_wan' in nft
    assert 'oifname "ppp-wan" masquerade' in nft
    assert "type filter hook forward priority mangle; policy accept;" in nft
    assert 'oifname "ppp-wan" tcp flags & (syn | rst) == syn tcp option maxseg size set rt mtu' in nft
    assert 'iifname "ppp-wan" tcp flags & (syn | rst) == syn tcp option maxseg size set rt mtu' in nft
    assert "maxseg" not in firewall.MODULE.render(_cfg(BASE))[firewall.PATH]


def test_no_pppoe_no_file():
    assert pppoe.MODULE.render(_cfg(BASE)) == {}
    assert pppoe.MODULE.reload({pppoe.PATH}) == [["systemctl", "restart", "swirlgate-pppoe.service"]]


def test_round_trip():
    cfg = _cfg(BASE + WAN.replace('zone = "wan"', 'zone = "wan"\nmtu = 1480'))
    again = _cfg(config.dumps(cfg))
    assert again.network("wan").username == "user@isp.example" and again.network("wan").mtu == 1480


def test_validation():
    assert any("username" in e for e in _errs(BASE + WAN.replace('username = "user@isp.example"\n', "")))
    assert any("username" in e for e in _errs(BASE + WAN.replace("user@isp.example", "a b")))
    assert any(".mtu" in e for e in _errs(BASE + WAN.replace('zone = "wan"', 'zone = "wan"\nmtu = 1500')))
    assert any("exactly one port" in e for e in _errs(BASE + WAN.replace('["lan1"]', '["lan1", "lan3"]')
                                                     + '[[port]]\nname = "lan3"\nmac = "02:00:00:00:00:03"\n'))
    assert any("only for proto" in e for e in _errs(BASE.replace('zone = "lan"\n', 'zone = "lan"\nusername = "x"\n', 1)))
    gw = BASE.replace('address = "192.168.9.1/24"', 'address = "192.168.9.1/24"\ngateway = "192.168.9.254"') + WAN
    assert any("only one network may have a gateway" in e for e in _errs(gw))
    assert any("address" in e for e in _errs(BASE + WAN.replace('zone = "wan"', 'zone = "wan"\naddress = "203.0.113.4/32"')))


def test_apply_refuses_a_kernel_without_pppoe():
    import subprocess

    import pytest

    from swirlgate import apply
    files = {pppoe.PATH: "plugin pppoe.so\n"}

    def no_module(argv):
        return subprocess.CompletedProcess(argv, 1 if argv[0] == "modprobe" else 0, "", "")
    with pytest.raises(apply.ApplyError, match="no PPPoE support"):
        apply.check(files, no_module)
    apply.check(files, lambda argv: subprocess.CompletedProcess(argv, 0, "", ""))


def test_a_stopped_pppd_is_not_a_failed_unit():
    """pppd exits 5 on SIGTERM; the unit counts it as success, so an uplink moved off PPPoE does not
    leave swirlgate-pppoe.service failed."""
    from pathlib import Path
    unit = (Path(__file__).resolve().parent.parent / "packaging/systemd/swirlgate-pppoe.service").read_text()
    assert "\nSuccessExitStatus=5\n" in unit
