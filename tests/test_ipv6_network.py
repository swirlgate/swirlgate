"""IPv6 in the networkd units (dev/V6.md, "networkd"): one unit per ipv6 mode, the ULA
arithmetic, the delegated unit's uplink, IPv6 routes and WireGuard. The off case is the golden guard
in test_render_network.py."""
from pathlib import Path

from swirlgate import config
from swirlgate.modules import network

D = Path("/run/systemd/network")

BASE = '''
[[port]]
name = "lan1"
mac = "02:00:00:00:00:01"
[[port]]
name = "lan2"
mac = "02:00:00:00:00:02"
[[port]]
name = "lan3"
mac = "02:00:00:00:00:03"
[[zone]]
name = "wan"
[[zone]]
name = "lan"
[[forwarding]]
src = "lan"
dest = "wan"
[[network]]
name = "lan"
ports = ["lan3"]
address = "192.168.9.1/24"
zone = "lan"
'''

WAN_STATIC = ('[[network]]\nname = "wan"\nports = ["lan1"]\naddress = "100.64.0.2/30"\n'
              'zone = "wan"\n')


def _cfg(text: str) -> config.Config:
    cfg, errors = config.loads(text)
    assert errors == [], errors
    return cfg


def _unit(text: str, name: str = "wan") -> str:
    return network.MODULE.render(_cfg(text))[D / f"40-swirlgate-{name}.network"]


def _body(unit: str, section: str) -> list[str]:
    """The key lines of one section of a rendered unit."""
    out, current = [], None
    for line in unit.splitlines():
        if line.startswith("["):
            current = line[1:-1]
        elif current == section and line and not line.startswith("#"):
            out.append(line)
    assert out or section not in unit, f"no [{section}] keys"
    return out


# --- dhcpv6: the uplink --------------------------------------------------------------------------

def test_dhcpv6_on_a_static_v4_uplink():
    unit = _unit(BASE + WAN_STATIC + 'ipv6 = "dhcpv6"\n')
    assert _body(unit, "Network") == [
        "Address=100.64.0.2/30", "ConfigureWithoutCarrier=yes", "IPv4Forwarding=yes",
        "DHCP=ipv6", "LinkLocalAddressing=ipv6", "IPv6AcceptRA=yes", "IPv6Forwarding=yes"]
    assert _body(unit, "DHCPv6") == ["PrefixDelegationHint=::/56", "UseDelegatedPrefix=yes", "UseDNS=no"]
    assert _body(unit, "IPv6AcceptRA") == ["DHCPv6Client=always", "UseDNS=no"]
    assert "LinkLocalAddressing=no" not in unit and "IPv6AcceptRA=no" not in unit


def test_dhcpv6_with_v4_dhcp_is_one_client():
    unit = _unit(BASE + '[[network]]\nname = "wan"\nports = ["lan1"]\nproto = "dhcp"\nzone = "wan"\n'
                       'ipv6 = "dhcpv6"\n')
    assert _body(unit, "Network") == ["DHCP=yes", "IPv4Forwarding=yes", "LinkLocalAddressing=ipv6",
                                      "IPv6AcceptRA=yes", "IPv6Forwarding=yes"]


def test_pd_length_hint():
    unit = _unit(BASE + '[[network]]\nname = "wan"\nports = ["lan1"]\nproto = "dhcp"\nzone = "wan"\n'
                       'ipv6 = "dhcpv6"\npd_length = 48\n')
    assert "PrefixDelegationHint=::/48\n" in unit


# --- static: an ISP range, or an inside /64 ------------------------------------------------------

def test_static_uplink():
    unit = _unit(BASE + WAN_STATIC + 'ipv6 = "static"\naddress6 = "2001:db8:0:1::2/64"\n'
                                     'gateway6 = "2001:db8:0:1::1"\n')
    assert _body(unit, "Network") == [
        "Address=100.64.0.2/30", "ConfigureWithoutCarrier=yes", "IPv4Forwarding=yes",
        "Address=2001:db8:0:1::2/64", "Gateway=2001:db8:0:1::1",
        "LinkLocalAddressing=ipv6", "IPv6AcceptRA=no", "IPv6Forwarding=yes"]
    assert "[IPv6SendRA]" not in unit


def test_static_link_local_gateway():
    unit = _unit(BASE + WAN_STATIC + 'ipv6 = "static"\naddress6 = "2001:db8:0:1::2/64"\n'
                                     'gateway6 = "fe80::1"\n')
    assert "Gateway=fe80::1\n" in unit


def test_static_inside_announces_its_prefix():
    unit = _unit(BASE + WAN_STATIC + '[[network]]\nname = "srv"\nports = ["lan2"]\n'
                                     'address = "192.168.5.1/24"\nzone = "lan"\n'
                                     'ipv6 = "static"\naddress6 = "2001:db8:0:10::1/64"\n', "srv")
    assert _body(unit, "Network") == [
        "Address=192.168.5.1/24", "ConfigureWithoutCarrier=yes", "IPv4Forwarding=yes",
        "Address=2001:db8:0:10::1/64", "LinkLocalAddressing=ipv6", "IPv6AcceptRA=no",
        "IPv6SendRA=yes", "IPv6Forwarding=yes"]
    assert _body(unit, "IPv6Prefix") == ["Prefix=2001:db8:0:10::/64"]
    assert _body(unit, "IPv6SendRA") == ["EmitDNS=no", "EmitDomains=no"]   # no [dhcp.srv]


# --- delegated: one /64 of the PD, plus the ULA one ----------------------------------------------

PD = '[[network]]\nname = "wan"\nports = ["lan1"]\nproto = "dhcp"\nzone = "wan"\nipv6 = "dhcpv6"\n'
HOME = ('[[network]]\nname = "home"\nports = ["lan2"]\naddress = "192.168.7.1/24"\nzone = "lan"\n'
        'ipv6 = "delegated"\nsubnet_id = {}')


def test_delegated_with_a_delegating_uplink():
    unit = _unit(BASE + PD + HOME.format(1), "home")
    assert _body(unit, "Network") == [
        "Address=192.168.7.1/24", "ConfigureWithoutCarrier=yes", "IPv4Forwarding=yes",
        "LinkLocalAddressing=ipv6", "IPv6AcceptRA=no", "DHCPPrefixDelegation=yes",
        "IPv6SendRA=yes", "IPv6Forwarding=yes"]
    assert _body(unit, "DHCPPrefixDelegation") == [
        "UplinkInterface=lan1", "SubnetId=1", "Announce=yes", "Assign=yes", "Token=::1"]
    assert _body(unit, "IPv6SendRA") == ["EmitDNS=no", "EmitDomains=no"]
    assert "[IPv6Prefix]" not in unit          # no ULA: only the delegated /64 is announced


def test_delegated_without_subnet_id_lets_networkd_pick():
    unit = _unit(BASE + PD + '[[network]]\nname = "home"\nports = ["lan2"]\n'
                             'address = "192.168.7.1/24"\nzone = "lan"\nipv6 = "delegated"\n', "home")
    assert _body(unit, "DHCPPrefixDelegation") == ["UplinkInterface=lan1", "Announce=yes",
                                                   "Assign=yes", "Token=::1"]


def test_delegated_ula_only():
    """No dhcpv6 uplink: the network speaks ULA alone, so there is no uplink to delegate from."""
    unit = _unit('[ipv6]\nula_prefix = "fd12:3456:789a::/48"\n' + BASE + HOME.format(1), "home")
    assert "DHCPPrefixDelegation=yes" not in unit
    assert "[DHCPPrefixDelegation]" not in unit
    assert "Address=fd12:3456:789a:1::1/64\n" in unit
    assert _body(unit, "IPv6Prefix") == ["Prefix=fd12:3456:789a:1::/64"]


def test_ula_arithmetic():
    """subnet_id is the 16 bits after the /48 — computed with ipaddress, not by joining strings."""
    want = {0: "fd12:3456:789a::", 1: "fd12:3456:789a:1::", 255: "fd12:3456:789a:ff::",
            65535: "fd12:3456:789a:ffff::"}
    for sid, prefix in want.items():
        unit = _unit('[ipv6]\nula_prefix = "fd12:3456:789a::/48"\n' + BASE + PD + HOME.format(sid), "home")
        assert f"Address={prefix}1/64\n" in unit, sid
        assert f"Prefix={prefix}/64\n" in unit, sid
        assert f"SubnetId={sid}\n" in unit, sid


def test_uplink_name_for_a_bridged_and_a_vlan_uplink():
    # a bridged uplink: the PD is asked for on br-wan; a VLAN uplink: on the VLAN device.
    bridged = BASE + '[[port]]\nname = "lan4"\nmac = "02:00:00:00:00:04"\n' + \
        '[[network]]\nname = "wan"\nports = ["lan1", "lan2"]\nproto = "dhcp"\nzone = "wan"\n' \
        'ipv6 = "dhcpv6"\n' + HOME.format(7).replace('["lan2"]', '["lan4"]')
    assert "UplinkInterface=br-wan\n" in _unit(bridged, "home")
    vlan = BASE + ('[[vlan]]\nname = "isp"\nport = "lan1"\nid = 35\n'
                   '[[network]]\nname = "wan"\nports = ["isp"]\nproto = "dhcp"\n'
                   'zone = "wan"\nipv6 = "dhcpv6"\n') + HOME.format(7)
    assert "UplinkInterface=isp\n" in _unit(vlan, "home")


def test_rdnss_when_the_network_has_dhcp():
    unit = _unit(BASE + PD + HOME.format(2) + '\n[dhcp.home]\nstart = 100\nlimit = 50\n', "home")
    assert _body(unit, "IPv6SendRA") == ["EmitDNS=yes", "DNS=_link_local", "EmitDomains=no"]


# --- routes, ports and trunks ---------------------------------------------------------------------

def test_ipv6_route_goes_to_the_network_holding_the_via():
    text = BASE + WAN_STATIC.replace('zone = "wan"', 'zone = "wan"\nipv6 = "static"\n'
                                                     'address6 = "2001:db8:0:1::2/64"\n'
                                                     'gateway6 = "2001:db8:0:1::1"') + \
        '[[route]]\ntarget = "2001:db8:2000::/48"\nvia = "2001:db8:0:1::9"\n'
    out = network.MODULE.render(_cfg(text))
    wan = out[D / "40-swirlgate-wan.network"]
    assert _body(wan, "Route") == ["Destination=2001:db8:2000::/48", "Gateway=2001:db8:0:1::9"]
    assert "[Route]" not in out[D / "40-swirlgate-lan.network"]


def test_bridge_ports_and_trunks_stay_silent_on_v6():
    """Only the layer 3 device speaks IPv6: the bridge port and the VLAN trunk keep the old lines."""
    text = ('[[port]]\nname = "lan1"\nmac = "02:00:00:00:00:01"\n'
            '[[port]]\nname = "lan2"\nmac = "02:00:00:00:00:02"\n'
            '[[port]]\nname = "lan3"\nmac = "02:00:00:00:00:03"\n'
            '[[vlan]]\nname = "trunk3"\nport = "lan3"\nid = 40\n'
            '[[zone]]\nname = "lan"\n'
            '[[network]]\nname = "srv"\nports = ["lan1", "lan2"]\naddress = "192.168.50.1/24"\n'
            'zone = "lan"\nipv6 = "static"\naddress6 = "2001:db8:0:10::1/64"\n')
    out = network.MODULE.render(_cfg(text))
    for port in ("lan1", "lan2"):
        assert "LinkLocalAddressing=no\nIPv6AcceptRA=no\n" in out[D / f"30-swirlgate-{port}.network"], port
    assert "LinkLocalAddressing=no\nIPv6AcceptRA=no\n" in out[D / "30-swirlgate-lan3.network"]   # the trunk
    assert "IPv6SendRA=yes" in out[D / "40-swirlgate-srv.network"]


# --- WireGuard -----------------------------------------------------------------------------------

WG = ('[[wireguard]]\nname = "wg0"\nzone = "lan"\naddress = "10.8.0.1/24"\n')


def test_wireguard_with_and_without_address6():
    out = network.MODULE.render(_cfg(BASE + WG))
    assert _body(out[D / "50-swirlgate-wg0.network"], "Network") == ["Address=10.8.0.1/24",
                                                                 "IPv4Forwarding=yes"]
    out = network.MODULE.render(_cfg(BASE + WG + 'address6 = "fd00:8::1/64"\n'))
    assert _body(out[D / "50-swirlgate-wg0.network"], "Network") == [
        "Address=10.8.0.1/24", "Address=fd00:8::1/64", "IPv4Forwarding=yes", "IPv6Forwarding=yes"]


# --- a config that never heard of IPv6 -----------------------------------------------------------

def test_absent_ipv6_keys_render_the_old_files():
    out = network.MODULE.render(_cfg(BASE + WAN_STATIC))
    for name in ("wan", "lan"):
        unit = out[D / f"40-swirlgate-{name}.network"]
        assert unit.endswith("LinkLocalAddressing=no\nIPv6AcceptRA=no\n"), name
        assert "IPv6" not in unit.replace("IPv6AcceptRA=no", "")


def test_global_v6_forwarding_only_with_ipv6():
    """Linux routes IPv6 only with net.ipv6.conf.all.forwarding: a networkd.conf drop-in + sysctl."""
    from swirlgate import config
    from swirlgate.modules import network
    from tests.conftest import EXAMPLE
    cfg, _ = config.loads(EXAMPLE.read_text())
    assert network.NETWORKD_CONF not in network.MODULE.render(cfg)
    cfg.network("wan").ipv6 = "dhcpv6"
    out = network.MODULE.render(cfg)
    assert out[network.NETWORKD_CONF].endswith("[Network]\nIPv6Forwarding=yes\n")
    assert network.V6_FORWARDING in network.MODULE.reload({network.NETWORKD_CONF})
    assert network.V6_FORWARDING not in network.MODULE.reload({network.DIR / "40-swirlgate-wan.network"})
