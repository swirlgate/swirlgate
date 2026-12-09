"""Config schema (dev/V6.md): [ipv6], the networks' IPv6 keys, and IPv6 where addresses were
IPv4-only (rules, routes, local records, upstreams, WireGuard)."""
import pytest

from swirlgate import config

BASE = """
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
"""

WAN_PD = """
[[network]]
name = "wan"
ports = ["lan1"]
proto = "dhcp"
zone = "wan"
ipv6 = "dhcpv6"
"""

LAN = """
[[network]]
name = "lan"
ports = ["lan2"]
address = "192.168.10.1/24"
zone = "lan"
"""


def errs(text: str) -> list[str]:
    return [str(e) for e in config.loads(BASE + text)[1]]


def test_no_ipv6_keys_is_off_and_valid():
    cfg, e = config.loads(BASE + WAN_PD.replace('ipv6 = "dhcpv6"\n', "") + LAN)
    assert e == []
    assert all(n.ipv6 == "off" and n.antispoof is True for n in cfg.networks)
    assert cfg.v6_uplink() is None and cfg.ipv6 is None


def test_defaults_stay_out_of_the_file():
    cfg, _ = config.loads(BASE + LAN)
    text = config.dumps(cfg)
    assert "ipv6" not in text and "antispoof" not in text


def test_round_trip_keeps_v6_keys():
    text = BASE + '[ipv6]\nula_prefix = "fd12:3456:789a::/48"\n' + WAN_PD + "pd_length = 60\n" \
        + LAN + 'ipv6 = "delegated"\nsubnet_id = 3\nantispoof = false\n'
    cfg, e = config.loads(text)
    assert e == []
    again, e2 = config.loads(config.dumps(cfg))
    assert e2 == [] and again == cfg
    assert again.v6_uplink().name == "wan" and again.network("lan").v6_inside


def test_delegated_needs_pd_or_ula():
    assert any('"delegated" needs' in x for x in errs(LAN + 'ipv6 = "delegated"\n'))
    assert errs(WAN_PD + LAN + 'ipv6 = "delegated"\n') == []


def test_ula_needs_subnet_id_and_a_ula_48():
    ula = '[ipv6]\nula_prefix = "fd12:3456:789a::/48"\n'
    assert any("subnet_id: required" in x for x in errs(ula + LAN + 'ipv6 = "delegated"\n'))
    for bad in ("2001:db8::/48", "fd12:3456::/32", "fd12:3456:789a:1::/64", "nope"):
        assert any(x.startswith("ipv6.ula_prefix") for x in errs(f'[ipv6]\nula_prefix = "{bad}"\n'))


def test_subnet_id_range_and_unique():
    two = WAN_PD + LAN + 'ipv6 = "delegated"\nsubnet_id = 1\n' + """
[[network]]
name = "iot"
ports = ["lan3"]
address = "192.168.20.1/24"
zone = "lan"
ipv6 = "delegated"
subnet_id = 1
"""
    assert any("already used by network 'lan'" in x for x in errs(two))
    for bad in (-1, 65536, '"1"', "true"):
        assert any(".subnet_id" in x for x in errs(WAN_PD + LAN + f'ipv6 = "delegated"\nsubnet_id = {bad}\n'))
    assert any(".subnet_id: only for" in x for x in errs(LAN + "subnet_id = 1\n"))


def test_pd_length():
    assert errs(WAN_PD + "pd_length = 48\n") == [] and errs(WAN_PD + "pd_length = 64\n") == []
    for bad in (47, 65, '"56"'):
        assert any(".pd_length" in x for x in errs(WAN_PD + f"pd_length = {bad}\n"))
    assert any("pd_length: only for" in x for x in errs(LAN + "pd_length = 56\n"))


@pytest.mark.parametrize("mode", ["dhcpv6", "static", "delegated", "on", ""])
def test_mode_values(mode):
    found = errs(LAN + f'ipv6 = "{mode}"\n')
    assert any(".ipv6: one of" in x for x in found) == (mode not in config.IPV6_MODES)


def test_static_inside_is_a_64():
    assert errs(LAN + 'ipv6 = "static"\naddress6 = "2001:db8:0:10::1/64"\n') == []
    assert any("a /64" in x for x in errs(LAN + 'ipv6 = "static"\naddress6 = "2001:db8:0:10::1/56"\n'))


@pytest.mark.parametrize("addr", ["fe80::1/64", "ff02::1/64", "2001:db8::/64", "192.168.40.1/24", "x"])
def test_static_address6_bad(addr):
    assert any(".address6" in x for x in errs(LAN + f'ipv6 = "static"\naddress6 = "{addr}"\n'))


def test_static_uplink_gateway6():
    up = LAN + 'ipv6 = "static"\naddress6 = "2001:db8:0:1::2/64"\n'
    assert errs(up + 'gateway6 = "2001:db8:0:1::1"\n') == []
    assert errs(up + 'gateway6 = "fe80::1"\n') == []
    assert any("gateway6" in x for x in errs(up + 'gateway6 = "2001:db8:9::1"\n'))
    assert any("gateway6" in x for x in errs(up + 'gateway6 = "2001:db8:0:1::2"\n'))
    cfg, _ = config.loads(BASE + up + 'gateway6 = "fe80::1"\n')
    assert cfg.network("lan").v6_uplink and not cfg.network("lan").v6_inside


def test_one_v6_uplink():
    static_up = """
[[network]]
name = "lan"
ports = ["lan2"]
address = "192.168.10.1/24"
zone = "lan"
ipv6 = "static"
address6 = "2001:db8:0:1::2/64"
gateway6 = "fe80::1"
"""
    assert any("only one network may be the IPv6 uplink" in x for x in errs(WAN_PD + static_up))


def test_address6_keys_need_static():
    assert any("address6: only for" in x for x in errs(WAN_PD + 'address6 = "2001:db8::1/64"\n'))
    assert any("gateway6: only for" in x for x in errs(WAN_PD + 'gateway6 = "fe80::1"\n'))


def test_proto_none_has_no_ipv6():
    none = '[[network]]\nname = "x"\nports = ["lan3"]\nproto = "none"\nzone = "lan"\nipv6 = "dhcpv6"\n'
    assert any("proto = \"none\"" in x for x in errs(none))


def test_address6_overlap():
    a = LAN + 'ipv6 = "static"\naddress6 = "2001:db8:0:10::1/64"\n'
    b = '[[network]]\nname = "b"\nports = ["lan3"]\naddress = "192.168.20.1/24"\nzone = "lan"\n' \
        'ipv6 = "static"\naddress6 = "2001:db8:0:10::2/64"\n'
    assert any("address6: overlaps" in x for x in errs(a + b))


def test_antispoof_bool():
    assert any("antispoof" in x for x in errs(LAN + 'antispoof = "yes"\n'))


RULE = '\n[[rule]]\nname = "r"\nsrc = "wan"\ndest = "lan"\ntarget = "accept"\n'


def test_rule_ipv6_addresses():
    assert errs(LAN + RULE + 'dest_ip = "2001:db8:0:10::5"\n') == []
    assert errs(LAN + RULE + 'src_ip = "2001:db8::/32"\ndest_ip = "2001:db8:0:10::/64"\n') == []
    assert any("different families" in x for x in errs(LAN + RULE + 'src_ip = "10.0.0.0/8"\ndest_ip = "2001:db8::1"\n'))
    assert any("IPv4 or IPv6" in x for x in errs(LAN + RULE + 'dest_ip = "2001:db8::1/33"\n'))


def test_route_ipv6():
    lan6 = LAN + 'ipv6 = "static"\naddress6 = "2001:db8:0:10::1/64"\n'
    assert errs(lan6 + '[[route]]\ntarget = "2001:db8:5::/48"\nvia = "2001:db8:0:10::9"\n') == []
    assert any("like the target" in x for x in errs(lan6 + '[[route]]\ntarget = "2001:db8:5::/48"\nvia = "192.168.10.9"\n'))
    assert any("address6" in x for x in errs(lan6 + '[[route]]\ntarget = "2001:db8:5::/48"\nvia = "2001:db8:9::9"\n'))
    assert errs(LAN + '[[route]]\ntarget = "10.8.0.0/24"\nvia = "192.168.10.9"\n') == []


def test_dns_record_and_upstream_ipv6():
    assert errs(LAN + '[dhcp.lan]\n[[dns_record]]\nname = "nas.example"\nip = "2001:db8::10"\n') == []
    assert errs(LAN + '[dns]\nupstream = ["2001:db8::53", "192.0.2.53"]\n') == []
    assert any("dns.upstream" in x for x in errs(LAN + '[dns]\nupstream = ["2001:db8::/64"]\n'))


WG = '\n[[wireguard]]\nname = "wg0"\naddress = "10.8.0.1/24"\nzone = "lan"\n'
PEER = '\n[[wireguard_peer]]\ninterface = "wg0"\nname = "p"\npublic_key = "' + "A" * 43 + '="\n'


def test_wireguard_ipv6():
    assert errs(LAN + WG + 'address6 = "fd00:8::1/64"\n' + PEER + 'allowed_ips = ["10.8.0.2/32", "fd00:8::2/128"]\n') == []
    assert any("wireguard[0].address6" in x for x in errs(LAN + WG + 'address6 = "fe80::1/64"\n'))
    assert any("wireguard[0].address6" in x for x in errs(LAN + WG + 'address6 = "10.9.0.1/24"\n'))
    lan6 = LAN + 'ipv6 = "static"\naddress6 = "fd00:8::1/64"\n'
    assert any("overlaps" in x for x in errs(lan6 + WG + 'address6 = "fd00:8::5/64"\n'))
