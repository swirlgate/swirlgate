"""Python's ipaddress takes a prefix length with leading zeros and a netmask; the programs that read the rendered
files do not agree with it. nftables and systemd read /024 as octal, a /20; systemd drops a line with a netmask;
strongSwan reads any netmask as /32. So a network of the config reaches a rendered file as Python read it."""
import ipaddress

import pytest

from swirlgate import config, netparse
from swirlgate.modules import all_modules, ipsec, network

# Every key that takes an address or a network with a prefix length
CONFIG = """
[[port]]
name = "p1"
mac = "02:00:00:00:00:01"
[[port]]
name = "p2"
mac = "02:00:00:00:00:02"
[[port]]
name = "p3"
mac = "02:00:00:00:00:03"
[[port]]
name = "p4"
mac = "02:00:00:00:00:04"
[[zone]]
name = "wan"
input = "drop"
forward = "drop"
masquerade = true
[[zone]]
name = "lan"
[[zone]]
name = "vpn"
[[network]]
name = "wan1"
ports = ["p1"]
address = "198.51.100.2/24"
gateway = "198.51.100.1"
zone = "wan"
ipv6 = "static"
address6 = "2001:db8:0:1::2/64"
gateway6 = "2001:db8:0:1::1"
[[network]]
name = "wan2"
ports = ["p2"]
address = "203.0.113.2/28"
gateway = "203.0.113.1"
zone = "wan"
[[network]]
name = "home"
ports = ["p3"]
address = "192.168.10.1/24"
zone = "lan"
ipv6 = "static"
address6 = "2001:db8:0:10::1/64"
[[network]]
name = "lab"
ports = ["p4"]
address = "192.168.20.1/24"
zone = "lan"
ipv6 = "delegated"
subnet_id = 2
[ipv6]
ula_prefix = "fd12:3456:789a::/48"
[dhcp.home]
start = 100
limit = 50
[[route]]
target = "10.30.0.0/16"
via = "192.168.10.9"
[[route]]
target = "2001:db8:5::/48"
via = "2001:db8:0:10::9"
[[rule]]
name = "in"
src = "wan"
src_ip = "192.0.2.0/24"
target = "accept"
[[rule]]
name = "out"
src = "lan"
dest = "wan"
dest_ip = "2001:db8:6::/48"
target = "drop"
[[wireguard]]
name = "wg0"
address = "10.8.0.1/24"
address6 = "fd00:8::1/64"
zone = "vpn"
listen_port = 51820
[[wireguard_peer]]
interface = "wg0"
name = "office"
public_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
allowed_ips = ["10.8.0.2/32", "172.16.8.0/22", "fd00:8::2/128", "2001:db8:7::/48"]
[[ipsec]]
name = "branch"
zone = "vpn"
remote = "192.0.2.9"
local_subnets = ["192.168.10.0/24"]
remote_subnets = ["10.20.0.0/24", "10.21.0.0/16"]
[multiwan]
[[multiwan.rule]]
name = "lab"
src_ip = "192.168.20.0/28"
dest = "192.0.2.64/26, 192.0.2.128/25"
uplink = "wan2"
[ntp]
serve = ["home"]
[netflow]
collector = "192.168.10.20:2055"
networks = ["home"]
[actions]
protected = ["192.168.10.0/28"]
testers = ["192.168.10.16/28"]
[openvpn]
zone = "vpn"
network = "10.9.0.0/24"
routes = ["192.168.10.0/24"]
[crowdsec]
allow = ["192.0.2.32/28", "2001:db8:8::/48"]
[suricata]
enabled = true
networks = ["home"]
[zeek]
enabled = true
networks = ["home"]
[metrics]
enabled = true
networks = ["home"]
allow = ["192.168.10.32/28"]
[unbound]
enabled = true
"""


def rewritten(form) -> str:
    """CONFIG with every quoted address that has a prefix length written in another form."""
    out = []
    for i, part in enumerate(CONFIG.split('"')):
        if i % 2 and "/" in part:
            part = ", ".join(form(*x.split("/")) for x in part.split(", "))
        out.append(part)
    return '"'.join(out)


def files(text: str) -> dict:
    cfg, errors = config.loads(text)
    assert errors == [], errors
    return {path: body for m in all_modules() for path, body in m.render(cfg).items()}


def netmask(address: str, length: str) -> str:
    return f"{address}/{length}" if ":" in address else str(ipaddress.IPv4Interface(f"{address}/{length}").with_netmask)


@pytest.fixture(autouse=True)
def keyed(monkeypatch):
    monkeypatch.setattr(ipsec, "has_psk", lambda name, root="/": True)


@pytest.mark.parametrize("form", [
    lambda a, n: f"{a}/0{n}",
    netmask,
    lambda a, n: f"{a.upper()}/{n}",
], ids=["a leading zero", "a netmask", "upper case"])
def test_every_rendered_file_is_the_same_however_the_prefix_was_written(form):
    text = rewritten(form)
    assert text != CONFIG
    want, got = files(CONFIG), files(text)
    assert got.keys() == want.keys()
    for path in want:
        assert got[path] == want[path], path


def test_the_networkd_files_carry_what_validation_read():
    out = files(rewritten(lambda a, n: f"{a}/0{n}"))
    assert "\nAddress=192.168.10.1/24\n" in out[network.DIR / "40-swirlgate-home.network"]
    assert "\nAddress=2001:db8:0:10::1/64\n" in out[network.DIR / "40-swirlgate-home.network"]
    assert "\nDestination=10.30.0.0/16\n" in out[network.DIR / "40-swirlgate-home.network"]
    assert "\nAddress=10.8.0.1/24\nAddress=fd00:8::1/64\n" in out[network.DIR / "50-swirlgate-wg0.network"]
    assert ("\nAllowedIPs=10.8.0.2/32,172.16.8.0/22,fd00:8::2/128,2001:db8:7::/48\n"
            in out[network.DIR / "50-swirlgate-wg0.netdev"])
    assert "\nDestination=10.20.0.0/24\n" in out[network.DIR / "50-swirlgate-xfrm-branch.network"]


def test_the_traffic_selectors_carry_what_validation_read():
    text = files(rewritten(netmask))[ipsec.CONF]
    assert "local_ts = 192.168.10.0/24\n" in text and "remote_ts = 10.20.0.0/24, 10.21.0.0/16\n" in text


@pytest.mark.parametrize("written, rendered", [
    ("192.0.2.0/024", "192.0.2.0/24"),
    ("192.0.2.0/255.255.255.0", "192.0.2.0/24"),
    ("192.0.2.0/0.0.0.255", "192.0.2.0/24"),
    ("0.0.0.0/00", "0.0.0.0/0"),
    ("192.0.2.7/32", "192.0.2.7/32"),
    ("192.0.2.7", "192.0.2.7"),
    ("2001:DB8:0:0::/032", "2001:db8::/32"),
    ("2001:db8::7", "2001:db8::7"),
])
def test_plain_text(written, rendered):
    assert netparse.plain_text(written) == rendered


@pytest.mark.parametrize("text", ["2001:db8::1%x/64", "192.0.2.010", "192.0.2.0/ 24", "192.0.2.0/24\nx"])
def test_plain_text_takes_no_zone_id_and_no_octal_looking_octet(text):
    with pytest.raises(ValueError):
        netparse.plain_text(text)
