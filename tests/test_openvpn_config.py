"""[openvpn] — its validation, the zone's device and the drop feeds' exceptions."""
import ipaddress

import pytest

from swirlgate import blockfeed, config
from swirlgate.modules import openvpn
from tests.conftest import EXAMPLE

OVPN = '''
[openvpn]
zone = "lab"
network = "10.9.0.0/24"
clients = ["laptop", "phone"]
'''


def load(extra: str = OVPN):
    cfg, errors = config.loads(EXAMPLE.read_text() + extra)
    assert errors == [], errors
    return cfg


def errors_of(extra: str) -> list[tuple[str, str]]:
    cfg = load(extra)
    return [(e.path, e.message) for e in openvpn.MODULE.validate(cfg)]


def test_defaults_and_a_clean_config():
    st = openvpn.settings(load())
    assert (st.port, st.proto, st.dns, st.full_tunnel, st.routes, st.host) == (1194, "udp", True, False, (), None)
    assert st.clients == ("laptop", "phone")
    assert str(st.address) == "10.9.0.1"
    assert errors_of(OVPN) == []


def test_absent_section_is_off():
    cfg = load("")
    assert openvpn.settings(cfg) is None and openvpn.MODULE.validate(cfg) == []
    assert openvpn.MODULE.render(cfg) == {}


@pytest.mark.parametrize("line, path, words", [
    ('zone = "nope"', "openvpn.zone", "no zone named 'nope'"),
    ('network = "10.9.0.0/30"', "openvpn.network", "/16 to /29"),
    ('network = "10.9.0.1/24"', "openvpn.network", "/16 to /29"),
    ('network = "192.168.40.0/24"', "openvpn.network", "overlaps 192.168.40.0/24 (home)"),
    ("port = 22", "openvpn.port", "taken by ssh"),
    ("port = 8443", "openvpn.port", "taken by the console"),
    ("port = 70000", "openvpn.port", "1-65535"),
    ('proto = "sctp"', "openvpn.proto", "udp or tcp"),
    ('dns = "yes"', "openvpn.dns", "true or false"),
    ('full_tunnel = 1', "openvpn.full_tunnel", "true or false"),
    ('routes = ["192.168.40.1/24"]', "openvpn.routes", "IPv4 networks"),
    ('host = "-bad"', "openvpn.host", "DNS name"),
    ('clients = ["Laptop"]', "openvpn.clients", "'Laptop'"),
    ('clients = ["../x"]', "openvpn.clients", "'../x'"),
    ('clients = ["swirlgate-server"]', "openvpn.clients", "'swirlgate-server'"),
    ('clients = ["a", "a"]', "openvpn.clients", "listed twice"),
    ('colour = "blue"', "openvpn.colour", "unknown key"),
])
def test_each_mistake_on_its_path(line, path, words):
    key = line.split(" =")[0]
    text = "\n".join(ln for ln in OVPN.splitlines() if not ln.startswith(key + " ")) + "\n" + line + "\n"
    errs = errors_of(text)
    assert any(p == path and words in m for p, m in errs), errs


def test_a_dns_name_and_an_address_are_hosts():
    assert errors_of(OVPN + 'host = "vpn.example.org"\n') == []
    assert errors_of(OVPN + 'host = "203.0.113.5"\n') == []


def test_zone_device_and_own_networks():
    cfg = load()
    assert "ovpn0" in cfg.devices_in("lab")
    assert "ovpn0" not in cfg.devices_in("home")
    assert ipaddress.ip_network("10.9.0.0/24") in blockfeed.own_networks(cfg)
    assert not blockfeed.acceptable(ipaddress.ip_network("10.9.0.0/16"), blockfeed.own_networks(cfg))


def test_round_trip():
    cfg = load(OVPN + 'routes = ["192.168.40.0/24"]\nproto = "tcp"\nport = 443\n')
    again, errors = config.loads(config.dumps(cfg))
    assert errors == []
    assert openvpn.settings(again) == openvpn.settings(cfg)
