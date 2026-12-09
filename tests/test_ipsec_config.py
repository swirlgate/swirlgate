"""[[ipsec]] in the config — parsing, validation on dotted paths, devices_in,
blockfeed's own_networks, and the dumps/loads round trip."""
import ipaddress

import pytest

from swirlgate import config
from swirlgate.blockfeed import own_networks
from tests.conftest import EXAMPLE

BASE = EXAMPLE.read_text()

TUNNEL = ('[[ipsec]]\nname = "office"\nzone = "vpn"\nremote = "203.0.113.9"\n'
          'local_subnets = ["192.168.40.0/24"]\nremote_subnets = ["10.20.0.0/24"]\n')


def cfg_of(extra: str) -> tuple[config.Config, list[config.ConfigError]]:
    return config.loads(BASE + "\n" + extra)


def zones_and_tunnel(extra: str = TUNNEL) -> str:
    return '[[zone]]\nname = "vpn"\n' + extra


def paths(errors) -> list[str]:
    return [e.path for e in errors]


def test_a_tunnel_parses_with_its_defaults():
    cfg, errors = cfg_of(zones_and_tunnel())
    assert errors == [], errors
    t = cfg.ipsec[0]
    assert (t.name, t.zone, t.remote) == ("office", "vpn", "203.0.113.9")
    assert t.initiate is True
    assert t.proposals == "modern"
    assert t.local_id is None and t.remote_id is None


def test_every_key_parses():
    extra = zones_and_tunnel(TUNNEL + 'initiate = false\nproposals = "compatible"\n'
                                      'local_id = "gw.example.org"\nremote_id = "203.0.113.9"\n')
    cfg, errors = cfg_of(extra)
    assert errors == [], errors
    t = cfg.ipsec[0]
    assert t.initiate is False and t.proposals == "compatible"
    assert t.local_id == "gw.example.org"


def test_no_ipsec_section_means_no_tunnels():
    cfg, errors = cfg_of('[[zone]]\nname = "vpn"\n')
    assert errors == [] and cfg.ipsec == []


# --- validation -------------------------------------------------------------------------------

def errs_of(extra: str) -> list[str]:
    return [f"{e.path}: {e.message}" for e in cfg_of(extra)[1]]


def test_name_shape():
    for bad in ("Office", "1office", "office-room-two", "office_x", "k" * 11):
        got = errs_of(zones_and_tunnel(TUNNEL.replace('name = "office"', f'name = "{bad}"')))
        assert any(p.startswith("ipsec[0].name") for p in got), (bad, got)


def test_name_used_twice():
    got = errs_of(zones_and_tunnel(TUNNEL + TUNNEL))
    assert any(p.startswith("ipsec:") and "used twice" in p for p in got)


def test_zone_must_exist():
    got = errs_of('[[ipsec]]\nname = "office"\nzone = "nope"\nremote = "203.0.113.9"\n'
                  'local_subnets = ["192.168.40.0/24"]\nremote_subnets = ["10.20.0.0/24"]\n')
    assert "ipsec[0].zone: no zone named 'nope'" in got


def test_remote_is_an_address_or_a_name():
    for good in ("203.0.113.9", "vpn.example.org", "VPN.Example.ORG"):
        assert cfg_of(zones_and_tunnel(TUNNEL.replace("203.0.113.9", good)))[1] == [], good
    for bad in ("203.0.113", "2001:db8::1", "vpn office", "vpn..org", "203.0.113.9:500"):
        got = errs_of(zones_and_tunnel(TUNNEL.replace("203.0.113.9", bad)))
        assert any(p.startswith("ipsec[0].remote") for p in got), (bad, got)


def test_subnets_are_networks_and_not_empty():
    for bad, why in (('["not a network"]', "junk"),
                     ('["192.168.40.5/24"]', "host bits set"),
                     ('[]', "empty"),
                     ('"192.168.40.0/24"', "not a list")):
        got = errs_of(zones_and_tunnel(TUNNEL.replace('local_subnets = ["192.168.40.0/24"]',
                                                      f"local_subnets = {bad}")))
        assert any(p.startswith("ipsec[0].local_subnets") for p in got), (why, got)
    got = errs_of(zones_and_tunnel(TUNNEL.replace('remote_subnets = ["10.20.0.0/24"]',
                                                  'remote_subnets = []')))
    assert any(p.startswith("ipsec[0].remote_subnets") for p in got)


def test_ipv6_subnets_are_refused_for_now():
    got = errs_of(zones_and_tunnel(TUNNEL.replace('local_subnets = ["192.168.40.0/24"]',
                                                  'local_subnets = ["fd00:8::/64"]')))
    assert any("IPv4 only for now" in p for p in got), got


def test_local_subnets_may_not_overlap_remote_ones():
    got = errs_of(zones_and_tunnel(TUNNEL.replace('remote_subnets = ["10.20.0.0/24"]',
                                                  'remote_subnets = ["192.168.40.0/26"]')))
    assert any(p.startswith("ipsec[0].local_subnets") and "overlaps" in p for p in got), got
    # two local subnets overlapping each other is the owner's business, not an error
    assert cfg_of(zones_and_tunnel(TUNNEL.replace('local_subnets = ["192.168.40.0/24"]',
                                                  'local_subnets = ["192.168.40.0/24", "192.168.40.0/26"]')))[1] == []


def test_proposals_and_initiate():
    got = errs_of(zones_and_tunnel(TUNNEL + 'proposals = "old"\n'))
    assert "ipsec[0].proposals: one of modern, compatible" in got
    got = errs_of(zones_and_tunnel(TUNNEL + 'initiate = "yes"\n'))
    assert "ipsec[0].initiate: true or false" in got


def test_ids_are_an_address_or_a_name():
    for bad in ("office gw", "a'b", ""):
        got = errs_of(zones_and_tunnel(TUNNEL + f'local_id = "{bad}"\n'))
        assert any(p.startswith("ipsec[0].local_id") for p in got), (bad, got)
    assert cfg_of(zones_and_tunnel(TUNNEL + 'remote_id = "203.0.113.9"\n'))[1] == []


def test_unknown_key_in_a_tunnel():
    got = errs_of(zones_and_tunnel(TUNNEL + 'mark = 7\n'))
    assert "ipsec[0].mark: unknown key" in got


# --- the tunnel is an interface ---------------------------------------------------------------

def test_devices_in_the_zone_lists_the_xfrm_interface():
    cfg, errors = cfg_of(zones_and_tunnel())
    assert errors == []
    assert config.ipsec_device("office") == "xfrm-office"
    assert "xfrm-office" in cfg.devices_in("vpn")
    assert "xfrm-office" not in cfg.devices_in("home")
    # a wireguard interface in the same zone still shows up
    cfg, errors = cfg_of(zones_and_tunnel(TUNNEL) + '\n[[wireguard]]\nname = "wg0"\n'
                                                   'address = "10.13.14.1/24"\nzone = "vpn"\n')
    assert errors == []
    assert cfg.devices_in("vpn") == ["wg0", "xfrm-office"]


def test_own_networks_covers_both_ends_of_the_tunnel():
    cfg, errors = cfg_of(zones_and_tunnel())
    assert errors == []
    own = own_networks(cfg)
    assert ipaddress.ip_network("192.168.40.0/24") in own
    assert ipaddress.ip_network("10.20.0.0/24") in own
    # a drop feed must never cut the tunnel it runs over
    from swirlgate.blockfeed import acceptable
    assert not acceptable(ipaddress.ip_network("10.20.0.0/24"), own)


# --- round trip --------------------------------------------------------------------------------

def test_dumps_and_loads_round_trip():
    cfg, errors = cfg_of(zones_and_tunnel(TUNNEL + 'initiate = false\nproposals = "compatible"\n'
                                                   'local_id = "gw.example.org"\n'))
    assert errors == [], errors
    text = config.dumps(cfg)
    assert "[[ipsec]]" in text
    again, errors = config.loads(text)
    assert errors == [], errors
    assert [t.__dict__ for t in again.ipsec] == [t.__dict__ for t in cfg.ipsec]


def test_dumps_keeps_two_tunnels_in_order():
    other = TUNNEL.replace('name = "office"', 'name = "shop"').replace("203.0.113.9", "198.51.100.7")
    cfg, errors = cfg_of(zones_and_tunnel(TUNNEL + other))
    assert errors == [], errors
    again, errors = config.loads(config.dumps(cfg))
    assert errors == [], errors
    assert [t.name for t in again.ipsec] == ["office", "shop"]
