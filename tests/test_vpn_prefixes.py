"""Which prefixes the firewall calls its VPN clients' (swirlgate/mcp.py `vpn_prefixes`): devices the brain judges as
inside hosts and contains by their address. Addresses are invented."""
from types import SimpleNamespace as N

from swirlgate import mcp


def wg(name, address, address6=None):
    return N(name=name, address=address, address6=address6)


def peer(interface, allowed, endpoint=None):
    return N(interface=interface, allowed_ips=allowed, endpoint=endpoint)


def named(cfg) -> dict:
    return {str(k): v for k, v in mcp.vpn_prefixes(cfg)}


def test_the_network_of_an_interface_with_a_peer_that_dials_in_is_its_clients():
    cfg = N(wireguard=[wg("wg0", "10.77.0.1/24", "fd00:77::1/64")],
            wireguard_peers=[peer("wg0", ["10.77.0.2/32", "fd00:77::2/128"])], extra={})
    assert named(cfg) == {"10.77.0.0/24": "wg0", "fd00:77::/64": "wg0"}


def test_a_network_behind_a_peer_and_a_tunnel_the_box_dials_are_not():
    """A site-to-site peer's own address in the tunnel is a client; the network behind it is reached, not held. A
    provider's network the box dials into is nobody of the owner's."""
    cfg = N(wireguard=[wg("site", "10.80.0.1/24"), wg("out", "10.90.0.7/24")],
            wireguard_peers=[peer("site", ["10.80.0.2/32", "192.168.60.0/24"]),
                             peer("out", ["0.0.0.0/0"], endpoint="198.51.100.5:51820"),
                             peer("out", ["10.90.0.9/32"], endpoint="198.51.100.6:51820")], extra={})
    assert named(cfg) == {"10.80.0.0/24": "site"}


def test_an_interface_without_a_peer_in_its_own_network_has_no_clients():
    cfg = N(wireguard=[wg("wg0", "10.77.0.1/24")], wireguard_peers=[peer("wg0", ["192.168.60.0/24"]),
                                                                    peer("other", ["10.77.0.2/32"])], extra={})
    assert named(cfg) == {}


def test_the_openvpn_servers_client_network_is_one_and_nonsense_is_none():
    assert named(N(wireguard=[], wireguard_peers=[], extra={"openvpn": {"network": "10.8.0.0/24"}})) == {"10.8.0.0/24": "ovpn0"}
    assert named(N(wireguard=[wg("wg0", "not an address")], wireguard_peers=[peer("wg0", ["also not"])],
                   extra={"openvpn": {"network": 7}})) == {}
    assert mcp.vpn_prefixes(None) == []
