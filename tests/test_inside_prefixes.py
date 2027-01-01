"""Which prefixes the firewall calls its inside (swirlgate/mcp.py `inside_prefixes`): what the brain takes as an inside
address. Addresses are invented."""
from pathlib import Path
from types import SimpleNamespace as N

from swirlgate import mcp


def net(name, address=None, proto="static", gateway=None, address6=None, device=None, v6_uplink=False):
    return N(name=name, address=address, proto=proto, gateway=gateway, address6=address6, device=device or name,
             v6_uplink=v6_uplink)


def named(tmp_path: Path, cfg, if_inet6="") -> dict:
    (tmp_path / "proc/net").mkdir(parents=True, exist_ok=True)
    (tmp_path / "proc/net/if_inet6").write_text(if_inet6)
    ctx = mcp.Context(running_text=lambda: "", priv=lambda *a: (1, {}), sys_root=tmp_path)
    return {str(k): v for k, v in mcp.inside_prefixes(ctx, cfg)}


def test_the_configured_inside_networks_are_named_and_an_uplink_is_not(tmp_path):
    cfg = N(networks=[net("wan", "192.168.1.2/24", gateway="192.168.1.1"), net("isp", proto="dhcp"),
                      net("lan", "192.168.10.1/24", address6="2001:db8:0:10::1/64"), net("iot", "192.168.30.1/24")],
            routes=[], ipv6=None)
    assert named(tmp_path, cfg) == {"192.168.10.0/24": "lan", "192.168.30.0/24": "iot", "2001:db8:0:10::/64": "lan"}


def test_a_subnet_routed_through_an_inside_network_is_inside_and_one_through_the_uplink_is_not(tmp_path):
    cfg = N(networks=[net("wan", "192.168.1.2/24", gateway="192.168.1.1"), net("lan", "192.168.10.1/24")],
            routes=[N(target="10.20.0.0/16", via="192.168.10.2"), N(target="10.30.0.0/16", via="192.168.1.9"),
                    N(target="not a prefix", via="192.168.10.2")], ipv6=None)
    assert named(tmp_path, cfg) == {"192.168.10.0/24": "lan", "10.20.0.0/16": "lan"}


def test_a_prefix_an_inside_device_holds_now_is_inside_and_a_link_local_or_an_uplinks_is_not(tmp_path):
    cfg = N(networks=[net("wan", proto="dhcp", device="eth0"), net("lan", "192.168.10.1/24", device="br-lan")],
            routes=[], ipv6=N(ula_prefix="fd12:3456:789a::/48"))
    lines = ("20010db8000500100000000000000001 03 40 00 80 br-lan\n"
             "fd123456789a00100000000000000001 03 40 00 80 br-lan\n"
             "fe800000000000000000000000000001 03 40 20 80 br-lan\n"
             "20010db8ffff00000000000000000002 02 40 00 80 eth0\n")
    got = named(tmp_path, cfg, lines)
    assert got == {"192.168.10.0/24": "lan", "2001:db8:5:10::/64": "lan", "fd12:3456:789a:10::/64": "lan",
                   "fd12:3456:789a::/48": None}
    assert list(got)[-1] == "fd12:3456:789a::/48"          # the widest last: an address finds its own network first


def test_no_configuration_and_an_unreadable_kernel_file_name_nothing_more(tmp_path):
    ctx = mcp.Context(running_text=lambda: "", priv=lambda *a: (1, {}), sys_root=tmp_path / "absent")
    assert mcp.inside_prefixes(ctx, None) == []
    cfg = N(networks=[net("lan", "192.168.10.1/24")], routes=[], ipv6=None)
    assert [str(k) for k, _ in mcp.inside_prefixes(ctx, cfg)] == ["192.168.10.0/24"]
