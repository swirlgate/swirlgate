"""What [upnp] changes in the rule set: the engine's three chains and the jumps into them, only for the uplink's traffic
and only with the section on, and the engine's ports open to the listed networks and no one else.
"""
from pathlib import Path

from swirlgate import config
from swirlgate.modules import firewall
from tests.golden_util import assert_same, chain_body, golden
from tests.test_mdns import BASE

NFT = Path("/run/swirlgate/nftables.nft")
ON = '[upnp]\nnetworks = ["x", "y"]\n'


def nft(extra: str = ON, base: str = BASE) -> str:
    cfg, errors = config.loads(base + extra)
    assert errors == [], errors
    return firewall.MODULE.render(cfg)[NFT]


def rules(text: str, name: str) -> list[str]:
    """A base chain's rules, without its `type ... hook ...` line."""
    return [ln.strip() for ln in chain_body(text, name).splitlines()][1:]


def test_off_adds_nothing_to_the_rule_set():
    assert "upnp" not in nft("")
    assert "5000" not in nft("") and "1900" not in nft("")


def test_the_home_golden_is_unchanged(home):
    assert home.upnp is None
    assert_same(firewall.MODULE.render(home), golden("home", "/run/swirlgate/nftables"))


def test_the_engines_chains_are_declared_empty_in_the_table():
    text = nft()
    for name in ("upnp_forward", "upnp_prerouting", "upnp_postrouting"):
        assert f"\tchain {name} {{\n\t}}\n" in text
        assert text.count(f"chain {name}") == 1


def test_the_forward_jump_is_for_translated_connections_from_the_uplink_only():
    body = chain_body(nft(), "forward")
    jump = 'iifname "up" ct status dnat meta nfproto ipv4 jump upnp_forward comment "upnp"'
    assert jump in body
    lines = [ln.strip() for ln in body.splitlines()]
    # after the established and invalid rules, before the zone dispatch
    assert lines.index("ct state invalid drop") < lines.index(jump) < min(i for i, ln in enumerate(lines)
                                                                          if ln.endswith("jump forward_wan"))


def test_the_nat_chains_jump_for_the_uplink_only_and_ipv4_only():
    text = nft()
    assert rules(text, "dstnat")[0] == 'iifname "up" meta nfproto ipv4 jump upnp_prerouting comment "upnp"'
    assert 'meta nfproto ipv4 oifname "up" jump upnp_postrouting comment "upnp"' in rules(text, "srcnat")


def test_the_nat_hook_chains_exist_even_with_no_masquerade_and_no_forward():
    text = nft()
    assert "hook prerouting priority dstnat" in text and "hook postrouting priority srcnat" in text


def test_the_engines_ports_are_open_to_the_listed_networks_only():
    text = nft()
    assert 'iifname "a1" tcp dport 5000 accept comment "upnp"' in chain_body(text, "input_lan")
    assert 'iifname "a1" udp dport 1900 accept comment "upnp"' in chain_body(text, "input_lan")
    assert 'iifname "br-y" tcp dport 5000 accept comment "upnp"' in chain_body(text, "input_iot")
    # z is in zone iot and was not listed: only br-y is opened there, and the uplink's zone hears nothing
    assert chain_body(text, "input_iot").count("tcp dport 5000") == 1
    assert "5000" not in chain_body(text, "input_wan")


def test_nat_pmp_and_pcp_add_their_port():
    text = nft('[upnp]\nnetworks = ["x"]\nprotocols = ["upnp", "natpmp"]\n')
    assert 'iifname "a1" udp dport { 1900, 5351 } accept comment "upnp"' in chain_body(text, "input_lan")


def test_every_other_interface_is_refused_the_engines_ports_before_any_zone_is_asked():
    body = [ln.strip() for ln in chain_body(nft(), "input").splitlines()]
    tcp = 'iifname != { "a1", "br-y" } tcp dport 5000 drop comment "upnp"'
    udp = 'iifname != { "a1", "br-y" } udp dport { 1900, 5351 } drop comment "upnp"'
    assert tcp in body and udp in body
    first_zone = min(i for i, ln in enumerate(body) if ln.endswith("jump input_wan") or "jump input_" in ln)
    assert body.index(tcp) < first_zone and body.index(udp) < first_zone
    assert body.index("ct state established,related accept") < body.index(tcp)


def test_the_line_comes_before_the_zone_verdict():
    body = [ln.strip() for ln in chain_body(nft(), "input_iot").rstrip().splitlines()]
    assert body[-1] == "jump reject_any"
    assert 'iifname "br-y" udp dport 1900 accept comment "upnp"' in body[:-1]


def test_a_masquerading_uplink_keeps_its_masquerade_after_the_engines_jump():
    base = BASE.replace('[[zone]]\nname = "wan"\ninput = "drop"', '[[zone]]\nname = "wan"\nmasquerade = true\ninput = "drop"')
    body = rules(nft(base=base), "srcnat")
    assert body == ['meta nfproto ipv4 oifname "up" jump upnp_postrouting comment "upnp"',
                    'meta nfproto ipv4 oifname "up" masquerade']


def test_a_port_forward_stays_after_the_engines_jump_in_dstnat():
    extra = '[upnp]\nnetworks = ["x", "y"]\nports = "27000-27999"\n' + '[[redirect]]\nname = "web"\nproto = "tcp"\nsrc_dport = "8000"\ndest_ip = "192.168.10.5"\nsrc = "wan"\n'
    lines = rules(nft(extra), "dstnat")
    assert lines[0].endswith('jump upnp_prerouting comment "upnp"') and "dnat ip to" in lines[1]
