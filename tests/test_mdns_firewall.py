"""The one firewall line the reflector needs.

The reflector listens only on the devices [mdns] lists, so only those may carry UDP 5353 to the box,
and the line must sit before the zone's verdict — the zones it serves are usually `reject` ones.
"""
from pathlib import Path

from swirlgate import config
from swirlgate.modules import firewall
from tests.golden_util import assert_same, chain_body, golden
from tests.test_mdns import BASE, TWO

NFT = Path("/run/swirlgate/nftables.nft")


def nft(extra: str = TWO, base: str = BASE) -> str:
    cfg, errors = config.loads(base + extra)
    assert errors == [], errors
    return firewall.MODULE.render(cfg)[NFT]


def test_mdns_is_accepted_on_the_listed_networks_only():
    text = nft()
    assert 'iifname "a1" udp dport 5353 accept comment "mdns"' in chain_body(text, "input_lan")
    assert 'iifname "br-y" udp dport 5353 accept comment "mdns"' in chain_body(text, "input_iot")
    # z is in zone iot too and was not listed: only br-y is opened there, and the uplink's zone
    # hears nothing at all
    assert chain_body(text, "input_iot").count("5353") == 1
    assert "5353" not in chain_body(text, "input_wan")


def test_the_line_comes_before_the_zone_verdict():
    """zone iot's input policy is reject: only a line before the verdict lets the reflector hear
    anything there."""
    body = [line.strip() for line in chain_body(nft(), "input_iot").rstrip().splitlines()]
    assert body[-1] == "jump reject_any"
    assert body[-2] == 'iifname "br-y" udp dport 5353 accept comment "mdns"'


def test_two_listed_networks_in_one_zone_open_their_devices_and_no_other():
    """The line names the listed devices of that zone, not every device in it."""
    base = BASE.replace('name = "y"\nports = ["a2", "a3"]\naddress = "192.168.11.1/24"\nzone = "iot"',
                        'name = "y"\nports = ["a2", "a3"]\naddress = "192.168.11.1/24"\nzone = "lan"')
    text = nft(base=base)
    assert 'iifname { "a1", "br-y" } udp dport 5353 accept comment "mdns"' in chain_body(text, "input_lan")
    assert "5353" not in chain_body(text, "input_iot")     # z is in iot and was not ticked


def test_no_section_is_no_line(home):
    assert "5353" not in nft("")
    assert "5353" not in firewall.MODULE.render(home)[config.Path(NFT)]


def test_the_home_golden_is_unchanged(home):
    """The reference layout has no [mdns]: the golden ruleset must come out exactly as it was."""
    assert home.mdns is None
    assert_same(firewall.MODULE.render(home), golden("home", "/run/swirlgate/nftables"))
