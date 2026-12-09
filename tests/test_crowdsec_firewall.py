"""Swirlgate's own table: the port-scan log line and the local API's input rule.
The ban sets live in CrowdSec's own table; this file checks that
swirlgate's ruleset never names it."""
from pathlib import Path

from swirlgate import config
from swirlgate.modules import firewall
from tests.golden_util import assert_same, chain_body, golden
from tests.test_mdns import BASE, TWO

NFT = Path("/run/swirlgate/nftables.nft")
LOG = 'limit rate 20/second burst 50 packets log prefix "swirlgate-drop " level info comment "crowdsec portscan"'


def nft(section: dict | None) -> str:
    cfg, errors = config.loads(BASE + TWO)
    assert errors == [], errors
    if section is not None:
        cfg.extra["crowdsec"] = section
    return firewall.MODULE.render(cfg)[NFT]


def test_portscan_logs_only_in_the_listed_zones_right_before_the_verdict():
    text = nft({"portscan": ["wan"]})
    body = chain_body(text, "input_wan")
    assert LOG in body
    assert body.strip().splitlines()[-2].strip().startswith("limit rate 20/second")   # then the verdict
    assert "swirlgate-drop" not in chain_body(text, "input_lan") + chain_body(text, "input_iot")


def test_no_log_line_in_a_zone_that_accepts_input():
    cfg, errors = config.loads((BASE + TWO).replace('name = "lan"\n', 'name = "lan"\ninput = "accept"\n', 1))
    assert errors == [] and cfg.zone("lan").input == "accept"
    cfg.extra["crowdsec"] = {"portscan": ["lan"]}
    assert "swirlgate-drop" not in firewall.MODULE.render(cfg)[NFT]
    assert "swirlgate-drop" in nft({"portscan": ["lan"]})              # the default (reject) does log


def test_remote_opens_the_local_api_on_the_listed_networks_only():
    text = nft({"remote": ["y"]})
    assert 'iifname "br-y" tcp dport 8080 accept comment "crowdsec lapi"' in chain_body(text, "input_iot")
    assert chain_body(text, "input_iot").count("8080") == 1
    assert "8080" not in chain_body(text, "input_lan") + chain_body(text, "input_wan")


def test_no_section_and_defaults_add_nothing(home):
    for section in (None, {}, {"portscan": [], "remote": []}):
        text = nft(section)
        assert "swirlgate-drop" not in text and "8080" not in text
    assert_same(firewall.MODULE.render(home), golden("home", "/run/swirlgate/nftables"))


def test_swirlgate_table_never_names_the_crowdsec_table():
    """An Apply replaces `table inet swirlgate` only; CrowdSec's bans must survive it."""
    text = nft({"portscan": ["wan"], "remote": ["y"]})
    assert "swirlgate_crowdsec" not in text and "delete table inet swirlgate\n" in text
