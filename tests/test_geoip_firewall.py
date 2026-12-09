"""The geo_v4/geo_v6 sets and their rules in the ruleset, and the load transaction
(blockfeed's path, one nft -f)."""
import json
import subprocess

from swirlgate import blockfeed, config, geoip
from swirlgate.modules import firewall
from tests.conftest import EXAMPLE
from tests.golden_util import chain_body

GEO = '\n[geoip]\ncountries = ["RU", "CN"]\ndirection = "{d}"\n'


def cfg_with(direction="in"):
    cfg, errors = config.loads(EXAMPLE.read_text() + GEO.format(d=direction))
    assert errors == [], errors
    return cfg


def test_sets_and_rules_only_with_the_section():
    plain = firewall.MODULE.render(config.loads(EXAMPLE.read_text())[0])
    assert firewall.FEEDS not in plain and "geo_v4" not in plain[firewall.PATH]
    out = firewall.MODULE.render(cfg_with())
    nft = out[firewall.PATH]
    assert "set geo_v4 {\n\t\ttype ipv4_addr\n\t\tflags interval\n\t\tauto-merge" in nft
    assert "set geo_v6 {\n\t\ttype ipv6_addr\n\t\tflags interval" in nft
    assert json.loads(out[firewall.FEEDS])["geoip"] is True


def test_rules_in_direction():
    nft = firewall.MODULE.render(cfg_with("in"))[firewall.PATH]
    inp = chain_body(nft, "input")
    assert 'ip saddr @geo_v4 drop comment "geoip"' in inp
    assert 'ip6 saddr @geo_v6 drop comment "geoip"' in inp
    fwd = chain_body(nft, "forward")
    assert 'ip saddr @geo_v4 drop' in fwd and 'ip6 saddr @geo_v6 drop' in fwd
    assert 'ip daddr @geo_v4 drop' not in fwd and 'ip6 daddr @geo_v6 drop' not in fwd
    assert 'daddr @geo' not in chain_body(nft, "output")
    # before established, like the block feeds: an open session from that country dies too
    assert fwd.index('ip saddr @geo_v4 drop') < fwd.index("ct state established,related accept")


def test_rules_both_direction():
    nft = firewall.MODULE.render(cfg_with("both"))[firewall.PATH]
    fwd = chain_body(nft, "forward")
    assert 'ip daddr @geo_v4 drop comment "geoip"' in fwd
    assert 'ip6 daddr @geo_v6 drop comment "geoip"' in fwd
    out = chain_body(nft, "output")
    assert 'ip daddr @geo_v4 drop comment "geoip"' in out and 'ip6 daddr @geo_v6 drop' in out
    assert 'ip saddr @geo_v4 drop' in chain_body(nft, "input")


def test_reload_refills_the_table_with_one_command():
    # One transaction (swirlgate/egress.py): the ruleset, the egress chains and the refills. The rendered
    # blockfeed.json carries the geoip flag, so blockfeed load covers both kinds of set; the timed actions follow.
    assert firewall.MODULE.reload({firewall.PATH}) == [["python3", "-m", "swirlgate.egress", "reload"]]


def test_load_transaction_carries_the_geo_sets(tmp_path):
    cache = tmp_path / "geo"
    cache.mkdir()
    (cache / "countries.list").write_text("198.51.100.0/24\n2001:db8:100::/48\n192.168.40.9\n")
    rendered = tmp_path / "blockfeed.json"
    rendered.write_text(json.dumps({"feeds": [], "geoip": True, "own": ["192.168.40.0/24"]}))
    seen = {}

    def run(cmd, input, **kw):
        seen["input"] = input
        return subprocess.CompletedProcess(cmd, 0)
    assert geoip.load(rendered=rendered, cache=cache, run=run)
    script = seen["input"]
    # geoip only: block_v4/v6 are not declared without a feed, so the script must not name them
    # (nft would refuse the whole transaction)
    assert script.startswith("flush set inet swirlgate geo_v4\nflush set inet swirlgate geo_v6\n")
    assert "block_v" not in script
    assert "add element inet swirlgate geo_v4 { 198.51.100.0/24 }" in script
    assert "add element inet swirlgate geo_v6 { 2001:db8:100::/48 }" in script
    assert "192.168.40.9" not in script                      # own network, filtered again at load time
    # no geoip in the rendered file: the geo sets are not touched (they do not exist)
    rendered.write_text(json.dumps({"feeds": [], "geoip": False, "own": []}))
    geoip.load(rendered=rendered, cache=cache, run=run)
    assert "geo_v4" not in seen["input"]


def test_blockfeed_load_refills_both_from_one_transaction(tmp_path):
    (tmp_path / "drop.list").write_text("203.0.113.0/24\n")
    gcache = tmp_path / "geo"
    gcache.mkdir()
    (gcache / "countries.list").write_text("198.51.100.0/24\n")
    rendered = tmp_path / "blockfeed.json"
    rendered.write_text(json.dumps({"feeds": [{"name": "drop", "kind": "ip"}], "geoip": True,
                                    "own": ["192.168.40.0/24"]}))
    seen = {}

    def run(cmd, input, **kw):
        seen["input"] = input
        return subprocess.CompletedProcess(cmd, 0)
    assert blockfeed.load(rendered, run=run, cache=tmp_path, geo_cache=gcache)
    script = seen["input"]
    assert "add element inet swirlgate block_v4 { 203.0.113.0/24 }" in script
    assert "add element inet swirlgate geo_v4 { 198.51.100.0/24 }" in script
