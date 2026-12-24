"""[[block_feed]] — config, the sets in the ruleset, parsing, fetching with a last-good cache, loading."""
import json
import subprocess

from swirlgate import blockfeed, config
from swirlgate.modules import firewall
from tests.conftest import EXAMPLE
from tests.golden_util import chain_body

FEED = '\n[[block_feed]]\nname = "{n}"\nurl = "{u}"\nkind = "{k}"\nevery = "{e}"\n'


def cfg_with(*feeds):
    text = EXAMPLE.read_text() + "".join(FEED.format(n=n, u=u, k=k, e=e) for n, u, k, e in feeds)
    cfg, errors = config.loads(text)
    assert errors == [], errors
    return cfg


def test_config_validation():
    base = EXAMPLE.read_text()
    ok = cfg_with(("drop", "https://lists.example/drop.txt", "ip", "1d"), ("sensor", "http://192.168.50.9:8080/q", "mac", "1m"))
    assert [f.name for f in ok.block_feeds] == ["drop", "sensor"]
    assert config.loads(config.dumps(ok))[0].block_feeds == ok.block_feeds
    bad = [("x", "http://lists.example/a", "ip", "1d"), ("x", "http://127.0.0.1/a", "ip", "1d"),
           ("x", "ftp://a/b", "ip", "1d"), ("x", "https://a/b", "url", "1d"), ("x", "https://a/b", "ip", "30s"),
           ("x", "https://a/b", "ip", "8d"), ("X Y", "https://a/b", "ip", "1d")]
    for n, u, k, e in bad:
        assert config.loads(base + FEED.format(n=n, u=u, k=k, e=e))[1], (n, u, k, e)
    two = base + FEED.format(n="a", u="https://x/1", k="ip", e="1h") * 2
    assert any("used twice" in str(x) for x in config.loads(two)[1])
    assert config.every_seconds("15m") == 900 and config.every_seconds("7d") == 604800
    assert config.every_seconds("0m") is None and config.every_seconds(5) is None


def test_ruleset_sets_and_drops_only_with_feeds():
    plain = firewall.MODULE.render(config.loads(EXAMPLE.read_text())[0])
    assert firewall.FEEDS not in plain and "set block_v4" not in plain[firewall.PATH]
    cfg = cfg_with(("drop", "https://x/d", "ip", "1d"), ("sensor", "https://x/s", "mac", "1m"))
    out = firewall.MODULE.render(cfg)
    nft = out[firewall.PATH]
    assert "set block_v4 {\n\t\ttype ipv4_addr\n\t\tflags interval" in nft and "set quarantine_feed {" in nft
    fwd = chain_body(nft, "forward")
    assert fwd.index("ip daddr @block_v4 drop") < fwd.index("ct state established,related accept")
    assert "ip6 daddr @block_v6 drop" in fwd
    inp = chain_body(nft, "input")
    assert "ether saddr @quarantine_feed udp dport 67 accept" in inp
    rendered = json.loads(out[firewall.FEEDS])
    assert rendered["feeds"] == [{"name": "drop", "kind": "ip"}, {"name": "sensor", "kind": "mac"}]
    assert "192.168.40.0/24" in rendered["own"]
    cfg.block_feeds[1].enabled = False
    assert "quarantine_feed" not in firewall.MODULE.render(cfg)[firewall.PATH]


def test_parse_ip_drops_what_could_lock_the_box_out():
    own = [__import__("ipaddress").ip_network("192.168.40.0/24")]
    v4, v6 = blockfeed.parse_ip("""; Spamhaus-style comments
203.0.113.0/24 ; SBL1
198.51.100.7
192.168.40.5        # one of ours
192.168.0.0/16      # overlaps ours
127.0.0.1
169.254.1.1
0.0.0.0/8
0.0.0.0/0
224.0.0.1
2001:db8:bad::/48
fe80::1
::1
junk line
""", own)
    assert v4 == {"203.0.113.0/24", "198.51.100.7/32"} and v6 == {"2001:db8:bad::/48"}


def test_parse_mac():
    assert blockfeed.parse_mac("AA-BB-CC-00-11-22\n02:00:00:00:00:99 phone\n01:00:5e:00:00:01\nnope\n") == \
        {"aa:bb:cc:00:11:22", "02:00:00:00:00:99"}


def test_update_due_cache_and_errors(tmp_path):
    cfg = cfg_with(("drop", "https://x/d", "ip", "1h"))
    cache, state = tmp_path / "c", tmp_path / "s.json"
    calls = []

    def get(url):
        calls.append(url)
        return "203.0.113.0/24\n"
    st = blockfeed.update(cfg, get, now=1000, cache=cache, state=state)
    assert st["drop"]["entries"] == 1 and (cache / "drop.list").read_text() == "203.0.113.0/24\n"
    blockfeed.update(cfg, get, now=1000 + 60, cache=cache, state=state)
    assert len(calls) == 1                                     # not due yet
    def boom(url):
        raise OSError("down")
    st = blockfeed.update(cfg, boom, now=1000 + 3600, cache=cache, state=state)
    assert st["drop"]["error"] == "down" and (cache / "drop.list").exists()
    st = blockfeed.update(cfg, lambda u: "", now=1000 + 7200, cache=cache, state=state)
    assert "empty" in st["drop"]["error"] and (cache / "drop.list").read_text() == "203.0.113.0/24\n"


def test_an_edited_feed_is_fetched_at_the_next_run(tmp_path):
    kw = {"cache": tmp_path / "c", "state": tmp_path / "s.json"}
    blockfeed.update(cfg_with(("f", "https://x/a", "ip", "7d")), lambda u: "203.0.113.0/24\n", now=1000, **kw)
    calls = []

    def get(url):
        calls.append(url)
        return {"https://x/b": "198.51.100.0/24\n", "https://x/m": "02:00:5e:00:53:01\n"}[url]
    other = cfg_with(("f", "https://x/b", "ip", "7d"))
    st = blockfeed.update(other, get, now=1060, **kw)
    assert calls == ["https://x/b"] and (tmp_path / "c/f.list").read_text() == "198.51.100.0/24\n"
    blockfeed.update(other, get, now=1120, **kw)
    assert len(calls) == 1                                     # and then as often as `every` says
    macs = cfg_with(("f", "https://x/m", "mac", "7d"))
    st = blockfeed.update(macs, get, now=1180, **kw)
    assert calls[1:] == ["https://x/m"] and (st["f"]["entries"], st["f"]["error"]) == (1, None)
    assert blockfeed._read_cache(tmp_path / "c/f.list", "mac", [])[2] == {"02:00:5e:00:53:01"}


def test_an_edited_feeds_empty_list_is_not_measured_against_the_old_one(tmp_path):
    kw = {"cache": tmp_path / "c", "state": tmp_path / "s.json"}
    blockfeed.update(cfg_with(("f", "https://x/a", "ip", "7d")), lambda u: "203.0.113.0/24\n", now=1000, **kw)
    st = blockfeed.update(cfg_with(("f", "https://x/b", "ip", "7d")), lambda u: "", now=1060, **kw)
    assert (st["f"]["entries"], st["f"]["error"], (tmp_path / "c/f.list").read_text()) == (0, None, "")


def test_an_edited_feed_that_is_down_keeps_the_old_list_and_says_why(tmp_path):
    kw = {"cache": tmp_path / "c", "state": tmp_path / "s.json"}
    blockfeed.update(cfg_with(("f", "https://x/a", "ip", "7d")), lambda u: "203.0.113.0/24\n", now=1000, **kw)

    def boom(url):
        raise OSError("down")
    st = blockfeed.update(cfg_with(("f", "https://x/b", "ip", "7d")), boom, now=1060, **kw)
    assert st["f"]["error"] == "down" and "entries" not in st["f"]
    assert (tmp_path / "c/f.list").read_text() == "203.0.113.0/24\n"


def test_a_record_that_does_not_name_its_address_learns_it_at_the_next_run(tmp_path):
    kw = {"cache": tmp_path / "c", "state": tmp_path / "s.json"}
    kw["state"].write_text(json.dumps({"f": {"tried": 1000, "ok": 1000, "entries": 1, "error": None}}))
    calls = []
    get = lambda u: calls.append(u) or "198.51.100.0/24\n"
    st = blockfeed.update(cfg_with(("f", "https://x/a", "ip", "7d")), get, now=1060, **kw)
    assert calls == [] and st["f"]["entries"] == 1             # not due, and nothing says it is another list
    blockfeed.update(cfg_with(("f", "https://x/b", "ip", "7d")), get, now=1120, **kw)
    assert calls == ["https://x/b"]


def test_load_reads_the_rendered_feeds(tmp_path):
    cache = tmp_path / "c"
    cache.mkdir()
    (cache / "drop.list").write_text("203.0.113.0/24\n2001:db8:bad::/48\n192.168.40.9\n")
    (cache / "sensor.list").write_text("02:00:00:00:00:99\n")
    rendered = tmp_path / "blockfeed.json"
    assert blockfeed.load(rendered, run=lambda *a, **k: 1 / 0, cache=cache)   # no file: no sets, no nft
    rendered.write_text(json.dumps({"feeds": [{"name": "drop", "kind": "ip"}, {"name": "sensor", "kind": "mac"}],
                                    "own": ["192.168.40.0/24"]}))
    seen = {}

    def run(cmd, input, **kw):
        seen["cmd"], seen["input"] = cmd, input
        return subprocess.CompletedProcess(cmd, 0)
    assert blockfeed.load(rendered, run=run, cache=cache)
    assert seen["cmd"] == ["nft", "-f", "-"]
    script = seen["input"]
    assert script.startswith("flush set inet swirlgate block_v4\nflush set inet swirlgate block_v6\nflush set inet swirlgate quarantine_feed\n")
    assert "add element inet swirlgate block_v4 { 203.0.113.0/24 }" in script and "192.168.40.9" not in script
    assert "add element inet swirlgate quarantine_feed { 02:00:00:00:00:99 }" in script
    rendered.write_text('{"feeds": [{"name": "../x", "kind": "ip"}], "own": []}')
    blockfeed.load(rendered, run=run, cache=cache)
    assert "add element" not in seen["input"]


def test_chunks():
    items = "\n".join(f"203.0.{i // 256}.{i % 256}" for i in range(12000))
    import tempfile, pathlib
    d = pathlib.Path(tempfile.mkdtemp())
    (d / "big.list").write_text(items)
    script = blockfeed.nft_script([{"name": "big", "kind": "ip"}], [], d)
    assert script.count("add element inet swirlgate block_v4") == 3


# --- the bridge table's quarantine_feed is filled in the same transaction -----------------------------

def test_the_rendered_feeds_say_whether_the_bridge_table_is_there():
    from pathlib import Path
    cfg, errors = config.load(Path(__file__).resolve().parent / "golden" / "bridge" / "swirlgate.toml")
    assert errors == [], errors
    out = firewall.MODULE.render(cfg)
    assert json.loads(out[firewall.FEEDS])["bridge"] is True
    single = cfg_with(("sensor", "https://lists.example/m", "mac", "1h"))
    single.networks = [n for n in single.networks if len(n.ports) == 1]           # no multi-port bridge left
    assert json.loads(firewall.MODULE.render(single)[firewall.FEEDS])["bridge"] is False


def test_a_bridged_mac_feed_fills_both_quarantine_feeds_in_one_nft_input(tmp_path):
    cache = tmp_path / "c"
    cache.mkdir()
    (cache / "sensor.list").write_text("02:00:00:00:00:99\n02:00:00:00:00:98\n")
    rendered = tmp_path / "blockfeed.json"
    rendered.write_text(json.dumps({"feeds": [{"name": "sensor", "kind": "mac"}], "own": [], "bridge": True}))
    seen = []

    def run(cmd, input, **kw):
        seen.append(input)
        return subprocess.CompletedProcess(cmd, 0)
    assert blockfeed.load(rendered, run=run, cache=cache)
    assert len(seen) == 1
    lines = seen[0].splitlines()
    assert "flush set inet swirlgate quarantine_feed" in lines and "flush set bridge swirlgate quarantine_feed" in lines
    assert "add element inet swirlgate quarantine_feed { 02:00:00:00:00:98, 02:00:00:00:00:99 }" in lines
    assert "add element bridge swirlgate quarantine_feed { 02:00:00:00:00:98, 02:00:00:00:00:99 }" in lines


def test_without_the_bridge_table_the_feed_never_names_it(tmp_path):
    cache = tmp_path / "c"
    cache.mkdir()
    (cache / "sensor.list").write_text("02:00:00:00:00:99\n")
    for extra in ({}, {"bridge": False}, {"bridge": "yes"}):
        script = blockfeed.nft_script([{"name": "sensor", "kind": "mac"}], [], cache,
                                      bridge=extra.get("bridge") is True)
        assert "bridge" not in script
    # an ip-only feed has no quarantine_feed in either table, bridged or not
    assert "quarantine_feed" not in blockfeed.nft_script([{"name": "sensor", "kind": "ip"}], [], cache, bridge=True)


def test_a_static_quarantine_is_in_both_tables():
    """[[quarantine]] elements are rendered into the bridge table's own set: nothing to fill at runtime."""
    from pathlib import Path
    cfg, errors = config.load(Path(__file__).resolve().parent / "golden" / "bridge" / "swirlgate.toml")
    assert errors == [], errors
    text = firewall.MODULE.render(cfg)[firewall.PATH]
    inet, bridge = text.split("table bridge swirlgate {")
    for part in (inet, bridge):
        assert '02:00:00:00:66:01 comment "old-camera"' in part
    assert 'ether saddr @quarantine drop' in bridge and 'ether daddr @quarantine drop' in bridge


def test_the_mac_feed_fills_the_netdev_table_too_in_the_same_transaction(tmp_path):
    """A single-port network's egress chain drops towards a MAC of the feed: its set is filled with the others."""
    cache = tmp_path / "c"
    cache.mkdir()
    (cache / "sensor.list").write_text("02:00:00:00:00:99\n")
    script = blockfeed.nft_script([{"name": "sensor", "kind": "mac"}], [], cache, bridge=True, netdev=True)
    lines = script.splitlines()
    for t in ("inet", "bridge", "netdev"):
        assert f"flush set {t} swirlgate quarantine_feed" in lines
        assert f"add element {t} swirlgate quarantine_feed {{ 02:00:00:00:00:99 }}" in lines
    assert "netdev" not in blockfeed.nft_script([{"name": "sensor", "kind": "mac"}], [], cache, bridge=True)
    rendered = tmp_path / "blockfeed.json"
    rendered.write_text(json.dumps({"feeds": [{"name": "sensor", "kind": "mac"}], "own": [], "netdev": True}))
    seen = []
    assert blockfeed.load(rendered, run=lambda cmd, input, **kw: seen.append(input) or subprocess.CompletedProcess(cmd, 0),
                          cache=cache)
    assert "add element netdev swirlgate quarantine_feed { 02:00:00:00:00:99 }" in seen[0].splitlines()
    assert "bridge" not in seen[0]
