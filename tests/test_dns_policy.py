"""[[dns.policy]] — config, a second dnsmasq per policy, its list, the nft redirect, the page."""
from swirlgate import blocklist, config
from swirlgate.modules import dhcp, firewall
from tests.conftest import EXAMPLE
from tests.web_util import env  # noqa: F401

FEEDS = '\n[[dns.feed]]\nname = "big"\nurl = "https://big.example/list"\nenabled = false\n' \
        '\n[[dns.feed]]\nname = "small"\nurl = "https://small.example/list"\n'
POL = '\n[[dns.policy]]\nname = "strict"\nnetworks = ["iot"]\nfeeds = ["big", "small"]\n'


def load(extra=POL):
    cfg, errors = config.loads(EXAMPLE.read_text() + FEEDS + extra)
    assert errors == [], errors
    return cfg


def test_validation_and_round_trip():
    cfg = load()
    assert config.loads(config.dumps(cfg))[0].dns.policy == cfg.dns.policy
    base = EXAMPLE.read_text() + FEEDS
    for bad in ('networks = ["mars"]', 'networks = ["wan"]', 'networks = []', 'feeds = ["nope"]\nnetworks = ["iot"]'):
        text = base + f'\n[[dns.policy]]\nname = "x"\n{bad}\n'
        assert config.loads(text)[1], bad
    twice = base + POL + POL.replace('"strict"', '"other"')
    assert any("already in policy 'strict'" in str(e) for e in config.loads(twice)[1])
    assert any(".name" in str(e) for e in config.loads(base + POL.replace('"strict"', '"Bad Name"'))[1])


def test_instance_config():
    out = dhcp.MODULE.render(load())
    conf = out[dhcp.policy_path("strict")]
    assert "port=5301" in conf and "port=53\n" not in conf
    assert "interface=lan2\nno-dhcp-interface=lan2" in conf
    assert "dhcp-range" not in conf and "dhcp-authoritative" not in conf
    assert "conf-dir=/var/lib/swirlgate/dns-policy.d/strict,*.conf" in conf
    assert "conf-dir=/var/lib/swirlgate/dns-block.d" not in conf          # not the default list
    assert "server=" in conf
    main = out[dhcp.PATH]
    assert "conf-dir=/var/lib/swirlgate/dns-block.d,*.conf" in main and "dhcp-range=set:iot" in main


def test_reload_restarts_or_stops():
    cmds = dhcp.MODULE.reload({dhcp.policy_path("strict")})
    assert cmds[0][:2] == ["sh", "-c"] and "systemctl restart swirlgate-dnsmasq-policy@strict.service" in cmds[0][2] \
        and "systemctl stop swirlgate-dnsmasq-policy@strict.service" in cmds[0][2]


def test_nft_redirect_and_input():
    nft = firewall.MODULE.render(load())[firewall.PATH]
    dstnat = nft.split("chain dstnat {")[1].split("\n\t}")[0]
    assert 'iifname "lan2" meta l4proto { tcp, udp } th dport 53 fib daddr type local redirect to :5301 comment "dns policy strict"' in dstnat
    assert "th dport 5301 accept" in nft.split("chain input {")[1].split("\n\t}")[0]
    plain = firewall.MODULE.render(config.loads(EXAMPLE.read_text())[0])[firewall.PATH]
    assert "5301" not in plain


def test_force_dns_sends_other_servers_to_the_policy_too():
    cfg = load()
    cfg.zone(cfg.network("iot").zone).force_dns = True
    dstnat = firewall.MODULE.render(cfg)[firewall.PATH].split("chain dstnat {")[1].split("\n\t}")[0]
    lines = dstnat.splitlines()
    policy = next(i for i, l in enumerate(lines) if "dns policy strict (force_dns)" in l)
    zone = next(i for i, l in enumerate(lines) if l.strip().startswith(f'iifname') and "redirect to :53 " in l)
    assert policy < zone


def test_policy_lists(tmp_path):
    cfg = load()
    cache, out = tmp_path / "cache", tmp_path / "pol"
    cache.mkdir()
    (cache / "small.names").write_text("ads.example\n")
    got = {}

    def get(url):
        got[url] = 1
        return "0.0.0.0 tracker.example\n0.0.0.0 x.tracker.example\n"
    assert blocklist.policies(cfg, out, cache, get, fetch=True) == ["strict"]
    assert list(got) == ["https://big.example/list"]          # the off feed is fetched; small comes from cache
    text = (out / "strict/blocklist.conf").read_text()
    assert "local=/tracker.example/" in text and "local=/ads.example/" in text and "x.tracker" not in text
    assert blocklist.policies(cfg, out, cache, get, fetch=False) == []
    cfg.dns.policy = []
    blocklist.policies(cfg, out, cache, get, fetch=False)
    assert not (out / "strict").exists()


def test_page(env):
    client, csrf, stage, *_ = env
    client.post("/adblock/feeds/add", data={"csrf": csrf, "name": "big", "url": "https://big.example/list"})
    r = client.post("/adblock/policy/add", data={"csrf": csrf, "name": "strict", "networks": ["iot"], "feeds": ["big"]},
                    follow_redirects=False)
    assert r.status_code == 303, r.text
    assert stage.load()[0].dns.policy[0].networks == ["iot"]
    assert "strict" in client.get("/adblock").text
    assert client.post("/adblock/policy/add", data={"csrf": csrf, "name": "x"}).status_code == 400
    assert client.post("/adblock/policy/strict/delete", data={"csrf": csrf}, follow_redirects=False).status_code == 303
    assert stage.load()[0].dns.policy == []


def test_a_policy_is_edited_in_place(env):
    """Edit keeps the name and changes the networks and feeds; no delete and add again."""
    client, csrf, stage, *_ = env
    for n in ("big", "small"):
        client.post("/adblock/feeds/add", data={"csrf": csrf, "name": n, "url": f"https://{n}.example/list"})
    client.post("/adblock/policy/add", data={"csrf": csrf, "name": "strict", "networks": ["iot"], "feeds": ["big"]})
    page = client.get("/adblock").text
    assert 'action="/adblock/policy/strict/edit"' in page and 'value="big" checked' in page
    r = client.post("/adblock/policy/strict/edit", data={"csrf": csrf, "networks": ["iot"],
                                                          "feeds": ["big", "small"]}, follow_redirects=False)
    assert r.status_code == 303, r.text
    [pol] = stage.load()[0].dns.policy
    assert (pol.name, pol.networks, pol.feeds) == ("strict", ["iot"], ["big", "small"])
    assert client.post("/adblock/policy/strict/edit", data={"csrf": csrf, "feeds": ["big"]}).status_code == 400
    assert client.post("/adblock/policy/nope/edit", data={"csrf": csrf, "networks": ["iot"]}).status_code == 400
