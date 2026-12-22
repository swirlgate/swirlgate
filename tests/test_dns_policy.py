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
    listed = client.get("/adblock").text
    assert 'href="/adblock?edit=strict#policy-form"' in listed and 'action="/adblock/policy/add"' in listed
    assert 'action="/adblock/policy/strict/edit"' not in listed and "<details><summary>Edit" not in listed
    page = client.get("/adblock?edit=strict").text
    assert 'action="/adblock/policy/strict/edit"' in page and 'value="big" checked' in page
    assert 'value="iot" checked' in page and 'value="small" checked' not in page
    assert 'action="/adblock/policy/add"' not in page and "Edit policy strict" in page and 'name="name"' not in page.split('id="policy-form"')[1].split("</section>")[0]
    assert 'action="/adblock/policy/add"' in client.get("/adblock?edit=nope").text          # an unknown name: the add form
    r = client.post("/adblock/policy/strict/edit", data={"csrf": csrf, "networks": ["iot"],
                                                          "feeds": ["big", "small"]}, follow_redirects=False)
    assert r.status_code == 303, r.text
    [pol] = stage.load()[0].dns.policy
    assert (pol.name, pol.networks, pol.feeds) == ("strict", ["iot"], ["big", "small"])
    assert client.post("/adblock/policy/strict/edit", data={"csrf": csrf, "feeds": ["big"]}).status_code == 400
    assert client.post("/adblock/policy/nope/edit", data={"csrf": csrf, "networks": ["iot"]}).status_code == 400


BLOCK = '\n[[dns.policy]]\nname = "own"\nnetworks = ["iot"]\nfeeds = []\nblock = ["chat.example.org", "assistant.example.net"]\n'


def test_own_names_validate_and_round_trip():
    cfg = load(BLOCK)
    assert cfg.dns.policy[0].block == ["chat.example.org", "assistant.example.net"]
    again = config.loads(config.dumps(cfg))
    assert again[1] == [] and again[0].dns.policy == cfg.dns.policy
    assert 'block = [' in config.dumps(cfg)
    base = EXAMPLE.read_text() + FEEDS
    for bad, why in (('["Chat.example.org"]', "upper case"), ('["example"]', "a bare label"),
                     ('["192.0.2.1"]', "an address"), ('["localhost"]', "never blocked"),
                     ('["local"]', "never blocked"), ('["a.example.org", "a.example.org"]', "twice"),
                     ('["bad name.example.org"]', "a space"), ('"chat.example.org"', "not a list"),
                     ('[1]', "not a string"), ('["' + "a" * 64 + '.example.org"]', "a label over 63"),
                     ('[' + ", ".join(f'"n{i}.example.org"' for i in range(257)) + ']', "too many")):
        errors = config.loads(base + f'\n[[dns.policy]]\nname = "x"\nnetworks = ["iot"]\nblock = {bad}\n')[1]
        assert any("dns.policy[0].block" in str(e) for e in errors), (why, [str(e) for e in errors])


def test_an_empty_own_list_is_not_written():
    cfg = load()
    assert cfg.dns.policy[0].block == []
    assert "block" not in config.dumps(cfg).split("[[dns.policy]]")[1]
    cfg2 = load(BLOCK.replace('block = ["chat.example.org", "assistant.example.net"]', "block = []"))
    assert "block" not in config.dumps(cfg2).split("[[dns.policy]]")[1]


def test_own_names_only_block_exactly_those(tmp_path):
    cfg = load(BLOCK)
    out = tmp_path / "pol"

    def no_network(url):
        raise AssertionError("nothing is fetched")
    assert blocklist.policies(cfg, out, tmp_path / "c", no_network, fetch=False) == ["own"]
    text = (out / "own/blocklist.conf").read_text()
    assert text.splitlines()[1:] == ["local=/assistant.example.net/", "local=/chat.example.org/"]
    assert blocklist.policies(cfg, out, tmp_path / "c", no_network, fetch=True) == []


def test_own_names_join_the_feeds_and_a_name_below_a_listed_one_is_absorbed(tmp_path):
    cfg = load(POL.replace('feeds = ["big", "small"]', 'feeds = ["small"]\nblock = ["x.ads.example", "y.example.com"]'))
    cache = tmp_path / "cache"
    cache.mkdir()
    (cache / "small.names").write_text("ads.example\n")
    blocklist.policies(cfg, tmp_path / "pol", cache, lambda u: "", fetch=False)
    text = (tmp_path / "pol/strict/blocklist.conf").read_text()
    assert text.splitlines()[1:] == ["local=/ads.example/", "local=/y.example.com/"]


def test_an_own_name_the_allow_list_covers_is_refused_with_both_settings_named():
    for allow, name in (("example.org", "example.org"), ("example.org", "chat.example.org")):
        cfg = load(POL.replace('feeds = ["big", "small"]', f'feeds = []\nblock = ["{name}", "b.example.net"]'))
        cfg.dns.allow = [allow]
        assert [(e.path, e.message) for e in config.validate(cfg)] == [
            ("dns.policy[0].block[0]", f"'{name}' cannot be blocked: [dns] allow lists '{allow}', which is never "
                                       "blocked with everything below it; take one of the two out")]


def test_an_allowed_name_below_an_own_name_is_no_contradiction():
    cfg = load(POL.replace('feeds = ["big", "small"]', 'feeds = []\nblock = ["example.org"]'))
    cfg.dns.allow = ["ok.example.org"]
    assert config.validate(cfg) == []


def test_the_build_leaves_an_allowed_name_out_of_own_names_as_it_does_for_feeds(tmp_path):
    cfg = load(POL.replace('feeds = ["big", "small"]', 'feeds = []\nblock = ["a.example.org", "b.example.net"]'))
    cfg.dns.allow = ["example.org"]
    blocklist.policies(cfg, tmp_path / "pol", tmp_path / "c", lambda u: "", fetch=False)
    assert (tmp_path / "pol/strict/blocklist.conf").read_text().splitlines()[1:] == ["local=/b.example.net/"]


def test_without_own_names_the_rendered_list_is_what_it_was(tmp_path):
    cfg = load()
    cache = tmp_path / "cache"
    cache.mkdir()
    (cache / "big.names").write_text("t.example\n")
    (cache / "small.names").write_text("ads.example\n")
    blocklist.policies(cfg, tmp_path / "pol", cache, lambda u: "", fetch=False)
    assert (tmp_path / "pol/strict/blocklist.conf").read_text() == (
        "# Generated by swirlgate from [[dns.policy]] strict. Rebuilt daily by swirlgate-blocklist.timer.\n"
        "local=/ads.example/\nlocal=/t.example/\n")


def test_the_own_names_are_in_the_policy_list_and_not_in_the_default_one(tmp_path):
    cfg = load(BLOCK)
    cache = tmp_path / "c"
    cache.mkdir()
    (cache / "small.names").write_text("ads.example\n")
    blocklist.update(cfg, tmp_path / "main.conf", get=lambda u: "", log=lambda m: None, cache=cache,
                     state=tmp_path / "s.json", fetch=False)
    assert (tmp_path / "main.conf").read_text().splitlines()[1:] == ["local=/ads.example/"]


def test_the_console_adds_edits_and_shows_own_names(env):
    client, csrf, stage, *_ = env
    r = client.post("/adblock/policy/add", data={"csrf": csrf, "name": "own", "networks": ["iot"],
                                                  "block": "Chat.Example.org  assistant.example.net\nchat.example.org"},
                    follow_redirects=False)
    assert r.status_code == 400 and "listed twice" in r.text
    r = client.post("/adblock/policy/add", data={"csrf": csrf, "name": "own", "networks": ["iot"],
                                                  "block": "Chat.Example.org  assistant.example.net"},
                    follow_redirects=False)
    assert r.status_code == 303, r.text
    assert stage.load()[0].dns.policy[0].block == ["chat.example.org", "assistant.example.net"]
    page = client.get("/adblock?edit=own").text
    assert '<textarea name="block"' in page and "chat.example.org\nassistant.example.net" in page
    assert "<td>2</td>" in page
    r = client.post("/adblock/policy/own/edit", data={"csrf": csrf, "networks": ["iot"], "block": "new.example.com"},
                    follow_redirects=False)
    assert r.status_code == 303
    assert stage.load()[0].dns.policy[0].block == ["new.example.com"]
    r = client.post("/adblock/policy/own/edit", data={"csrf": csrf, "networks": ["iot"], "block": "localhost"})
    assert r.status_code == 400 and "never blocked" in r.text
    client.post("/adblock/policy/own/edit", data={"csrf": csrf, "networks": ["iot"], "block": ""})
    assert stage.load()[0].dns.policy[0].block == []


def test_a_refused_policy_save_comes_back_on_that_policy_with_what_was_sent(env):
    client, csrf, stage, *_ = env
    for n in ("big", "small"):
        client.post("/adblock/feeds/add", data={"csrf": csrf, "name": n, "url": f"https://{n}.example/list"})
    client.post("/adblock/policy/add", data={"csrf": csrf, "name": "strict", "networks": ["iot"], "feeds": ["big"]})
    r = client.post("/adblock/policy/strict/edit", data={"csrf": csrf, "feeds": ["small"], "block": "ads.example.org"})
    assert r.status_code == 400 and "tick at least one network" in r.text
    form = r.text.split('id="policy-form"')[1].split("</section>")[0]
    assert 'action="/adblock/policy/strict/edit"' in form and 'value="small" checked' in form and 'value="big" checked' not in form
    assert "ads.example.org</textarea>" in form and 'value="iot" checked' not in form
