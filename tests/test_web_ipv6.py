"""IPv6 page (dev/V6.md). POST /networks/ipv6: ula_prefix. POST /networks/{name}/ipv6: ipv6,
address6, gateway6, pd_length, subnet_id, antispoof."""
from tests.web_util import env, viewer  # noqa: F401


def post(client, csrf, name, **data):
    return client.post(f"/networks/{name}/ipv6", data={"csrf": csrf, "antispoof": "on"} | data,
                       follow_redirects=False)


def test_page_shows_networks_and_live_state(env):
    client, *_ = env
    page = client.get("/networks/ipv6").text
    assert "<h1>IPv6</h1>" in page and "2001:db8:0:1::1/64" in page and "fe80::1" in page
    assert 'action="/networks/wan/ipv6"' in page and 'href="/networks/ipv6"' in page


def test_uplink_and_delegated(env):
    client, csrf, stage, *_ = env
    assert post(client, csrf, "wan", ipv6="dhcpv6", pd_length="60").status_code == 303
    assert post(client, csrf, "home", ipv6="delegated", subnet_id="0x10").status_code == 303
    cfg = stage.load()[0]
    assert (cfg.network("wan").ipv6, cfg.network("wan").pd_length) == ("dhcpv6", 60)
    assert (cfg.network("home").ipv6, cfg.network("home").subnet_id) == ("delegated", 16)
    page = client.get("/networks/ipv6").text
    assert "(uplink)" in page and "subnet 10" in page


def test_mode_change_clears_other_keys(env):
    client, csrf, stage, *_ = env
    assert post(client, csrf, "home", ipv6="static", address6="2001:db8:0:10::1/64").status_code == 303
    assert stage.load()[0].network("home").address6 == "2001:db8:0:10::1/64"
    post(client, csrf, "wan", ipv6="dhcpv6")
    assert post(client, csrf, "home", ipv6="delegated", address6="2001:db8:0:10::1/64", pd_length="56").status_code == 303
    lan = stage.load()[0].network("home")
    assert (lan.address6, lan.pd_length, lan.ipv6) == (None, None, "delegated")
    assert post(client, csrf, "home", ipv6="off").status_code == 303
    assert "ipv6" not in stage.staged_path.read_text().split("[[network]]")[3]


def test_antispoof_off_and_back(env):
    client, csrf, stage, *_ = env
    client.post("/networks/home/ipv6", data={"csrf": csrf, "ipv6": "off"})
    assert stage.load()[0].network("home").antispoof is False
    post(client, csrf, "home", ipv6="off")
    assert stage.load()[0].network("home").antispoof is True


def test_ula(env):
    client, csrf, stage, *_ = env
    r = client.post("/networks/ipv6", data={"csrf": csrf, "ula_prefix": "fd12:3456:789a::/48"}, follow_redirects=False)
    assert r.status_code == 303 and stage.load()[0].ipv6.ula_prefix == "fd12:3456:789a::/48"
    assert post(client, csrf, "home", ipv6="delegated").status_code == 400      # needs a subnet with a ULA
    assert post(client, csrf, "home", ipv6="delegated", subnet_id="1").status_code == 303
    r = client.post("/networks/ipv6", data={"csrf": csrf, "ula_prefix": ""})
    assert r.status_code == 400 and "needs an ipv6 = &#34;dhcpv6&#34; uplink" in r.text   # home would have nothing to delegate
    post(client, csrf, "home", ipv6="off")
    client.post("/networks/ipv6", data={"csrf": csrf, "ula_prefix": ""})
    assert stage.load()[0].ipv6 is None


def test_refused(env):
    client, csrf, stage, *_ = env
    for name, data in (("home", {"ipv6": "static"}), ("home", {"ipv6": "static", "address6": "fe80::1/64"}),
                       ("home", {"ipv6": "on"}), ("wan", {"ipv6": "dhcpv6", "pd_length": "big"}),
                       ("wan", {"ipv6": "dhcpv6", "pd_length": "40"}), ("home", {"ipv6": "delegated"}),
                       ("mars", {"ipv6": "off"})):
        assert post(client, csrf, name, **data).status_code == 400, (name, data)
    assert client.post("/networks/ipv6", data={"csrf": csrf, "ula_prefix": "2001:db8::/48"}).status_code == 400
    assert not stage.staged_path.exists()


def test_two_uplinks_refused(env):
    client, csrf, stage, *_ = env
    post(client, csrf, "wan", ipv6="dhcpv6")
    r = post(client, csrf, "home", ipv6="static", address6="2001:db8:0:1::2/64", gateway6="fe80::1")
    assert r.status_code == 400 and "only one network may be the IPv6 uplink" in r.text


def test_helper_down(env):
    client, csrf, stage, priv, _ = env
    priv.ipv6_fail = True
    page = client.get("/networks/ipv6")
    assert page.status_code == 200 and "the root helper did not answer" in page.text


def test_viewer(viewer):
    client, csrf, stage = viewer
    page = client.get("/networks/ipv6").text
    assert 'action="/networks/home/ipv6"' not in page and 'action="/networks/ipv6"' not in page
    assert client.post("/networks/home/ipv6", data={"csrf": csrf, "ipv6": "off"}).status_code == 403
    assert client.post("/networks/ipv6", data={"csrf": csrf, "ula_prefix": ""}).status_code == 403
