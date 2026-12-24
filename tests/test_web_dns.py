"""The DNS page. Routes:
  GET  /dns                    forwarder settings, DoH servers and local records
  POST /dns/settings           upstream, rebind_domains: whitespace- or comma-separated lists
  POST /dns/doh/add            a preset or a custom name/url/ip server
  POST /dns/doh/delete         by name
  POST /dns/doh/fallback       none | plain
  POST /dns/unbound            the Unbound add-on on or off
  POST /dns/records/add        (see test_web_dns_records)
  POST /dns/records/delete
"""
from tests.web_util import env, viewer  # noqa: F401


def test_page(env):
    client, *_ = env
    r = client.get("/dns")
    assert r.status_code == 200 and "100.64.0.1" in r.text and "Local DNS records" in r.text


def test_dns(env):
    client, csrf, stage, *_ = env
    r = client.post("/dns/settings", data={"csrf": csrf, "upstream": "100.64.0.1, 1.1.1.1",
                                           "rebind_domains": "example.org\nexample.net"},
                    follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/dns"
    dns = stage.load()[0].dns
    assert dns.upstream == ["100.64.0.1", "1.1.1.1"] and dns.rebind_domains == ["example.org", "example.net"]
    r = client.post("/dns/settings", data={"csrf": csrf, "upstream": "dns.google", "rebind_domains": ""})
    assert r.status_code == 400


def test_viewer_cannot_change(viewer):
    client, csrf, stage = viewer
    assert client.get("/dns").status_code == 200
    assert client.post("/dns/settings", data={"csrf": csrf, "upstream": "", "rebind_domains": ""}).status_code == 403


def test_doh_add_remove_fallback(env):
    client, csrf, stage, priv, running = env
    r = client.post("/dns/doh/add", data={"csrf": csrf, "preset": "cloudflare", "name": "", "url": "", "ip": ""},
                    follow_redirects=False)
    assert r.status_code == 303
    assert [(d.name, d.url, d.ip) for d in stage.load()[0].dns.doh] == [
        ("cloudflare", "https://cloudflare-dns.com/dns-query", "1.1.1.1")]
    r = client.post("/dns/doh/add", data={"csrf": csrf, "preset": "", "name": "lan",
                                          "url": "https://doh.lan.example/dns-query", "ip": "10.0.0.9"},
                    follow_redirects=False)
    assert r.status_code == 303
    assert [d.name for d in stage.load()[0].dns.doh] == ["cloudflare", "lan"]
    # a preset fills url and ip: giving a url as well is a form error, as on the Adblock page
    assert client.post("/dns/doh/add", data={"csrf": csrf, "preset": "google", "url": "https://x.example/y"}).status_code == 400
    assert client.post("/dns/doh/add", data={"csrf": csrf, "preset": "nope"}).status_code == 400
    r = client.post("/dns/doh/add", data={"csrf": csrf, "preset": "quad9"}, follow_redirects=False)
    assert r.status_code == 303
    assert client.post("/dns/doh/add", data={"csrf": csrf, "preset": "quad9"}).status_code == 400   # twice
    assert client.post("/dns/doh/add", data={"csrf": csrf, "name": "x"}).status_code == 400         # nothing given
    r = client.post("/dns/doh/delete", data={"csrf": csrf, "name": "lan"}, follow_redirects=False)
    assert r.status_code == 303
    assert [d.name for d in stage.load()[0].dns.doh] == ["cloudflare", "quad9"]
    assert client.post("/dns/doh/delete", data={"csrf": csrf, "name": "lan"}).status_code == 400
    assert stage.load()[0].dns.doh_fallback == "none"
    r = client.post("/dns/doh/fallback", data={"csrf": csrf, "fallback": "plain"}, follow_redirects=False)
    assert r.status_code == 303 and stage.load()[0].dns.doh_fallback == "plain"
    # "plain" needs an upstream to fall back to: clearing it while the fallback is plain is refused
    assert client.post("/dns/settings", data={"csrf": csrf, "upstream": "", "rebind_domains": ""}).status_code == 400
    r = client.post("/dns/doh/fallback", data={"csrf": csrf, "fallback": "none"}, follow_redirects=False)
    assert r.status_code == 303 and stage.load()[0].dns.doh_fallback == "none"
    assert client.post("/dns/settings", data={"csrf": csrf, "upstream": "", "rebind_domains": ""},
                       follow_redirects=False).status_code == 303


def test_doh_status_line(env):
    client, csrf, stage, priv, running = env
    client.post("/dns/doh/add", data={"csrf": csrf, "preset": "google"})
    priv.doh = {"active": True, "answered": True, "ms": 37, "error": None}
    assert "answering in 37 ms" in client.get("/dns").text
    priv.doh = {"active": True, "answered": False, "ms": None, "error": "the proxy answered, but not with an answer"}
    text = client.get("/dns").text
    assert "not with an answer" in text and "37 ms" not in text
    priv.doh = {"active": False, "answered": False, "ms": None, "error": "the DoH service is not running"}
    assert "not running" in client.get("/dns").text
    assert any(c == "doh-status" for c in priv.calls)


def test_no_doh_servers_never_asks_the_root_helper(env):
    client, csrf, stage, priv, running = env
    assert "DNS over HTTPS" in client.get("/dns").text
    assert not any(c == "doh-status" for c in priv.calls)


def test_viewer_cannot_change_doh(viewer):
    client, csrf, stage = viewer
    assert "None — DNS leaves the box unencrypted." in client.get("/dns").text
    for url in ("/dns/doh/add", "/dns/doh/delete", "/dns/doh/fallback"):
        assert client.post(url, data={"csrf": csrf, "preset": "google", "name": "g"}).status_code == 403


GOOD = {"active": True, "answered": True, "validating": True, "ms": 12, "error": None, "queries": 200, "cached": 50,
        "failures": [{"name": "bad.example", "type": "A", "reason": "<b>signature expired</b>"}]}


def _no_upstream(client, csrf):
    assert client.post("/dns/settings", data={"csrf": csrf, "upstream": "", "rebind_domains": ""},
                       follow_redirects=False).status_code == 303


def test_unbound_is_offered_only_where_the_add_on_is(env):
    client, csrf, stage, priv, running = env
    assert "Resolve names with Unbound" not in client.get("/dns").text
    priv.installed.add("unbound")
    text = client.get("/dns").text
    assert "Resolve names with Unbound" in text and "unbound-status" not in priv.calls     # off: nothing to ask


def test_unbound_on_and_off(env):
    client, csrf, stage, priv, running = env
    _no_upstream(client, csrf)
    r = client.post("/dns/unbound", data={"csrf": csrf, "enabled": "on"}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/dns"
    assert stage.load()[0].extra["unbound"] == {"enabled": True}
    priv.unbound = GOOD
    text = client.get("/dns").text
    assert "Unbound answers and validates (12 ms)." in text
    assert "200 queries, 50 answered from its cache (25%)" in text
    assert "bad.example" in text and "&lt;b&gt;signature expired" in text      # the reason is text, never markup
    priv.unbound = GOOD | {"answered": False, "validating": False, "error": "timed out", "queries": None, "cached": None}
    text = client.get("/dns").text
    assert "Unbound is running, but: timed out" in text and "answered from its cache" not in text
    assert client.post("/dns/unbound", data={"csrf": csrf}, follow_redirects=False).status_code == 303
    assert "unbound" not in stage.load()[0].extra


def test_unbound_and_a_forwarder_are_refused_whichever_comes_second(env):
    client, csrf, stage, priv, running = env
    r = client.post("/dns/unbound", data={"csrf": csrf, "enabled": "on"})       # the reference box has an upstream
    assert r.status_code == 400 and "[dns] upstream" in r.text and "unbound" not in stage.load()[0].extra
    _no_upstream(client, csrf)
    client.post("/dns/unbound", data={"csrf": csrf, "enabled": "on"})
    r = client.post("/dns/doh/add", data={"csrf": csrf, "preset": "quad9"})
    assert r.status_code == 400 and "[[dns.doh]]" in r.text and stage.load()[0].dns.doh == []
    r = client.post("/dns/settings", data={"csrf": csrf, "upstream": "192.0.2.53", "rebind_domains": ""})
    assert r.status_code == 400 and "switch Unbound off" in r.text and stage.load()[0].dns.upstream == []


def test_viewer_sees_unbounds_state_but_not_the_names_and_cannot_switch_it(viewer):
    client, csrf, stage = viewer
    assert client.post("/dns/unbound", data={"csrf": csrf, "enabled": "on"}).status_code == 403
    cfg = stage.load()[0]
    cfg.dns.upstream, cfg.extra["unbound"] = [], {"enabled": True}
    stage.save(cfg)
    stage.priv.unbound = GOOD
    text = client.get("/dns").text
    assert "Unbound answers and validates" in text and "bad.example" not in text and 'action="/dns/unbound"' not in text
