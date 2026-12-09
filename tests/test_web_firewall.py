"""Spec for the Firewall section. Routes:
  GET  /firewall                         zones + the forwarding matrix
  GET  /firewall/rules                   rules (see also test_time_rules for time windows)
  GET  /firewall/redirects               port forwardings (see also test_redirects for the engine)
  GET  /firewall/quarantine              quarantined devices (see also test_web_dns_forcing_quarantine)
  POST /firewall/zones/add               name, input, output, forward, masquerade ("on" = true)
  POST /firewall/zones/{name}/edit       input, output, forward, masquerade
  POST /firewall/zones/{name}/delete     refused while a network uses the zone; also drops its
                                          forwardings and rules
  POST /firewall/forwardings             checkboxes named "fw", value "src>dest"; replaces ALL
                                          forwardings, ordered by zone order (src, then dest)
  POST /firewall/rules/add               name, src, dest ("" = the box), proto, src_ip, dest_ip,
                                          dest_port, target; "" = None
  POST /firewall/rules/{name}/delete
  POST /firewall/redirects/add            name, src, proto, src_dport, dest_ip, dest_port
  POST /firewall/redirects/{name}/delete
"""
from tests.web_util import env, viewer  # noqa: F401


def test_page_shows_zones_matrix_and_rules(env):
    client, *_ = env
    r = client.get("/firewall")
    assert r.status_code == 200
    for text in ("iot", 'value="home&gt;wan"', 'value="srv&gt;home"'):
        assert text in r.text, text
    # existing forwardings are ticked
    assert 'value="home&gt;wan" checked' in r.text
    # rules live on their own page now
    assert "home-to-web" not in r.text
    rules = client.get("/firewall/rules")
    assert rules.status_code == 200
    for text in ("home-to-web", "vpn-to-srv"):
        assert text in rules.text, text


def test_add_and_edit_zone(env):
    client, csrf, stage, *_ = env
    r = client.post("/firewall/zones/add", data={"csrf": csrf, "name": "guest", "input": "reject",
                                                 "output": "accept", "forward": "reject"}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/firewall"
    z = stage.load()[0].zone("guest")
    assert (z.input, z.masquerade) == ("reject", False)
    client.post("/firewall/zones/guest/edit", data={"csrf": csrf, "input": "drop", "output": "accept",
                                                    "forward": "drop", "masquerade": "on"})
    z = stage.load()[0].zone("guest")
    assert (z.input, z.forward, z.masquerade) == ("drop", "drop", True)


def test_bad_policy_is_refused(env):
    client, csrf, stage, *_ = env
    r = client.post("/firewall/zones/iot/edit", data={"csrf": csrf, "input": "allow", "output": "accept",
                                                      "forward": "reject"})
    assert r.status_code == 400 and "zone[1].input" in r.text
    assert not stage.staged_path.exists()


def test_zone_in_use_cannot_be_deleted(env):
    client, csrf, stage, *_ = env
    r = client.post("/firewall/zones/iot/delete", data={"csrf": csrf})
    assert r.status_code == 400 and "network" in r.text and "iot" in r.text


def test_deleting_a_zone_drops_its_forwardings_and_rules(env):
    client, csrf, stage, *_ = env
    client.post("/firewall/forwardings", data={"csrf": csrf, "fw": ["lab>wan", "srv>wan"]})
    client.post("/firewall/rules/add", data={"csrf": csrf, "name": "lab-ssh", "src": "lab", "dest": "",
                                             "proto": "tcp", "dest_port": "22", "target": "accept",
                                             "src_ip": "", "dest_ip": ""})
    r = client.post("/firewall/zones/lab/delete", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303
    cfg = stage.load()[0]
    assert cfg.zone("lab") is None
    assert [(f.src, f.dest) for f in cfg.forwardings] == [("srv", "wan")]
    assert all(r.name != "lab-ssh" for r in cfg.rules)


def test_forwarding_matrix_replaces_all_in_zone_order(env):
    client, csrf, stage, *_ = env
    r = client.post("/firewall/forwardings", data={"csrf": csrf, "fw": ["srv>wan", "home>wan", "srv>iot"]},
                    follow_redirects=False)
    assert r.status_code == 303
    pairs = [(f.src, f.dest) for f in stage.load()[0].forwardings]
    assert pairs == [("home", "wan"), ("srv", "wan"), ("srv", "iot")]


def test_forwarding_matrix_rejects_unknown_and_self(env):
    client, csrf, stage, *_ = env
    assert client.post("/firewall/forwardings", data={"csrf": csrf, "fw": ["mars>wan"]}).status_code == 400
    assert client.post("/firewall/forwardings", data={"csrf": csrf, "fw": ["iot>iot"]}).status_code == 400
    assert client.post("/firewall/forwardings", data={"csrf": csrf, "fw": ["iot-wan"]}).status_code == 400
    assert not stage.staged_path.exists()


def test_empty_matrix_clears_forwardings(env):
    client, csrf, stage, *_ = env
    client.post("/firewall/forwardings", data={"csrf": csrf})
    assert stage.load()[0].forwardings == []


def test_add_rule(env):
    client, csrf, stage, *_ = env
    r = client.post("/firewall/rules/add", data={
        "csrf": csrf, "name": "iot-ntp", "src": "iot", "dest": "", "proto": "udp", "src_ip": "",
        "dest_ip": "", "dest_port": "123", "target": "accept"}, follow_redirects=False)
    assert r.status_code == 303
    rule = next(x for x in stage.load()[0].rules if x.name == "iot-ntp")
    assert (rule.dest, rule.proto, rule.dest_port, rule.src_ip) == (None, "udp", "123", None)


def test_rule_with_injection_attempt_is_refused(env):
    client, csrf, stage, *_ = env
    r = client.post("/firewall/rules/add", data={
        "csrf": csrf, "name": 'x" ; flush ruleset', "src": "iot", "dest": "", "proto": "any",
        "src_ip": "", "dest_ip": "", "dest_port": "", "target": "accept"})
    assert r.status_code == 400 and not stage.staged_path.exists()
    r = client.post("/firewall/rules/add", data={
        "csrf": csrf, "name": "ok", "src": "iot", "dest": "", "proto": "tcp",
        "src_ip": "", "dest_ip": "", "dest_port": "22 } accept", "target": "accept"})
    assert r.status_code == 400 and not stage.staged_path.exists()


def test_delete_rule(env):
    client, csrf, stage, *_ = env
    client.post("/firewall/rules/home-to-web/delete", data={"csrf": csrf})
    assert all(r.name != "home-to-web" for r in stage.load()[0].rules)
    assert client.post("/firewall/rules/nope/delete", data={"csrf": csrf}).status_code == 400


def test_add_and_delete_redirect(env):
    client, csrf, stage, *_ = env
    r = client.post("/firewall/redirects/add", data={
        "csrf": csrf, "name": "ssh", "src": "wan", "proto": "tcp",
        "src_dport": "2222", "dest_ip": "192.168.50.6", "dest_port": "22"}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/firewall/redirects"
    assert any(x.name == "ssh" for x in stage.load()[0].redirects)
    r = client.post("/firewall/redirects/add", data={
        "csrf": csrf, "name": "bad", "src": "wan", "proto": "tcp",
        "src_dport": "2222", "dest_ip": "10.9.9.9", "dest_port": ""})      # not inside a network
    assert r.status_code == 400
    assert all(x.name != "bad" for x in stage.load()[0].redirects)
    client.post("/firewall/redirects/ssh/delete", data={"csrf": csrf})
    assert all(x.name != "ssh" for x in stage.load()[0].redirects)


def test_viewer_cannot_change(viewer):
    client, csrf, stage = viewer
    assert client.get("/firewall").status_code == 200
    redirects = client.get("/firewall/redirects")
    assert redirects.status_code == 200 and 'action="/firewall/redirects/' not in redirects.text
    assert client.post("/firewall/forwardings", data={"csrf": csrf}).status_code == 403
    assert client.post("/firewall/redirects/add", data={
        "csrf": csrf, "name": "ssh", "src": "wan", "proto": "tcp",
        "src_dport": "2222", "dest_ip": "192.168.50.6", "dest_port": ""}).status_code == 403
    assert not stage.staged_path.exists()
