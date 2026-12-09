"""The Ports page's "MAC on the wire" field.

One form per port, admin only, staged through `edit` like every other Ports change: POST
/ports/<name>/mac with the form field `clone_mac`; empty removes the key. A MAC the config would
refuse gets 400 with the config's own message.
"""
from swirlgate import config
from tests.web_util import env, viewer  # noqa: F401


def test_the_page_offers_the_field_with_the_ports_own_mac_as_placeholder(env):
    client, csrf, stage, *_ = env
    page = client.get("/ports").text
    assert 'action="/ports/lan1/mac"' in page
    assert 'name="clone_mac"' in page
    assert 'placeholder="02:00:00:00:00:01"' in page
    assert "MAC on the wire" in page
    assert "Some ISPs only answer the router whose MAC they know" in page


def test_set_a_clone_mac(env):
    client, csrf, stage, *_ = env
    r = client.post("/ports/lan1/mac", data={"csrf": csrf, "clone_mac": "02:00:00:00:AA:01"},
                    follow_redirects=False)
    assert r.status_code == 303
    cfg, errors = stage.load()
    assert errors == []
    assert cfg.ports[0].clone_mac == "02:00:00:00:aa:01"
    assert 'value="02:00:00:00:aa:01"' in client.get("/ports").text


def test_the_clone_shows_next_to_the_permanent_mac(env):
    client, csrf, stage, *_ = env
    client.post("/ports/lan1/mac", data={"csrf": csrf, "clone_mac": "02:00:00:00:aa:01"})
    page = client.get("/ports").text
    assert 'placeholder="02:00:00:00:00:01"' in page        # the NIC's own MAC, still the match
    assert "<code>02:00:00:00:aa:01</code>" in page
    assert "on the wire" in page


def test_an_empty_field_removes_the_key(env):
    client, csrf, stage, *_ = env
    client.post("/ports/lan1/mac", data={"csrf": csrf, "clone_mac": "02:00:00:00:aa:01"})
    r = client.post("/ports/lan1/mac", data={"csrf": csrf, "clone_mac": ""}, follow_redirects=False)
    assert r.status_code == 303
    cfg, errors = stage.load()
    assert errors == [] and cfg.ports[0].clone_mac is None
    assert "clone_mac" not in config.dumps(cfg)
    assert 'value=""' in client.get("/ports").text


def test_a_multicast_mac_is_refused_with_the_configs_message(env):
    client, csrf, stage, *_ = env
    r = client.post("/ports/lan1/mac", data={"csrf": csrf, "clone_mac": "03:00:00:00:aa:01"})
    assert r.status_code == 400
    assert "a multicast MAC cannot be a port" in r.text      # the apostrophe comes escaped
    assert not stage.staged_path.exists()


def test_another_ports_mac_is_refused(env):
    client, csrf, stage, *_ = env
    r = client.post("/ports/lan1/mac", data={"csrf": csrf, "clone_mac": "02:00:00:00:00:02"})
    assert r.status_code == 400
    assert "is the MAC of port" in r.text
    assert not stage.staged_path.exists()


def test_a_clone_equal_to_the_ports_own_mac_is_accepted(env):
    client, csrf, stage, *_ = env
    r = client.post("/ports/lan1/mac", data={"csrf": csrf, "clone_mac": "02:00:00:00:00:01"},
                    follow_redirects=False)
    assert r.status_code == 303
    assert stage.load()[0].ports[0].clone_mac == "02:00:00:00:00:01"


def test_an_unknown_port_is_refused(env):
    client, csrf, stage, *_ = env
    r = client.post("/ports/lan9/mac", data={"csrf": csrf, "clone_mac": "02:00:00:00:aa:01"})
    assert r.status_code == 400 and "no port named" in r.text


def test_csrf_is_required(env):
    client, _, stage, *_ = env
    assert client.post("/ports/lan1/mac", data={"csrf": "wrong", "clone_mac": "02:00:00:00:aa:01"}).status_code == 403
    assert not stage.staged_path.exists()


def test_a_viewer_sees_the_mac_but_no_form(viewer):
    client, csrf, stage, *_ = viewer
    page = client.get("/ports").text
    assert "MAC on the wire" not in page
    assert 'name="clone_mac"' not in page
    assert 'action="/ports/lan1/mac"' not in page
    r = client.post("/ports/lan1/mac", data={"csrf": csrf, "clone_mac": "02:00:00:00:aa:01"})
    assert r.status_code == 403 and not stage.staged_path.exists()
