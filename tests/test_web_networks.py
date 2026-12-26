"""Spec for the Networks page. Routes:
  GET  /networks
  POST /networks/add            name, zone, port, proto, address, gateway
  POST /networks/{name}/edit    zone, proto, address, gateway
  POST /networks/{name}/delete
Empty form strings mean "not set" (None). Every POST checks CSRF and needs an admin.
"""
from swirlgate import config
from tests.web_util import env, viewer, was  # noqa: F401


def test_lists_networks(env):
    client, *_ = env
    r = client.get("/networks")
    assert r.status_code == 200
    for text in ("wan", "100.64.0.2/30", "srv", "br-srv", "192.168.50.1/24"):
        assert text in r.text


def test_add_network(env):
    client, csrf, stage, *_ = env
    r = client.post("/networks/add", data={"csrf": csrf, "name": "lab", "zone": "lab", "port": "lan6",
                                           "proto": "static", "address": "192.168.5.1/24", "gateway": ""},
                    follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/networks"
    n = stage.load()[0].network("lab")
    assert (n.ports, n.zone, n.address, n.gateway) == (["lan6"], "lab", "192.168.5.1/24", None)


def test_add_overlapping_is_refused(env):
    client, csrf, stage, *_ = env
    r = client.post("/networks/add", data={"csrf": csrf, "name": "lab", "zone": "lab", "port": "lan6",
                                           "proto": "static", "address": "192.168.50.200/24", "gateway": ""})
    assert r.status_code == 400 and "overlaps" in r.text
    assert not stage.staged_path.exists()


def test_add_with_a_taken_port_is_refused(env):
    client, csrf, stage, *_ = env
    r = client.post("/networks/add", data={"csrf": csrf, "name": "lab", "zone": "lab", "port": "lan4",
                                           "proto": "static", "address": "192.168.5.1/24", "gateway": ""})
    assert r.status_code == 400 and "already in network" in r.text


def test_edit_address_and_clear_gateway(env):
    client, csrf, stage, *_ = env
    r = client.post("/networks/srv/edit", data={"csrf": csrf, "was": was(stage, "network", "srv"), "zone": "srv", "proto": "static",
                                                "address": "192.168.50.1/23", "gateway": ""}, follow_redirects=False)
    assert r.status_code == 303
    n = stage.load()[0].network("srv")
    assert n.address == "192.168.50.1/23" and n.gateway is None


def test_edit_refused_when_it_strands_a_route(env):
    client, csrf, stage, *_ = env
    r = client.post("/networks/wan/edit", data={"csrf": csrf, "was": was(stage, "network", "wan"), "zone": "wan", "proto": "static",
                                                "address": "10.0.0.6/30", "gateway": ""})
    assert r.status_code == 400 and "route[0].via" in r.text
    assert not stage.staged_path.exists()


def test_switch_to_dhcp_client(env):
    client, csrf, stage, *_ = env
    r = client.post("/networks/iot/edit", data={"csrf": csrf, "was": was(stage, "network", "iot"), "zone": "iot", "proto": "dhcp",
                                                "address": "", "gateway": ""})
    # iot has DHCP server config, which needs a static network: refused
    assert r.status_code == 400 and "dhcp.iot" in r.text


def test_delete_network_drops_its_dhcp(env):
    client, csrf, stage, *_ = env
    r = client.post("/networks/home/delete", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303
    cfg = stage.load()[0]
    assert cfg.network("home") is None and "home" not in cfg.dhcp
    assert cfg.zone("home") is not None          # the zone stays


def test_delete_unknown(env):
    client, csrf, *_ = env
    assert client.post("/networks/nope/delete", data={"csrf": csrf}).status_code == 400


def test_viewer_sees_but_cannot_change(viewer):
    client, csrf, stage = viewer
    assert client.get("/networks").status_code == 200
    assert client.post("/networks/home/delete", data={"csrf": csrf}).status_code == 403
    assert not stage.staged_path.exists()


def test_csrf(env):
    client, _, stage, *_ = env
    assert client.post("/networks/home/delete", data={"csrf": "x"}).status_code == 403


def test_two_tabs_cannot_overwrite_a_network(env):
    client, csrf, stage, *_ = env
    opened = was(stage, "network", "srv")
    form = {"csrf": csrf, "was": opened, "zone": "srv", "proto": "static", "address": "192.168.50.1/23", "gateway": ""}
    assert client.post("/networks/srv/edit", data=form, follow_redirects=False).status_code == 303
    r = client.post("/networks/srv/edit", data={**form, "address": "192.168.60.1/24"})
    assert r.status_code == 400 and "changed since the page was loaded" in r.text
    assert stage.load()[0].network("srv").address == "192.168.50.1/23"
    assert f'name="was" value="{was(stage, "network", "srv")}"' in client.get("/networks").text


# ---- a second uplink and [multiwan], which the validation accepts only together ----------------------------------------

TICK = "Use it together with wan (Multi-WAN)"
OFF = "Switch Multi-WAN off with it"
SECOND = {"name": "wan2", "zone": "wan", "port": "lan6", "proto": "pppoe", "username": "user@isp.example",
          "password": "pw-of-line-two"}


def _add(client, csrf, **kw):
    return client.post("/networks/add", data={"csrf": csrf, **SECOND, **kw}, follow_redirects=False)


def _edit(client, csrf, stage, name, **kw):
    return client.post(f"/networks/{name}/edit", data={"csrf": csrf, "was": was(stage, "network", name), **kw},
                       follow_redirects=False)


def test_a_second_uplink_without_the_tick_is_refused_with_the_tick_named(env):
    client, csrf, stage, priv, _ = env
    assert TICK in client.get("/networks").text
    r = _add(client, csrf)
    assert r.status_code == 400 and "a second uplink works only with Multi-WAN" in r.text and "tick:" not in r.text
    assert "only one network may have a gateway" not in r.text
    assert not stage.staged_path.exists() and priv.inputs == []
    # the form comes back as typed, without the password, and says so
    assert 'value="wan2"' in r.text and 'value="user@isp.example"' in r.text and '<option value="lan6" selected>' in r.text
    assert "pw-of-line-two" not in r.text and "type it again" in r.text


def test_the_tick_stages_the_uplink_and_multiwan_in_one_step(env):
    client, csrf, stage, priv, _ = env
    r = _add(client, csrf, together="on")
    assert r.status_code == 303, r.text
    cfg, errors = stage.load()
    assert errors == [] and cfg.network("wan2").proto == "pppoe" and cfg.multiwan == config.Multiwan()
    assert priv.inputs == [("pppoe-password", "pw-of-line-two\n")]
    assert TICK not in client.get("/networks").text                 # it is on: nothing left to tick


def test_the_tick_works_for_a_static_line_and_for_an_edit(env):
    client, csrf, stage, *_ = env
    assert _add(client, csrf, proto="static", address="198.51.100.2/30", gateway="198.51.100.1", password="",
                together="on").status_code == 303
    assert stage.load()[0].multiwan is not None
    stage.discard()
    assert _add(client, csrf, proto="static", address="198.51.100.2/30", password="").status_code == 303
    fields = {"zone": "wan", "proto": "static", "address": "198.51.100.2/30", "gateway": "198.51.100.1"}
    r = _edit(client, csrf, stage, "wan2", **fields)
    assert r.status_code == 400 and "a second uplink works only" in r.text and 'value="198.51.100.1"' in r.text
    assert _edit(client, csrf, stage, "wan2", **fields, together="on").status_code == 303
    assert stage.load()[0].multiwan is not None and stage.load()[0].network("wan2").gateway == "198.51.100.1"


def test_the_tick_on_a_network_that_is_no_uplink_is_refused(env):
    client, csrf, stage, *_ = env
    r = _add(client, csrf, zone="lab", proto="static", address="192.168.5.1/24", password="", together="on")
    assert r.status_code == 400 and "this network is no uplink" in r.text and not stage.staged_path.exists()


def test_what_multiwan_itself_refuses_is_still_refused_with_the_tick(env):
    client, csrf, stage, *_ = env
    r = _add(client, csrf, zone="lab", together="on")
    assert r.status_code == 400 and "different zones" in r.text and not stage.staged_path.exists()


def test_taking_the_second_uplink_away_asks_for_multiwan_to_go_with_it(env):
    client, csrf, stage, *_ = env
    _add(client, csrf, together="on")
    cfg = stage.load()[0]
    cfg.network("wan").weight, cfg.network("home").uplink = 2, "wan2"
    stage.save(cfg)
    before = stage.staged_path.read_text()
    assert client.get("/networks").text.count(OFF) == 4             # beside both uplinks: delete and edit
    r = client.post("/networks/wan2/delete", data={"csrf": csrf})
    assert r.status_code == 400 and "Multi-WAN needs two uplinks" in r.text and stage.staged_path.read_text() == before
    r = client.post("/networks/wan2/delete", data={"csrf": csrf, "alone": "on"}, follow_redirects=False)
    assert r.status_code == 303, r.text
    cfg, errors = stage.load()
    assert errors == [] and cfg.multiwan is None and cfg.network("wan2") is None
    assert cfg.network("wan").weight is None and cfg.network("home").uplink is None


def test_an_edit_that_leaves_one_uplink_asks_the_same(env):
    client, csrf, stage, *_ = env
    _add(client, csrf, together="on")
    fields = {"zone": "lab", "proto": "static", "address": "192.168.5.1/24"}
    r = _edit(client, csrf, stage, "wan2", **fields)
    assert r.status_code == 400 and "Multi-WAN needs two uplinks" in r.text and stage.load()[0].multiwan is not None
    assert _edit(client, csrf, stage, "wan2", **fields, alone="on").status_code == 303
    assert stage.load()[0].multiwan is None


def test_with_three_uplinks_one_goes_without_a_question(env):
    client, csrf, stage, *_ = env
    _add(client, csrf, together="on")
    cfg = stage.load()[0]
    cfg.ports.append(config.Port("lan7", "02:00:00:00:00:07"))
    cfg.networks.append(config.Network(name="wan3", ports=["lan7"], proto="dhcp", zone="wan"))
    stage.save(cfg)
    assert OFF not in client.get("/networks").text
    assert client.post("/networks/wan3/delete", data={"csrf": csrf}, follow_redirects=False).status_code == 303
    assert stage.load()[0].multiwan is not None


def test_a_file_with_two_uplinks_and_no_multiwan_is_still_invalid(env):
    client, csrf, stage, *_ = env
    _add(client, csrf, together="on")
    cfg = stage.load()[0]
    cfg.multiwan = None
    assert any("only one network may have a gateway" in str(e) for e in config.validate(cfg))
