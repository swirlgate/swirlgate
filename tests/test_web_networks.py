"""Spec for the Networks page. Routes:
  GET  /networks
  POST /networks/add            name, zone, port, proto, address, gateway
  POST /networks/{name}/edit    zone, proto, address, gateway
  POST /networks/{name}/delete
Empty form strings mean "not set" (None). Every POST checks CSRF and needs an admin.
"""
from tests.web_util import env, viewer  # noqa: F401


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
    r = client.post("/networks/srv/edit", data={"csrf": csrf, "zone": "srv", "proto": "static",
                                                "address": "192.168.50.1/23", "gateway": ""}, follow_redirects=False)
    assert r.status_code == 303
    n = stage.load()[0].network("srv")
    assert n.address == "192.168.50.1/23" and n.gateway is None


def test_edit_refused_when_it_strands_a_route(env):
    client, csrf, stage, *_ = env
    r = client.post("/networks/wan/edit", data={"csrf": csrf, "zone": "wan", "proto": "static",
                                                "address": "10.0.0.6/30", "gateway": ""})
    assert r.status_code == 400 and "route[0].via" in r.text
    assert not stage.staged_path.exists()


def test_switch_to_dhcp_client(env):
    client, csrf, stage, *_ = env
    r = client.post("/networks/iot/edit", data={"csrf": csrf, "zone": "iot", "proto": "dhcp",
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
