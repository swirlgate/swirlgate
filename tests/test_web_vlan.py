"""Ports page, VLANs. Routes:
  POST /ports/vlans/add      name, port, id
  POST /ports/vlans/delete   name (refused while in a network)
  /ports/assign and /networks/add accept a VLAN name as the port.
"""
from tests.web_util import env, viewer  # noqa: F401


def _add(client, csrf, **kw):
    data = {"csrf": csrf, "name": "guest", "port": "lan6", "id": "20"} | kw
    return client.post("/ports/vlans/add", data=data, follow_redirects=False)


def test_add_assign_delete(env):
    client, csrf, stage, *_ = env
    cfg = stage.load()[0]
    assert "lan6" in {p.name for p in cfg.ports} and not any("lan6" in n.ports for n in cfg.networks)
    assert _add(client, csrf).status_code == 303
    v = stage.load()[0].vlans[0]
    assert (v.name, v.port, v.id) == ("guest", "lan6", 20)
    assert "No VLANs" not in client.get("/ports").text
    assert '<option value="guest">guest</option>' in client.get("/networks").text
    r = client.post("/networks/add", data={"csrf": csrf, "name": "guest", "zone": "home", "port": "guest",
                                           "proto": "static", "address": "10.20.0.1/24"}, follow_redirects=False)
    assert r.status_code == 303 and stage.load()[0].network("guest").ports == ["guest"]
    r = client.post("/ports/vlans/delete", data={"csrf": csrf, "name": "guest"})
    assert r.status_code == 400 and "in a network" in r.text
    r = client.post("/ports/delete", data={"csrf": csrf, "port": "lan6"})
    assert r.status_code == 400 and "carries VLANs" in r.text
    client.post("/networks/guest/delete", data={"csrf": csrf})
    assert stage.load()[0].network("guest") is None
    assert client.post("/ports/vlans/delete", data={"csrf": csrf, "name": "guest"},
                       follow_redirects=False).status_code == 303
    assert stage.load()[0].vlans == []


def test_assign_vlan_on_ports_page(env):
    client, csrf, stage, *_ = env
    _add(client, csrf)
    r = client.post("/ports/assign", data={"csrf": csrf, "port": "guest", "network": "iot"}, follow_redirects=False)
    assert r.status_code == 303 and "guest" in stage.load()[0].network("iot").ports


def test_refused(env):
    client, csrf, stage, *_ = env
    assert _add(client, csrf, id="x").status_code == 400
    assert _add(client, csrf, id="5000").status_code == 400
    assert _add(client, csrf, port="nope").status_code == 400
    assert _add(client, csrf, name="lan1").status_code == 400
    assert not stage.staged_path.exists()


def test_viewer(viewer):
    client, csrf, stage = viewer
    assert 'action="/ports/vlans/add"' not in client.get("/ports").text
    assert _add(client, csrf).status_code == 403
