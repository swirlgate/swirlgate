"""Networks page, PPPoE: login and MTU as settings, the password straight to the helper."""
from tests.web_util import env, viewer  # noqa: F401


def _drop_routes(stage):
    """The example routes the road-warrior range via 100.64.0.1 (the upstream router on the wan /30):
    with PPPoE there is no such neighbour, and config.validate rightly refuses the route."""
    cfg = stage.load()[0]
    cfg.routes = []
    stage.save(cfg)


def _to_pppoe(client, csrf, **kw):
    _drop_routes(client.app.state.staging)
    data = {"csrf": csrf, "zone": "wan", "proto": "pppoe", "username": "user@isp.example", "mtu": ""} | kw
    return client.post("/networks/wan/edit", data=data, follow_redirects=False)


def test_switch_wan_to_pppoe(env):
    client, csrf, stage, *_ = env
    cfg = stage.load()[0]
    if any(n.gateway for n in cfg.networks if n.name != "wan"):
        raise AssertionError("example changed: another network holds the default route")
    r = _to_pppoe(client, csrf, mtu="1480")
    assert r.status_code == 303, r.text
    n = stage.load()[0].network("wan")
    assert (n.proto, n.username, n.mtu, n.address, n.gateway) == ("pppoe", "user@isp.example", 1480, None, None)
    page = client.get("/networks").text
    assert "PPPoE (wan)" in page and "not set" in page and "Not applied yet" in page
    # back to static: login and MTU go away
    client.post("/networks/wan/edit", data={"csrf": csrf, "zone": "wan", "proto": "static",
                                            "address": "100.64.0.2/30", "gateway": "100.64.0.1",
                                            "username": "user@isp.example", "mtu": "1480"})
    n = stage.load()[0].network("wan")
    assert (n.proto, n.username, n.mtu) == ("static", None, None)


def test_route_via_the_static_upstream_is_refused(env):
    client, csrf, stage, *_ = env
    r = client.post("/networks/wan/edit", data={"csrf": csrf, "zone": "wan", "proto": "pppoe",
                                                 "username": "u"})
    assert r.status_code == 400 and "route[0].via" in r.text


def test_bad_values(env):
    client, csrf, stage, *_ = env
    assert _to_pppoe(client, csrf, username="").status_code == 400
    assert _to_pppoe(client, csrf, mtu="big").status_code == 400
    assert _to_pppoe(client, csrf, mtu="1500").status_code == 400
    assert stage.load()[0].network("wan").proto == "static"         # nothing of it was staged


def test_password_goes_by_stdin_and_is_not_staged(env):
    client, csrf, stage, priv, _ = env
    _to_pppoe(client, csrf)
    before = stage.staged_path.read_text()
    r = client.post("/networks/pppoe-password", data={"csrf": csrf, "password": "hunter2 x"},
                    follow_redirects=False)
    assert r.status_code == 303
    assert priv.inputs == [("pppoe-password", "hunter2 x\n")]
    assert ("pppoe-password", "hunter2 x") not in priv.calls and "pppoe-password" in priv.calls
    assert stage.staged_path.read_text() == before and "hunter2" not in before
    page = client.get("/networks").text
    assert "stored" in page and "hunter2" not in page
    assert "hunter2" not in client.get("/audit").text and "pppoe.password" in client.get("/audit").text
    r = client.post("/networks/pppoe-password", data={"csrf": csrf, "password": 'a"b'})
    assert r.status_code == 400 and "not stored" in r.text


def test_connected_state(env):
    client, csrf, stage, priv, _ = env
    _to_pppoe(client, csrf)
    priv.pppoe = {"password_set": True, "device": "ppp-wan", "up": True, "address": "100.64.1.2",
                  "peer": "100.64.0.1"}
    page = client.get("/networks").text
    assert "Connected" in page and "100.64.1.2" in page


def test_viewer(viewer):
    client, csrf, stage = viewer
    assert client.post("/networks/pppoe-password", data={"csrf": csrf, "password": "x"}).status_code == 403
