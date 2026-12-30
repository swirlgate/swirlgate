"""Networks page, PPPoE: login and MTU as settings, the password straight to the helper."""
from tests.web_util import env, viewer, was  # noqa: F401


def _drop_routes(stage):
    """The example routes the road-warrior range via 100.64.0.1 (the upstream router on the wan /30):
    with PPPoE there is no such neighbour, and config.validate rightly refuses the route."""
    cfg = stage.load()[0]
    cfg.routes = []
    stage.save(cfg)


def _to_pppoe(client, csrf, **kw):
    _drop_routes(client.app.state.staging)
    data = {"csrf": csrf, "was": was(client.app.state.staging, "network", "wan"), "zone": "wan", "proto": "pppoe", "username": "user@isp.example", "mtu": ""} | kw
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
    client.post("/networks/wan/edit", data={"csrf": csrf, "was": was(stage, "network", "wan"), "zone": "wan", "proto": "static",
                                            "address": "100.64.0.2/30", "gateway": "100.64.0.1",
                                            "username": "user@isp.example", "mtu": "1480"})
    n = stage.load()[0].network("wan")
    assert (n.proto, n.username, n.mtu) == ("static", None, None)


def test_route_via_the_static_upstream_is_refused(env):
    client, csrf, stage, *_ = env
    r = client.post("/networks/wan/edit", data={"csrf": csrf, "was": was(stage, "network", "wan"), "zone": "wan", "proto": "pppoe",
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


def test_the_networks_page_shows_the_session_by_what_the_helper_says_not_by_an_operstate(env):
    """The page asks `pppoe-status`, which answers from the device's address, so a session whose device reports
    `unknown` shows Connected and one without an address shows the not-connected line."""
    client, csrf, stage, priv, _ = env
    _to_pppoe(client, csrf)
    priv.pppoe = {"password_set": True, "device": "ppp-wan", "up": False, "address": None, "peer": None}
    assert "Connected" not in client.get("/networks").text
    priv.pppoe = {"password_set": True, "device": "ppp-wan", "up": True, "address": "198.51.100.2", "peer": None}
    assert "Connected" in client.get("/networks").text


# ---- several PPPoE uplinks ---------------------------------------------------------------------------------------------

def _two_sessions(env):
    client, csrf, stage, priv, running = env
    running.write_text(running.read_text()
                       + '\n[[port]]\nname = "lan7"\nmac = "02:00:00:00:00:07"\n[[port]]\nname = "lan8"\nmac = "02:00:00:00:00:08"\n'
                       + '[[network]]\nname = "wana"\nports = ["lan7"]\nproto = "pppoe"\nusername = "a@isp.example"\nzone = "wan"\n'
                       + '[[network]]\nname = "wanb"\nports = ["lan8"]\nproto = "pppoe"\nusername = "b@isp.example"\nzone = "wan"\n'
                       + "[multiwan]\n")
    priv.pppoe = {"password_set": True, "device": "ppp-wana", "up": True, "address": "203.0.113.17", "peer": None,
                  "sessions": [{"network": "wana", "device": "ppp-wana", "password_set": True, "up": True,
                                "address": "203.0.113.17", "peer": None},
                               {"network": "wanb", "device": None, "password_set": False, "up": False,
                                "address": None, "peer": None}]}
    return client, csrf, stage, priv


def test_each_pppoe_network_has_its_own_password_form_and_state(env):
    client, csrf, stage, priv = _two_sessions(env)
    page = client.get("/networks").text
    assert "PPPoE (wana)" in page and "PPPoE (wanb)" in page
    assert page.count('action="/networks/pppoe-password"') == 2
    assert 'name="network" value="wanb"' in page and "not set" in page
    assert "Connected" in page and "Ports</a> page" in page


def test_a_password_for_one_session_goes_to_the_session_verb_with_its_network(env):
    client, csrf, stage, priv = _two_sessions(env)
    priv.calls.clear()
    r = client.post("/networks/pppoe-password", data={"csrf": csrf, "password": "s3cret", "network": "wanb"},
                    follow_redirects=False)
    assert r.status_code == 303, r.text
    assert ("pppoe-network-password", "wanb") in priv.calls and "pppoe-password" not in priv.calls
    assert priv.inputs[-1] == ("pppoe-network-password", "s3cret\n")
    bad = client.post("/networks/pppoe-password", data={"csrf": csrf, "password": "x", "network": "lan"})
    assert bad.status_code == 400 and "no PPPoE network named" in bad.text


def test_the_password_in_the_add_form_of_a_second_session_is_stored_under_its_network(env):
    client, csrf, stage, priv, running = env
    running.write_text(running.read_text()
                       + '\n[[port]]\nname = "lan7"\nmac = "02:00:00:00:00:07"\n[[network]]\nname = "wana"\nports = ["lan6"]\n'
                       + 'proto = "pppoe"\nusername = "a@isp.example"\nzone = "wan"\n[multiwan]\n')
    priv.calls.clear()
    r = client.post("/networks/add", data={"csrf": csrf, "name": "wanb", "zone": "wan", "port": "lan7", "proto": "pppoe",
                                           "username": "b@isp.example", "password": "pw-for-b"}, follow_redirects=False)
    assert r.status_code == 303, r.text
    assert ("pppoe-network-password", "wanb") in priv.calls and "pppoe-password" not in priv.calls


# ---- a password that is missing ----------------------------------------------------------------------------------------

LACKING = [{"network": "wanb", "command": "sudo swirlgate pppoe-password --network wanb"}]


def test_the_changes_page_names_an_uplink_without_a_password_before_the_apply(env):
    client, csrf, stage, priv = _two_sessions(env)
    priv.pppoe["staged_without"] = LACKING
    assert LACKING[0]["command"] not in client.get("/changes").text                # nothing is staged
    cfg = stage.load()[0]
    cfg.system.hostname = "mine"
    stage.save(cfg)
    page = client.get("/changes").text
    assert "No PPPoE password is stored" in page and LACKING[0]["command"] in page and 'action="/changes/apply"' in page
    priv.pppoe["staged_without"] = []
    assert "No PPPoE password is stored" not in client.get("/changes").text


def test_the_confirm_page_names_it_too(env):
    client, csrf, stage, priv, _ = env
    priv.state = {"state": "pending", "deadline": 10**10, "started": 1, "pppoe_silent": LACKING}
    page = client.get("/changes/pending").text
    assert LACKING[0]["command"] in page and 'action="/changes/confirm"' in page


def test_the_networks_page_shows_the_password_a_staged_session_will_have(env):
    """The running box has one session, so the helper has no row for the staged ones; its answer about the staged copy counts."""
    client, csrf, stage, priv = _two_sessions(env)
    priv.pppoe = {"password_set": True, "device": "ppp-wana", "up": True, "address": "203.0.113.17", "peer": None,
                  "staged_without": LACKING}
    page = client.get("/networks").text
    assert "stored" in page.split("PPPoE (wana)</h2>")[1].split("PPPoE (wanb)</h2>")[0].split("<form")[0]
    assert "not set" in page.split("PPPoE (wanb)</h2>")[1]
