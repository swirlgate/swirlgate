"""The WireGuard page. Routes:
  GET  /wireguard                              interfaces, public keys and peer state from wg-status
  POST /wireguard/add                          name, address, zone, listen_port (optional)
  POST /wireguard/{name}/delete                refused while the interface has peers
  POST /wireguard/{name}/peers/add             peer, public_key, allowed_ips, endpoint, keepalive
  POST /wireguard/{name}/peers/{peer}/delete
"""
from tests.web_util import env, viewer  # noqa: F401

K1 = "A" * 43 + "="
K2 = "B" * 42 + "E="
SWIRLGATE_PUB = "C" * 42 + "I="


def _add_wg(client, csrf, **kw):
    data = {"csrf": csrf, "name": "wg0", "address": "10.44.14.1/24", "zone": "lab", "listen_port": "51820"} | kw
    return client.post("/wireguard/add", data=data, follow_redirects=False)


def _add_peer(client, csrf, **kw):
    data = {"csrf": csrf, "peer": "phone", "public_key": K1, "allowed_ips": "10.44.14.2/32",
            "endpoint": "", "keepalive": ""} | kw
    return client.post("/wireguard/wg0/peers/add", data=data, follow_redirects=False)


def test_empty_page_and_nav(env):
    client, *_ = env
    r = client.get("/wireguard")
    assert r.status_code == 200 and "No WireGuard interface yet" in r.text
    assert 'href="/networks"' in client.get("/").text         # the Network group in the top nav
    assert 'href="/wireguard"' in client.get("/ports").text   # its sub-nav reaches WireGuard


def test_add_interface_and_peer(env):
    client, csrf, stage, *_ = env
    r = _add_wg(client, csrf)
    assert r.status_code == 303 and r.headers["location"] == "/wireguard"
    w = stage.load()[0].wireguard[0]
    assert (w.name, w.address, w.zone, w.listen_port) == ("wg0", "10.44.14.1/24", "lab", 51820)
    assert _add_peer(client, csrf, allowed_ips="10.44.14.2/32, 192.168.77.0/24", keepalive="25",
                     endpoint="vpn.example.net:51820").status_code == 303
    p = stage.load()[0].wireguard_peers[0]
    assert (p.interface, p.name, p.public_key, p.allowed_ips, p.endpoint, p.keepalive) == \
        ("wg0", "phone", K1, ["10.44.14.2/32", "192.168.77.0/24"], "vpn.example.net:51820", 25)
    page = client.get("/wireguard").text
    assert "made on the first apply" in page and K1 in page


def test_no_listen_port(env):
    client, csrf, stage, *_ = env
    assert _add_wg(client, csrf, listen_port="").status_code == 303
    assert stage.load()[0].wireguard[0].listen_port is None


def test_bad_input_is_refused(env):
    client, csrf, stage, *_ = env
    assert _add_wg(client, csrf, zone="mars").status_code == 400
    assert _add_wg(client, csrf, listen_port="many").status_code == 400
    assert _add_wg(client, csrf, name="eth9").status_code == 400
    assert not stage.staged_path.exists()
    _add_wg(client, csrf)
    r = _add_peer(client, csrf, public_key="not-a-key")
    assert r.status_code == 400 and "public key" in r.text
    assert _add_peer(client, csrf, allowed_ips="").status_code == 400
    assert _add_peer(client, csrf, keepalive="x").status_code == 400
    assert client.post("/wireguard/wg9/peers/add", data={"csrf": csrf, "peer": "a", "public_key": K1,
                                                         "allowed_ips": "10.44.14.3/32"}).status_code == 400
    assert stage.load()[0].wireguard_peers == []


def test_duplicate_peer_name_and_key(env):
    client, csrf, *_ = env
    _add_wg(client, csrf)
    _add_peer(client, csrf)
    r = _add_peer(client, csrf, public_key=K2)                                   # same name
    assert r.status_code == 400 and "name &#39;phone&#39; used twice on wg0" in r.text
    assert _add_peer(client, csrf, peer="laptop").status_code == 400            # same key


def test_delete_peer_then_interface(env):
    client, csrf, stage, *_ = env
    _add_wg(client, csrf)
    _add_peer(client, csrf)
    r = client.post("/wireguard/wg0/delete", data={"csrf": csrf})
    assert r.status_code == 400 and "still has peers" in r.text
    assert client.post("/wireguard/wg0/peers/phone/delete", data={"csrf": csrf},
                       follow_redirects=False).status_code == 303
    assert client.post("/wireguard/wg0/peers/phone/delete", data={"csrf": csrf}).status_code == 400
    assert client.post("/wireguard/wg0/delete", data={"csrf": csrf}, follow_redirects=False).status_code == 303
    assert stage.load()[0].wireguard == []


def test_preshared_key_checkbox_and_column(env):
    """The page carries the flag and says on/off — never the key itself."""
    client, csrf, stage, *_ = env
    _add_wg(client, csrf)
    assert _add_peer(client, csrf, peer="phone").status_code == 303
    assert stage.load()[0].wireguard_peers[0].preshared_key is False    # unchecked
    assert _add_peer(client, csrf, peer="laptop", public_key=K2, preshared_key="on").status_code == 303
    assert stage.load()[0].wireguard_peers[1].preshared_key is True
    page = client.get("/wireguard").text
    assert "preshared_key" in page and "Preshared key" in page
    assert page.count(">on<") == 1 and page.count(">off<") == 1
    assert "wg-psk" in page                                # where to read the key instead


def test_live_state_and_client_config(env):
    client, csrf, stage, priv, _ = env
    _add_wg(client, csrf)
    _add_peer(client, csrf)
    priv.wg = {"interfaces": [{"name": "wg0", "public_key": SWIRLGATE_PUB, "up": True, "listen_port": 51820,
                               "peers": {K1: {"endpoint": "203.0.113.9:40000", "latest_handshake": 1795100000,
                                              "rx": 2048, "tx": 4096}}}]}
    page = client.get("/wireguard").text
    assert SWIRLGATE_PUB in page and "203.0.113.9:40000" in page and "2.0 KiB" in page
    assert f"PublicKey = {SWIRLGATE_PUB}" in page and "AllowedIPs = 10.44.14.0/24" in page
    assert ":51820" in page


def test_helper_failure_still_renders(env):
    client, csrf, stage, priv, _ = env
    _add_wg(client, csrf)
    orig = priv.__call__

    def broken(verb, *a):
        return (1, {"error": "boom"}) if verb == "wg-status" else orig(verb, *a)
    stage.priv = broken
    r = client.get("/wireguard")
    assert r.status_code == 200 and "made on the first apply" in r.text


def test_viewer_sees_but_cannot_change(viewer):
    client, csrf, stage = viewer
    r = client.get("/wireguard")
    assert r.status_code == 200 and "Add peer" not in r.text
    assert _add_wg(client, csrf).status_code == 403


# ---- the tunnel's uplink (a box with several uplinks) -------------------------------------------------------------------

SECOND_UPLINK = '\n[[network]]\nname = "wan2"\nports = ["lan6"]\nproto = "dhcp"\nzone = "wan"\n\n[multiwan]\n'


def test_with_one_uplink_the_peer_form_has_no_uplink_field(env):
    client, csrf, *_ = env
    _add_wg(client, csrf)
    assert 'name="uplink"' not in client.get("/wireguard").text


def test_with_several_uplinks_a_dialled_peer_names_its_uplink_and_an_edit_shows_it(env):
    client, csrf, stage, _, running = env
    running.write_text(running.read_text() + SECOND_UPLINK)
    _add_wg(client, csrf)
    assert 'name="uplink"' in client.get("/wireguard").text
    r = _add_peer(client, csrf, peer="office", endpoint="203.0.113.9:51820", uplink="wan2, wan")
    assert r.status_code == 303, r.text
    assert stage.load()[0].wireguard_peers[0].uplink == ["wan2", "wan"]
    page = client.get("/wireguard").text
    assert "(by wan2, wan)" in page
    form = client.get("/wireguard?edit=wg0&peer=office").text
    assert 'name="uplink" value="wan2, wan"' in form
    was = form.split('name="was" value="')[1].split('"')[0]
    r = client.post("/wireguard/wg0/peers/office/edit", data={"csrf": csrf, "was": was, "peer": "office", "public_key": K1,
                    "allowed_ips": "10.44.14.2/32", "endpoint": "203.0.113.9:51820", "keepalive": "", "uplink": "wan", "has_uplink": "1"},
                    follow_redirects=False)
    assert r.status_code == 303, r.text
    assert stage.load()[0].wireguard_peers[0].uplink == "wan"
    r = client.post("/wireguard/wg0/peers/office/edit", data={"csrf": csrf, "was": client.get("/wireguard?edit=wg0&peer=office").text
                    .split('name="was" value="')[1].split('"')[0], "peer": "office", "public_key": K1,
                    "allowed_ips": "10.44.14.2/32", "endpoint": "203.0.113.9:51820", "keepalive": ""},
                    follow_redirects=False)
    assert r.status_code == 303 and stage.load()[0].wireguard_peers[0].uplink == "wan"      # a form without the field keeps it
    r = client.post("/wireguard/wg0/peers/office/edit", data={"csrf": csrf, "was": client.get("/wireguard?edit=wg0&peer=office").text
                    .split('name="was" value="')[1].split('"')[0], "peer": "office", "public_key": K1,
                    "allowed_ips": "10.44.14.2/32", "endpoint": "203.0.113.9:51820", "keepalive": "", "uplink": "", "has_uplink": "1"},
                    follow_redirects=False)
    assert r.status_code == 303 and stage.load()[0].wireguard_peers[0].uplink is None        # the field emptied takes it away


def test_an_uplink_without_an_endpoint_is_refused_in_the_form(env):
    client, csrf, stage, _, running = env
    running.write_text(running.read_text() + SECOND_UPLINK)
    _add_wg(client, csrf)
    r = _add_peer(client, csrf, uplink="wan2")
    assert r.status_code == 400 and "needs endpoint" in r.text
