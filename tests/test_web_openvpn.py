"""The OpenVPN page — settings, clients, status, and the profile download.

  GET  /openvpn                            not installed → 303 /addons; else settings + clients + live state
  POST /openvpn                            (admin) stage [openvpn], keeping the client list
  POST /openvpn/off                        (admin) remove the section
  POST /openvpn/clients/add                (admin) a name; certificate on the next apply
  POST /openvpn/clients/{name}/delete      (admin) shut out by the apply, revoked at the confirm
  POST /openvpn/clients/{name}/profile     (admin) priv("openvpn-profile", name) → the .ovpn, no-store,
                                           audited as openvpn.profile with the name, never the text
"""
from tests.web_util import env, viewer  # noqa: F401
from swirlgate import config
from swirlgate.modules import openvpn

ON = {"zone": "lab", "network": "10.9.0.0/24", "port": "1194", "proto": "udp", "dns": "on", "routes": "",
      "host": ""}


def staged(stage):
    return openvpn.settings(config.loads(config.dumps(stage.load()[0]))[0])


def turn_on(client, csrf, priv, **over):
    priv.installed.add("openvpn")
    return client.post("/openvpn", data={"csrf": csrf, **ON, **over}, follow_redirects=False)


def test_not_installed_goes_to_install(env):
    client, *_ = env
    r = client.get("/openvpn", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/addons"


def test_turn_on_and_add_clients(env):
    client, csrf, stage, priv, _ = env
    assert turn_on(client, csrf, priv).status_code == 303
    st = staged(stage)
    assert (st.zone, st.network, st.port, st.proto, st.dns, st.full_tunnel, st.clients) == \
        ("lab", "10.9.0.0/24", 1194, "udp", True, False, ())
    assert client.post("/openvpn/clients/add", data={"csrf": csrf, "name": "laptop"},
                       follow_redirects=False).status_code == 303
    client.post("/openvpn/clients/add", data={"csrf": csrf, "name": "phone"})
    assert staged(stage).clients == ("laptop", "phone")
    # changing the settings keeps the clients
    turn_on(client, csrf, priv, proto="tcp", port="443", full_tunnel="on", host="vpn.example.org")
    st = staged(stage)
    assert (st.proto, st.port, st.full_tunnel, st.host, st.clients) == ("tcp", 443, True, "vpn.example.org",
                                                                       ("laptop", "phone"))
    page = client.get("/openvpn").text
    assert "laptop" in page and "made on the next apply" in page


def test_bad_input_is_refused_on_the_page(env):
    client, csrf, stage, priv, _ = env
    r = turn_on(client, csrf, priv, port="22")
    assert r.status_code == 400 and "taken by ssh" in r.text
    r = turn_on(client, csrf, priv, port="x")
    assert r.status_code == 400 and "whole number" in r.text
    r = client.post("/openvpn/clients/add", data={"csrf": csrf, "name": "laptop"})
    assert r.status_code == 400 and "save the server settings first" in r.text
    turn_on(client, csrf, priv)
    r = client.post("/openvpn/clients/add", data={"csrf": csrf, "name": "../etc"})
    assert r.status_code == 400 and "lowercase letters" in r.text
    client.post("/openvpn/clients/add", data={"csrf": csrf, "name": "laptop"})
    r = client.post("/openvpn/clients/add", data={"csrf": csrf, "name": "laptop"})
    assert r.status_code == 400 and "already a client" in r.text


def test_remove_a_client_and_turn_off(env):
    client, csrf, stage, priv, _ = env
    turn_on(client, csrf, priv)
    client.post("/openvpn/clients/add", data={"csrf": csrf, "name": "laptop"})
    assert client.post("/openvpn/clients/laptop/delete", data={"csrf": csrf},
                       follow_redirects=False).status_code == 303
    assert staged(stage).clients == ()
    assert client.post("/openvpn/off", data={"csrf": csrf}, follow_redirects=False).status_code == 303
    assert staged(stage) is None


def test_live_state(env):
    client, csrf, stage, priv, _ = env
    turn_on(client, csrf, priv)
    client.post("/openvpn/clients/add", data={"csrf": csrf, "name": "laptop"})
    priv.ovpn = {"configured": True, "running": True, "server_expires": "2029-02-26", "ca_expires": "2036-11-22",
                 "clients": [{"name": "laptop", "state": "issued", "expires": "2029-02-26"},
                             {"name": "old", "state": "revoked", "expires": None}],
                 "connected": [{"name": "laptop", "real": "198.51.100.7:51234", "virtual": "10.9.0.2",
                                "since": 1795253471, "rx": 2048, "tx": 4096}]}
    page = client.get("/openvpn").text
    assert "running" in page and "until 2029-02-26" in page and "CA until 2036-11-22" in page
    assert "198.51.100.7:51234" in page and "10.9.0.2" in page
    assert "Download profile" in page
    assert "old (revoked)" in page


def test_download_is_admin_post_no_store_and_audited(env):
    client, csrf, stage, priv, _ = env
    turn_on(client, csrf, priv)
    r = client.post("/openvpn/clients/laptop/profile", data={"csrf": csrf})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("application/x-openvpn-profile")
    assert r.headers["content-disposition"] == 'attachment; filename="laptop.ovpn"'
    assert r.headers["cache-control"] == "no-store"
    assert "SECRET-KEY" in r.text
    assert ("openvpn-profile", "laptop") in priv.calls
    audit = client.get("/audit").text
    assert "openvpn.profile" in audit and "SECRET-KEY" not in audit
    assert client.get("/openvpn/clients/laptop/profile").status_code == 405    # never a GET


def test_download_needs_the_csrf_token(env):
    client, csrf, stage, priv, _ = env
    turn_on(client, csrf, priv)
    r = client.post("/openvpn/clients/laptop/profile", data={"csrf": "wrong"})
    assert r.status_code in (400, 403) and "SECRET-KEY" not in r.text


def test_download_refused_by_the_helper(env):
    client, csrf, stage, priv, _ = env
    turn_on(client, csrf, priv)
    priv.ovpn_profile = (2, {"error": "'laptop' has no certificate yet: apply the config first"})
    r = client.post("/openvpn/clients/laptop/profile", data={"csrf": csrf})
    assert r.status_code == 400 and "apply the config first" in r.text


def test_viewer_sees_but_cannot_download(viewer):
    client, csrf, stage = viewer
    stage.priv.installed.add("openvpn")
    stage.write_text(stage.running_text() + '\n[openvpn]\nzone = "lab"\nnetwork = "10.9.0.0/24"\nclients = ["laptop"]\n')
    page = client.get("/openvpn").text
    assert "laptop" in page and "Download profile" not in page and "Add client" not in page
    r = client.post("/openvpn/clients/laptop/profile", data={"csrf": csrf})
    assert r.status_code == 403 and "SECRET-KEY" not in r.text
