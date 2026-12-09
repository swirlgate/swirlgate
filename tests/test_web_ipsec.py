"""The IPsec page — tunnels, live state, the key form, the other end.

  GET  /ipsec                  not installed → 303 /addons; else the tunnel table + live state
  POST /ipsec/add              (admin) stage a [[ipsec]]; the config's own message on bad input
  POST /ipsec/{name}/delete    (admin) staged removal
  POST /ipsec/{name}/psk       (admin) the key on stdin to priv("ipsec-psk", name); "Generate" makes
                                one here and shows it once; audited as ipsec.psk with the name only
"""
from tests.web_util import env, viewer  # noqa: F401
import pytest  # noqa: E402

from swirlgate import config
from swirlgate.modules import ipsec

ON = {"name": "office", "zone": "lab", "remote": "203.0.113.9",
      "local_subnets": "192.168.40.0/24", "remote_subnets": "10.20.0.0/24",
      "proposals": "modern", "initiate": "on", "local_id": "", "remote_id": ""}
KEY = "a-long-enough-pre-shared-key-2026"
TUNNELS = ('\n[[ipsec]]\nname = "office"\nzone = "lab"\nremote = "203.0.113.9"\n'
           'local_subnets = ["192.168.40.0/24"]\nremote_subnets = ["10.20.0.0/24"]\n')


@pytest.fixture(autouse=True)
def swanctl_on_the_box(monkeypatch):
    """The config's own gate: [[ipsec]] is refused while strongSwan's tool is missing. The tests
    replace `installed` the way tests/test_ipsec_render.py does — the add-on's installed state in
    FakePriv is the page's gate, a separate thing."""
    monkeypatch.setattr(ipsec, "installed", lambda: True)


def staged_tunnels(stage):
    return config.loads(config.dumps(stage.load()[0]))[0].ipsec


def turn_on(client, csrf, priv, **over):
    priv.installed.add("ipsec")
    return client.post("/ipsec/add", data={"csrf": csrf, **ON, **over}, follow_redirects=False)


def test_not_installed_goes_to_install(env):
    client, *_ = env
    r = client.get("/ipsec", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/addons"


def test_add_a_tunnel_is_staged(env):
    client, csrf, stage, priv, _ = env
    assert turn_on(client, csrf, priv).status_code == 303
    t = staged_tunnels(stage)
    assert [(x.name, x.zone, x.remote, x.local_subnets, x.remote_subnets, x.initiate, x.proposals)
            for x in t] == [("office", "lab", "203.0.113.9", ["192.168.40.0/24"], ["10.20.0.0/24"],
                             True, "modern")]
    page = client.get("/ipsec").text
    assert "office" in page and "missing" in page and "203.0.113.9" in page
    # not dialing, and the optional ids
    assert turn_on(client, csrf, priv, name="shop", remote="vpn.example.net",
                   remote_subnets="172.16.9.0/24", proposals="compatible", initiate="",
                   local_id="gw.example.org", remote_id="vpn.example.net").status_code == 303
    shop = [x for x in staged_tunnels(stage) if x.name == "shop"][0]
    assert (shop.initiate, shop.proposals, shop.local_id, shop.remote_id) == \
        (False, "compatible", "gw.example.org", "vpn.example.net")


def test_bad_input_is_refused_with_the_config_s_message(env):
    client, csrf, stage, priv, _ = env
    r = turn_on(client, csrf, priv, local_subnets="10.0.0.0/8")
    assert r.status_code == 400 and "overlaps remote_subnets" in r.text
    assert staged_tunnels(stage) == []
    r = turn_on(client, csrf, priv, zone="nosuch")
    assert r.status_code == 400 and "no zone named &#39;nosuch&#39;" in r.text
    turn_on(client, csrf, priv)
    r = turn_on(client, csrf, priv)
    assert r.status_code == 400 and "already a tunnel" in r.text
    r = turn_on(client, csrf, priv, name="../etc")
    assert r.status_code == 400 and "a-z, 0-9" in r.text


def test_remove_a_tunnel(env):
    client, csrf, stage, priv, _ = env
    turn_on(client, csrf, priv)
    assert client.post("/ipsec/office/delete", data={"csrf": csrf},
                       follow_redirects=False).status_code == 303
    assert staged_tunnels(stage) == []
    r = client.post("/ipsec/office/delete", data={"csrf": csrf})
    assert r.status_code == 400 and "no tunnel named &#39;office&#39;" in r.text


def test_live_state_is_rendered(env):
    client, csrf, stage, priv, _ = env
    turn_on(client, csrf, priv)
    turn_on(client, csrf, priv, name="shop", remote="203.0.113.30", remote_subnets="172.16.9.0/24",
            initiate="")
    priv.ip = {"configured": True, "running": True,
               "tunnels": [{"name": "office", "psk": True, "state": "up",
                            "established": 1795254000, "rx": 2048, "tx": 4096},
                           {"name": "shop", "psk": False, "state": "connecting",
                            "established": None, "rx": 0, "tx": 0}]}
    page = client.get("/ipsec").text
    assert "strongSwan running" in page
    assert "up" in page and "connecting" in page
    assert "2.0 KiB / 4.0 KiB" in page
    assert page.count("missing") >= 1                          # shop's key
    priv.ip = {"configured": True, "running": False, "tunnels": []}
    assert "strongSwan not running" in client.get("/ipsec").text


def test_the_key_goes_to_the_helper_on_stdin(env):
    client, csrf, stage, priv, _ = env
    turn_on(client, csrf, priv)
    r = client.post("/ipsec/office/psk", data={"csrf": csrf, "key": KEY})
    assert r.status_code == 200 and KEY not in r.text
    assert "apply to (re)load the tunnel office" in r.text
    page = client.get("/ipsec").text
    assert ("ipsec-psk", "office") in priv.calls
    assert priv.inputs == [("ipsec-psk", KEY + "\n")]
    assert KEY not in page
    audit = client.get("/audit").text
    assert "ipsec.psk" in audit and "office" in audit and KEY not in audit


def test_a_generated_key_is_shown_once(env):
    import re

    from swirlgate.ipsec_psk import KEY_RE
    client, csrf, stage, priv, _ = env
    turn_on(client, csrf, priv)
    page = client.post("/ipsec/office/psk", data={"csrf": csrf, "generate": "1"}).text
    assert "shown once" in page
    key = re.search(r"<code>([A-Za-z0-9+/=]{40,})</code>", page)[1]
    assert KEY_RE.fullmatch(key)
    assert priv.inputs == [("ipsec-psk", key + "\n")]
    # the page's own answer only: a reload does not show it again, and neither does the audit
    again = client.get("/ipsec").text
    assert key not in again
    assert key not in client.get("/audit").text


def test_a_short_key_is_refused_without_echoing_it(env):
    client, csrf, stage, priv, _ = env
    turn_on(client, csrf, priv)
    r = client.post("/ipsec/office/psk", data={"csrf": csrf, "key": "too-short"})
    assert r.status_code == 400 and "20-256 printable" in r.text and "too-short" not in r.text
    r = client.post("/ipsec/office/psk", data={"csrf": csrf, "key": "   "})
    assert r.status_code == 400 and "type the pre-shared key" in r.text
    assert len(priv.inputs) == 1   # the helper itself refused it


def test_the_helper_can_refuse(env):
    client, csrf, stage, priv, _ = env
    turn_on(client, csrf, priv)
    priv.ip_psk = (2, {"error": "no tunnel named 'office' in the running config: apply it first"})
    r = client.post("/ipsec/office/psk", data={"csrf": csrf, "key": KEY})
    assert r.status_code == 400 and "apply it first" in r.text and KEY not in r.text
    r = client.post("/ipsec/nothere/psk", data={"csrf": csrf, "key": KEY})
    assert r.status_code == 400 and "apply it first" in r.text and KEY not in r.text


def test_the_other_end_block_swaps_the_two_ends(env):
    client, csrf, stage, priv, _ = env
    turn_on(client, csrf, priv)
    page = client.get("/ipsec").text
    assert "The other end" in page
    assert "remote = this box&#39;s address" in page
    assert "local_subnets = [10.20.0.0/24]" in page          # the peer's local is our remote
    assert "remote_subnets = [192.168.40.0/24]" in page
    assert "aes256gcm16-prfsha384-ecp384" in page            # the proposals, as strings
    assert KEY not in page


def test_viewer_sees_the_table_but_no_forms(viewer):
    client, csrf, stage = viewer
    stage.priv.installed.add("ipsec")
    stage.write_text(stage.running_text() + TUNNELS)
    page = client.get("/ipsec").text
    assert "office" in page and "Set key" not in page and "Add tunnel" not in page
    for url, data in (("/ipsec/add", ON), ("/ipsec/office/delete", {}),
                      ("/ipsec/office/psk", {"key": KEY})):
        r = client.post(url, data={"csrf": csrf, **data})
        assert r.status_code == 403 and KEY not in r.text
