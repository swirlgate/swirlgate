"""Spec for the DHCP page. Routes:
  GET  /dhcp                       per-network DHCP settings, static hosts, current leases
  POST /dhcp/net/{network}         enabled ("on"), start, limit, lease; not enabled = remove the entry
  POST /dhcp/hosts/add             name, mac, ip
  POST /dhcp/hosts/{name}/delete
DNS lives on /dns (test_web_dns), the time on /ntp (test_web_ntp), the blocklist on /adblock
(test_web_adblock).
"""
from tests.web_util import env, viewer  # noqa: F401


def test_page(env, tmp_path):
    client, *_ = env
    leases = tmp_path / "var/lib/swirlgate/dnsmasq.leases"
    leases.parent.mkdir(parents=True)
    leases.write_text("1795090000 02:00:00:00:00:aa 192.168.30.120 cam-1 *\n")
    r = client.get("/dhcp")
    assert r.status_code == 200
    for text in ("iot", "192.168.30.100", "192.168.30.249", "web", "02:00:00:00:10:06", "cam-1"):
        assert text in r.text, text


def test_change_range(env):
    client, csrf, stage, *_ = env
    r = client.post("/dhcp/net/iot", data={"csrf": csrf, "enabled": "on", "start": "50", "end": "149",
                                           "lease": "1d"}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/dhcp"
    d = stage.load()[0].dhcp["iot"]
    assert (d.start, d.limit, d.lease) == (50, 100, "1d")


def test_the_form_asks_first_and_last_address(env):
    """The form takes the first and the last address of the range, not a count: 100 and 250 mean
    .100–.250, stored as a start and a count (a count typed as 250 would run past the /24)."""
    client, csrf, stage, *_ = env
    r = client.post("/dhcp/net/iot", data={"csrf": csrf, "enabled": "on", "start": "100", "end": "250",
                                           "lease": "12h"}, follow_redirects=False)
    assert r.status_code == 303
    d = stage.load()[0].dhcp["iot"]
    assert (d.start, d.limit) == (100, 151)
    page = client.get("/dhcp").text
    assert 'name="end" value="250"' in page
    r = client.post("/dhcp/net/iot", data={"csrf": csrf, "enabled": "on", "start": "200", "end": "100",
                                           "lease": "12h"})
    assert r.status_code == 400 and "the last address comes before the first" in r.text


def test_disable_and_enable(env):
    client, csrf, stage, *_ = env
    client.post("/dhcp/net/home", data={"csrf": csrf, "start": "100", "end": "249", "lease": "12h"})
    assert "home" not in stage.load()[0].dhcp
    client.post("/dhcp/net/home", data={"csrf": csrf, "enabled": "on", "start": "10", "end": "29",
                                        "lease": "12h"})
    assert stage.load()[0].dhcp["home"].start == 10


def test_bad_numbers(env):
    client, csrf, stage, *_ = env
    r = client.post("/dhcp/net/iot", data={"csrf": csrf, "enabled": "on", "start": "ten", "end": "100",
                                           "lease": "12h"})
    assert r.status_code == 400 and not stage.staged_path.exists()
    r = client.post("/dhcp/net/iot", data={"csrf": csrf, "enabled": "on", "start": "200", "end": "299",
                                           "lease": "12h"})
    assert r.status_code == 400 and "runs past the end" in r.text


def test_unknown_network_is_refused(env):
    client, csrf, *_ = env
    r = client.post("/dhcp/net/mars", data={"csrf": csrf, "enabled": "on", "start": "10", "end": "19",
                                            "lease": "12h"})
    assert r.status_code == 400


def test_hosts(env):
    client, csrf, stage, *_ = env
    r = client.post("/dhcp/hosts/add", data={"csrf": csrf, "name": "printer", "mac": "02:00:00:00:10:AA",
                                             "ip": "192.168.40.20"}, follow_redirects=False)
    assert r.status_code == 303
    h = next(h for h in stage.load()[0].hosts if h.name == "printer")
    assert (h.mac, h.ip) == ("02:00:00:00:10:aa", "192.168.40.20")
    r = client.post("/dhcp/hosts/add", data={"csrf": csrf, "name": "dup", "mac": "02:00:00:00:10:bb",
                                             "ip": "192.168.50.6"})
    assert r.status_code == 400 and "used twice" in r.text
    client.post("/dhcp/hosts/web/delete", data={"csrf": csrf})
    assert all(h.name != "web" for h in stage.load()[0].hosts)
    assert client.post("/dhcp/hosts/nope/delete", data={"csrf": csrf}).status_code == 400


def test_viewer_cannot_change(viewer):
    client, csrf, stage = viewer
    assert client.get("/dhcp").status_code == 200
    assert client.post("/dhcp/hosts/add", data={"csrf": csrf, "name": "x", "mac": "02:00:00:00:00:0f",
                                                "ip": "192.168.40.21"}).status_code == 403


# --- "Isolate 30 min" beside the quarantine button -----------------------------------------

def _lease(tmp_path):
    leases = tmp_path / "var/lib/swirlgate/dnsmasq.leases"
    leases.parent.mkdir(parents=True)
    leases.write_text("1795090000 02:00:00:00:00:aa 192.168.30.120 cam-1 *\n")


def test_a_lease_row_offers_a_timed_isolate(env, tmp_path):
    client, csrf, stage, priv, _ = env
    _lease(tmp_path)
    page = client.get("/dhcp").text
    assert "Isolate 30 min" in page and 'action="/firewall/quarantine/add"' in page
    assert 'name="kind" value="isolate_device"' in page and 'name="target" value="02:00:00:00:00:aa"' in page
    assert 'name="minutes" value="30"' in page and 'name="back" value="/dhcp"' in page
    assert 'value="from the DHCP page"' in page
    r = client.post("/firewall/actions/add", data={"csrf": csrf, "kind": "isolate_device",
                                                   "target": "02:00:00:00:00:aa", "minutes": "30",
                                                   "reason": "from the DHCP page", "back": "/dhcp"},
                    follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/dhcp"
    assert priv.act["live"][0]["target"] == "02:00:00:00:00:aa"
    assert not stage.staged_path.exists()


def test_a_quarantined_lease_has_no_isolate_button(env, tmp_path):
    client, csrf, *_ = env
    _lease(tmp_path)
    client.post("/firewall/quarantine/add", data={"csrf": csrf, "mac": "02:00:00:00:00:aa", "name": "cam-1"})
    assert "Isolate 30 min" not in client.get("/dhcp").text


def test_a_viewer_gets_no_isolate_button(viewer, tmp_path):
    client, *_ = viewer
    _lease(tmp_path)
    assert "cam-1" in client.get("/dhcp").text and "Isolate 30 min" not in client.get("/dhcp").text
