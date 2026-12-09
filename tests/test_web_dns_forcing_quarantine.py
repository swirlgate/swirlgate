"""Console for DNS forcing and device quarantine. Routes:
  POST /firewall/zones/add, /firewall/zones/{name}/edit   + force_dns ("on" = true, absent = false)
  POST /firewall/quarantine/add       mac, name (optional; cleaned, or dev-<last 6 hex>), note, back
                                      (back="/dhcp" returns there — the lease table's button)
  POST /firewall/quarantine/release   mac
"""
from tests.web_util import env, viewer  # noqa: F401

MAC = "02:00:00:00:aa:01"


def _zone(client, csrf, name, **kw):
    data = {"csrf": csrf, "input": "reject", "output": "accept", "forward": "reject"} | kw
    return client.post(f"/firewall/zones/{name}/edit", data=data, follow_redirects=False)


def test_force_dns_on_and_off(env):
    client, csrf, stage, *_ = env
    assert _zone(client, csrf, "iot", force_dns="on").status_code == 303
    assert stage.load()[0].zone("iot").force_dns is True
    page = client.get("/firewall").text
    assert 'name="force_dns" value="on" checked' in page
    assert _zone(client, csrf, "iot").status_code == 303
    assert stage.load()[0].zone("iot").force_dns is False


def test_force_dns_needs_dhcp(env):
    client, csrf, stage, *_ = env
    r = _zone(client, csrf, "wan", force_dns="on", input="drop")       # wan has no DHCP on swirlgate
    assert r.status_code == 400 and "no DHCP/DNS service" in r.text
    assert not stage.staged_path.exists()


def test_new_zone_with_force_dns(env):
    client, csrf, stage, *_ = env
    client.post("/firewall/zones/add", data={"csrf": csrf, "name": "guest", "input": "reject",
                                             "output": "accept", "forward": "reject", "force_dns": "on"})
    assert stage.load()[0].zone("guest").force_dns is True


def test_quarantine_and_release(env):
    client, csrf, stage, *_ = env
    r = client.post("/firewall/quarantine/add", data={"csrf": csrf, "mac": MAC.upper(), "name": "cam",
                                                      "note": "odd traffic"}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/firewall/quarantine"
    q = stage.load()[0].quarantine[0]
    assert (q.mac, q.name, q.note) == (MAC, "cam", "odd traffic")
    assert MAC in client.get("/firewall/quarantine").text
    assert client.post("/firewall/quarantine/add", data={"csrf": csrf, "mac": MAC}).status_code == 400
    r = client.post("/firewall/quarantine/release", data={"csrf": csrf, "mac": MAC}, follow_redirects=False)
    assert r.status_code == 303 and stage.load()[0].quarantine == []
    assert client.post("/firewall/quarantine/release", data={"csrf": csrf, "mac": MAC}).status_code == 400


def test_quarantine_name_is_cleaned_or_made_up(env):
    client, csrf, stage, *_ = env
    client.post("/firewall/quarantine/add", data={"csrf": csrf, "mac": MAC, "name": "Bob's iPhone"})
    client.post("/firewall/quarantine/add", data={"csrf": csrf, "mac": "02:00:00:00:aa:02", "name": ""})
    names = [q.name for q in stage.load()[0].quarantine]
    assert names == ["Bob-s-iPhone", "dev-00aa02"]


def test_quarantine_bad_mac_and_own_port(env):
    client, csrf, stage, *_ = env
    assert client.post("/firewall/quarantine/add", data={"csrf": csrf, "mac": "nope"}).status_code == 400
    port_mac = stage.load()[0].ports[0].mac
    r = client.post("/firewall/quarantine/add", data={"csrf": csrf, "mac": port_mac})
    assert r.status_code == 400 and "own ports" in r.text


def test_from_the_lease_table(env, tmp_path):
    client, csrf, stage, *_ = env
    leases = tmp_path / "var/lib/swirlgate/dnsmasq.leases"
    leases.parent.mkdir(parents=True)
    leases.write_text(f"1795090000 {MAC} 192.168.30.120 cam-1 *\n")
    page = client.get("/dhcp").text
    assert 'action="/firewall/quarantine/add"' in page and 'value="cam-1"' in page
    r = client.post("/firewall/quarantine/add", data={"csrf": csrf, "mac": MAC, "name": "cam-1", "back": "/dhcp"},
                    follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/dhcp"
    assert "quarantined" in client.get("/dhcp").text
    assert "192.168.30.120" in client.get("/firewall/quarantine").text      # its lease shows on the list
    # "back" only ever goes to /dhcp or the quarantine page
    r = client.post("/firewall/quarantine/add", data={"csrf": csrf, "mac": "02:00:00:00:aa:03",
                                                      "back": "https://evil.example/"}, follow_redirects=False)
    assert r.headers["location"] == "/firewall/quarantine"


def test_viewer_cannot_quarantine(viewer):
    client, csrf, stage = viewer
    assert client.post("/firewall/quarantine/add", data={"csrf": csrf, "mac": MAC}).status_code == 403
    assert 'action="/firewall/quarantine/add"' not in client.get("/firewall/quarantine").text
