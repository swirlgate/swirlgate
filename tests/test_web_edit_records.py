"""Editing a record in place, for the DNS records and servers, the feeds, the VLANs and a quarantined device: the
name in the table opens the page's own form filled in, saving changes the record where it stands.

For every kind: the form opens filled, the save is staged, a form that is out of date or whose record is gone is
refused, a bad value is refused with the typed values kept, and a viewer gets no link and cannot post.
"""
from tests.test_web_edit_in_place import audit_rows, was_of
from tests.web_util import PASSWORD, csrf_of, env  # noqa: F401


def as_viewer(client, csrf):
    """Sign the same client in as a viewer; its CSRF token."""
    client.post("/users", data={"csrf": csrf, "username": "eve", "password": PASSWORD, "role": "viewer"})
    client.post("/logout", data={"csrf": csrf})
    client.post("/login", data={"username": "eve", "password": PASSWORD})
    return csrf_of(client)


def post(client, csrf, path, /, **data):
    return client.post(path, data={"csrf": csrf, **data}, follow_redirects=False)


# --- local DNS records

def add_records(client, csrf):
    for name, ip in (("printer.lan", "192.0.2.30"), ("nas.lan", "192.0.2.31")):
        assert post(client, csrf, "/dns/records/add", name=name, ip=ip).status_code == 303


def record_edit(client, csrf, old="printer.lan", was=None, **over):
    was = was if was is not None else was_of(client, f"/dns?edit={old}")
    data = {"was": was, "name": old, "ip": "192.0.2.30", "subdomains": "", **over}
    return post(client, csrf, f"/dns/records/{old}/edit", **data)


def records(stage):
    return [(r.name, r.ip, r.subdomains) for r in stage.load()[0].dns_records]


def test_a_record_s_name_opens_its_form_filled(env):
    client, csrf, *_ = env
    add_records(client, csrf)
    post(client, csrf, "/dns/records/add", name="example.org", ip="192.0.2.32", subdomains="on")
    assert 'href="/dns?edit=printer.lan"' in client.get("/dns").text
    form = client.get("/dns?edit=printer.lan").text
    assert 'action="/dns/records/printer.lan/edit"' in form
    assert 'name="name" value="printer.lan"' in form and 'name="ip" value="192.0.2.30"' in form
    assert 'value="on" checked' not in form
    assert 'value="on" checked' in client.get("/dns?edit=example.org").text


def test_a_record_edit_is_staged_where_the_record_stands(env):
    client, csrf, stage, *_ = env
    add_records(client, csrf)
    r = record_edit(client, csrf, name="Laser.LAN.", ip="192.0.2.40", subdomains="on")
    assert r.status_code == 303 and r.headers["location"] == "/dns"
    assert records(stage) == [("laser.lan", "192.0.2.40", True), ("nas.lan", "192.0.2.31", False)]
    assert audit_rows(client, "staged.dns.records.edit") == 1


def test_a_record_edit_from_an_old_form_is_refused(env):
    client, csrf, stage, *_ = env
    add_records(client, csrf)
    was = was_of(client, "/dns?edit=printer.lan")
    assert record_edit(client, csrf, ip="192.0.2.50").status_code == 303
    r = record_edit(client, csrf, was=was, ip="192.0.2.60")
    assert r.status_code == 400 and "was changed since the page was loaded" in r.text
    assert records(stage)[0] == ("printer.lan", "192.0.2.50", False)
    assert 'action="/dns/records/printer.lan/edit"' not in r.text


def test_a_record_edit_of_a_removed_record_is_refused(env):
    client, csrf, stage, *_ = env
    add_records(client, csrf)
    was = was_of(client, "/dns?edit=printer.lan")
    post(client, csrf, "/dns/records/delete", name="printer.lan")
    r = record_edit(client, csrf, was=was)
    assert r.status_code == 400 and "removed or renamed" in r.text
    assert [n for n, *_ in records(stage)] == ["nas.lan"]
    assert client.get("/dns?edit=printer.lan").status_code == 404


def test_a_bad_record_is_refused_and_the_form_keeps_what_was_typed(env):
    client, csrf, stage, *_ = env
    add_records(client, csrf)
    before = stage.text()
    r = record_edit(client, csrf, ip="not-an-address")
    assert r.status_code == 400 and 'value="not-an-address"' in r.text
    assert 'action="/dns/records/printer.lan/edit"' in r.text
    r = record_edit(client, csrf, name="nas.lan")
    assert r.status_code == 400 and "already has a record" in r.text
    assert stage.text() == before and audit_rows(client, "staged.dns.records.edit") == 0


def test_a_viewer_cannot_edit_a_record(env):
    client, csrf, stage, *_ = env
    add_records(client, csrf)
    before = stage.text()
    csrf = as_viewer(client, csrf)
    page = client.get("/dns?edit=printer.lan").text
    assert "printer.lan" in page and "?edit=" not in page and "/edit" not in page
    assert record_edit(client, csrf, was="x", ip="192.0.2.99").status_code == 403
    assert stage.text() == before


# --- DoH servers

def add_servers(client, csrf):
    for name, host, ip in (("one", "a", "192.0.2.53"), ("two", "b", "192.0.2.54")):
        r = post(client, csrf, "/dns/doh/add", name=name, url=f"https://{host}.example.org/dns-query", ip=ip)
        assert r.status_code == 303


def doh_edit(client, csrf, old="one", was=None, **over):
    was = was if was is not None else was_of(client, f"/dns?doh={old}")
    data = {"was": was, "name": old, "url": "https://a.example.org/dns-query", "ip": "192.0.2.53", **over}
    return post(client, csrf, f"/dns/doh/{old}/edit", **data)


def servers(stage):
    return [(d.name, d.url, d.ip) for d in stage.load()[0].dns.doh]


def test_a_doh_server_s_name_opens_its_form_filled(env):
    client, csrf, *_ = env
    add_servers(client, csrf)
    assert 'href="/dns?doh=one"' in client.get("/dns").text
    form = client.get("/dns?doh=one").text
    assert 'action="/dns/doh/one/edit"' in form
    assert 'value="https://a.example.org/dns-query"' in form and 'name="ip" value="192.0.2.53"' in form


def test_a_doh_edit_is_staged_where_the_server_stands(env):
    client, csrf, stage, *_ = env
    add_servers(client, csrf)
    r = doh_edit(client, csrf, name="Three", ip="192.0.2.99")
    assert r.status_code == 303 and r.headers["location"] == "/dns"
    assert [s[0] for s in servers(stage)] == ["three", "two"] and servers(stage)[0][2] == "192.0.2.99"
    assert audit_rows(client, "staged.dns.doh.edit") == 1


def test_a_doh_edit_from_an_old_form_or_of_a_removed_server_is_refused(env):
    client, csrf, stage, *_ = env
    add_servers(client, csrf)
    was = was_of(client, "/dns?doh=one")
    assert doh_edit(client, csrf, ip="192.0.2.60").status_code == 303
    r = doh_edit(client, csrf, was=was, ip="192.0.2.61")
    assert r.status_code == 400 and "was changed since the page was loaded" in r.text
    assert servers(stage)[0][2] == "192.0.2.60"
    post(client, csrf, "/dns/doh/delete", name="one")
    r = doh_edit(client, csrf, was=was)
    assert r.status_code == 400 and "removed or renamed" in r.text
    assert [s[0] for s in servers(stage)] == ["two"]
    assert client.get("/dns?doh=one").status_code == 404


def test_a_bad_doh_server_is_refused_and_the_form_keeps_what_was_typed(env):
    client, csrf, stage, *_ = env
    add_servers(client, csrf)
    before = stage.text()
    r = doh_edit(client, csrf, url="http://plain.example.org/")
    assert r.status_code == 400 and 'value="http://plain.example.org/"' in r.text
    assert 'action="/dns/doh/one/edit"' in r.text
    r = doh_edit(client, csrf, name="two")
    assert r.status_code == 400 and "already exists" in r.text
    assert stage.text() == before


def test_a_viewer_cannot_edit_a_doh_server(env):
    client, csrf, stage, *_ = env
    add_servers(client, csrf)
    before = stage.text()
    csrf = as_viewer(client, csrf)
    page = client.get("/dns?doh=one").text
    assert "one" in page and "?doh=" not in page and "/edit" not in page
    assert doh_edit(client, csrf, was="x").status_code == 403
    assert stage.text() == before


# --- block feeds

FEEDS = "/firewall/feeds"


def add_block_feeds(client, csrf):
    for name in ("drop-one", "drop-two"):
        r = post(client, csrf, f"{FEEDS}/add", name=name, url=f"https://lists.example/{name}.txt", kind="ip",
                 every="1d")
        assert r.status_code == 303


def block_edit(client, csrf, old="drop-one", was=None, **over):
    was = was if was is not None else was_of(client, f"{FEEDS}?edit={old}")
    data = {"was": was, "name": old, "url": "https://lists.example/drop-one.txt", "kind": "ip", "every": "1d", **over}
    return post(client, csrf, f"{FEEDS}/{old}/edit", **data)


def block_feeds(stage):
    return [(f.name, f.url, f.kind, f.every, f.enabled) for f in stage.load()[0].block_feeds]


def test_a_block_feed_s_name_opens_its_form_filled(env):
    client, csrf, *_ = env
    add_block_feeds(client, csrf)
    assert f'href="{FEEDS}?edit=drop-one"' in client.get(FEEDS).text
    form = client.get(f"{FEEDS}?edit=drop-one").text
    assert f'action="{FEEDS}/drop-one/edit"' in form
    assert 'value="https://lists.example/drop-one.txt"' in form and '<option value="ip" selected>' in form
    assert 'name="every" value="1d"' in form


def test_a_block_feed_edit_is_staged_and_keeps_its_place_and_its_switch(env):
    client, csrf, stage, *_ = env
    add_block_feeds(client, csrf)
    post(client, csrf, f"{FEEDS}/toggle", name="drop-one")
    r = block_edit(client, csrf, name="macs", kind="mac", every="15m")
    assert r.status_code == 303 and r.headers["location"] == FEEDS
    assert block_feeds(stage)[0] == ("macs", "https://lists.example/drop-one.txt", "mac", "15m", False)
    assert block_feeds(stage)[1][0] == "drop-two"
    assert audit_rows(client, "staged.block_feed.edit") == 1


def test_a_block_feed_edit_from_an_old_form_or_of_a_removed_feed_is_refused(env):
    client, csrf, stage, *_ = env
    add_block_feeds(client, csrf)
    was = was_of(client, f"{FEEDS}?edit=drop-one")
    post(client, csrf, f"{FEEDS}/toggle", name="drop-one")           # another tab changes it
    r = block_edit(client, csrf, was=was, every="2d")
    assert r.status_code == 400 and "was changed since the page was loaded" in r.text
    assert block_feeds(stage)[0][3] == "1d"
    post(client, csrf, f"{FEEDS}/delete", name="drop-one")
    r = block_edit(client, csrf, was=was)
    assert r.status_code == 400 and "removed or renamed" in r.text
    assert [f[0] for f in block_feeds(stage)] == ["drop-two"]
    assert client.get(f"{FEEDS}?edit=drop-one").status_code == 404


def test_a_bad_block_feed_is_refused_and_the_form_keeps_what_was_typed(env):
    client, csrf, stage, *_ = env
    add_block_feeds(client, csrf)
    before = stage.text()
    r = block_edit(client, csrf, every="often")
    assert r.status_code == 400 and 'name="every" value="often"' in r.text
    assert f'action="{FEEDS}/drop-one/edit"' in r.text
    r = block_edit(client, csrf, name="drop-two")
    assert r.status_code == 400 and "already exists" in r.text
    assert stage.text() == before


def test_a_viewer_cannot_edit_a_block_feed(env):
    client, csrf, stage, *_ = env
    add_block_feeds(client, csrf)
    before = stage.text()
    csrf = as_viewer(client, csrf)
    page = client.get(f"{FEEDS}?edit=drop-one").text
    assert "drop-one" in page and "?edit=" not in page and "/edit" not in page
    assert block_edit(client, csrf, was="x").status_code == 403
    assert stage.text() == before


# --- ad-blocking feeds

def add_lists(client, csrf):
    for name in ("ads", "more"):
        r = post(client, csrf, "/adblock/feeds/add", name=name, url=f"https://lists.example/{name}.txt")
        assert r.status_code == 303


def list_edit(client, csrf, old="ads", was=None, **over):
    was = was if was is not None else was_of(client, f"/adblock?feed={old}")
    data = {"was": was, "name": old, "url": "https://lists.example/ads.txt", **over}
    return post(client, csrf, f"/adblock/feeds/{old}/edit", **data)


def lists(stage):
    return [(f.name, f.url, f.enabled) for f in stage.load()[0].dns.feed]


def test_an_adblock_feed_s_name_opens_its_form_filled(env):
    client, csrf, *_ = env
    add_lists(client, csrf)
    assert 'href="/adblock?feed=ads"' in client.get("/adblock").text
    form = client.get("/adblock?feed=ads").text
    assert 'action="/adblock/feeds/ads/edit"' in form and 'value="https://lists.example/ads.txt"' in form


def test_an_adblock_feed_edit_is_staged_and_keeps_its_place_and_its_switch(env):
    client, csrf, stage, *_ = env
    add_lists(client, csrf)
    post(client, csrf, "/adblock/feeds/ads/toggle")
    r = list_edit(client, csrf, name="Trackers", url="https://lists.example/t.txt")
    assert r.status_code == 303 and r.headers["location"] == "/adblock"
    assert lists(stage)[0] == ("trackers", "https://lists.example/t.txt", False) and lists(stage)[1][0] == "more"
    assert audit_rows(client, "staged.dns.feed.edit") == 1


def test_an_adblock_feed_a_policy_uses_keeps_its_name(env):
    client, csrf, stage, *_ = env
    add_lists(client, csrf)
    assert post(client, csrf, "/adblock/policy/add", name="strict", networks=["iot"], feeds=["ads"]).status_code == 303
    before = stage.text()
    r = list_edit(client, csrf, name="trackers")
    assert r.status_code == 400 and "is used by policy strict" in r.text
    assert stage.text() == before
    assert list_edit(client, csrf, url="https://lists.example/new.txt").status_code == 303      # the rest can change
    assert stage.load()[0].dns.policy[0].feeds == ["ads"]


def test_an_adblock_feed_edit_from_an_old_form_or_of_a_removed_feed_is_refused(env):
    client, csrf, stage, *_ = env
    add_lists(client, csrf)
    was = was_of(client, "/adblock?feed=ads")
    post(client, csrf, "/adblock/feeds/ads/toggle")
    r = list_edit(client, csrf, was=was, url="https://lists.example/x.txt")
    assert r.status_code == 400 and "was changed since the page was loaded" in r.text
    assert lists(stage)[0][1] == "https://lists.example/ads.txt"
    post(client, csrf, "/adblock/feeds/ads/delete")
    r = list_edit(client, csrf, was=was)
    assert r.status_code == 400 and "removed or renamed" in r.text
    assert [f[0] for f in lists(stage)] == ["more"]
    assert client.get("/adblock?feed=ads").status_code == 404


def test_a_bad_adblock_feed_is_refused_and_the_form_keeps_what_was_typed(env):
    client, csrf, stage, *_ = env
    add_lists(client, csrf)
    before = stage.text()
    r = list_edit(client, csrf, url="ftp://lists.example/ads.txt")
    assert r.status_code == 400 and 'value="ftp://lists.example/ads.txt"' in r.text
    assert 'action="/adblock/feeds/ads/edit"' in r.text
    r = list_edit(client, csrf, name="more")
    assert r.status_code == 400 and "already exists" in r.text
    assert stage.text() == before


def test_a_viewer_cannot_edit_an_adblock_feed(env):
    client, csrf, stage, *_ = env
    add_lists(client, csrf)
    before = stage.text()
    csrf = as_viewer(client, csrf)
    page = client.get("/adblock?feed=ads").text
    assert "ads" in page and "?feed=" not in page and "/edit" not in page
    assert list_edit(client, csrf, was="x").status_code == 403
    assert stage.text() == before


# --- VLANs

def add_vlans(client, csrf):
    for name, vid in (("guest", "20"), ("cams", "30")):
        assert post(client, csrf, "/ports/vlans/add", name=name, port="lan6", id=vid).status_code == 303


def vlan_edit(client, csrf, old="guest", was=None, **over):
    was = was if was is not None else was_of(client, f"/ports?edit={old}")
    data = {"was": was, "name": old, "port": "lan6", "id": "20", **over}
    return post(client, csrf, f"/ports/vlans/{old}/edit", **data)


def vlans(stage):
    return [(v.name, v.port, v.id) for v in stage.load()[0].vlans]


def put_in_a_network(client, csrf, vlan):
    r = post(client, csrf, "/networks/add", name="visit", zone="iot", port=vlan, proto="static",
             address="192.0.2.1/24")
    assert r.status_code == 303


def test_a_vlan_s_name_opens_its_form_filled(env):
    client, csrf, *_ = env
    add_vlans(client, csrf)
    assert 'href="/ports?edit=guest"' in client.get("/ports").text
    form = client.get("/ports?edit=guest").text
    assert 'action="/ports/vlans/guest/edit"' in form and 'name="id" value="20"' in form
    assert "<option selected>lan6</option>" in form


def test_a_vlan_edit_is_staged_where_the_vlan_stands(env):
    client, csrf, stage, *_ = env
    add_vlans(client, csrf)
    r = vlan_edit(client, csrf, name="visitors", id="25", port="lan3")
    assert r.status_code == 303 and r.headers["location"] == "/ports"
    assert vlans(stage) == [("visitors", "lan3", 25), ("cams", "lan6", 30)]
    assert audit_rows(client, "staged.ports.vlan.edit") == 1


def test_a_vlan_in_a_network_changes_its_id_but_keeps_its_name(env):
    client, csrf, stage, *_ = env
    add_vlans(client, csrf)
    put_in_a_network(client, csrf, "guest")
    before = stage.text()
    r = vlan_edit(client, csrf, name="visitors")
    assert r.status_code == 400 and "is used by network visit" in r.text
    assert stage.text() == before
    assert vlan_edit(client, csrf, id="21").status_code == 303
    assert vlans(stage)[0] == ("guest", "lan6", 21) and stage.load()[0].network("visit").ports == ["guest"]


def test_a_vlan_edit_from_an_old_form_or_of_a_removed_vlan_is_refused(env):
    client, csrf, stage, *_ = env
    add_vlans(client, csrf)
    was = was_of(client, "/ports?edit=guest")
    assert vlan_edit(client, csrf, id="21").status_code == 303
    r = vlan_edit(client, csrf, was=was, id="22")
    assert r.status_code == 400 and "was changed since the page was loaded" in r.text
    assert vlans(stage)[0][2] == 21
    post(client, csrf, "/ports/vlans/delete", name="guest")
    r = vlan_edit(client, csrf, was=was)
    assert r.status_code == 400 and "removed or renamed" in r.text
    assert [v[0] for v in vlans(stage)] == ["cams"]
    assert client.get("/ports?edit=guest").status_code == 404


def test_a_bad_vlan_is_refused_and_the_form_keeps_what_was_typed(env):
    client, csrf, stage, *_ = env
    add_vlans(client, csrf)
    before = stage.text()
    for over, said in (({"id": "abc"}, "the VLAN id is a number"), ({"id": "9999"}, "1-4094"),
                       ({"id": "30"}, "twice"), ({"name": "cams"}, "used twice")):
        r = vlan_edit(client, csrf, **over)
        assert r.status_code == 400 and said in r.text, over
        assert 'action="/ports/vlans/guest/edit"' in r.text
    assert 'name="name" value="cams"' in r.text
    assert stage.text() == before


def test_a_viewer_cannot_edit_a_vlan(env):
    client, csrf, stage, *_ = env
    add_vlans(client, csrf)
    before = stage.text()
    csrf = as_viewer(client, csrf)
    page = client.get("/ports?edit=guest").text
    assert "guest" in page and "?edit=" not in page and "/edit" not in page
    assert vlan_edit(client, csrf, was="x").status_code == 403
    assert stage.text() == before


# --- quarantined devices (the name and the note; the MAC is which device it is)

QUARANTINE = "/firewall/quarantine"
MAC, OTHER = "02:00:00:00:00:99", "02:00:00:00:00:98"


def add_quarantined(client, csrf):
    for mac, name in ((MAC, "cam"), (OTHER, "tv")):
        assert post(client, csrf, f"{QUARANTINE}/add", mac=mac, name=name, note="noisy").status_code == 303


def quarantine_edit(client, csrf, was=None, **over):
    was = was if was is not None else was_of(client, f"{QUARANTINE}?edit={MAC}")
    data = {"was": was, "name": "cam", "note": "noisy", **over}
    return post(client, csrf, f"{QUARANTINE}/{MAC}/edit", **data)


def quarantined(stage):
    return [(q.mac, q.name, q.note) for q in stage.load()[0].quarantine]


def test_a_quarantined_device_s_name_opens_its_form_filled(env):
    client, csrf, *_ = env
    add_quarantined(client, csrf)
    assert f'href="{QUARANTINE}?edit={MAC.replace(":", "%3A")}"' in client.get(QUARANTINE).text
    form = client.get(f"{QUARANTINE}?edit={MAC}").text
    assert f'action="{QUARANTINE}/{MAC}/edit"' in form
    assert 'name="name" value="cam"' in form and 'name="note" value="noisy"' in form


def test_a_quarantine_edit_is_staged_and_keeps_the_device(env):
    client, csrf, stage, *_ = env
    add_quarantined(client, csrf)
    r = quarantine_edit(client, csrf, name="old camera!", note=" phones home ")
    assert r.status_code == 303 and r.headers["location"] == QUARANTINE
    assert quarantined(stage) == [(MAC, "old-camera", "phones home"), (OTHER, "tv", "noisy")]
    assert audit_rows(client, "staged.firewall.quarantine.edit") == 1
    assert quarantine_edit(client, csrf, name="", note="").status_code == 303        # named after the MAC, as on add
    assert quarantined(stage)[0] == (MAC, "dev-000099", "")


def test_a_quarantine_edit_from_an_old_form_or_of_a_released_device_is_refused(env):
    client, csrf, stage, *_ = env
    add_quarantined(client, csrf)
    was = was_of(client, f"{QUARANTINE}?edit={MAC}")
    assert quarantine_edit(client, csrf, note="first").status_code == 303
    r = quarantine_edit(client, csrf, was=was, note="second")
    assert r.status_code == 400 and "was changed since the page was loaded" in r.text
    assert quarantined(stage)[0][2] == "first"
    post(client, csrf, f"{QUARANTINE}/release", mac=MAC)
    r = quarantine_edit(client, csrf, was=was)
    assert r.status_code == 400 and "removed or renamed" in r.text
    assert [q[0] for q in quarantined(stage)] == [OTHER]
    assert client.get(f"{QUARANTINE}?edit={MAC}").status_code == 404


def test_a_bad_note_is_refused_and_the_form_keeps_what_was_typed(env):
    client, csrf, stage, *_ = env
    add_quarantined(client, csrf)
    before = stage.text()
    r = quarantine_edit(client, csrf, note="back\\slash")
    assert r.status_code == 400 and 'value="back\\slash"' in r.text
    assert f'action="{QUARANTINE}/{MAC}/edit"' in r.text
    assert stage.text() == before


def test_a_viewer_cannot_edit_a_quarantined_device(env):
    client, csrf, stage, *_ = env
    add_quarantined(client, csrf)
    before = stage.text()
    csrf = as_viewer(client, csrf)
    page = client.get(f"{QUARANTINE}?edit={MAC}").text
    assert "cam" in page and "?edit=" not in page and "/edit" not in page
    assert quarantine_edit(client, csrf, was="x").status_code == 403
    assert stage.text() == before
