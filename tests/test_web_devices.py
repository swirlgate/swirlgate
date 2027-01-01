"""Status → Devices: the list and the page of one device (swirlgate/web/pages_devices.py)."""
import re
import time

import pytest

from swirlgate import brain_reports, config, db, status
from swirlgate.web import pages_devices
from tests.web_util import PASSWORD, csrf_of, env, viewer  # noqa: F401

CAM, LAPTOP, WEB, PRINTER = "02:00:00:00:30:12", "02:00:00:00:40:21", "02:00:00:00:10:06", "02:00:00:00:30:40"
HOSTILE = '"><script>alert(1)</script>'
SETTINGS = f'''
[suricata]
enabled = true
networks = ["home"]

[zeek]
enabled = true
networks = ["home", "iot"]

[[quarantine]]
mac = "{CAM}"
name = "cam"
note = "until it is updated"

[[rule]]
name = "off-at-night"
src = "home"
dest = "wan"
target = "reject"
start_time = "22:00"
stop_time = "07:00"

[[rule]]
name = "one-other-device"
src = "home"
dest = "wan"
src_ip = "192.168.40.99"
target = "reject"
start_time = "22:00"
stop_time = "07:00"

[actions]
protected = ["192.168.50.0/28", "{PRINTER}"]
testers = ["{LAPTOP}"]

[[actions.expected]]
source = "home"
destination = "198.51.100.10"
port = 443
note = "nightly copy"
'''


def leases(root, *rows):
    path = root / "var/lib/swirlgate/dnsmasq.leases"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(f"{end} {mac} {ip} {name} *\n" for end, mac, ip, name in rows))


def action(id_, kind, target, now, **over):
    return {"id": id_, "kind": kind, "target": target, "seconds_left": 600, "created_at": now - 60, "expires_at": now + 600,
            "actor": "admin", "reason": "why", "released_at": None, "released_by": None, **over}


@pytest.fixture
def box(env, tmp_path):
    """A device of each kind: a leased one, a quarantined one, a [[host]], and one with neither, seen by the kernel."""
    client, csrf, stage, priv, running = env
    now = int(time.time())
    text = running.read_text().replace("[dns]\n", "[dns]\nlog_queries = true\n", 1)
    running.write_text(text + SETTINGS)
    assert config.loads(running.read_text())[1] == []
    leases(tmp_path, (now + 3600, LAPTOP, "192.168.40.21", "laptop"), (now + 3600, CAM, "192.168.30.12", HOSTILE),
           (now - 60, "02:00:00:00:40:77", "192.168.40.77", "gone"))
    priv.neigh = [{"dev": "lan3", "address": "192.168.40.21", "mac": LAPTOP, "state": "reachable"},
                  {"dev": "lan2", "address": "192.168.30.40", "mac": PRINTER, "state": "stale"},
                  {"dev": "lan1", "address": "100.64.0.1", "mac": "02:00:00:00:99:99", "state": "reachable"}]
    priv.act = {"live": [action(1, "isolate_device", CAM, now)],
                "recent": [action(2, "block_pair", "192.168.40.21,203.0.113.9", now, released_at=now - 5, released_by="admin")]}
    priv.reads = {
        "suricata-window": {"available": True, "rows": [{"src_ip": "192.168.40.21", "dest_ip": "203.0.113.9", "count": 1}]},
        "suricata-host": {"available": True, "count": 1, "severity": {"high": 1, "medium": 0, "low": 0}, "sids": 1,
                          "by_sid": [{"sid": 2005, "count": 1, "severity": 1, "signature": HOSTILE, "category": "Trojan"}],
                          "rows": [{"at": now - 50.5, "sid": 2005, "severity": 1, "direction": "from", "peer": "203.0.113.9",
                                    "peer_port": 443, "proto": "TCP", "tls_server_name": "secret-sni.example"}],
                          "complete": True, "covered_s": 900, "severe_complete": True},
        "zeek-conns": {"available": True, "connections": 9, "failed": 2, "bytes_out": 2048, "bytes_in": 4096, "peers_total": 1,
                       "peers": [{"address": "203.0.113.80", "port": 443, "proto": "tcp", "connections": 9, "bytes_out": 2048,
                                  "bytes_in": 4096, "first_at": now - 800, "last_at": now - 40}],
                       "skipped": 0, "complete": False, "covered_s": 420},
        "zeek-scans": {"available": True, "updated": now - 10, "window_s": 600, "truncated": False,
                       "origins": [{"origin": "192.168.40.21", "responders": 2, "ports": 1, "conns": 3, "failed": 1,
                                    "top_responders": ["192.168.50.6", "192.168.40.1"]}]},
        "dns-queries": {"minutes": 15, "queries": 3, "unread": 0, "truncated": False,
                        "clients": [{"client": "192.168.40.21", "queries": 3,
                                     "top": [{"name": "asked-for.example", "type": "A", "count": 2},
                                             {"name": HOSTILE, "type": "TXT", "count": 1}]}]}}
    return env


def rows(html):
    """The list's rows by MAC."""
    body = html.split("<tbody>")[1].split("</tbody>")[0]
    return {re.search(r"<code>([^<]*)</code>", r)[1]: r for r in body.split("<tr>")[1:] if "<code>" in r}


def main(html):
    return html.split("<main>")[1].split("</main>")[0]


def test_the_list_has_a_row_for_each_kind_of_device(box):
    client, *_ = box
    page = client.get("/devices")
    found = rows(page.text)
    assert page.status_code == 200 and list(found) == [CAM, PRINTER, LAPTOP, WEB]      # by network, then the named ones
    assert "gone" not in page.text and "100.64.0.1" not in page.text                    # a lease that ended, the uplink's side
    assert ">laptop</a>" in found[LAPTOP] and "<q>" not in found[LAPTOP] and ">web</a>" in found[WEB]
    assert "<td>now</td>" in found[LAPTOP] and "<td>earlier</td>" in found[PRINTER] and "<td>—</td>" in found[WEB]
    marks = {mac: re.findall(r'class="badge[^"]*">([^<]+)<', r) for mac, r in found.items()}
    assert marks == {CAM: ["quarantined", "timed action"], PRINTER: ["protected"], LAPTOP: ["alerts", "tester"],
                     WEB: ["protected"]}
    assert all(f'href="/devices/{mac}"' in r for mac, r in found.items())


def test_a_time_is_when_the_lease_was_asked_for(box):
    cfg = box[2].load()[0]
    now = 1_900_000_000
    lease = status.Lease(now + 3600, CAM, "192.168.30.12", None, "iot")
    length = config.every_seconds(cfg.dhcp["iot"].lease)
    assert pages_devices.asked_at(cfg, lease, now) == now + 3600 - length
    assert pages_devices.asked_at(cfg, status.Lease(None, CAM, "192.168.30.12", None, "iot"), now) is None
    late = status.Lease(now + 10 * length, CAM, "192.168.30.12", None, "iot")          # the clock was set back
    assert pages_devices.asked_at(cfg, late, now) == now


def test_an_old_neighbour_entry_does_not_take_a_leased_address(box):
    cfg = box[2].load()[0]
    lease = status.Lease(None, LAPTOP, "192.168.40.21", None, "home")
    old = {"address": "192.168.40.21", "mac": PRINTER, "network": "home", "state": "stale"}
    assert [d.mac for d in pages_devices.known(cfg, [lease], [old], 0)] == [LAPTOP, WEB]


def test_the_filter_is_a_link_per_network(box):
    client, *_ = box
    page = client.get("/devices?network=home").text
    assert list(rows(page)) == [LAPTOP] and '<span class="current" aria-current="page">home</span>' in page
    assert '<a href="/devices?network=iot">iot</a>' in page and 'href="/devices?network=wan"' not in page
    assert len(rows(client.get("/devices?network=nowhere").text)) == 4


def test_the_page_joins_what_is_known_of_a_device(box):
    client, csrf, stage, priv, _ = box
    page = main(client.get(f"/devices/{LAPTOP}").text)
    assert "<h1>192.168.40.21</h1>" in page and "<q>laptop</q>" in page and "home" in page and "port lan3" in page
    assert ("suricata-host", "15", "192.168.40.21") in priv.calls and ("zeek-conns", "192.168.40.21", "15") in priv.calls
    assert "1 high" in page and "<q>secret-sni.example</q>" in page and 'href="/suricata?sid=2005#recent"' in page
    assert "203.0.113.80" in page and "only its last 7 minutes were read" in page
    assert '<a href="/devices/192.168.50.6">192.168.50.6</a>' in page and 'href="/devices/192.168.40.1"' not in page   # the box
    assert "<q>asked-for.example</q>" in page
    assert "Block one path" in page and "released by admin" in page
    assert "off-at-night" in page and "the whole network" in page and "one-other-device" not in page
    assert "nightly copy" in page and f"<code>{LAPTOP}</code>" in page.split("Tester")[1]
    asked = [c for c in priv.calls if c == "actions-status"]
    priv.calls.clear()
    client.get(f"/devices/{LAPTOP}")
    assert asked and priv.calls.count("neighbours") == 1 and priv.calls.count("actions-status") == 1
    assert not [c for c in priv.calls if c[0] == "neighbour-probe"] and not stage.staged_path.exists()


def test_a_device_is_found_by_its_address_and_by_its_mac(box):
    client, *_ = box
    by_mac, by_address = (main(client.get(f"/devices/{k}").text) for k in (WEB.upper(), "192.168.50.6"))
    assert "<h1>web – 192.168.50.6</h1>" in by_mac and "<h1>web – 192.168.50.6</h1>" in by_address
    assert "one of the ports lan4, lan5" in by_mac and "<code>192.168.50.0/28</code>" in by_mac
    assert 'href="/dhcp?edit=web"' in by_mac


def test_a_device_with_two_addresses_links_to_the_other(box):
    client, csrf, stage, priv, _ = box
    priv.neigh.append({"dev": "lan3", "address": "192.168.40.22", "mac": LAPTOP, "state": "stale"})
    assert '<a href="/devices/192.168.40.22">' in client.get(f"/devices/{LAPTOP}").text
    page = client.get("/devices/192.168.40.22").text
    assert "<h1>192.168.40.22</h1>" in page and '<a href="/devices/192.168.40.21">' in page


def test_the_quarantined_device_and_a_hostile_name(box):
    client, *_ = box
    for path in ("/devices", f"/devices/{CAM}"):
        page = client.get(path).text
        assert "<script" not in page and "&#34;&gt;&lt;script&gt;alert(1)&lt;/script&gt;" in page
        assert ("<q>&#34;&gt;&lt;script&gt;" in page) == (path != "/devices")          # the list shows the name plain, the device's page in quotation marks
        assert not [x for x in re.findall(r'(?:href|title)="([^"]*)"|<h\d>([^<]*)|<title>([^<]*)', page) if "script" in "".join(x)]
    page = main(client.get(f"/devices/{CAM}").text)
    assert "<h1>192.168.30.12</h1>" in page and f'href="/firewall/quarantine?edit={CAM.replace(":", "%3A")}"' in page
    assert "until it is updated" in page and "Isolate device" in page
    assert "Suricata does not watch the network iot" in page and "Zeek does not watch" not in page
    page = client.get(f"/devices/{LAPTOP}").text                 # a rule's text and a DNS name
    assert "<script" not in page and page.count("&lt;script&gt;") == 2


def test_a_source_that_is_off_says_so_in_one_line(box):
    client, csrf, stage, priv, running = box
    text = running.read_text().replace("log_queries = true\n", "")
    running.write_text(re.sub(r"\[(suricata|zeek)\]\nenabled = true", r"[\1]\nenabled = false", text))
    priv.calls.clear()
    page = main(client.get(f"/devices/{LAPTOP}").text)
    assert "is off, so this box records no alerts." in page and "is off, so this box keeps no list of connections." in page
    assert "The query log is off" in page
    assert not {c[0] for c in priv.calls if isinstance(c, tuple)} & {"suricata-host", "zeek-conns", "dns-queries"}
    assert "Alerts are not marked" in client.get("/devices").text


def test_a_log_that_cannot_be_read_is_not_an_empty_one(box):
    client, csrf, stage, priv, _ = box
    priv.reads["suricata-host"] = {"available": False}
    priv.reads["zeek-conns"] = {"available": False}
    priv.reads["dns-queries"] = {"error": "journalctl failed"}
    priv.act_fail = "the helper died"
    page = main(client.get(f"/devices/{LAPTOP}").text)
    assert page.count("The log could not be read, or there is none yet.") == 3 and "No alerts." not in page
    assert "the timed actions are not known" in page


def test_an_unknown_device_and_what_is_none(box):
    client, *_ = box
    page = client.get("/devices/192.168.40.200")
    assert page.status_code == 200 and "does not know this device now" in page.text
    assert client.get("/devices/02:00:00:00:77:77").status_code == 200
    for key in ("203.0.113.9", "192.168.40.1", "192.168.40.0/24", "nas", "100.64.0.1", "<script>", "::1%x"):
        page = client.get("/devices/" + key.replace("/", "%2F").replace("%x", "%25x"))
        assert page.status_code == 404 and "<script>" not in page.text, key


def test_an_isolation_shows_on_a_device_with_no_address(box, tmp_path):
    client, csrf, stage, priv, _ = box
    leases(tmp_path)
    page = main(client.get(f"/devices/{CAM}").text)
    assert "Isolate device" in page and "quarantined" in page and "The last 15 minutes" not in page


def test_a_viewer_sees_what_the_other_pages_show_a_viewer(box):
    client, csrf, stage, priv, _ = box
    from tests.web_util import PASSWORD
    client.post("/users", data={"csrf": csrf, "username": "eve", "password": PASSWORD, "role": "viewer"})
    client.post("/logout", data={"csrf": csrf})
    client.post("/login", data={"username": "eve", "password": PASSWORD})
    assert list(rows(client.get("/devices").text)) == [CAM, PRINTER, LAPTOP, WEB]
    priv.calls.clear()
    page = main(client.get(f"/devices/{LAPTOP}").text)
    assert "1 high" in page and "Block one path" in page and "shown to an admin only" in page
    for private in ("asked-for.example", "203.0.113.80", "secret-sni.example", "?edit="):
        assert private not in page, private
    assert not {c[0] for c in priv.calls if isinstance(c, tuple)} & {"zeek-conns", "dns-queries"}


def test_the_reports_that_name_a_device(box, tmp_path, ai_addon):
    client, *_ = box
    conn = db.connect(tmp_path / "console")
    add = lambda title, body, kind="incident": brain_reports.add(conn, kind=kind, severity="warn", title=title, body=body,  # noqa: E731
                                                                 actor="brain:local")
    add("Incident one", "192.168.40.21: an exploit, then 192.168.50.6:443.")
    add("Incident two", "192.168.40.211 and 192.168.40.0/24, not the laptop")
    add(f"Incident {HOSTILE}", f"isolated {LAPTOP}.")
    add("Checkup", "192.168.40.21", kind="checkup")
    conn.close()
    page = main(client.get(f"/devices/{LAPTOP}").text)
    assert "<q>Incident one</q>" in page and "&lt;script&gt;" in page.split("Incidents the brain reported")[1]
    assert "Incident two" not in page and "Checkup" not in page
    reports = main(client.get("/brain/reports").text)
    one = reports.split("Incident one")[1].split("<pre")[0]
    assert re.findall(r'href="([^"]+)"', one) == ["/devices/192.168.40.21", "/devices/192.168.50.6"]
    assert "<a " not in "".join(re.findall(r"<pre.*?</pre>", reports, re.S))
    ai_addon.on = False
    assert "brain" not in main(client.get(f"/devices/{LAPTOP}").text).lower()


def test_the_other_pages_lead_to_the_device(box):
    client, *_ = box
    link = f'<a href="/devices/{LAPTOP}">192.168.40.21</a>'
    assert link in client.get("/").text and link in client.get("/dhcp").text
    assert f'<a href="/devices/{WEB}">192.168.50.6</a>' in client.get("/dhcp").text                # the static lease
    assert f'<a href="/devices/{WEB}"><code>{WEB}</code></a>' in client.get("/traffic").text
    assert f'<a href="/devices/{CAM}"><code>{CAM}</code></a>' in client.get("/firewall/quarantine").text
    actions = client.get("/firewall/actions").text
    assert f'<a href="/devices/{CAM}"><code>{CAM}</code></a>' in actions
    assert '<a href="/devices/192.168.40.21"><code>192.168.40.21</code></a> ↔ <code>203.0.113.9</code>' in actions


def test_what_a_text_names():
    cfg = config.loads("""[system]\nhostname = "x"\n[[port]]\nname = "p1"\nmac = "02:00:00:00:00:01"\n[[zone]]\nname = "lan"
[[network]]\nname = "lan"\nports = ["p1"]\naddress = "192.0.2.1/24"\nipv6 = "static"\naddress6 = "2001:db8:0:1::1/64"\nzone = "lan"\n""")[0]
    named = lambda text: [x["text"] for x in pages_devices.named_in(cfg, text)]           # noqa: E731
    assert named("2001:DB8:0:1::5: a scan of 192.0.2.7.") == ["2001:db8:0:1::5", "192.0.2.7"]
    assert named("at 12:30:45, 192.0.2.1 (the box), 192.0.2.0/24, 1.192.0.2.7, 198.51.100.7") == []
    assert named("MAC 02:AA:00:00:00:05, twice 02:aa:00:00:00:05") == ["02:aa:00:00:00:05"]


# --- the administrator's name for a device ----------------------------------------------------------

NAME = "Orkun's phone"


def name_it(client, csrf, mac, name, **more):
    return client.post(f"/devices/{mac}/name", data={"csrf": csrf, "name": name, **more}, follow_redirects=False)


def test_a_given_name_stands_before_the_static_lease_s_and_the_device_s_own(box):
    client, csrf, *_ = box
    for mac in (LAPTOP, WEB, PRINTER):
        assert name_it(client, csrf, mac, f"{NAME} {mac[-2:]}").headers["location"] == f"/devices/{mac}"
    found = rows(client.get("/devices").text)
    assert all(f">Orkun&#39;s phone {mac[-2:]}</a>" in found[mac] for mac in (LAPTOP, WEB, PRINTER))
    assert "laptop" not in found[LAPTOP] and ">web<" not in found[WEB]
    page = main(client.get(f"/devices/{LAPTOP}").text)
    assert "<h1>Orkun&#39;s phone 21 – 192.168.40.21</h1>" in page
    assert 'value="Orkun&#39;s phone 21"' in page and page.index('name="name"') < page.index("<q>laptop</q>")


def test_every_row_has_a_pencil_that_opens_the_name_s_field_in_that_row(box):
    client, csrf, *_ = box
    found = rows(client.get("/devices").text)
    assert all(f'href="/devices?edit={mac}#{mac}"' in r and "<form" not in r for mac, r in found.items())
    found = rows(client.get(f"/devices?network=home&edit={LAPTOP}").text)
    assert f'action="/devices/{LAPTOP}/name"' in found[LAPTOP] and 'placeholder="laptop"' in found[LAPTOP]
    answer = name_it(client, csrf, LAPTOP, NAME, back="list", network="home")
    assert answer.status_code == 303 and answer.headers["location"] == f"/devices?network=home#{LAPTOP}"
    assert f'href="/devices?network=home&amp;edit={LAPTOP}#{LAPTOP}"' in rows(client.get("/devices?network=home").text)[LAPTOP]


def test_a_name_is_one_clean_line_and_an_empty_one_takes_it_away(box):
    client, csrf, stage, *_ = box
    name_it(client, csrf, CAM, f"  {HOSTILE}\n\x07 second   line " + "x" * 80)
    conn = db.connect(stage.state)
    kept = conn.execute("SELECT name, named_by FROM device_names WHERE mac = ?", (CAM,)).fetchone()
    assert kept["name"].startswith(f"{HOSTILE} second line xxx") and len(kept["name"]) == 64 and kept["named_by"] == "admin"
    page = client.get(f"/devices/{CAM}").text
    assert "<script>alert" not in main(page) and "<script>alert" not in client.get("/devices").text
    name_it(client, csrf, CAM, "   ")
    assert conn.execute("SELECT count(*) FROM device_names").fetchone()[0] == 0
    log = [(r["action"], r["detail"]) for r in conn.execute("SELECT action, detail FROM audit WHERE action LIKE 'device.%'")]
    conn.close()
    assert [a for a, _ in log] == ["device.name", "device.name.remove"] and log[1][1] == CAM
    assert "<h1>192.168.30.12</h1>" in client.get(f"/devices/{CAM}").text
    assert stage.text() == stage.running_text()                       # a name is no change to apply


def test_only_an_admin_with_the_form_s_token_names_a_device(box):
    client, csrf, *_ = box
    assert name_it(client, "wrong", LAPTOP, NAME).status_code == 403
    assert name_it(client, csrf, "192.168.40.21", NAME).status_code == 404
    name_it(client, csrf, LAPTOP, NAME)
    client.post("/users", data={"csrf": csrf, "username": "eve", "password": PASSWORD, "role": "viewer"})
    client.post("/logout", data={"csrf": csrf})
    client.post("/login", data={"username": "eve", "password": PASSWORD})
    assert name_it(client, csrf_of(client), LAPTOP, "mine").status_code == 403
    listed, one = client.get(f"/devices?edit={LAPTOP}").text, main(client.get(f"/devices/{LAPTOP}").text)
    assert "<form" not in rows(listed)[LAPTOP] and "edit=" not in listed and "Orkun&#39;s phone</a>" in listed
    assert 'name="name"' not in one and "Orkun&#39;s phone</td>" in one
