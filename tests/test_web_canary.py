"""The Canary page (/security/canary): the decoy address and ports staged like any section, refused in
canary.problems' own words with the typed values kept, and removed by an empty form or Turn off."""
import html

import pytest

from swirlgate import config
from swirlgate.web import pages_canary  # noqa: F401  (registered inside create_app; imported to prove it imports)
from tests.test_web_i18n import real_tr, set_language  # noqa: F401
from tests.web_util import env, viewer  # noqa: F401

URL = "/security/canary"


@pytest.fixture
def box(env):
    """The reference box with its three inside networks moved into the documentation ranges: iot 192.0.2.0/24,
    home 198.51.100.0/24, srv 203.0.113.0/24 (DHCP pool .100-.249 on each)."""
    client, csrf, stage, priv, running = env
    text = stage.text()
    for old, new in (("192.168.30.", "192.0.2."), ("192.168.40.", "198.51.100."), ("192.168.50.", "203.0.113.")):
        text = text.replace(old, new)
    running.write_text(text)
    return client, csrf, stage, priv


def save(client, csrf, **data):
    return client.post(URL, data={"csrf": csrf} | data, follow_redirects=False)


def test_the_page_lists_inside_networks_with_their_pool_and_leases(box):
    client, csrf, stage, _ = box
    page = client.get(URL).text
    assert "Off: no decoy is set." in page and 'action="/security/canary/off"' not in page
    for name, net, box_addr in (("iot", "192.0.2.0/24", "192.0.2.1"), ("home", "198.51.100.0/24", "198.51.100.1"),
                                ("srv", "203.0.113.0/24", "203.0.113.1")):
        assert f'name="networks" value="{name}"' in page
        assert f"{name}: {net}, the box is {box_addr}, DHCP pool" in page
    assert "192.0.2.100–192.0.2.249" in page
    assert 'name="networks" value="wan"' not in page            # an uplink has no devices behind it
    assert 'class="docs-link" href="/docs/guides/canary/"' in page
    assert 'href="/security/canary"' in client.get("/security").text


def test_a_good_address_and_ports_are_staged_and_round_trip(box):
    client, csrf, stage, _ = box
    r = save(client, csrf, address=" 192.0.2.250 ", tcp_ports="23, 5000-5010", udp_ports="1900",
             networks=["home", "iot"])
    assert r.status_code == 303 and r.headers["location"] == URL
    cfg, errors = stage.load()
    assert not errors
    assert cfg.canary == config.Canary(address="192.0.2.250", tcp_ports="23,5000-5010", udp_ports="1900",
                                       networks=["iot", "home"])                     # the config's order
    again, bad = config.loads(config.dumps(cfg))
    assert not bad and again.canary == cfg.canary
    assert "[canary]" in stage.staged_path.read_text()
    page = client.get(URL).text
    assert 'value="192.0.2.250"' in page and 'value="23,5000-5010"' in page
    assert 'value="iot" checked' in page and 'value="srv" checked' not in page
    assert "Staged: the decoys below start to be watched" in page and 'action="/security/canary/off"' in page


def test_an_address_alone_and_ports_alone_are_both_enough(box):
    client, csrf, stage, _ = box
    assert save(client, csrf, address="203.0.113.250").status_code == 303
    assert stage.load()[0].canary == config.Canary(address="203.0.113.250")
    assert save(client, csrf, tcp_ports="23", networks=["srv"]).status_code == 303
    assert stage.load()[0].canary == config.Canary(tcp_ports="23", networks=["srv"])


@pytest.mark.parametrize("data, words", [
    ({"address": "192.0.2.1"}, "the box's own address on network 'iot'"),
    ({"address": "192.0.2.120"}, "DHCP pool of network 'iot'"),
    ({"address": "192.0.2.0"}, "network or broadcast address"),
    ({"address": "198.18.0.9"}, "is not inside any network"),
    ({"address": "not-an-address"}, "an IPv4 address"),
    ({"tcp_ports": "23", "networks": ["wan"]}, "is an uplink"),
    ({"tcp_ports": "23"}, "needed with ports"),
    ({"address": "192.0.2.250", "networks": ["iot"]}, "is for the decoy ports"),
    ({"tcp_ports": "90-80", "networks": ["iot"]}, "a range goes up"),
    ({"udp_ports": "70000", "networks": ["iot"]}, "ports 1-65535"),
    ({"tcp_ports": "23", "networks": ["ghost"]}, "no network named 'ghost'"),
    ({"networks": ["iot"]}, "needs an address, ports, or both"),
])
def test_a_refusal_comes_back_with_the_values_kept_and_nothing_staged(box, data, words):
    client, csrf, stage, _ = box
    r = save(client, csrf, **data)
    assert r.status_code == 400 and words in html.unescape(r.text) and 'class="error"' in r.text
    assert not stage.staged_path.exists()
    for key in ("address", "tcp_ports", "udp_ports"):
        if key in data:
            assert f'name="{key}" value="{data[key]}"' in r.text
    for name in data.get("networks", []):
        if name in ("iot", "wan"):
            assert f'value="{name}" checked' in r.text or name == "wan"


def test_a_port_the_box_serves_is_refused(box):
    client, csrf, stage, _ = box
    served = next(p for p in ("53", "123", "67") if "is used by" in save(client, csrf, udp_ports=p, networks=["iot"]).text)
    r = save(client, csrf, udp_ports=served, networks=["iot"])
    assert r.status_code == 400 and f"udp/{served} is used by" in html.unescape(r.text) and not stage.staged_path.exists()


def test_an_empty_form_and_turn_off_remove_the_section(box):
    client, csrf, stage, _ = box
    for how in ("empty", "off"):
        save(client, csrf, address="192.0.2.250")
        assert stage.load()[0].canary is not None
        if how == "empty":
            r = save(client, csrf)
        else:
            r = client.post(URL + "/off", data={"csrf": csrf}, follow_redirects=False)
        assert r.status_code == 303 and stage.load()[0].canary is None
        assert "[canary]" not in stage.staged_path.read_text()


def test_the_edit_is_audited_and_listed_on_the_changes_page(box):
    client, csrf, stage, _ = box
    save(client, csrf, address="192.0.2.250")
    save(client, csrf)
    page = client.get("/audit").text
    assert "staged.canary" in page and "staged.canary.remove" in page
    save(client, csrf, address="192.0.2.250")
    assert "canary" in client.get("/changes").text


def test_the_state_line_follows_the_applied_copy(box):
    client, csrf, stage, _ = box
    save(client, csrf, address="192.0.2.250")
    stage.running.write_text(stage.staged_path.read_text())                 # applied
    page = client.get(URL).text
    assert "On: the decoys below are being watched." in page and "Address <code>192.0.2.250</code>" in page
    client.post(URL + "/off", data={"csrf": csrf})
    assert "Turning it off is staged" in client.get(URL).text


def test_a_viewer_sees_the_state_and_cannot_post(viewer):
    client, csrf, stage = viewer
    page = client.get(URL).text
    assert "Only an admin can change this." in page and 'action="/security/canary"' not in page
    assert client.post(URL, data={"csrf": csrf, "address": "192.0.2.250"}).status_code == 403
    assert client.post(URL + "/off", data={"csrf": csrf}).status_code == 403
    assert not stage.staged_path.exists()


def test_csrf_and_origin_are_checked(box):
    client, csrf, stage, _ = box
    assert client.post(URL, data={"address": "192.0.2.250"}).status_code == 403
    assert client.post(URL + "/off", data={}).status_code == 403
    r = client.post(URL, data={"csrf": csrf, "address": "192.0.2.250"}, headers={"origin": "https://elsewhere.test"})
    assert r.status_code == 403 and not stage.staged_path.exists()


def test_the_page_reads_in_turkish(box, real_tr):
    client, csrf, stage, _ = box
    set_language(client, csrf, "tr")
    page = client.get(URL).text
    assert "<h1>Tuzak</h1>" in page and "Kapalı: tuzak tanımlı değil." in page
    assert "Tuzak adresi" in page and "Portlar için ağlar" in page and ">Kaydet<" in page
    assert "Decoy address" not in page
    save(client, csrf, address="192.0.2.250")
    page = client.get(URL).text
    assert "Hazırlandı: aşağıdaki tuzaklar" in page and ">Kapat<" in page and "Adres <code>192.0.2.250</code>" in page
