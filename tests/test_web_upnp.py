"""The port-mapping page (/upnp): the form stages [upnp], the list shows what devices opened, Remove asks the helper."""
import pytest

from swirlgate.modules import upnp
from swirlgate.web import pages_upnp  # noqa: F401  (see tests/test_web_mdns.py)
from tests.web_util import env, viewer  # noqa: F401

FUTURE = 4_000_000_000


@pytest.fixture(autouse=True)
def engine_present(monkeypatch):
    """The module's validate refuses [upnp] when miniupnpd is not on the box; the page's own rules are what these
    tests are about."""
    monkeypatch.setattr(upnp, "engine_problem", lambda: None)


def mapping(**kw):
    return {"proto": "udp", "external": 27015, "address": "192.0.2.10", "internal": 27015, "left": 3725,
            "description": "Game console"} | kw


def test_empty_page_lists_the_inside_networks_and_not_the_uplink(env):
    client, csrf, stage, *_ = env
    page = client.get("/upnp").text
    assert "UPnP and port mapping" in page and "Off: no device can open a port." in page
    assert 'name="networks" value="wan"' not in page
    for name in ("iot", "home", "srv"):
        assert f'name="networks" value="{name}"' in page
    assert "Open mappings" not in page          # nothing runs while the section is off


def test_a_ticked_network_stages_the_section_with_the_defaults(env):
    client, csrf, stage, *_ = env
    r = client.post("/upnp", data={"csrf": csrf, "networks": ["srv", "iot"], "ports": "1024-65535",
                                   "max_lifetime": "86400", "protocols": ["upnp"]}, follow_redirects=False)
    assert r.status_code == 303
    u = stage.load()[0].upnp
    assert u.networks == ["iot", "srv"] and u.ports == "1024-65535" and u.protocols == ["upnp"]     # config order
    assert 'value="iot" checked' in client.get("/upnp").text


def test_the_values_are_saved_as_typed_within_what_validation_takes(env):
    client, csrf, stage, *_ = env
    client.post("/upnp", data={"csrf": csrf, "networks": ["iot"], "ports": " 27000-27999 ", "max_lifetime": "3600",
                               "protocols": ["natpmp", "upnp"]})
    u = stage.load()[0].upnp
    assert u.ports == "27000-27999" and u.max_lifetime == 3600 and u.protocols == ["upnp", "natpmp"]
    page = client.get("/upnp").text
    assert 'value="27000-27999"' in page and 'value="3600"' in page


def test_no_network_ticked_removes_the_section(env):
    client, csrf, stage, *_ = env
    client.post("/upnp", data={"csrf": csrf, "networks": ["iot"], "ports": "1024-65535", "max_lifetime": "86400",
                               "protocols": ["upnp"]})
    assert stage.load()[0].upnp is not None
    r = client.post("/upnp", data={"csrf": csrf, "networks": ["ghost"]}, follow_redirects=False)
    assert r.status_code == 303 and stage.load()[0].upnp is None


def test_a_refused_value_is_shown_with_validations_words_and_what_was_typed(env):
    client, csrf, stage, *_ = env
    r = client.post("/upnp", data={"csrf": csrf, "networks": ["iot"], "ports": "80", "max_lifetime": "50",
                                   "protocols": ["upnp"]})
    assert r.status_code == 400
    assert "upnp.ports" in r.text and "upnp.max_lifetime" in r.text
    assert 'value="80"' in r.text and 'value="50"' in r.text
    assert not stage.staged_path.exists()


def test_a_lifetime_that_is_not_a_number_is_refused_not_a_server_error(env):
    client, csrf, stage, *_ = env
    r = client.post("/upnp", data={"csrf": csrf, "networks": ["iot"], "ports": "2000", "max_lifetime": "soon",
                                   "protocols": ["upnp"]})
    assert r.status_code == 400 and "upnp.max_lifetime" in r.text


def test_no_protocol_ticked_is_refused(env):
    client, csrf, stage, *_ = env
    r = client.post("/upnp", data={"csrf": csrf, "networks": ["iot"], "ports": "2000", "max_lifetime": "86400"})
    assert r.status_code == 400 and "upnp.protocols" in r.text


def test_the_open_mappings_are_listed_with_the_device_and_a_remove_button(env):
    client, csrf, stage, priv, _ = env
    client.post("/upnp", data={"csrf": csrf, "networks": ["iot"], "ports": "1024-65535", "max_lifetime": "86400",
                               "protocols": ["upnp"]})
    priv.upnp = {"running": True, "mappings": [mapping(), mapping(proto="tcp", external=8080, internal=80, left=None,
                                                                  description="web")]}
    page = client.get("/upnp").text
    assert "192.0.2.10:27015" in page and "udp 27015" in page and "1h 02m" in page and "Game console" in page
    assert 'name="mapping" value="udp:27015"' in page and 'name="mapping" value="tcp:8080"' in page
    assert "Remove" in page


def test_a_hostile_description_is_escaped(env):
    client, csrf, stage, priv, _ = env
    client.post("/upnp", data={"csrf": csrf, "networks": ["iot"], "ports": "1024-65535", "max_lifetime": "86400",
                               "protocols": ["upnp"]})
    priv.upnp = {"running": True, "mappings": [mapping(description="<script>alert(1)</script><b>x</b>")]}
    page = client.get("/upnp").text
    assert "<script>alert(1)" not in page and "&lt;script&gt;alert(1)&lt;/script&gt;" in page


def test_an_engine_that_is_down_is_said(env):
    client, csrf, stage, priv, _ = env
    client.post("/upnp", data={"csrf": csrf, "networks": ["iot"], "ports": "1024-65535", "max_lifetime": "86400",
                               "protocols": ["upnp"]})
    priv.upnp = {"running": False, "mappings": []}
    page = client.get("/upnp").text
    assert "The engine is not running" in page and "No device has asked for a port." not in page


def test_no_mapping_says_so(env):
    client, csrf, stage, priv, _ = env
    client.post("/upnp", data={"csrf": csrf, "networks": ["iot"], "ports": "1024-65535", "max_lifetime": "86400",
                               "protocols": ["upnp"]})
    assert "No device has asked for a port." in client.get("/upnp").text


def test_remove_asks_the_helper_for_that_mapping_and_audits_it(env):
    client, csrf, stage, priv, _ = env
    r = client.post("/upnp/remove", data={"csrf": csrf, "mapping": "udp:27015"}, follow_redirects=False)
    assert r.status_code == 303
    assert ("upnp-remove", "udp:27015") in priv.calls
    assert "upnp.remove" in client.get("/audit").text


def test_a_refused_removal_is_shown(env):
    client, csrf, stage, priv, _ = env
    priv.upnp_fail = "no udp mapping of external port 27015"
    r = client.post("/upnp/remove", data={"csrf": csrf, "mapping": "udp:27015"})
    assert r.status_code == 400 and "no udp mapping of external port 27015" in r.text


def test_the_page_is_wired_into_the_network_group_and_the_docs():
    from pathlib import Path

    from swirlgate.web import app as webapp
    assert webapp.group_of("/upnp") == "network"
    assert webapp.docs_of("/upnp") == "/docs/guides/upnp/"
    base = (Path(webapp.__file__).parent / "templates" / "base.html").read_text()
    assert '("/upnp", "UPnP")' in base
    assert "pages_upnp.register(app)" in (Path(webapp.__file__).parent / "pages.py").read_text()


def test_nav(env):
    client, csrf, stage, *_ = env
    assert 'href="/upnp"' in client.get("/networks").text


def test_viewer(viewer):
    client, csrf, stage = viewer
    page = client.get("/upnp").text
    assert 'action="/upnp"' not in page and 'action="/upnp/remove"' not in page
    assert client.post("/upnp", data={"csrf": csrf, "networks": ["iot"]}).status_code == 403
    assert client.post("/upnp/remove", data={"csrf": csrf, "mapping": "tcp:80"}).status_code == 403
