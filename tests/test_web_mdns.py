"""The mDNS page (/mdns). POST /mdns: networks (checkboxes). Two or more ticked stages [mdns];
fewer removes it. The networks on offer are the ones with an address of their own."""
import pytest

from swirlgate.modules import mdns
from swirlgate.web import pages_mdns  # noqa: F401  (the page registers itself inside create_app; importing
# it here is what says it at least imports on a host whose console dependencies are too new to run it)
from tests.web_util import env, viewer  # noqa: F401


@pytest.fixture(autouse=True)
def avahi_present(monkeypatch):
    """The module's validate refuses [mdns] when avahi-daemon is not on the box; this host may or
    may not have it, and the page's own rules are what these tests are about."""
    monkeypatch.setattr(mdns, "avahi_installed", lambda: True)


def test_empty_page_lists_the_networks_that_have_an_address(env):
    client, csrf, stage, *_ = env
    page = client.get("/mdns").text
    assert "mDNS reflector" in page
    assert "Off: nothing is reflected between networks." in page
    # every network with an address of its own is on the form; refusing the one in the default
    # route's zone is the validation's job, the way the export page leaves an uplink to it
    for name in ("wan", "iot", "home", "srv"):
        assert f'name="networks" value="{name}"' in page


def test_two_ticked_stages_the_section(env):
    client, csrf, stage, *_ = env
    r = client.post("/mdns", data={"csrf": csrf, "networks": ["srv", "iot"]}, follow_redirects=False)
    assert r.status_code == 303
    mdns = stage.load()[0].mdns
    assert mdns is not None
    assert mdns.networks == ["iot", "srv"]          # config order, not posting order
    assert 'value="iot" checked' in client.get("/mdns").text


def test_fewer_than_two_ticked_removes_the_section(env):
    client, csrf, stage, *_ = env
    client.post("/mdns", data={"csrf": csrf, "networks": ["iot", "srv"]})
    for data in ({"networks": ["iot"]}, {"networks": ["iot", "ghost"]}, {}):
        r = client.post("/mdns", data={"csrf": csrf} | data, follow_redirects=False)
        assert r.status_code == 303
        assert stage.load()[0].mdns is None


def test_the_uplinks_zone_is_refused_with_validations_own_words(env):
    """wan is the network the default route leaves by: its name is not on the form, and a forged
    post is refused by config validation, which stages nothing."""
    client, csrf, stage, *_ = env
    r = client.post("/mdns", data={"csrf": csrf, "networks": ["iot", "wan"]})
    assert r.status_code == 400
    assert "default route leaves by" in r.text
    assert not stage.staged_path.exists()


def test_a_stale_checkbox_is_dropped_not_staged(env):
    """A name that is no longer a network cannot end up in the section: the page would otherwise
    stage a config Apply refuses."""
    client, csrf, stage, *_ = env
    r = client.post("/mdns", data={"csrf": csrf, "networks": ["iot", "srv", "ghost"]},
                    follow_redirects=False)
    assert r.status_code == 303
    assert stage.load()[0].mdns.networks == ["iot", "srv"]


def test_the_page_is_wired_into_the_network_group():
    """These three lines are what a page needs to appear; they are checked without a running
    console, because the console's own tests only run where its dependencies can be installed."""
    from pathlib import Path

    from swirlgate.web import app as webapp
    assert webapp.group_of("/mdns") == "network"
    base = (Path(webapp.__file__).parent / "templates" / "base.html").read_text()
    assert '("/mdns", "mDNS")' in base
    pages = (Path(webapp.__file__).parent / "pages.py").read_text()
    assert "pages_mdns.register(app)" in pages
    template = (Path(webapp.__file__).parent / "templates" / "mdns.html").read_text()
    assert 'action="/mdns"' in template and 'name="networks"' in template


def test_nav(env):
    client, csrf, stage, *_ = env
    assert 'href="/mdns"' in client.get("/networks").text      # the Network group's sub-nav
    assert 'href="/mdns"' in client.get("/mdns").text


def test_viewer(viewer):
    client, csrf, stage = viewer
    assert 'action="/mdns"' not in client.get("/mdns").text
    assert client.post("/mdns", data={"csrf": csrf, "networks": ["iot", "srv"]}).status_code == 403
