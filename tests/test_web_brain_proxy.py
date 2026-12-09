"""The Brain page offers the update proxy's install — in the link form (the same step) and as a button while a
direct link with updates waits for squid — admin only, audited `brain.proxy.install`."""
from pathlib import Path

import pytest

from swirlgate import config
from tests.test_web_brain_page import SPARE, bare  # noqa: F401
from tests.web_util import csrf_of, env, viewer  # noqa: F401
from tests.conftest import EXAMPLE

DIRECT = (Path(__file__).resolve().parent / "golden" / "brain" / "swirlgate.toml").read_text()
FORM = {"link": "direct", "port": "usb0", "box_address": "198.18.0.1/30", "brain_address": "198.18.0.2"}


def audit_rows(admin):
    return admin.get("/audit").text


def test_the_link_form_offers_the_install_while_squid_is_missing(bare, squid):
    admin, csrf, stage, priv, running = bare
    assert 'name="install_proxy"' not in admin.get("/brain").text
    squid.on = False
    page = admin.get("/brain").text
    assert 'name="install_proxy"' in page and "Install the update proxy" in page


def test_the_link_form_installs_first_then_stages(bare, squid):
    admin, csrf, stage, priv, running = bare
    squid.on = False
    r = admin.post("/brain/link", data={"csrf": csrf, **FORM, "install_proxy": "on"}, follow_redirects=False)
    assert r.status_code == 303, r.text
    assert "brain-proxy-install" in priv.calls and squid.on is True
    assert stage.load()[0].brain.link == "direct"
    assert "brain.proxy.install" in audit_rows(admin)


def test_a_failed_install_stages_nothing(bare, squid):
    admin, csrf, stage, priv, running = bare
    squid.on = False
    priv.proxy_refuse = "apt-get install failed: E: Unable to locate package squid"
    r = admin.post("/brain/link", data={"csrf": csrf, **FORM, "install_proxy": "on"}, follow_redirects=False)
    assert r.status_code == 400 and "nothing was staged" in r.text and "Unable to locate" in r.text
    assert stage.load()[0].brain is None
    assert "brain.proxy.install" in audit_rows(admin)


def test_without_the_tick_the_direct_link_is_refused_with_the_fix(bare, squid):
    admin, csrf, stage, priv, running = bare
    squid.on = False
    r = admin.post("/brain/link", data={"csrf": csrf, **FORM}, follow_redirects=False)
    assert r.status_code == 400 and "needs the update proxy" in r.text
    assert "brain-proxy-install" not in priv.calls and stage.load()[0].brain is None


def test_a_lan_link_needs_no_squid(bare, squid):
    admin, csrf, stage, priv, running = bare
    squid.on = False
    r = admin.post("/brain/link", data={"csrf": csrf, "link": "lan", "network": "srv", "brain_address": "192.168.50.7",
                                        "install_proxy": "on"}, follow_redirects=False)
    assert r.status_code == 303, r.text
    assert "brain-proxy-install" not in priv.calls
    assert "/brain/proxy-install" not in admin.get("/brain").text


def test_an_applied_direct_link_without_squid_shows_the_button(env, squid):
    admin, csrf, stage, priv, running = env
    running.write_text(DIRECT)
    assert "/brain/proxy-install" not in admin.get("/brain").text
    squid.on = False
    page = admin.get("/brain").text
    assert "/brain/proxy-install" in page and "squid is not installed" in page
    r = admin.post("/brain/proxy-install", data={"csrf": csrf_of(admin)}, follow_redirects=False)
    assert r.status_code == 303 and squid.on is True
    assert "brain.proxy.install" in audit_rows(admin)


def test_the_button_is_for_admins(env, viewer, squid):
    admin, csrf, stage, priv, running = env
    client, vcsrf, _ = viewer
    running.write_text(DIRECT)
    squid.on = False
    assert "squid is not installed" in client.get("/brain").text
    assert "/brain/proxy-install" not in client.get("/brain").text
    r = client.post("/brain/proxy-install", data={"csrf": vcsrf}, follow_redirects=False)
    assert r.status_code == 403 and "brain-proxy-install" not in priv.calls
    assert squid.on is False


def test_the_install_post_needs_csrf(env, squid):
    admin, csrf, stage, priv, running = env
    running.write_text(DIRECT)
    squid.on = False
    r = admin.post("/brain/proxy-install", data={"csrf": "nope"}, follow_redirects=False)
    assert r.status_code in (400, 403) and "brain-proxy-install" not in priv.calls


def test_the_console_judges_a_new_link_against_the_running_config_like_apply(env, squid):
    """With a direct link already running (the proxy on, squid not installed yet), staging a
    direct link again is what apply would accept, so the console's edit accepts it too."""
    admin, csrf, stage, priv, running = env
    from tests.test_web_brain_page import SPARE as spare
    running.write_text(DIRECT)
    stage.staged_path.write_text(EXAMPLE.read_text() + spare)     # the owner took [brain] out in the stage
    squid.on = False
    r = admin.post("/brain/link", data={"csrf": csrf_of(admin), **FORM}, follow_redirects=False)
    assert r.status_code == 303, r.text
    assert stage.load()[0].brain.link == "direct"
    # without a running link the same staging is refused, as apply refuses it
    running.write_text(EXAMPLE.read_text() + spare)
    stage.staged_path.write_text(EXAMPLE.read_text() + spare)
    r = admin.post("/brain/link", data={"csrf": csrf_of(admin), **FORM}, follow_redirects=False)
    assert r.status_code == 400 and "needs the update proxy" in r.text


def test_the_page_names_both_ways_out_until_it_is_resolved(env, squid):
    """While squid is missing the page names both ways out: install the proxy, or set updates = false."""
    admin, csrf, stage, priv, running = env
    running.write_text(DIRECT)
    squid.on = False
    page = admin.get("/brain").text
    assert "sudo swirlgate brain proxy-install" in page and "[brain] updates = false" in page
    squid.on = True
    assert "[brain] updates = false to go without" not in admin.get("/brain").text


def test_the_page_names_the_inside_opt_ins_with_the_reverse_proxy_sentence(env):
    """An inside opt-in on the update proxy is named on the page, with the reverse-proxy sentence."""
    admin, csrf, stage, priv, running = env
    running.write_text(DIRECT)
    assert "update_inside_hosts" not in admin.get("/brain").text
    running.write_text(DIRECT.replace('address = "198.51.100.2"\n', 'address = "198.51.100.2"\n'
                                      'update_https_hosts = ["reg.example.org"]\n'
                                      'update_inside_hosts = ["reg.example.org"]\n'))
    page = admin.get("/brain").text
    assert "update_inside_hosts" in page and "reg.example.org" in page
    assert "reverse proxy shared with other services" in page
