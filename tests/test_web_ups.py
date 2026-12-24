"""Add-ons → UPS and the card on Status.

  GET  /ups                   not installed → 303 /addons. Installed: the live state (priv("ups-status")) and the form
  POST /ups                   (admin, CSRF, origin) the shape chosen decides which keys are staged in [ups]
  POST /ups/password[/remove] the password goes to the helper's stdin and nowhere else
"""
import pytest

from tests.web_util import env, viewer  # noqa: F401

LIVE = {"configured": True, "on_box": True, "driver": "usbhid-ups", "target": "ups@127.0.0.1", "shutdown_after": None,
        "units": {"driver": True, "server": True, "monitor": True}, "deaf": [], "refused": False, "secret_set": False,
        "ups": {"error": None, "state": "online", "charging": True, "told_to_stop": False, "replace_battery": False, "charge": 97.0,
                "runtime": 2130.0, "load": 12.0, "simulated": False, "model": "Example Line 850"}}
CLIENT = LIVE | {"on_box": False, "driver": None, "target": "ups@192.0.2.10", "units": {"monitor": True}}


def staged(stage):
    return stage.load()[0].extra.get("ups")


def test_not_installed_goes_to_install(env):
    client, *_ = env
    r = client.get("/ups", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/addons"


def test_a_usb_ups_is_staged_with_its_keys_only(env):
    client, csrf, stage, priv, _ = env
    priv.installed.add("ups")
    r = client.post("/ups", data={"csrf": csrf, "shape": "usb", "driver": "nutdrv_qx", "server": "192.0.2.10",
                                  "user": "monitor", "shutdown_after": "10"}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/ups"
    assert staged(stage) == {"enabled": True, "driver": "nutdrv_qx", "shutdown_after": 10}


def test_a_server_is_staged_with_its_keys_only(env):
    client, csrf, stage, priv, _ = env
    priv.installed.add("ups")
    client.post("/ups", data={"csrf": csrf, "shape": "server", "driver": "usbhid-ups", "server": "NAS.example.org",
                              "name": "", "user": "monitor"})
    assert staged(stage) == {"enabled": True, "server": "nas.example.org", "name": "ups", "user": "monitor"}


def test_off_keeps_the_settings_for_later(env):
    client, csrf, stage, priv, _ = env
    priv.installed.add("ups")
    client.post("/ups", data={"csrf": csrf, "shape": "off"})
    assert staged(stage) is None
    client.post("/ups", data={"csrf": csrf, "shape": "usb", "driver": "usbhid-ups"})
    client.post("/ups", data={"csrf": csrf, "shape": "off"})
    assert staged(stage) == {"enabled": False, "driver": "usbhid-ups"}


@pytest.mark.parametrize("form, said", [
    ({"shape": "server", "server": "192.0.2.10"}, "give the server"),
    ({"shape": "server", "server": "not a host", "user": "monitor"}, "ups.server"),
    ({"shape": "usb", "driver": "snmp-ups"}, "ups.driver"),
    ({"shape": "usb", "shutdown_after": "soon"}, "whole number"),
    ({"shape": "usb", "shutdown_after": "0"}, "ups.shutdown_after"),
    ({"shape": "elsewhere"}, "choose where"),
])
def test_a_refused_form_stages_nothing_and_keeps_what_was_typed(env, form, said):
    client, csrf, stage, priv, _ = env
    priv.installed.add("ups")
    r = client.post("/ups", data={"csrf": csrf, **form})
    assert r.status_code == 400 and said in r.text and staged(stage) is None
    if form.get("server"):
        assert f'value="{form["server"]}"' in r.text


def test_the_simulated_ups_survives_a_save_and_is_not_offered_otherwise(env):
    client, csrf, stage, priv, _ = env
    priv.installed.add("ups")
    assert "dummy-ups" not in client.get("/ups").text
    stage.write_text('[ups]\nenabled = true\ndriver = "dummy-ups"\nport = "/etc/swirlgate/test.dev"\n')
    assert "dummy-ups" in client.get("/ups").text
    client.post("/ups", data={"csrf": csrf, "shape": "usb", "driver": "dummy-ups", "shutdown_after": "5"})
    assert staged(stage) == {"enabled": True, "driver": "dummy-ups", "port": "/etc/swirlgate/test.dev", "shutdown_after": 5}


def test_the_password_goes_to_the_helper_and_nowhere_else(env):
    client, csrf, stage, priv, _ = env
    priv.installed.add("ups")
    priv.ups = {**CLIENT}
    client.post("/ups", data={"csrf": csrf, "shape": "server", "server": "192.0.2.10", "user": "monitor"})
    r = client.post("/ups/password", data={"csrf": csrf, "password": "Correct-Horse-9"})
    assert r.status_code == 200 and "the password is stored" in r.text and "Correct-Horse-9" not in r.text
    assert priv.ups["secret_set"] is True and "Correct-Horse-9" not in stage.text()
    audit = client.get("/audit").text
    assert "ups.password" in audit and "Correct-Horse-9" not in audit
    r = client.post("/ups/password/remove", data={"csrf": csrf})
    assert r.status_code == 200 and priv.ups["secret_set"] is False


@pytest.mark.parametrize("password", ["", "two words", 'quo"te', "back\\slash", "ha#sh", "a=b"])
def test_a_password_nut_cannot_carry_is_refused_before_the_helper(env, password):
    client, csrf, _, priv, _ = env
    priv.installed.add("ups")
    priv.ups = {**CLIENT}
    r = client.post("/ups/password", data={"csrf": csrf, "password": password})
    assert r.status_code == 400 and not [c for c in priv.calls if c[0] == "ups-secret"]
    if password:
        assert password not in r.text.split("<main>")[1].replace("quote (", "")


def test_the_page_shows_the_state(env):
    client, _, _, priv, _ = env
    priv.installed.add("ups")
    priv.ups = LIVE
    page = client.get("/ups").text
    for text in ("on mains power", "97%", "35 min", "12%", "Example Line 850", "swirlgate-upsmon.service"):
        assert text in page
    priv.ups = LIVE | {"units": {"driver": False, "server": True, "monitor": True}, "ups": {"error": "no-driver"}}
    page = client.get("/ups").text
    assert "has not found the UPS" in page and "not running" in page
    priv.ups = CLIENT | {"secret_set": True, "refused": True}
    assert "refused the user or the password" in client.get("/ups").text
    priv.ups = None
    assert "did not answer" in client.get("/ups").text


def test_the_card_is_there_only_while_a_ups_is_watched(env):
    client, _, stage, priv, running = env
    priv.ups = LIVE
    assert 'href="/ups"' not in client.get("/").text and ("ups-status",) not in priv.calls
    running.write_text(running.read_text() + '\n[ups]\nenabled = true\ndriver = "usbhid-ups"\n')
    priv.installed.add("ups")
    client.get("/addons")
    client.app.state.helpers["installed_addons"](force=True)
    page = client.get("/").text
    assert "on mains power" in page and "battery 97%" in page and "about 35 min" in page and "load 12%" in page
    priv.ups = LIVE | {"units": {"driver": True, "server": True, "monitor": False},
                       "ups": LIVE["ups"] | {"state": "battery", "runtime": None}}
    page = client.get("/").text
    assert "on battery" in page and "not watched" in page and 'class="card crit"' in page
    priv.ups = None
    assert "does not answer" in client.get("/").text


def test_a_viewer_reads_and_changes_nothing(viewer):
    client, csrf, stage = viewer
    stage.priv.installed.add("ups")
    stage.priv.ups = LIVE
    page = client.get("/ups")
    assert page.status_code == 200 and "on mains power" in page.text and "<select" not in page.text.split("<main>")[1]
    for path in ("/ups", "/ups/password", "/ups/password/remove"):
        assert client.post(path, data={"csrf": csrf, "shape": "off", "password": "x"}).status_code == 403


def test_a_post_without_the_token_is_refused(env):
    client, _, stage, priv, _ = env
    priv.installed.add("ups")
    for path in ("/ups", "/ups/password", "/ups/password/remove"):
        assert client.post(path, data={"csrf": "wrong", "shape": "usb", "password": "x"}).status_code == 403
    assert staged(stage) is None


def test_a_server_that_still_says_shut_down(env):
    client, _, _, priv, _ = env
    priv.installed.add("ups")
    stuck = CLIENT | {"units": {"monitor": False}, "ups": LIVE["ups"] | {"told_to_stop": True}}
    priv.ups = stuck
    assert "still tells the box to shut down" in client.get("/ups").text
    priv.ups = CLIENT
    assert "still tells the box to shut down" not in client.get("/ups").text
