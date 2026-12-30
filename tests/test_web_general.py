"""System → General: host name, time zone, keyboard and the module lock, staged like every other edit.

POST /general: hostname (text), timezone (select), keymap (select), module_lock (checkbox). An empty choice takes the key
out of the config again — the box keeps whatever it has."""

import pytest

from tests.web_util import env, viewer  # noqa: F401

ZONE = "America/New_York"


def zones_page(client):
    return client.get("/general").text


def plant_zone(client, name):
    """The console validates a zone against this box's tzdata (the sys_root its app was built with)."""
    p = client.app.state.sys_root / "usr/share/zoneinfo" / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("TZ placeholder\n")


def test_the_page_sits_first_in_the_system_menu(env):
    client, csrf, stage, *_ = env
    page = zones_page(client)
    assert "General" in page and 'href="/general"' in page
    assert page.index('href="/general"') < page.index('href="/users"')


def test_admin_stages_the_three_fields(env):
    client, csrf, stage, *_ = env
    plant_zone(client, ZONE)
    r = client.post("/general", data={"csrf": csrf, "hostname": "edge-01",
                                      "timezone": ZONE, "keymap": "tr:f"},
                    follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/general"
    cfg, errors = stage.load()
    assert not errors
    assert (cfg.system.hostname, cfg.system.timezone, cfg.system.keymap) == ("edge-01", ZONE, "tr:f")
    page = zones_page(client)
    assert "edge-01" in page and ZONE in page and "tr:f" in page


def test_the_selects_show_the_current_choice(env):
    client, csrf, stage, *_ = env
    plant_zone(client, ZONE)
    client.post("/general", data={"csrf": csrf, "hostname": "", "timezone": ZONE, "keymap": "de"})
    page = zones_page(client)
    assert f'<option value="{ZONE}" selected>' in page
    assert '<option value="de" selected>' in page
    assert '<option value="">leave as installed</option>' in page
    assert '<option value="tr"' in page          # the fixed keyboard list
    # the zone list is the box's own tzdata: one of its names is on the page
    import zoneinfo
    assert sorted(zoneinfo.available_timezones())[0] in page


def test_an_empty_choice_takes_the_key_out_of_the_staged_config(env):
    client, csrf, stage, *_ = env
    plant_zone(client, ZONE)
    client.post("/general", data={"csrf": csrf, "hostname": "edge-01", "timezone": ZONE, "keymap": "de"})
    assert stage.load()[0].system.timezone == ZONE
    written = stage.text()
    assert "timezone" in written and "keymap" in written
    client.post("/general", data={"csrf": csrf, "hostname": "edge-01", "timezone": "", "keymap": ""})
    cfg, errors = stage.load()
    assert not errors and cfg.system.timezone is None and cfg.system.keymap is None
    assert cfg.system.hostname == "edge-01"
    written = stage.text()
    assert "timezone" not in written and "keymap" not in written      # absent, not `= ""`


def test_a_zone_this_box_does_not_have_is_refused(env):
    client, csrf, stage, *_ = env
    r = client.post("/general", data={"csrf": csrf, "hostname": "", "timezone": ZONE, "keymap": ""},
                    follow_redirects=False)
    assert r.status_code == 400
    assert "an IANA time zone such as Europe/Berlin" in r.text
    assert not stage.staged_path.exists()


def test_a_host_name_that_is_not_one_is_refused(env):
    client, csrf, stage, *_ = env
    r = client.post("/general", data={"csrf": csrf, "hostname": "Edge 01"})
    assert r.status_code == 400 and "lowercase letters" in r.text
    assert not stage.staged_path.exists()


def test_a_keymap_outside_the_list_still_works_if_the_shape_is_right(env):
    """The select is a convenience; the config's shape is the rule (eo, hu, gr are real layouts)."""
    client, csrf, stage, *_ = env
    r = client.post("/general", data={"csrf": csrf, "keymap": "hu:102"}, follow_redirects=False)
    assert r.status_code == 303 and stage.load()[0].system.keymap == "hu:102"


def test_a_keymap_that_is_not_one_is_refused(env):
    client, csrf, stage, *_ = env
    r = client.post("/general", data={"csrf": csrf, "keymap": "US"})
    assert r.status_code == 400 and "an XKB layout such as us or de" in r.text


def test_a_staged_zone_shows_even_though_the_box_has_no_file_for_it(env):
    """A config can name a zone tzdata stopped carrying; the page must still list it selected
    rather than drop it from the form."""
    client, csrf, stage, *_ = env
    cfg, _ = stage.load()
    cfg.system.timezone = "Antarctica/Troll"
    stage.save(cfg)
    page = zones_page(client)
    assert '<option value="Antarctica/Troll" selected>' in page


def test_viewer_sees_the_values_and_no_form(viewer):
    client, csrf, stage = viewer
    page = client.get("/general").text
    assert "Host name" in page and "Time zone" in page and "Keyboard" in page
    assert 'action="/general"' not in page


def test_admin_sees_both_power_forms(env):
    # The two buttons live here, but the confirmation stays on the Updates page: this page
    # posts to /updates/reboot and /updates/poweroff, never to a /confirm route.
    client, csrf, stage, *_ = env
    page = zones_page(client)
    assert "Power" in page
    assert 'action="/updates/reboot"' in page and "Reboot…" in page
    assert 'action="/updates/poweroff"' in page and "Shut down…" in page
    assert "/confirm" not in page


def test_viewer_sees_neither_power_form(viewer):
    client, csrf, stage = viewer
    page = client.get("/general").text
    assert 'action="/updates/reboot"' not in page
    assert 'action="/updates/poweroff"' not in page
    assert "Power" not in page


def test_viewer_is_refused_the_post(viewer):
    client, csrf, stage = viewer
    r = client.post("/general", data={"csrf": csrf, "hostname": "edge-01"})
    assert r.status_code == 403
    assert not stage.staged_path.exists()


def test_the_change_is_audited_as_system_general(env):
    client, csrf, stage, *_ = env
    client.post("/general", data={"csrf": csrf, "keymap": "de"})
    from swirlgate import audit, db
    conn = db.connect(stage.state)
    try:
        actions = [row["action"] for row in audit.recent(conn)]
    finally:
        conn.close()
    assert "staged.system.general" in actions


def test_a_hand_written_keymap_stays_selected(env):
    """A layout outside the fixed list, written into the config by hand, is listed selected — so a
    Save of the host name does not silently take it out."""
    client, csrf, stage, *_ = env
    cfg, _ = stage.load()
    cfg.system.keymap = "hu:102"
    stage.save(cfg)
    assert '<option value="hu:102" selected>' in client.get("/general").text


def test_every_listed_zone_passes_the_config_check():
    """The select and config.validate must never disagree (every name the list offers must be accepted)."""
    import zoneinfo

    from swirlgate.config import ZONE_RE
    from swirlgate.web.pages_general import zone_names
    names = zone_names(None)
    assert names and all(ZONE_RE.match(z) for z in names)
    if "Etc/GMT+3" in zoneinfo.available_timezones():      # the host's tzdata has it: so must the list
        assert "Etc/GMT+3" in names


def kernel(client, state):
    p = client.app.state.sys_root / "proc/sys/kernel/modules_disabled"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(f"{state}\n")


def test_the_module_lock_is_a_checkbox_staged_with_the_rest(env):
    client, csrf, stage, *_ = env
    assert 'name="module_lock" value="on">' in zones_page(client)                 # off is the default
    client.post("/general", data={"csrf": csrf, "hostname": "edge-01", "module_lock": "on"})
    cfg = stage.load()[0]
    assert cfg.system.module_lock is True and cfg.system.hostname == "edge-01"
    page = zones_page(client)
    assert 'name="module_lock" value="on" checked>' in page and "A device of a new kind" in page
    client.post("/general", data={"csrf": csrf, "hostname": "edge-01"})           # what a browser sends for an empty box
    assert stage.load()[0].system.module_lock is False and "module_lock" not in stage.text()


@pytest.mark.parametrize("setting, state, said", [
    ("on", 1, "Now: locked until the next reboot."),
    ("", 1, "Now: still locked until the next reboot. Switching the lock off does not open it."),
    ("on", 0, "Now: not locked. The lock closes when the setting is applied"),
    ("", 0, "Now: not locked.</strong>")])
def test_the_page_says_what_the_kernel_does_now(env, setting, state, said):
    client, csrf, *_ = env
    assert "Now:" not in zones_page(client)            # a kernel that does not say
    kernel(client, state)
    client.post("/general", data={"csrf": csrf, "module_lock": setting})
    page = zones_page(client)
    assert said in page and page.count("Now:") == 1


def test_a_viewer_reads_the_state_of_the_lock(viewer):
    client, *_ = viewer
    kernel(client, 1)
    page = client.get("/general").text
    assert "Now: still locked" in page and 'name="module_lock"' not in page
