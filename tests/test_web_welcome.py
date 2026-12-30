"""The first-login wizard's door: /welcome, the welcome_done flag, the hint while it is unset.

The flag lives in the console's state DB (a `settings` row), never in the config: finishing or
skipping the wizard is not a change to the box's configuration. The wizard itself is admin-only;
a viewer sees neither it nor the status-page hint."""
from swirlgate import db
from tests.web_util import PASSWORD, env, viewer  # noqa: F401


def done(client) -> bool:
    """What the state DB says: finished or skipped, or neither."""
    conn = db.connect(client.app.state.staging.state)
    try:
        return db.get_setting(conn, db.WELCOME_DONE) is not None
    finally:
        conn.close()


def status_page(client) -> str:
    return client.get("/").text


def test_the_first_admin_lands_on_the_wizard(tmp_path):
    """The /setup POST answers 303 to /welcome — the box has never been set up."""
    from fastapi.testclient import TestClient

    from swirlgate import setup_code
    from swirlgate.web.app import create_app
    from swirlgate.web.staging import Staging
    from tests.conftest import EXAMPLE
    from tests.web_util import FakePriv, PASSWORD as PW

    running = tmp_path / "etc/swirlgate.toml"
    running.parent.mkdir()
    running.write_text(EXAMPLE.read_text())
    stage = Staging(tmp_path / "console", running=running, priv=FakePriv())
    client = TestClient(create_app(tmp_path / "console", stage, sys_root=tmp_path),
                        base_url="https://swirlgate.test")
    code = setup_code.ensure(tmp_path / "console")
    r = client.post("/setup", data={"code": code, "username": "admin", "password": PW,
                                    "password2": PW}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/welcome"
    assert client.get("/welcome").status_code == 200


def test_the_welcome_page_lists_its_steps(env):
    client, csrf, stage, *_ = env
    r = client.get("/welcome")
    assert r.status_code == 200
    assert 'href="/welcome/1"' in r.text and 'href="/welcome/2"' in r.text
    assert "Skip" in r.text
    assert "Finish setting up this box" in status_page(client)     # the hint while it is unset


def test_the_wizard_touches_no_config(env):
    client, csrf, stage, priv, running = env
    client.get("/welcome")
    client.get("/welcome/1")
    assert not stage.staged_path.exists()


def test_skip_marks_the_flag_and_the_hint_goes(env):
    client, csrf, stage, *_ = env
    assert not done(client)
    r = client.post("/welcome/skip", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/"
    assert done(client)
    assert "Finish setting up this box" not in status_page(client)
    # and the wizard is still reachable: the flag only hides the hint
    assert client.get("/welcome").status_code == 200


def test_signing_in_after_the_flag_is_set_goes_to_the_status_page(env):
    client, csrf, stage, *_ = env
    client.post("/welcome/skip", data={"csrf": csrf})
    client.post("/logout", data={"csrf": csrf})
    r = client.post("/login", data={"username": "admin", "password": PASSWORD},
                    follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/"


def test_the_general_page_offers_to_run_the_wizard_again(env):
    client, csrf, stage, *_ = env
    client.post("/welcome/skip", data={"csrf": csrf})
    page = client.get("/general").text
    assert 'action="/welcome/again"' in page and "Run the setup wizard again" in page
    r = client.post("/welcome/again", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/welcome"
    assert not done(client)                                   # the flag is unset again
    assert "Finish setting up this box" in status_page(client)


def test_a_viewer_never_sees_the_wizard_or_the_hint(viewer):
    client, csrf, stage = viewer
    assert client.get("/welcome").status_code == 403
    assert client.get("/welcome/1").status_code == 403
    assert "Finish setting up this box" not in status_page(client)
    assert client.post("/welcome/skip", data={"csrf": csrf}).status_code == 403
    assert client.post("/welcome/again", data={"csrf": csrf}).status_code == 403


def test_the_flag_is_not_config_and_survives_a_discard(env):
    """The wizard's own state is the state DB's, not the staged config's."""
    client, csrf, stage, *_ = env
    client.post("/welcome/skip", data={"csrf": csrf})
    client.post("/ports/assign", data={"csrf": csrf, "port": "lan6", "network": "srv"})
    client.post("/changes/discard", data={"csrf": csrf})
    assert not stage.staged_path.exists()
    assert done(client)
    assert "welcome" not in stage.text() and "Finish setting up" not in status_page(client)


# --- steps 1-2: this box, then the SSH key -------------------------------------------------------
# Each Next stages its part at once (the same `edit` every other page uses), so the work survives
# leaving halfway and Changes already shows it. Skipping a step leaves its part out.

from tests.ssh_test_keys import ED, ED_FP, R2  # noqa: E402

ZONE = "America/New_York"


def plant_zone(client, name):
    """The console validates a zone against this box's tzdata (the sys_root its app was built with)."""
    p = client.app.state.sys_root / "usr/share/zoneinfo" / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("TZ placeholder\n")


def test_step_one_is_prefilled_from_the_config(env):
    client, csrf, stage, *_ = env
    page = client.get("/welcome/1").text
    assert 'name="hostname" value="gw-test"' in page          # the name the installer wrote
    assert "choose a time zone…" in page                      # the zone starts empty (no default)
    assert '<option value="tr:f">' in page                    # General page's keyboard list
    assert "step 1 of 6" in page


def test_step_one_stages_the_system_section(env):
    client, csrf, stage, *_ = env
    plant_zone(client, ZONE)
    r = client.post("/welcome/1", data={"csrf": csrf, "hostname": "edge-01",
                                        "timezone": ZONE, "keymap": "tr:f"},
                    follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/welcome/2"
    cfg, errors = stage.load()
    assert not errors
    assert (cfg.system.hostname, cfg.system.timezone, cfg.system.keymap) == ("edge-01", ZONE, "tr:f")
    assert "[system]" in stage.text()
    assert "unapplied" in client.get("/").text                # staged, not applied
    # the wizard never writes through root: `state`, `addons` (the menu) and `doctor` (the Overview) are reads, nothing else
    assert not [c for c in client.app.state.staging.priv.calls if c not in ("state", "addons", "doctor")]


def test_step_one_without_a_time_zone_is_refused_and_the_answer_kept(env):
    client, csrf, stage, *_ = env
    r = client.post("/welcome/1", data={"csrf": csrf, "hostname": "edge-01",
                                        "timezone": "", "keymap": "de"})
    assert r.status_code == 400 and "Pick a time zone" in r.text
    assert 'name="hostname" value="edge-01"' in r.text        # what was typed stays on the field
    assert '<option value="de" selected>' in r.text
    assert not stage.staged_path.exists()                     # nothing staged yet


def test_a_zone_this_box_does_not_have_is_refused(env):
    client, csrf, stage, *_ = env
    r = client.post("/welcome/1", data={"csrf": csrf, "hostname": "", "timezone": ZONE, "keymap": ""})
    assert r.status_code == 400 and "time zone" in r.text
    assert not stage.staged_path.exists()


def test_step_two_stages_the_key_for_the_box_account(env):
    client, csrf, stage, *_ = env
    r = client.post("/welcome/2", data={"csrf": csrf, "key": "  " + ED + "\n"},
                    follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/welcome/3"   # on to the internet link
    cfg, errors = stage.load()
    assert not errors and [(k.user, k.key) for k in cfg.ssh_keys] == [("swirlgateadmin", ED)]
    assert "[[ssh_key]]" in stage.text()
    assert "swirlgateadmin" in client.get("/welcome/2").text     # the page names the account
    # the staged key is an ordinary one: the SSH keys page lists it like a key added there
    assert ED_FP in client.get("/security").text


def test_an_empty_key_stages_nothing(env):
    client, csrf, stage, *_ = env
    r = client.post("/welcome/2", data={"csrf": csrf, "key": "   "}, follow_redirects=False)
    assert r.status_code == 303
    assert stage.load()[0].ssh_keys == [] and "[[ssh_key]]" not in stage.text()


def test_a_weak_key_is_refused_with_the_reason(env):
    client, csrf, stage, *_ = env
    r = client.post("/welcome/2", data={"csrf": csrf, "key": R2})
    assert r.status_code == 400 and "2048 bits" in r.text
    assert stage.load()[0].ssh_keys == [] and not stage.staged_path.exists()


def test_skip_after_step_one_keeps_the_step_and_leaves_the_key_out(env):
    client, csrf, stage, *_ = env
    plant_zone(client, ZONE)
    client.post("/welcome/1", data={"csrf": csrf, "hostname": "edge-01",
                                    "timezone": ZONE, "keymap": ""})
    r = client.post("/welcome/skip", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/"
    cfg, _ = stage.load()
    assert cfg.system.timezone == ZONE and cfg.system.hostname == "edge-01"
    assert cfg.ssh_keys == [] and "[[ssh_key]]" not in stage.text()
    assert done(client)


def test_a_step_number_that_is_not_on_the_list(env):
    client, csrf, stage, *_ = env
    assert client.get("/welcome/9").status_code == 404
    assert client.post("/welcome/9", data={"csrf": csrf, "key": ED}).status_code == 404
    assert client.get("/welcome/0").status_code == 404


def test_the_steps_are_audited_as_staged_edits(env):
    client, csrf, stage, *_ = env
    plant_zone(client, ZONE)
    client.post("/welcome/1", data={"csrf": csrf, "hostname": "gw", "timezone": ZONE, "keymap": ""})
    client.post("/welcome/2", data={"csrf": csrf, "key": ED})
    page = client.get("/audit").text
    assert "staged.welcome.step1" in page and "staged.welcome.step2" in page


def _db_before_the_wizard(tmp_path, with_user: bool):
    """A state DB as a box had it before: every migration up to (not including) `settings`."""
    import sqlite3
    conn = sqlite3.connect(tmp_path / "swirlgate.db", isolation_level=None)
    upto = next(i for i, s in enumerate(db.MIGRATIONS) if "CREATE TABLE settings" in s)
    for i, script in enumerate(db.MIGRATIONS[:upto], start=1):
        for statement in filter(str.strip, script.split(";")):
            conn.execute(statement)
        conn.execute(f"PRAGMA user_version = {i}")
    if with_user:
        conn.execute("INSERT INTO users (username, password_hash, role, created_at) "
                     "VALUES ('owner', 'x', 'admin', 0)")
    conn.close()


def test_a_box_set_up_before_the_wizard_is_not_asked_to_finish_it(tmp_path):
    """Upgrading a box that already has a console account marks the wizard done: no status-page nag."""
    _db_before_the_wizard(tmp_path, with_user=True)
    assert db.get_setting(db.connect(tmp_path), db.WELCOME_DONE) == "1"


def test_a_box_without_accounts_still_gets_the_wizard_after_the_upgrade(tmp_path):
    _db_before_the_wizard(tmp_path, with_user=False)
    assert db.get_setting(db.connect(tmp_path), db.WELCOME_DONE) is None


# --- the internet link -----------------------------------------------------------------
# A fresh box is the one the wizard is for, so step 3's tests start from the factory config: three
# wired NICs, lan1 = the install port in the `mgmt` network, lan2 and lan3 with nothing on them.
# The step writes the same `wan` network and `wan` zone the examples show (input drop, forward
# drop, masquerade on) through the Networks and Firewall pages' own builders.

import pytest  # noqa: E402

from fastapi.testclient import TestClient  # noqa: E402

from swirlgate import factory, setup_code  # noqa: E402
from swirlgate.config import Forwarding, Redirect, Rule  # noqa: E402
from swirlgate.web.app import create_app  # noqa: E402
from swirlgate.web.staging import Staging  # noqa: E402
from tests.test_discovery import nic  # noqa: E402
from tests.web_util import FakePriv, csrf_of  # noqa: E402


# The management-port factory (what a one-NIC box still gets, as nic0): the install port alone, a
# DHCP client in its own `mgmt` network and zone. The wizard's mgmt path is tested from it; the
# router-shaped factory has its own tests below.
MGMT_FACTORY = """# swirlgate factory config, written by the installer. Change it on the console.

[system]
hostname = "swirlgate"

[[port]]
name = "lan1"
mac = "02:e2:69:00:00:01"

[[port]]
name = "lan2"
mac = "02:e2:69:00:00:02"

[[port]]
name = "lan3"
mac = "02:e2:69:00:00:03"

[[port]]
name = "lan4"
mac = "02:e2:69:00:00:04"

[[zone]]
name = "mgmt"
input = "accept"
output = "accept"
forward = "reject"

[[network]]
name = "mgmt"
ports = ["lan1"]
proto = "dhcp"
zone = "mgmt"
"""


@pytest.fixture
def fresh(tmp_path):
    """The console of a box installed with the management-port factory: lan1 = mgmt (DHCP)."""
    for i, name in enumerate(("enp1s0", "enp2s0", "enp3s0", "enp4s0"), start=1):
        nic(tmp_path, name, f"02:e2:69:00:00:0{i}")
    running = tmp_path / "etc/swirlgate.toml"
    running.parent.mkdir()
    running.write_text(MGMT_FACTORY)
    priv = FakePriv()
    stage = Staging(tmp_path / "console", running=running, priv=priv)
    client = TestClient(create_app(tmp_path / "console", stage, sys_root=tmp_path),
                        base_url="https://swirlgate.test")
    code = setup_code.ensure(tmp_path / "console")
    assert client.post("/setup", data={"code": code, "username": "admin", "password": PASSWORD,
                                       "password2": PASSWORD}, follow_redirects=False).status_code == 303
    priv.running_path, priv.staged_path = running, stage.staged_path
    return client, csrf_of(client), stage, priv, running


def wan_of(client):
    cfg, errors = client.app.state.staging.load()
    assert not errors
    return cfg.network("wan"), cfg.zone("wan"), cfg


def test_step_three_offers_the_free_ports_and_marks_the_management_one(fresh):
    client, csrf, stage, *_ = fresh
    page = client.get("/welcome/3").text
    assert 'value="lan2"' in page and 'value="lan3"' in page
    assert 'value="lan1" disabled' in page and "management, in use" in page
    assert "step 3 of 6" in page
    assert not stage.staged_path.exists()


def test_a_dhcp_link_stages_the_wan_network_and_zone(fresh):
    client, csrf, stage, *_ = fresh
    r = client.post("/welcome/3", data={"csrf": csrf, "port": "lan2", "proto": "dhcp",
                                        "address": "", "gateway": "", "dns": ""},
                    follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/welcome/4"  # on to the first LAN
    wan, zone, cfg = wan_of(client)
    assert (wan.ports, wan.zone, wan.proto) == (["lan2"], "wan", "dhcp")
    assert (wan.address, wan.gateway, wan.username, wan.mtu) == (None, None, None, None)
    assert (zone.input, zone.output, zone.forward, zone.masquerade) == ("drop", "accept", "drop", True)
    text = stage.text()
    assert '[[network]]' in text and 'name = "wan"' in text
    assert '"lan2"' in text and 'proto = "dhcp"' in text
    assert '[[zone]]' in text and 'input = "drop"' in text and "masquerade = true" in text
    assert [n.name for n in cfg.networks if n.name == "wan"] == ["wan"]
    assert "unapplied" in client.get("/").text                  # staged, not applied


def test_a_static_link_takes_the_address_gateway_and_dns(fresh):
    client, csrf, stage, *_ = fresh
    r = client.post("/welcome/3", data={"csrf": csrf, "port": "lan3", "proto": "static",
                                        "address": "198.51.100.2/29", "gateway": "198.51.100.1",
                                        "dns": "198.51.100.1, 203.0.113.53"},
                    follow_redirects=False)
    assert r.status_code == 303
    wan, _zone, cfg = wan_of(client)
    assert (wan.ports, wan.proto, wan.address, wan.gateway) == (["lan3"], "static",
                                                                "198.51.100.2/29", "198.51.100.1")
    assert cfg.dns.upstream == ["198.51.100.1", "203.0.113.53"]     # the DNS page's own list
    assert 'name = "wan"' in stage.text()


def test_a_bad_static_address_is_refused_on_the_step(fresh):
    client, csrf, stage, *_ = fresh
    r = client.post("/welcome/3", data={"csrf": csrf, "port": "lan2", "proto": "static",
                                        "address": "198.51.100.2", "gateway": "198.51.100.1",
                                        "dns": ""})
    assert r.status_code == 400 and "address" in r.text
    assert 'value="198.51.100.2"' in r.text                     # what was typed stays on the field
    assert 'value="lan2" selected' in r.text
    assert not stage.staged_path.exists()                       # nothing of it staged
    # and a gateway outside the network is refused the same way, by config.validate
    r = client.post("/welcome/3", data={"csrf": csrf, "port": "lan2", "proto": "static",
                                        "address": "198.51.100.2/29", "gateway": "10.0.0.1",
                                        "dns": ""})
    assert r.status_code == 400 and "gateway" in r.text
    assert not stage.staged_path.exists()


def test_the_management_port_is_never_taken(fresh):
    client, csrf, stage, *_ = fresh
    r = client.post("/welcome/3", data={"csrf": csrf, "port": "lan1", "proto": "dhcp",
                                        "address": "", "gateway": "", "dns": ""})
    assert r.status_code == 400 and "management port" in r.text
    assert not stage.staged_path.exists()
    cfg, _ = stage.load()
    assert cfg.network("mgmt").ports == ["lan1"] and cfg.network("wan") is None


def test_a_port_that_is_in_another_network_is_refused(env):
    client, csrf, stage, *_ = env
    r = client.post("/welcome/3", data={"csrf": csrf, "port": "lan4", "proto": "dhcp",
                                        "address": "", "gateway": "", "dns": ""})
    assert r.status_code == 400 and "already in network" in r.text
    assert not stage.staged_path.exists()


def test_running_the_step_twice_edits_and_does_not_duplicate(fresh):
    client, csrf, stage, *_ = fresh
    client.post("/welcome/3", data={"csrf": csrf, "port": "lan2", "proto": "dhcp",
                                    "address": "", "gateway": "", "dns": ""})
    r = client.post("/welcome/3", data={"csrf": csrf, "port": "lan3", "proto": "static",
                                        "address": "198.51.100.2/29", "gateway": "198.51.100.1",
                                        "dns": ""}, follow_redirects=False)
    assert r.status_code == 303
    cfg, errors = stage.load()
    assert not errors
    assert [n.name for n in cfg.networks].count("wan") == 1
    assert [z.name for z in cfg.zones].count("wan") == 1
    wan, zone, _ = wan_of(client)
    assert (wan.ports, wan.proto, wan.address) == (["lan3"], "static", "198.51.100.2/29")
    assert zone.input == "drop" and zone.masquerade is True
    page = client.get("/networks").text
    assert page.count('action="/networks/wan/delete"') == 1     # one wan row on the Networks page


def test_the_step_edits_a_wan_network_the_owner_already_made(env):
    """The reference config already has a `wan` on lan1: the step changes it, it does not add one.
    (The example's route goes via the old upstream address, so it is cleared first — the same thing
    test_web_pppoe does when it takes a wan off its static address.)"""
    client, csrf, stage, *_ = env
    page = client.get("/welcome/3").text
    assert 'value="lan1" selected' in page and 'value="static" selected' in page
    assert "100.64.0.2/30" in page and "100.64.0.1" in page      # prefilled from the staged config
    cfg = stage.load()[0]
    cfg.routes = []
    stage.save(cfg)
    r = client.post("/welcome/3", data={"csrf": csrf, "port": "lan6", "proto": "dhcp",
                                        "address": "100.64.0.2/30", "gateway": "100.64.0.1",
                                        "dns": ""}, follow_redirects=False)
    assert r.status_code == 303, r.text
    cfg, errors = stage.load()
    assert not errors
    assert [n.name for n in cfg.networks].count("wan") == 1 and [z.name for z in cfg.zones].count("wan") == 1
    wan, zone, _ = wan_of(client)
    assert (wan.ports, wan.proto, wan.address, wan.gateway) == (["lan6"], "dhcp", None, None)
    assert zone.input == "drop" and zone.masquerade is True
    assert client.get("/networks").text.count('action="/networks/wan/delete"') == 1   # one row, not two


def test_pppoe_stages_the_login_and_the_password_reaches_the_helper(fresh):
    client, csrf, stage, priv, _ = fresh
    r = client.post("/welcome/3", data={"csrf": csrf, "port": "lan2", "proto": "pppoe",
                                        "address": "", "gateway": "", "dns": "",
                                        "username": "user@isp.example"}, follow_redirects=False)
    assert r.status_code == 303
    wan, zone, _ = wan_of(client)
    assert (wan.ports, wan.proto, wan.username, wan.mtu) == (["lan2"], "pppoe", "user@isp.example", None)
    assert (wan.address, wan.gateway) == (None, None)      # the ISP gives the address
    assert zone.input == "drop" and zone.masquerade is True
    # the password has its own button: it goes to the helper's stdin, like the Networks page's
    r = client.post("/welcome/3/pppoe-password", data={"csrf": csrf, "password": "hunter2 x",
                                                       "port": "lan2", "proto": "pppoe",
                                                       "username": "user@isp.example"},
                    follow_redirects=False)
    # the step comes back with what was typed (not staged yet), never with the password
    assert r.status_code == 200 and "user@isp.example" in r.text and "hunter2" not in r.text
    assert priv.inputs == [("pppoe-password", "hunter2 x\n")]
    assert ("pppoe-password", "hunter2 x") not in priv.calls and "pppoe-password" in priv.calls
    staged = stage.text()
    assert "hunter2" not in staged and "user@isp.example" in staged
    audit_page = client.get("/audit").text
    assert "pppoe.password" in audit_page and "hunter2" not in audit_page
    assert "hunter2" not in client.get("/changes").text
    # the step says whether a password is on the box, without ever showing it
    page = client.get("/welcome/3").text
    assert "stored — type to replace it" in page and "hunter2" not in page
    # and Next after it keeps the login and stages nothing new about the password
    client.post("/welcome/3", data={"csrf": csrf, "port": "lan2", "proto": "pppoe",
                                    "address": "", "gateway": "", "dns": "",
                                    "username": "user@isp.example"})
    assert "hunter2" not in stage.text() and priv.inputs == [("pppoe-password", "hunter2 x\n")]


def test_pppoe_without_a_login_is_refused_by_the_same_validation(fresh):
    client, csrf, stage, *_ = fresh
    r = client.post("/welcome/3", data={"csrf": csrf, "port": "lan2", "proto": "pppoe",
                                        "address": "", "gateway": "", "dns": "", "username": ""})
    assert r.status_code == 400 and "username" in r.text
    assert not stage.staged_path.exists()


def test_a_password_the_helper_refuses_keeps_the_answer_on_the_step(fresh):
    client, csrf, stage, priv, _ = fresh
    client.post("/welcome/3", data={"csrf": csrf, "port": "lan2", "proto": "pppoe",
                                    "address": "", "gateway": "", "dns": "",
                                    "username": "user@isp.example"})
    r = client.post("/welcome/3/pppoe-password", data={"csrf": csrf, "password": 'a"b',
                                                       "port": "lan2", "proto": "pppoe",
                                                       "username": "user@isp.example"})
    assert r.status_code == 400 and "not stored" in r.text
    assert 'value="user@isp.example"' in r.text and 'value="lan2" selected' in r.text
    assert "a\"b" not in stage.text()
    assert client.post("/welcome/3/pppoe-password", data={"csrf": csrf, "password": ""}).status_code == 400
    assert [i for i, _ in priv.inputs] == ["pppoe-password"]     # the empty one never got through


def test_the_step_three_answers_are_audited_as_a_staged_edit(fresh):
    client, csrf, stage, *_ = fresh
    client.post("/welcome/3", data={"csrf": csrf, "port": "lan2", "proto": "dhcp",
                                    "address": "", "gateway": "", "dns": ""})
    assert "staged.welcome.step3" in client.get("/audit").text


def test_a_viewer_cannot_run_the_wan_step(fresh):
    client, csrf, stage, *_ = fresh
    client.post("/users", data={"csrf": csrf, "username": "eve", "password": PASSWORD, "role": "viewer"})
    client.post("/logout", data={"csrf": csrf})
    client.post("/login", data={"username": "eve", "password": PASSWORD})
    csrf = csrf_of(client)
    assert client.get("/welcome/3").status_code == 403
    data = {"csrf": csrf, "port": "lan2", "proto": "dhcp", "address": "", "gateway": "", "dns": ""}
    assert client.post("/welcome/3", data=data).status_code == 403
    assert client.post("/welcome/3/pppoe-password", data={"csrf": csrf, "password": "x"}).status_code == 403
    assert not stage.staged_path.exists()


# --- the first LAN ----------------------------------------------------------------------
# The same fresh box with a fourth port: lan1 = mgmt, lan2 the internet link in the tests that run
# step 3 first, lan3 and lan4 free. The step writes the network, the zone, the DHCP pool, the LAN's
# own DNS/DHCP/NTP access and the lan -> wan forwarding through the same builders the Networks,
# Firewall and DHCP pages use, and never a second copy of anything it wrote before.

def lan_of(client):
    cfg, errors = client.app.state.staging.load()
    assert not errors
    return cfg.network("lan"), cfg.zone("lan"), cfg


def dial_wan(client, csrf, port="lan2"):
    """Step 3 first, the way the wizard's order suggests: it gives step 4 a zone to forward to."""
    r = client.post("/welcome/3", data={"csrf": csrf, "port": port, "proto": "dhcp",
                                        "address": "", "gateway": "", "dns": ""},
                    follow_redirects=False)
    assert r.status_code == 303


def test_step_four_offers_the_free_ports_only(fresh):
    client, csrf, stage, *_ = fresh
    dial_wan(client, csrf)
    page = client.get("/welcome/4").text
    assert 'name="ports" value="lan3"' in page and 'name="ports" value="lan4"' in page
    assert 'name="ports" value="lan1" disabled' in page and "management, in use" in page
    assert 'name="ports" value="lan2" disabled' in page and "in network wan" in page
    assert "step 4 of 6" in page
    assert "192.168.10.1/24" in page and "RFC 1918" in page      # the address it asks you to check
    assert stage.load()[0].network("lan") is None                # a GET stages nothing


def test_one_port_stages_the_lan_network_zone_and_pool(fresh):
    client, csrf, stage, *_ = fresh
    dial_wan(client, csrf)
    r = client.post("/welcome/4", data={"csrf": csrf, "ports": "lan3", "address": "192.168.10.1/24",
                                        "dhcp": "on", "start": "100", "end": "249"},
                    follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/welcome/5"
    lan, zone, cfg = lan_of(client)
    assert (lan.ports, lan.zone, lan.proto, lan.address) == (["lan3"], "lan", "static", "192.168.10.1/24")
    assert lan.gateway is None and lan.device == "lan3"
    assert (zone.input, zone.output, zone.forward, zone.masquerade) == ("reject", "accept", "reject", False)
    assert (cfg.dhcp["lan"].start, cfg.dhcp["lan"].limit, cfg.dhcp["lan"].lease) == (100, 150, "12h")
    assert [(f.src, f.dest) for f in cfg.forwardings] == [("lan", "wan")]
    rule = next(x for x in cfg.rules if x.name == "dns-dhcp-lan")
    assert (rule.src, rule.proto, rule.dest_port, rule.target) == ("lan", "udp", "53,67", "accept")
    assert cfg.ntp.serve == ["lan"]                              # the NTP page's own list
    text = stage.text()
    assert 'name = "lan"' in text and 'address = "192.168.10.1/24"' in text
    assert "[dhcp.lan]" in text and "[ntp]" in text and "dns-dhcp-lan" in text
    assert "unapplied" in client.get("/").text
    # and the normal pages read it as their own: Networks shows the bridge row, DHCP the pool
    assert 'action="/networks/lan/delete"' in client.get("/networks").text
    assert "192.168.10.100" in client.get("/dhcp").text          # first address of the pool


def test_two_ports_become_one_bridge(fresh):
    client, csrf, stage, *_ = fresh
    dial_wan(client, csrf)
    r = client.post("/welcome/4", data={"csrf": csrf, "ports": ["lan3", "lan4"],
                                        "address": "10.30.0.1/16", "dhcp": "on",
                                        "start": "10", "end": "209"}, follow_redirects=False)
    assert r.status_code == 303, r.text
    lan, _zone, cfg = lan_of(client)
    assert lan.ports == ["lan3", "lan4"] and lan.device == "br-lan"
    assert (cfg.dhcp["lan"].start, cfg.dhcp["lan"].limit) == (10, 200)
    page = client.get("/networks").text              # the Networks page's own bridge row
    assert "br-lan" in page and "lan3, lan4" in page


def test_dhcp_off_leaves_the_pool_out(fresh):
    client, csrf, stage, *_ = fresh
    dial_wan(client, csrf)
    r = client.post("/welcome/4", data={"csrf": csrf, "ports": "lan3", "address": "192.168.10.1/24",
                                        "start": "100", "end": "249"}, follow_redirects=False)
    assert r.status_code == 303, r.text
    _lan, _zone, cfg = lan_of(client)
    assert cfg.dhcp == {} and "[dhcp" not in stage.text()


def test_running_the_step_twice_edits_and_duplicates_nothing(fresh):
    client, csrf, stage, *_ = fresh
    dial_wan(client, csrf)
    data = {"csrf": csrf, "ports": "lan3", "address": "192.168.10.1/24", "dhcp": "on",
            "start": "100", "end": "249"}
    client.post("/welcome/4", data=data)
    data["ports"] = ["lan3", "lan4"]
    data["address"] = "192.168.20.1/24"
    r = client.post("/welcome/4", data=data, follow_redirects=False)
    assert r.status_code == 303, r.text
    lan, zone, cfg = lan_of(client)
    assert [n.name for n in cfg.networks].count("lan") == 1 and [z.name for z in cfg.zones].count("lan") == 1
    assert lan.ports == ["lan3", "lan4"] and lan.address == "192.168.20.1/24"
    assert zone.input == "reject"
    assert [(f.src, f.dest) for f in cfg.forwardings] == [("lan", "wan")]
    assert [x.name for x in cfg.rules] == ["dns-dhcp-lan"]
    assert cfg.ntp.serve == ["lan"]
    assert stage.text().count("[dhcp.lan]") == 1
    assert client.get("/networks").text.count('action="/networks/lan/delete"') == 1


def test_the_management_and_wan_ports_are_not_taken(fresh):
    client, csrf, stage, *_ = fresh
    dial_wan(client, csrf)
    base = {"csrf": csrf, "address": "192.168.10.1/24", "dhcp": "on", "start": "100", "end": "249"}
    r = client.post("/welcome/4", data={**base, "ports": "lan1"})
    assert r.status_code == 400 and "management port" in r.text
    r = client.post("/welcome/4", data={**base, "ports": "lan2"})
    assert r.status_code == 400 and "internet link" in r.text
    r = client.post("/welcome/4", data={"csrf": csrf, "address": "192.168.10.1/24"})
    assert r.status_code == 400 and "pick the port" in r.text
    cfg, _ = stage.load()
    assert cfg.network("mgmt").ports == ["lan1"] and cfg.network("lan") is None
    assert cfg.dhcp == {} and cfg.forwardings == []


def test_the_lan_answer_stays_on_the_step_when_it_is_refused(fresh):
    client, csrf, stage, *_ = fresh
    dial_wan(client, csrf)
    r = client.post("/welcome/4", data={"csrf": csrf, "ports": ["lan3", "lan4"],
                                        "address": "192.168.10.1", "dhcp": "on",
                                        "start": "100", "end": "249"})
    assert r.status_code == 400 and "address" in r.text
    assert 'value="192.168.10.1"' in r.text
    assert 'value="lan3" checked' in r.text and 'value="lan4" checked' in r.text
    assert stage.load()[0].network("lan") is None               # nothing of it staged
    r = client.post("/welcome/4", data={"csrf": csrf, "ports": "lan3", "address": "192.168.10.1/24",
                                        "dhcp": "on", "start": "many", "end": "249"})
    assert r.status_code == 400 and "whole numbers" in r.text
    assert stage.load()[0].network("lan") is None and stage.load()[0].dhcp == {}


def test_the_forwarding_waits_for_the_internet_link(fresh):
    client, csrf, stage, *_ = fresh
    assert "lan &rarr; wan" in client.get("/welcome/4").text or "lan → wan" in client.get("/welcome/4").text
    r = client.post("/welcome/4", data={"csrf": csrf, "ports": "lan3", "address": "192.168.10.1/24",
                                        "dhcp": "on", "start": "100", "end": "249"},
                    follow_redirects=False)
    assert r.status_code == 303, r.text
    _lan, _zone, cfg = lan_of(client)
    assert cfg.forwardings == []                                 # nothing to point at yet
    dial_wan(client, csrf)                                       # step 3 after step 4
    client.post("/welcome/4", data={"csrf": csrf, "ports": "lan3", "address": "192.168.10.1/24",
                                    "dhcp": "on", "start": "100", "end": "249"})
    assert [(f.src, f.dest) for f in lan_of(client)[2].forwardings] == [("lan", "wan")]


# --- where the console is answered from --------------------------------------------------
# Unticked, the factory `mgmt` network and zone stay exactly as the installer wrote them. Ticked, the
# management port joins the LAN and `mgmt` goes with its zone and every path that named it. Without a
# staged LAN there is nothing to move onto, and the step says so instead of cutting the console off.

def test_step_five_keeps_the_factory_management_by_default(fresh):
    client, csrf, stage, *_ = fresh
    dial_wan(client, csrf)
    client.post("/welcome/4", data={"csrf": csrf, "ports": "lan3", "address": "192.168.10.1/24",
                                    "dhcp": "on", "start": "100", "end": "249"})
    page = client.get("/welcome/5").text
    assert "step 5 of 6" in page and 'name="move" value="on"' in page
    assert "lan1" in page and "After you apply this" in page and "LAN address" in page
    before = stage.text()
    r = client.post("/welcome/5", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/welcome/6"  # on to the review
    assert stage.text() == before                                       # nothing changed at all
    cfg, errors = stage.load()
    assert not errors
    mgmt, lan = cfg.network("mgmt"), cfg.network("lan")
    assert (mgmt.ports, mgmt.zone, mgmt.proto) == (["lan1"], "mgmt", "dhcp")
    assert cfg.zone("mgmt").input == "accept"
    assert lan.ports == ["lan3"]
    assert "mgmt" in client.get("/networks").text


def test_ticked_moves_the_management_port_onto_the_lan(fresh):
    client, csrf, stage, *_ = fresh
    dial_wan(client, csrf)
    client.post("/welcome/4", data={"csrf": csrf, "ports": ["lan3", "lan4"],
                                    "address": "192.168.10.1/24", "dhcp": "on",
                                    "start": "100", "end": "249"})
    cfg = stage.load()[0]
    cfg.forwardings.append(Forwarding(src="mgmt", dest="lan"))
    cfg.rules.append(Rule(name="mgmt-to-srv", src="mgmt", dest="lan", target="accept"))
    cfg.redirects.append(Redirect(name="mgmt-console", proto="tcp", src_dport="8443",
                                  dest_ip="192.168.10.5", src="mgmt"))
    cfg.ntp.serve = [*cfg.ntp.serve, "mgmt"]
    stage.save(cfg)
    r = client.post("/welcome/5", data={"csrf": csrf, "move": "on"}, follow_redirects=False)
    assert r.status_code == 303, r.text
    cfg, errors = stage.load()
    assert not errors
    lan = cfg.network("lan")
    assert lan.ports == ["lan3", "lan4", "lan1"] and lan.device == "br-lan"
    assert cfg.network("mgmt") is None and cfg.zone("mgmt") is None
    assert [(f.src, f.dest) for f in cfg.forwardings] == [("lan", "wan")]
    assert [x.name for x in cfg.rules] == ["dns-dhcp-lan"]
    assert cfg.redirects == [] and cfg.ntp.serve == ["lan"]
    text = stage.text()
    assert '"mgmt"' not in text and "mgmt-to-srv" not in text
    assert "mgmt" not in client.get("/networks").text and "mgmt" not in client.get("/firewall").text


def test_ticked_twice_moves_nothing_again(fresh):
    client, csrf, stage, *_ = fresh
    dial_wan(client, csrf)
    client.post("/welcome/4", data={"csrf": csrf, "ports": "lan3", "address": "192.168.10.1/24",
                                    "dhcp": "on", "start": "100", "end": "249"})
    client.post("/welcome/5", data={"csrf": csrf, "move": "on"})
    once = stage.text()
    r = client.post("/welcome/5", data={"csrf": csrf, "move": "on"}, follow_redirects=False)
    assert r.status_code == 303 and stage.text() == once
    assert client.app.state.staging.load()[0].network("lan").ports == ["lan3", "lan1"]
    # and the step says the port is already part of the LAN
    page = client.get("/welcome/5").text
    assert "already part of" in page
    assert 'name="move"' not in page and "Move management onto the LAN" not in page
    assert "After you apply this" not in page and "no longer on a separate management port" not in page
    r = client.post("/welcome/5", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/welcome/6"


def test_step_five_offers_nothing_when_there_is_no_separate_management_network(fresh):
    client, csrf, stage, *_ = fresh
    cfg, _ = stage.load()
    cfg.networks = [n for n in cfg.networks if n.name != "mgmt"]
    cfg.zones = [z for z in cfg.zones if z.name != "mgmt"]
    stage.save(cfg)
    page = client.get("/welcome/5").text
    assert "already part of" in page
    assert 'name="move"' not in page and "After you apply this" not in page


def test_moving_without_a_staged_lan_is_refused(fresh):
    client, csrf, stage, *_ = fresh
    page = client.get("/welcome/5").text
    assert 'name="move" value="on" disabled' in page
    assert "no staged LAN" in page and 'href="/welcome/4"' in page
    r = client.post("/welcome/5", data={"csrf": csrf, "move": "on"})
    assert r.status_code == 400 and "no LAN to move onto" in r.text
    cfg, _ = stage.load()
    assert cfg.network("mgmt").ports == ["lan1"] and cfg.zone("mgmt") is not None
    assert cfg.network("lan") is None


def test_a_viewer_cannot_run_the_lan_or_management_step(fresh):
    client, csrf, stage, *_ = fresh
    client.post("/users", data={"csrf": csrf, "username": "eve", "password": PASSWORD, "role": "viewer"})
    client.post("/logout", data={"csrf": csrf})
    client.post("/login", data={"username": "eve", "password": PASSWORD})
    csrf = csrf_of(client)
    assert client.get("/welcome/4").status_code == 403
    assert client.get("/welcome/5").status_code == 403
    data = {"csrf": csrf, "ports": "lan3", "address": "192.168.10.1/24", "dhcp": "on",
            "start": "100", "end": "249"}
    assert client.post("/welcome/4", data=data).status_code == 403
    assert client.post("/welcome/5", data={"csrf": csrf, "move": "on"}).status_code == 403
    assert not stage.staged_path.exists()


def test_the_lan_and_management_steps_are_audited_as_staged_edits(fresh):
    client, csrf, stage, *_ = fresh
    dial_wan(client, csrf)
    client.post("/welcome/4", data={"csrf": csrf, "ports": "lan3", "address": "192.168.10.1/24",
                                    "dhcp": "on", "start": "100", "end": "249"})
    client.post("/welcome/5", data={"csrf": csrf, "move": "on"})
    page = client.get("/audit").text
    assert "staged.welcome.step4" in page and "staged.welcome.step5" in page


# --- the review, and the apply -----------------------------------------------------------
import re  # noqa: E402

# The review is the Changes page's own diff (the same `stage.diff()` and the same changes_diff.html
# partial), so the wizard shows exactly what /changes shows. Under it, one line per changed section
# with a link back to the step that writes it. Apply sends the same `apply` verb the Changes page
# sends; from there the Pending page's countdown takes over.

def run_all_steps(client, csrf):
    """The whole wizard on a fresh box: name and clock, a key, the link, the LAN, management moved."""
    plant_zone(client, ZONE)
    client.post("/welcome/1", data={"csrf": csrf, "hostname": "edge-01",
                                    "timezone": ZONE, "keymap": ""})
    client.post("/welcome/2", data={"csrf": csrf, "key": ED})
    dial_wan(client, csrf)
    client.post("/welcome/4", data={"csrf": csrf, "ports": "lan3", "address": "192.168.10.1/24",
                                    "dhcp": "on", "start": "100", "end": "249"})
    client.post("/welcome/5", data={"csrf": csrf, "move": "on"})


def diff_of(page: str) -> str:
    start, end = page.index('<pre class="diff">'), page.index("</pre>")
    return page[start:end]


def test_the_review_shows_the_changes_page_diff(fresh):
    client, csrf, stage, *_ = fresh
    run_all_steps(client, csrf)
    review = client.get("/welcome/6").text
    assert "step 6 of 6" in review
    assert diff_of(review) == diff_of(client.get("/changes").text)
    assert "name = &#34;wan&#34;" in diff_of(review)      # the staged wan network is in it


def test_the_review_links_each_section_to_its_step(fresh):
    client, csrf, stage, *_ = fresh
    run_all_steps(client, csrf)
    page = client.get("/welcome/6").text
    got = {name: (re.search(r'href="/welcome/(\d)"', rest) or [None, None])[1]
           for name, rest in re.findall(r"<li><code>(\w+)</code>(.*?)</li>", page)}
    assert got == {"system": "1", "ssh_key": "2", "wan": "3", "lan": "4", "mgmt": "5",
                   "dhcp": "4", "ntp": "4", "forwarding": "4", "rule": None}
    assert "step 1</a>" in page and "step 3</a>" in page and "step 5</a>" in page


def test_a_section_no_step_wrote_is_listed_without_a_link(fresh):
    """A zone added on the Firewall page shows up in the review with no step to blame."""
    client, csrf, stage, *_ = fresh
    r = client.post("/firewall/zones/add", data={"csrf": csrf, "name": "dmz", "input": "drop",
                                                 "output": "accept", "forward": "drop"},
                    follow_redirects=False)
    assert r.status_code == 303, r.text
    listed = dict(re.findall(r"<li><code>(\w+)</code>(.*?)</li>", client.get("/welcome/6").text))
    assert "dmz" in listed and 'href="/welcome/' not in listed["dmz"]


def test_apply_from_the_review_uses_the_same_verb_as_the_changes_page(fresh):
    client, csrf, stage, priv, _ = fresh
    run_all_steps(client, csrf)
    before = list(priv.calls)
    r = client.post("/welcome/6/apply", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/changes/pending"
    assert priv.calls[len(before):] == ["apply"]         # the Changes page's own verb, once
    assert priv.calls.count("apply") == 1
    assert "Keep this change?" in client.get("/changes/pending").text   # the confirm window takes over
    assert stage.staged_path.exists()                    # still staged until it is confirmed
    assert "welcome.apply" in client.get("/audit").text


def test_a_successful_apply_finishes_the_wizard(fresh):
    client, csrf, stage, priv, _ = fresh
    run_all_steps(client, csrf)
    client.post("/welcome/6/apply", data={"csrf": csrf})
    assert done(client)
    client.post("/changes/confirm", data={"csrf": csrf})
    assert not stage.staged_path.exists()
    assert "Finish setting up this box" not in status_page(client)


def test_a_refused_apply_stays_on_the_review_with_the_reason(fresh):
    client, csrf, stage, priv, _ = fresh
    run_all_steps(client, csrf)
    priv.refuse = "nft refused the ruleset: oops"
    r = client.post("/welcome/6/apply", data={"csrf": csrf})
    assert r.status_code == 400 and "nft refused" in r.text
    assert "step 6 of 6" in r.text and '<pre class="diff">' in r.text   # the review is still there
    assert stage.staged_path.exists()                    # nothing lost
    assert not done(client)
    assert "refused" in client.get("/audit").text


def test_an_unreachable_helper_is_not_recorded_as_pending(fresh):
    client, csrf, stage, priv, _ = fresh
    run_all_steps(client, csrf)
    priv.apply_answer = (1, {"error": "the root helper is not reachable (/run/swirlgate/priv.sock): refused"})
    r = client.post("/welcome/6/apply", data={"csrf": csrf})
    assert r.status_code == 502 and "not reachable" in r.text
    assert not done(client)                             # the wizard is not finished by an apply that never ran
    assert "failed: the root helper is not reachable" in client.get("/audit").text


def test_apply_with_nothing_staged_applies_nothing(fresh):
    client, csrf, stage, priv, _ = fresh
    r = client.post("/welcome/6/apply", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/welcome/6"
    assert "apply" not in priv.calls


def test_nothing_staged_says_so_and_offers_finish(fresh):
    client, csrf, stage, priv, _ = fresh
    page = client.get("/welcome/6").text
    assert "step 6 of 6" in page and "Nothing is staged" in page
    assert '<pre class="diff">' not in page
    assert 'action="/welcome/6"' in page and "Finish" in page
    assert "Apply</button>" not in page
    r = client.post("/welcome/6", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/"
    assert done(client) and "Finish setting up this box" not in status_page(client)
    assert not stage.staged_path.exists()


def test_finishing_with_changes_staged_keeps_them_for_the_changes_page(fresh):
    client, csrf, stage, priv, _ = fresh
    dial_wan(client, csrf)
    r = client.post("/welcome/6", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/"
    assert done(client)
    assert stage.has_changes() and "apply" not in priv.calls
    assert "unapplied" in client.get("/").text


def test_a_viewer_cannot_review_or_apply(fresh):
    client, csrf, stage, *_ = fresh
    run_all_steps(client, csrf)
    client.post("/users", data={"csrf": csrf, "username": "eve", "password": PASSWORD, "role": "viewer"})
    client.post("/logout", data={"csrf": csrf})
    client.post("/login", data={"username": "eve", "password": PASSWORD})
    csrf = csrf_of(client)
    assert client.get("/welcome/6").status_code == 403
    assert client.post("/welcome/6/apply", data={"csrf": csrf}).status_code == 403
    assert client.post("/welcome/6", data={"csrf": csrf}).status_code == 403
    assert "apply" not in client.app.state.staging.priv.calls


def test_on_a_factory_config_the_review_lists_only_what_a_step_changed(fresh):
    """The factory config is not in swirlgate's written form ([[port]] tables, comments, defaults left
    out). Comparing text marked mgmt and dns as changed after step 3 alone."""
    client, csrf, stage, *_ = fresh
    dial_wan(client, csrf)
    page = client.get("/welcome/6").text
    names = set(re.findall(r"<li><code>(\w+)</code>", page))
    assert names == {"wan"}, names
    changed = [l for l in stage.diff() if l[:1] in "+-" and l[:3] not in ("+++", "---")]
    assert not any("mgmt" in l or "factory config" in l for l in changed), changed


def test_a_staged_copy_that_only_rewrites_the_layout_is_not_a_change(fresh):
    client, csrf, stage, *_ = fresh
    cfg, _ = stage.load()
    stage.save(cfg)                     # the same config, in swirlgate's own form
    assert stage.staged_path.exists() and not stage.has_changes() and stage.diff() == []


# --- the router-shaped factory: nic0 WAN DHCP, nic1 LAN 192.168.2.1/24 ----------------

@pytest.fixture
def fresh_router(tmp_path):
    for i, name in enumerate(("enp1s0", "enp2s0", "enp3s0"), start=1):
        nic(tmp_path, name, f"02:e2:69:00:00:0{i}")
    running = tmp_path / "etc/swirlgate.toml"
    running.parent.mkdir()
    running.write_text(factory.factory_config(factory.wired(tmp_path)))
    priv = FakePriv()
    stage = Staging(tmp_path / "console", running=running, priv=priv)
    client = TestClient(create_app(tmp_path / "console", stage, sys_root=tmp_path),
                        base_url="https://swirlgate.test")
    code = setup_code.ensure(tmp_path / "console")
    client.post("/setup", data={"code": code, "username": "admin", "password": PASSWORD,
                                "password2": PASSWORD}, follow_redirects=False)
    priv.running_path, priv.staged_path = running, stage.staged_path
    return client, csrf_of(client), stage, priv, running


def test_router_factory_lan_step_keeps_the_console_reachable(fresh_router):
    """The LAN is where the console answers: re-saving it in the wizard must not turn its zone to
    `reject` (that would lock the owner out at the confirm)."""
    client, csrf, *_ = fresh_router
    r = client.post("/welcome/4", data={"csrf": csrf, "ports": "nic1", "address": "192.168.2.1/24",
                                        "dhcp": "on", "start": "100", "end": "250"},
                    follow_redirects=False)
    assert r.status_code in (200, 303)
    cfg, errors = client.app.state.staging.load()
    assert not errors
    assert cfg.zone("lan").input == "accept"
    assert cfg.network("lan").ports == ["nic1"]
    assert [(f.src, f.dest) for f in cfg.forwardings].count(("lan", "wan")) == 1


def test_router_factory_has_nothing_to_move_in_step_five(fresh_router):
    client, *_ = fresh_router
    page = client.get("/welcome/5").text
    assert "nothing here needs changing" in page
