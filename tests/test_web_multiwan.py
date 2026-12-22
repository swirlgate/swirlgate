"""The Multi-WAN page (/multiwan): the form stages [multiwan], the weights and pins; the table shows the service's state."""
import pytest

from swirlgate import config
from swirlgate.web import pages_multiwan  # noqa: F401  (see tests/test_web_mdns.py)
from tests.test_multiwan_off import EXPECTED  # noqa: F401
from tests.web_util import env, viewer  # noqa: F401

SECOND = '\n[[network]]\nname = "wan2"\nports = ["lan6"]\nproto = "dhcp"\nzone = "wan"\n'


@pytest.fixture
def two(env):
    client, csrf, stage, priv, running = env
    running.write_text(running.read_text() + SECOND)
    return client, csrf, stage, priv


def state(**kw):
    up = lambda n, **k: {"name": n, "device": n, "state": "up", "since": 1_900_000_000, "reason": "answering",  # noqa: E731
                         "address": "198.51.100.9", "weight": 1, "share": 50, "good": 5, "bad": 0,
                         "probe": {"ok": True, "target": "198.51.100.1", "method": "icmp", "rtt_ms": 4.2},
                         "connections": 12, "rx_bytes": 1_500_000, "tx_bytes": 90_000} | k
    return {"enabled": True, "running": True, "stale": False, "age": 2, "mode": "balance", "all_down": False,
            "errors": [], "uplinks": [up("wan"), up("wan2")]} | kw


def test_with_one_uplink_the_page_says_it_needs_two(env):
    client, *_ = env
    page = client.get("/multiwan").text
    assert "Multi-WAN" in page and "needs at least two uplinks" in page and 'name="mode"' not in page


def test_the_page_is_in_the_network_menu_and_the_docs_link_goes_to_its_guide(env):
    client, *_ = env
    page = client.get("/multiwan").text
    assert 'href="/multiwan"' in page and "guides/multiwan/" in page


def test_the_form_stages_the_section_the_weights_and_the_pins(two):
    client, csrf, stage, _ = two
    r = client.post("/multiwan", data={"csrf": csrf, "enabled": "on", "mode": "balance", "weight_wan": "3",
                                       "weight_wan2": "1", "priority_wan": "1", "priority_wan2": "2",
                                       "probe_targets": "198.51.100.7, 203.0.113.9", "probe_interval": "5",
                                       "down_after": "4", "up_after": "6", "pin_iot": "wan2", "fallback_iot": "block",
                                       "pin_home": ""}, follow_redirects=False)
    assert r.status_code == 303, r.text
    cfg = stage.load()[0]
    mw = cfg.multiwan
    assert (mw.mode, mw.sticky, mw.probe_targets, mw.probe_interval, mw.down_after, mw.up_after) == (
        "balance", False, ["198.51.100.7", "203.0.113.9"], 5, 4, 6)
    assert [(n.name, n.weight, n.priority) for n in config.uplinks(cfg)] == [("wan", 3, 1), ("wan2", 1, 2)]
    assert (cfg.network("iot").uplink, cfg.network("iot").fallback) == ("wan2", "block")
    assert cfg.network("home").uplink is None
    page = client.get("/multiwan").text
    assert 'value="3"' in page and 'value="198.51.100.7, 203.0.113.9"' in page
    assert '<option value="wan2" selected>' in page and '<option value="block" selected>' in page


def test_failover_drops_the_weights_and_sticky(two):
    client, csrf, stage, _ = two
    r = client.post("/multiwan", data={"csrf": csrf, "enabled": "on", "mode": "failover", "sticky": "on",
                                       "weight_wan": "3", "priority_wan": "1", "priority_wan2": "2"}, follow_redirects=False)
    assert r.status_code == 303, r.text
    cfg = stage.load()[0]
    assert cfg.multiwan.mode == "failover" and cfg.multiwan.sticky is False
    assert [n.weight for n in config.uplinks(cfg)] == [None, None]


def test_unticking_removes_the_section_and_every_key_that_needed_it(two):
    client, csrf, stage, _ = two
    client.post("/multiwan", data={"csrf": csrf, "enabled": "on", "mode": "balance", "weight_wan": "2", "pin_iot": "wan2"})
    assert stage.load()[0].multiwan is not None
    r = client.post("/multiwan", data={"csrf": csrf}, follow_redirects=False)
    cfg = stage.load()[0]
    assert r.status_code == 303 and cfg.multiwan is None
    assert all(n.weight is None and n.uplink is None for n in cfg.networks)


def test_a_refused_value_is_shown_with_validations_words(two):
    client, csrf, stage, _ = two
    r = client.post("/multiwan", data={"csrf": csrf, "enabled": "on", "mode": "balance", "weight_wan": "0",
                                       "weight_wan2": "0"})
    assert r.status_code == 400 and "every uplink has weight 0" in r.text
    r = client.post("/multiwan", data={"csrf": csrf, "enabled": "on", "mode": "balance", "weight_wan": "many"})
    assert r.status_code == 400 and "the weight of wan must be a whole number" in r.text
    assert not stage.staged_path.exists()


def test_the_table_shows_each_uplinks_state_and_the_probe(two):
    client, csrf, stage, priv = two
    priv.multiwan = state(uplinks=[state()["uplinks"][0], {**state()["uplinks"][1], "state": "down",
                                                           "reason": "no carrier", "share": 0,
                                                           "probe": {"ok": False}}])
    page = client.get("/multiwan").text
    assert "198.51.100.1 icmp 4.2 ms" in page and "no carrier" in page and "no answer" in page and "1.4 MiB" in page
    priv.multiwan = state(stale=True, all_down=True)
    page = client.get("/multiwan").text
    assert "not running or has stopped writing" in page and "Every uplink is down" in page


def test_a_helper_that_does_not_answer_is_said_so(two):
    client, csrf, stage, priv = two
    priv.multiwan = None
    assert "The root helper did not answer" in client.get("/multiwan").text


def test_a_viewer_reads_the_table_and_cannot_change_anything(viewer):
    client, csrf, stage = viewer
    page = client.get("/multiwan")
    assert page.status_code == 200 and "Only an admin can change this." in page.text and 'name="mode"' not in page.text
    r = client.post("/multiwan", data={"csrf": csrf, "enabled": "on"}, follow_redirects=False)
    assert r.status_code in (302, 303, 403) and not stage.staged_path.exists()


def test_a_post_without_the_token_is_refused(two):
    client, csrf, stage, _ = two
    r = client.post("/multiwan", data={"enabled": "on", "csrf": "wrong"}, follow_redirects=False)
    assert r.status_code in (400, 403) and not stage.staged_path.exists()


def test_the_upnp_page_asks_for_the_uplink_only_with_several(two):
    client, csrf, stage, _ = two
    assert "Uplink the ports are opened on" not in client.get("/upnp").text
    client.post("/multiwan", data={"csrf": csrf, "enabled": "on", "mode": "balance"})
    assert "Uplink the ports are opened on" in client.get("/upnp").text


def test_the_status_page_marks_each_uplinks_card_with_its_state_and_share(two):
    import shutil
    client, csrf, stage, priv = two
    client.post("/multiwan", data={"csrf": csrf, "enabled": "on", "mode": "balance"})
    shutil.copy(stage.staged_path, stage.running)             # the status page shows the running config
    priv.multiwan = state(uplinks=[state()["uplinks"][0] | {"name": "wan"},
                                   state()["uplinks"][1] | {"name": "wan2", "state": "down", "share": 0}])
    page = client.get("/").text
    assert '<a href="/multiwan">up · 50%</a>' in page and "down</span> · 0%" in page


# ---- the rules ---------------------------------------------------------------------------------------------------------

HOST = '\n[[host]]\nname = "gaming"\nmac = "02:00:5e:00:53:20"\nip = "192.168.30.20"\n'


@pytest.fixture
def ruled(two):
    client, csrf, stage, priv = two
    stage.running.write_text(stage.running.read_text() + HOST)
    client.post("/multiwan", data={"csrf": csrf, "enabled": "on", "mode": "balance"})
    return client, csrf, stage, priv


def add(client, csrf, **kw):
    data = {"csrf": csrf, "name": "game_pc", "uplink": "wan2", "host": "gaming"} | kw
    return client.post("/multiwan/rules/add", data=data, follow_redirects=False)


def test_rules_need_the_section_first(two):
    client, csrf, stage, priv = two
    r = client.post("/multiwan/rules/add", data={"csrf": csrf, "name": "x", "uplink": "wan2", "host": "gaming"})
    assert r.status_code == 400 and "turn Multi-WAN on first" in r.text


def test_a_rule_is_added_listed_edited_moved_and_deleted_in_order(ruled):
    client, csrf, stage, priv = ruled
    assert add(client, csrf).status_code == 303
    assert add(client, csrf, name="bank", host="", dest="203.0.113.9", uplink="wan").status_code == 303
    assert add(client, csrf, name="meet", host="", domains="meet.example.org, teams.example.org", proto="tcp",
               dest_port="443").status_code in (303, 400)
    rules = stage.load()[0].multiwan.rule
    assert [r.name for r in rules][:2] == ["game_pc", "bank"] and rules[0].host == "gaming" and rules[1].fallback is None
    page = client.get("/multiwan").text
    assert "game_pc" in page and "device gaming" in page and "to 203.0.113.9" in page and "refused" in page
    client.post("/multiwan/rules/bank/move", data={"csrf": csrf, "direction": "up"})
    assert [r.name for r in stage.load()[0].multiwan.rule][:2] == ["bank", "game_pc"]
    client.post("/multiwan/rules/bank/move", data={"csrf": csrf, "direction": "up"})            # already first: nothing moves
    assert [r.name for r in stage.load()[0].multiwan.rule][0] == "bank"
    r = client.post("/multiwan/rules/bank/edit", data={"csrf": csrf, "name": "bank", "uplink": "wan2", "dest": "203.0.113.9",
                                                       "fallback": "any"}, follow_redirects=False)
    assert r.status_code == 303
    edited = stage.load()[0].multiwan.rule[0]
    assert (edited.uplink, edited.fallback) == ("wan2", "any")
    assert 'action="/multiwan/rules/bank/edit"' in client.get("/multiwan?edit=bank").text
    client.post("/multiwan/rules/bank/delete", data={"csrf": csrf})
    assert "bank" not in [r.name for r in stage.load()[0].multiwan.rule]


def test_a_refused_rule_shows_validations_words_and_what_was_typed(ruled):
    client, csrf, stage, priv = ruled
    r = add(client, csrf, host="nobody")
    assert r.status_code == 400 and "no [[host]] named" in r.text and 'value="game_pc"' in r.text
    r = add(client, csrf, host="", dest="192.168.30.5")
    assert r.status_code == 400 and "inside network" in r.text
    assert not stage.load()[0].multiwan.rule


def test_saving_the_settings_keeps_the_rules(ruled):
    client, csrf, stage, priv = ruled
    add(client, csrf)
    client.post("/multiwan", data={"csrf": csrf, "enabled": "on", "mode": "balance", "weight_wan": "2"})
    assert [r.name for r in stage.load()[0].multiwan.rule] == ["game_pc"]


def test_the_table_shows_each_rules_live_state(ruled):
    client, csrf, stage, priv = ruled
    add(client, csrf)
    add(client, csrf, name="bank", host="", dest="203.0.113.9", uplink="wan")
    priv.multiwan = state() | {"rules": [
        {"name": "game_pc", "uplink": "wan2", "fallback": "any", "state": "fallback", "since": 1, "connections": 3, "addresses": None},
        {"name": "bank", "uplink": "wan", "fallback": "block", "state": "blocking", "since": 1, "connections": 0, "addresses": 5}]}
    page = client.get("/multiwan").text
    assert "in fallback" in page and "refusing" in page and "<td>3</td>" in page and "<td>5</td>" in page


def test_a_viewer_cannot_change_the_rules(viewer):
    client, csrf, stage = viewer
    for path, data in (("/multiwan/rules/add", {"name": "x", "uplink": "wan"}), ("/multiwan/rules/x/delete", {}),
                       ("/multiwan/rules/x/move", {"direction": "up"}), ("/multiwan/rules/x/edit", {"name": "x"})):
        assert client.post(path, data={"csrf": csrf} | data).status_code == 403
    assert not stage.staged_path.exists()


# ---- the restricted uplink ----------------------------------------------------------------------------------------------

def test_the_form_marks_an_uplink_restricted_and_a_rule_gets_a_backup(ruled):
    client, csrf, stage, priv = ruled
    r = client.post("/multiwan", data={"csrf": csrf, "enabled": "on", "mode": "failover", "restricted_wan2": "on",
                                       "weight_wan2": "5", "restricted_probe_interval": "60"}, follow_redirects=False)
    assert r.status_code == 303, r.text
    cfg = stage.load()[0]
    assert cfg.network("wan2").restricted is True and cfg.multiwan.restricted_probe_interval == 60
    r = client.post("/multiwan/rules/add", data={"csrf": csrf, "name": "erp", "uplink": "wan", "uplink2": "wan2",
                                                 "dest": "203.0.113.0/24"}, follow_redirects=False)
    assert r.status_code == 303, r.text
    assert stage.load()[0].multiwan.rule[0].uplink == ["wan", "wan2"]
    page = client.get("/multiwan").text
    assert "wan → wan2" in page and 'name="restricted_wan2" value="on" checked' in page
    edit_page = client.get("/multiwan?edit=erp").text
    assert '<option value="wan2" selected>' in edit_page
    client.post("/multiwan", data={"csrf": csrf, "enabled": "on", "mode": "balance"})        # unticked: the flag goes
    assert stage.load()[0].network("wan2").restricted is None


def test_the_page_says_the_box_is_on_its_restricted_uplink(ruled):
    client, csrf, stage, priv = ruled
    priv.multiwan = state(restricted_only=True, restricted_rules=3)
    page = client.get("/multiwan").text
    assert "restricted uplink: only the traffic of 3 rule(s) passes" in page and "not an outage of the firewall" in page
