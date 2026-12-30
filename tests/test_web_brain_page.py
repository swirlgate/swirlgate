"""The Brain pages in their states, their forms, the Overview card, and "nothing else mentions a
brain". Fixtures and helpers come from test_web_brain.py."""
import re

import pytest

from swirlgate import brain, config, db
from tests.conftest import EXAMPLE
from tests.test_brain import GRANTS, LINK
from tests.test_web_brain import (audit_actions, brain_env, paired_token, sent)  # noqa: F401
from tests.web_util import csrf_of, env, viewer  # noqa: F401


def test_switched_off_with_no_section_the_page_says_what_comes_first(env):
    admin, csrf, stage, priv, running = env
    page = admin.get("/brain").text
    assert "Switch it on" in page and 'Stage the <a href="/brain/permissions">permissions</a>' in page
    assert "nothing is granted until you stage" in admin.get("/brain/permissions").text
    assert re.search(r'class="small primary" disabled>Switch the brain on<', page)
    assert 'id="brain-missing"' in page and "brain-ended" not in page
    for gone in ("/brain/link", "/brain/code", "/brain/pair", "/brain/unpair", "/brain/proxy-install"):
        assert gone not in page and admin.post(gone, data={"csrf": csrf}).status_code == 404, gone
    for gone in ("Pair a brain", "pairing code", "link", "proxy", "second box"):
        assert gone not in page.split("<main>")[1], gone


def test_switched_off_with_the_section_applied_the_button_is_there(brain_env):
    admin, *_ = brain_env
    page = admin.get("/brain").text
    assert "settings are applied" in page and re.search(r'class="small primary" >Switch the brain on<', page)
    assert "brain-missing" not in page


def test_switching_on_asks_the_helper_for_the_add_on_and_is_audited_once(brain_env):
    admin, bc, conn, sent = brain_env
    priv = admin.app.state.staging.priv
    r = admin.post("/brain/on", data={"csrf": csrf_of(admin)}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/brain" and ("addon-install", "brain") in priv.calls
    assert [tuple(x) for x in conn.execute("SELECT action, detail FROM audit WHERE action LIKE 'addon.%'")] == [("addon.install", "brain")]
    assert ("addon-install", "admin\n") in priv.inputs                          # who asked, for the pairing's own row


def test_a_switch_on_that_failed_says_the_step(brain_env):
    admin, *_ = brain_env
    admin.app.state.staging.priv.brain_refuse = "the brain was not switched on: installing the package failed. no source"
    r = admin.post("/brain/on", data={"csrf": csrf_of(admin)})
    assert r.status_code == 400 and "installing the package failed" in r.text and "Switch the brain on" in r.text


def test_switched_on_the_page_shows_the_state_and_the_way_off(brain_env):
    admin, bc, conn, sent = brain_env
    paired_token(brain_env)
    page = admin.get("/brain").text
    assert "The brain is switched on" in page and "alive" in page and "management" in page
    assert ">Switch the brain off<" in page and "Switch the brain on" not in page
    conn.execute("UPDATE brain SET last_seen_at = ?", (1_000_000,))
    assert "silent since" in admin.get("/brain").text
    r = admin.post("/brain/off", data={"csrf": csrf_of(admin)}, follow_redirects=False)
    assert r.status_code == 303 and ("addon-remove", "brain") in admin.app.state.staging.priv.calls
    assert "addon.remove" in admin.get("/audit").text


def test_a_package_without_a_pairing_is_said(brain_env):
    admin, *_ = brain_env
    admin.app.state.staging.priv.installed.add("brain")
    admin.app.state.helpers["installed_addons"](force=True)
    assert "not paired with the console" in admin.get("/brain").text


def test_switched_on_but_the_section_left_the_config(brain_env):
    admin, bc, conn, sent = brain_env
    paired_token(brain_env)
    admin.app.state.staging.running.write_text(EXAMPLE.read_text())
    page = admin.get("/brain").text
    assert "has no [brain] section, so the firewall refuses the agent" in page and "Switch the brain off" in page


def test_a_viewer_sees_the_state_but_no_switches(brain_env, viewer):
    admin, bc, conn, sent = brain_env
    client, csrf, stage = viewer
    assert "Switch it on" in client.get("/brain").text and 'action="/brain/on"' not in client.get("/brain").text
    paired_token(brain_env)
    page = client.get("/brain").text
    assert "The brain is switched on" in page and 'action="/brain/off"' not in page
    for path in ("/brain/on", "/brain/off"):
        assert client.post(path, data={"csrf": csrf}).status_code == 403
    assert not {("addon-install", "brain"), ("addon-remove", "brain")} & {c for c in admin.app.state.staging.priv.calls if isinstance(c, tuple)}


@pytest.mark.parametrize("path,data", [("/brain/grants", {"may_enter": "monitoring", "defense_minutes": "30", "g_management_health": "on"}),
                                       ("/brain/schedule", {"window": "07:00-08:30"}),
                                       ("/brain/model", {"api": "openai", "url": "http://192.168.50.20:8080/v1", "model": "m"})])
def test_the_first_form_makes_the_section(env, path, data):
    admin, csrf, stage, priv, running = env
    r = admin.post(path, data={"csrf": csrf, **data}, follow_redirects=False)
    assert r.status_code == 303 and stage.load()[0].brain is not None
    assert "staged, not applied yet" in admin.get("/brain").text


def test_a_pairing_with_another_machine_that_ended_is_said_until_a_brain_is_paired_here(brain_env):
    admin, bc, conn, sent = brain_env
    db.set_setting(conn, brain.ENDED_KEY, "rack")
    for _ in range(2):
        page = admin.get("/brain").text
        assert 'id="brain-ended"' in page and "The pairing with the brain rack on another machine has ended" in page
    paired_token(brain_env)
    assert "brain-ended" not in admin.get("/brain").text


def test_the_first_permissions_or_model_staged_make_the_brain_section(env):
    admin, csrf, stage, priv, running = env
    r = admin.post("/brain/grants", data={"csrf": csrf, "may_enter": "monitoring", "defense_minutes": "30",
                                          "g_management_health": "on"}, follow_redirects=False)
    assert r.status_code == 303 and staged_brain(stage).may_enter == "monitoring"
    stage.discard()
    r = admin.post("/brain/model", data={"csrf": csrf, "api": "openai", "url": "http://192.0.2.20:8081/v1", "model": "m",
                                         "confirm": "on"}, follow_redirects=False)
    assert r.status_code == 400 and "needs https" in r.text and staged_brain(stage) is None
    r = admin.post("/brain/model", data={"csrf": csrf, "api": "openai", "url": "http://192.168.50.20:8081/v1",
                                         "model": "m"}, follow_redirects=False)
    assert r.status_code == 303 and staged_brain(stage) == config.Brain(
        model=config.BrainModel(api="openai", url="http://192.168.50.20:8081/v1", model="m"))


def test_a_pairing_whose_agent_is_not_installed_is_said(brain_env):
    """What a restored backup leaves on a fresh box: the console knows the pairing, and nobody holds its token."""
    admin, bc, conn, sent = brain_env
    paired_token(brain_env)
    assert 'id="brain-no-agent"' in admin.get("/brain").text
    admin.app.state.staging.priv.installed.add("brain")
    admin.app.state.helpers["installed_addons"](force=True)
    assert 'id="brain-no-agent"' not in admin.get("/brain").text


def nav_free(html):
    """The page without the menu entry that is always there."""
    return re.sub(r'<a[^>]*href="/brain"[^>]*>[^<]*</a>', "", html)


def test_nothing_but_the_brain_page_mentions_a_brain_while_none_is_paired(env):
    admin, csrf, stage, priv, running = env
    # (System → Notifications lists "brain" as one of the three event classes: a channel filter, not a mention)
    for path in ("/", "/networks", "/firewall", "/mcp-tokens", "/backup", "/security", "/health",
                 "/general", "/users", "/audit", "/changes"):
        r = admin.get(path)
        assert r.status_code == 200, path
        assert "brain" not in nav_free(r.text).lower(), path
    # the menu entry itself is there while the AI add-on is (under Add-ons, tests/test_web_nav.py)
    assert 'href="/brain"' in admin.get("/addons").text


def test_the_overview_card_exists_only_with_a_brain(brain_env):
    admin, bc, conn, sent = brain_env
    assert "brain" not in nav_free(admin.get("/").text).lower()
    paired_token(brain_env)
    page = admin.get("/").text
    assert '<div class="label"><a href="/brain">Brain</a></div>' in page and "<h2>Brain</h2>" not in page and "alive" in page and "mode management" in page
    conn.execute("UPDATE brain SET last_seen_at = ?", (1_000_000,))
    assert "silent" in admin.get("/").text


# --- the mode controls and the Permissions form ----------------------------------------------------


def staged_brain(stage):
    return stage.load()[0].brain


def test_the_permissions_form_lists_eleven_groups_in_three_modes_with_the_proposal_ticked(brain_env):
    admin, bc, conn, sent = brain_env
    running = admin.app.state.staging.running
    running.write_text(EXAMPLE.read_text() + LINK)                     # a link and no grants yet
    page = admin.get("/brain/permissions").text
    assert page.count('type="checkbox"') == 33 + 1          # and the consent for a triggered device
    for g in config.GRANTABLE:
        for m in config.BRAIN_MODES:
            assert f'name="g_{m}_{g}"' in page
    assert re.search(r'name="g_management_health" value="on" checked', page)
    assert not re.search(r'name="g_management_devices" value="on" checked', page)
    assert re.search(r'name="g_defense_isolate" value="on" checked', page)
    assert not re.search(r'name="g_[a-z]+_propose" value="on" checked', page)     # off until the owner ticks it
    assert page.count("activity data") == 3 + 1                         # three rows and the sentence above them
    assert "Stage the permissions" in page


def test_the_permissions_form_stages_exactly_what_was_ticked(brain_env):
    admin, bc, conn, sent = brain_env
    stage = admin.app.state.staging
    ticked = {"management": ["health", "notify"], "monitoring": ["health", "dns"], "defense": ["block"]}
    data = {"csrf": csrf_of(admin), "may_enter": "monitoring", "defense_minutes": "30"}
    data |= {f"g_{m}_{g}": "on" for m, groups in ticked.items() for g in groups}
    r = admin.post("/brain/grants", data=data, follow_redirects=False)
    assert r.status_code == 303, r.text
    b = staged_brain(stage)
    assert (b.may_enter, b.defense_minutes) == ("monitoring", 30)
    assert (b.grants.management, b.grants.monitoring, b.grants.defense) == \
        (["health", "notify"], ["health", "dns"], ["block"])
    assert "[brain.grants]" in stage.text() and ("admin", "staged.brain.grants") in audit_actions(conn)
    assert config.loads(stage.running_text())[0].brain.grants.defense[-1] == "isolate"
    page = admin.get("/brain/permissions").text                                     # the page shows what is staged
    assert re.search(r'name="g_defense_block" value="on" checked', page)
    assert not re.search(r'name="g_defense_isolate" value="on" checked', page)
    assert '<option value="monitoring" selected>' in page and 'value="30"' in page


def test_nothing_ticked_stages_modes_that_grant_nothing(brain_env):
    admin, bc, conn, sent = brain_env
    stage = admin.app.state.staging
    admin.post("/brain/grants", data={"csrf": csrf_of(admin), "may_enter": "defense", "defense_minutes": "60"})
    g = staged_brain(stage).grants
    assert (g.management, g.monitoring, g.defense) == ([], [], [])
    assert brain.groups_for(stage.load()[0], "defense") == {"brain"}


@pytest.mark.parametrize("data,message", [
    ({"may_enter": "panic", "defense_minutes": "60"}, "may_enter"),
    ({"may_enter": "defense", "defense_minutes": "5"}, "defense_minutes"),
    ({"may_enter": "defense", "defense_minutes": "soon"}, "whole number"),
    ({"may_enter": "defense", "defense_minutes": "60", "g_defense_brain": "on"}, None),
])
def test_a_bad_permissions_form_says_why_and_stages_nothing(brain_env, data, message):
    admin, bc, conn, sent = brain_env
    stage = admin.app.state.staging
    before = stage.load()[0].brain
    r = admin.post("/brain/grants", data={"csrf": csrf_of(admin), **data})
    if message is None:                       # a group nobody can grant is simply not read from the form
        assert r.status_code == 200 and "brain" not in staged_brain(stage).grants.defense
        return
    assert r.status_code == 400 and message in r.text
    assert stage.load()[0].brain == before


def test_the_permissions_form_is_there_before_pairing_and_after(brain_env):
    admin, bc, conn, sent = brain_env
    assert 'name="g_defense_block"' in admin.get("/brain/permissions").text          # switched off
    paired_token(brain_env)
    assert 'name="g_defense_block"' in admin.get("/brain/permissions").text          # switched on


def test_a_viewer_cannot_post_the_permissions_or_the_mode(brain_env, viewer):
    admin, bc, conn, sent = brain_env
    paired_token(brain_env)
    client, csrf, stage = viewer
    page = client.get("/brain").text + client.get("/brain/permissions").text
    assert "Stage the permissions" not in page and 'action="/brain/mode"' not in page
    assert client.post("/brain/grants", data={"csrf": csrf, "may_enter": "monitoring", "defense_minutes": "30"}).status_code == 403
    assert client.post("/brain/mode", data={"csrf": csrf, "mode": "defense", "reason": "x"}).status_code == 403
    assert brain.get(conn)["mode"] == "management" and stage.load()[0].brain.may_enter == "defense"


def test_an_admin_sets_the_mode_with_a_reason_and_no_limit(brain_env):
    admin, bc, conn, sent = brain_env
    paired_token(brain_env)
    running = admin.app.state.staging.running
    running.write_text(EXAMPLE.read_text() + LINK + 'may_enter = "management"\n' + GRANTS)
    r = admin.post("/brain/mode", data={"csrf": csrf_of(admin), "mode": "defense", "reason": "a drill"},
                   follow_redirects=False)
    assert r.status_code == 303                                         # above may_enter: that limit is the brain's
    row = brain.get(conn)
    assert (row["mode"], row["mode_by"], row["mode_reason"]) == ("defense", "admin", "a drill")
    assert ("admin", "brain.mode") in audit_actions(conn)
    assert [(m[0], m[1]) for m in sent.msgs] == [("brain", "urgent")]
    page = admin.get("/brain").text
    assert "a drill" in page and "since" in page and "falls back to monitoring" in page
    admin.post("/brain/mode", data={"csrf": csrf_of(admin), "mode": "management", "reason": "all quiet"})
    assert brain.get(conn)["mode"] == "management" and sent.msgs[-1][1] == "info"


def test_the_mode_form_refuses_an_empty_reason_or_an_unknown_mode(brain_env):
    admin, bc, conn, sent = brain_env
    paired_token(brain_env)
    for data in ({"mode": "defense", "reason": "  "}, {"mode": "panic", "reason": "x"}, {"mode": "defense", "reason": "x" * 201}):
        r = admin.post("/brain/mode", data={"csrf": csrf_of(admin), **data})
        assert r.status_code == 400, data
    assert brain.get(conn)["mode"] == "management" and sent.msgs == []


def test_the_mode_form_is_not_there_without_a_brain(brain_env):
    admin, bc, conn, sent = brain_env
    assert 'action="/brain/mode"' not in admin.get("/brain").text
    r = admin.post("/brain/mode", data={"csrf": csrf_of(admin), "mode": "defense", "reason": "x"})
    assert r.status_code == 400 and "no brain is paired" in r.text


def test_a_default_the_admin_wrote_stays_in_the_written_config():
    text = '[[zone]]\nname = "lab"\ninput = "reject"\noutput = "accept"\n'
    cfg, errors = config.loads(text)
    out = config.dumps(cfg)
    assert 'input = "reject"' in out and 'output = "accept"' in out
    assert config.dumps(config.loads(out)[0]) == out
