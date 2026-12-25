"""Add-ons → Brain in its states, its forms, the Overview card, and "nothing else mentions a
brain". Fixtures and helpers come from test_web_brain.py."""
import hashlib
import re

import pytest

from swirlgate import brain, config, db
from tests.conftest import EXAMPLE
from tests.test_brain import GRANTS, LINK
from tests.test_web_brain import (audit_actions, brain_env, paired_token, rpc, sent)  # noqa: F401
from tests.web_util import csrf_of, env, viewer  # noqa: F401

def test_without_a_brain_the_page_says_what_it_is_and_where_it_is_switched_on(env):
    admin, csrf, stage, priv, running = env
    page = admin.get("/brain").text
    assert "The brain is an agent that runs on this box." in page and "No brain is paired." in page
    assert 'href="/addons"' in page and "brain-ended" not in page
    assert "Unpair" not in page and 'action="/brain/mode"' not in page
    for gone in ("/brain/link", "/brain/code", "/brain/pair", "/brain/proxy-install"):
        assert gone not in page and admin.post(gone, data={"csrf": csrf}).status_code == 404, gone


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


def write_cert(console):
    """A real certificate; what is shown is the SHA-256 of its public key, worked out here by openssl."""
    import subprocess
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                    "-days", "2", "-subj", "/CN=fw", "-keyout", str(console / "tls.key"), "-out", str(console / "tls.crt")],
                   check=True, capture_output=True)
    pub = subprocess.run(["openssl", "x509", "-in", str(console / "tls.crt"), "-pubkey", "-noout"],
                         check=True, capture_output=True).stdout
    der = subprocess.run(["openssl", "pkey", "-pubin", "-outform", "DER"], input=pub, check=True, capture_output=True).stdout
    digest = hashlib.sha256(der).hexdigest().upper()
    return ":".join(digest[i:i + 2] for i in range(0, 64, 2))


def test_paired_state_unpair_and_the_page_after(brain_env):
    admin, bc, conn, sent = brain_env
    token = paired_token(brain_env)
    page = admin.get("/brain").text
    assert "test" in page and "alive" in page and "management" in page and "Unpair" in page
    conn.execute("UPDATE brain SET last_seen_at = ?", (1_000_000,))
    assert "silent since" in admin.get("/brain").text
    r = admin.post("/brain/unpair", data={"csrf": csrf_of(admin)}, follow_redirects=False)
    assert r.status_code == 303 and brain.get(conn) is None
    assert rpc(bc, token, "ping").status_code == 401
    assert "brain.unpair" in admin.get("/audit").text
    assert "No brain is paired." in admin.get("/brain").text


def test_paired_but_brain_left_the_config(brain_env):
    admin, bc, conn, sent = brain_env
    paired_token(brain_env)
    admin.app.state.staging.running.write_text(EXAMPLE.read_text())
    page = admin.get("/brain").text
    assert "[brain] is not in the config" in page and "Unpair" in page


def test_a_viewer_sees_the_state_but_no_buttons(brain_env, viewer):
    admin, bc, conn, sent = brain_env
    paired_token(brain_env)
    client, csrf, stage = viewer
    page = client.get("/brain").text
    assert "test" in page and "Unpair" not in page
    client.post("/brain/unpair", data={"csrf": csrf})
    assert brain.get(conn) is not None


def nav_free(html):
    """The page without the menu entry that is always there."""
    return re.sub(r'<a[^>]*href="/brain"[^>]*>[^<]*</a>', "", html)


def test_nothing_but_the_brain_page_mentions_a_brain_while_none_is_paired(env):
    admin, csrf, stage, priv, running = env
    # (System → Notifications lists "brain" as one of the three event classes: a channel filter, not a mention)
    for path in ("/", "/networks", "/firewall", "/mcp-tokens", "/backup", "/security",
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
    assert "<h2>Brain</h2>" in page and "alive" in page and "mode management" in page
    conn.execute("UPDATE brain SET last_seen_at = ?", (1_000_000,))
    assert "silent" in admin.get("/").text


# --- the mode controls and the Permissions form ----------------------------------------------------


def staged_brain(stage):
    return stage.load()[0].brain


def test_the_permissions_form_lists_eleven_groups_in_three_modes_with_the_proposal_ticked(brain_env):
    admin, bc, conn, sent = brain_env
    running = admin.app.state.staging.running
    running.write_text(EXAMPLE.read_text() + LINK)                     # a link and no grants yet
    page = admin.get("/brain").text
    assert page.count('type="checkbox"') == 33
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
    page = admin.get("/brain").text                                     # the page shows what is staged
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
    assert 'name="g_defense_block"' in admin.get("/brain").text          # link, nobody paired
    paired_token(brain_env)
    assert 'name="g_defense_block"' in admin.get("/brain").text          # paired


def test_a_viewer_cannot_post_the_permissions_or_the_mode(brain_env, viewer):
    admin, bc, conn, sent = brain_env
    paired_token(brain_env)
    client, csrf, stage = viewer
    page = client.get("/brain").text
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


def test_the_key_pin_survives_a_renewal_with_the_same_key_and_changes_with_a_new_key(tmp_path):
    import subprocess
    console = tmp_path
    first = write_cert(console)
    subprocess.run(["openssl", "req", "-x509", "-days", "2", "-subj", "/CN=fw-renewed", "-key", str(console / "tls.key"),
                    "-out", str(console / "tls.crt")], check=True, capture_output=True)
    assert brain.console_fingerprint(console) == first                      # a new certificate, the same pin
    again = write_cert(console)                                            # a new key
    assert again != first and brain.console_fingerprint(console) == again


def test_a_default_the_admin_wrote_stays_in_the_written_config():
    text = '[[zone]]\nname = "lab"\ninput = "reject"\noutput = "accept"\n'
    cfg, errors = config.loads(text)
    out = config.dumps(cfg)
    assert 'input = "reject"' in out and 'output = "accept"' in out
    assert config.dumps(config.loads(out)[0]) == out
