"""Add-ons → Brain in its states, the staged link form, the Overview card, and "nothing else mentions a
brain". Fixtures and helpers come from test_web_brain.py."""
import hashlib
import re

import pytest

from swirlgate import brain, config
from swirlgate.web import pages_brain
from tests.conftest import EXAMPLE
from tests.test_brain import GRANTS, LINK
from tests.test_web_brain import (BRAIN_IP, audit_actions, brain_env, pair, paired_token, rpc, sent)  # noqa: F401
from tests.web_util import csrf_of, env, viewer  # noqa: F401

SPARE = '\n[[port]]\nname = "usb0"\nmac = "02:00:00:00:00:99"\n'


@pytest.fixture
def bare(env):
    """A console with a spare port and no [brain] anywhere."""
    admin, csrf, stage, priv, running = env
    running.write_text(EXAMPLE.read_text() + SPARE)
    return admin, csrf, stage, priv, running


def test_no_brain_state_explains_and_offers_the_form(bare):
    admin, csrf, stage, priv, running = bare
    page = admin.get("/brain").text
    assert "Stage the direct link" in page and 'value="usb0"' in page and 'value="198.18.0.1/30"' in page
    assert 'value="198.18.0.2"' in page and "Stage the LAN link" in page and 'value="srv"' in page
    assert "Pair a brain" not in page


def test_the_proposed_pair_skips_configured_networks():
    cfg, _ = config.loads(EXAMPLE.read_text())
    assert pages_brain.propose_link(cfg) == ("198.18.0.1/30", "198.18.0.2")
    taken = EXAMPLE.read_text().replace('"192.168.30.1/24"', '"198.18.0.1/24"')
    cfg, _ = config.loads(taken)
    assert pages_brain.propose_link(cfg) == ("198.18.1.1/30", "198.18.1.2")


def test_the_direct_link_is_staged_as_one_valid_piece(bare):
    admin, csrf, stage, priv, running = bare
    r = admin.post("/brain/link", data={"csrf": csrf, "link": "direct", "port": "usb0",
                                        "box_address": "198.18.0.1/30", "brain_address": "198.18.0.2"},
                   follow_redirects=False)
    assert r.status_code == 303, r.text
    cfg = stage.load()[0]
    assert cfg.brain == config.Brain(link="direct", network="brain", address="198.18.0.2")
    assert cfg.network("brain").ports == ["usb0"] and cfg.network("brain").zone == "brain"
    assert cfg.zone("brain").input == "reject" and cfg.zone("brain").forward == "reject"
    again, errors = config.loads(config.dumps(cfg))
    assert errors == [] and config.validate(again) == [] and again.brain == cfg.brain
    assert "staged.brain.link" in admin.get("/audit").text
    page = admin.get("/brain").text
    assert "Stage the direct link" not in page and "staged but not applied" in page


def test_the_lan_link_is_staged(bare):
    admin, csrf, stage, priv, running = bare
    r = admin.post("/brain/link", data={"csrf": csrf, "link": "lan", "network": "srv", "brain_address": BRAIN_IP},
                   follow_redirects=False)
    assert r.status_code == 303, r.text
    assert stage.load()[0].brain == config.Brain(link="lan", network="srv", address=BRAIN_IP)


@pytest.mark.parametrize("data,message", [
    ({"link": "direct", "port": "lan1", "box_address": "198.18.0.1/30", "brain_address": "198.18.0.2"}, "no network uses"),
    ({"link": "direct", "port": "usb0", "box_address": "198.18.0.1/30", "brain_address": "nope"}, "IPv4 address"),
    ({"link": "direct", "port": "usb0", "box_address": "nope", "brain_address": "198.18.0.2"}, "must look like"),
    ({"link": "direct", "port": "usb0", "box_address": "198.18.0.1/24", "brain_address": "198.18.0.2"}, "/30 or /31"),
    ({"link": "direct", "port": "usb0", "box_address": "198.18.0.1/30", "brain_address": "198.18.0.9"}, "not inside"),
    ({"link": "lan", "network": "wan", "brain_address": "100.64.0.9"}, "inside network"),
    ({"link": "lan", "network": "srv", "brain_address": "192.168.50.1"}, "own address"),
    ({"link": "wifi", "brain_address": "192.0.2.5"}, "pick a link"),
])
def test_a_bad_link_form_says_why_and_stages_nothing(bare, data, message):
    admin, csrf, stage, priv, running = bare
    r = admin.post("/brain/link", data={"csrf": csrf, **data})
    assert r.status_code == 400 and message in r.text, r.text
    cfg = stage.load()[0]
    assert cfg.brain is None and cfg.network("brain") is None


def test_the_link_form_is_for_admins(bare, viewer):
    client, csrf, stage = viewer
    client.post("/brain/link", data={"csrf": csrf, "link": "lan", "network": "srv", "brain_address": BRAIN_IP})
    assert stage.load()[0].brain is None
    page = client.get("/brain").text
    assert "Stage the direct link" not in page and "Pair a brain" not in page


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


def test_link_state_shows_the_summary_the_fingerprint_and_the_address(brain_env):
    admin, bc, conn, sent = brain_env
    fp = write_cert(admin.app.state.state_dir)
    page = admin.get("/brain").text
    assert "https://192.168.50.1:8443" in page and fp in page and "Pair a brain" in page
    assert "No brain is paired yet" in page and BRAIN_IP in page


def test_the_doctor_line_is_shown(brain_env):
    admin, bc, conn, sent = brain_env
    admin.app.state.staging.priv.doctor["checks"].append(
        {"name": "brain-link", "level": "warn", "detail": "the brain shares srv", "fix": "give it a port of its own"})
    page = admin.get("/brain").text
    assert "brain-link: warn" in page and "the brain shares srv" in page and "give it a port of its own" in page


def test_a_code_is_shown_once_and_never_in_the_audit(brain_env):
    admin, bc, conn, sent = brain_env
    r = admin.post("/brain/code", data={"csrf": csrf_of(admin)})
    assert r.status_code == 200
    code = re.search(r"<code>([A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4})</code>", r.text).group(1)
    again = admin.get("/brain").text
    assert code not in again and "A pairing code is waiting" in again
    assert code not in str([tuple(x) for x in conn.execute("SELECT * FROM audit")])
    assert "brain.code" in admin.get("/audit").text
    assert pair(bc, code).status_code == 200


def test_a_viewer_cannot_make_a_code(brain_env, viewer):
    admin, bc, conn, sent = brain_env
    client, csrf, stage = viewer
    client.post("/brain/code", data={"csrf": csrf})
    assert brain.code_state(conn) is None


def test_a_code_without_a_link_in_the_running_config_is_refused(env):
    admin, csrf, stage, priv, running = env
    r = admin.post("/brain/code", data={"csrf": csrf})
    assert r.status_code == 400 and "[brain]" in r.text


def test_paired_state_unpair_and_the_page_after(brain_env):
    admin, bc, conn, sent = brain_env
    token = paired_token(brain_env)
    page = admin.get("/brain").text
    assert "test" in page and "alive" in page and "management" in page and "Unpair" in page
    assert "Pair a brain" not in page
    conn.execute("UPDATE brain SET last_seen_at = ?", (1_000_000,))
    assert "silent since" in admin.get("/brain").text
    r = admin.post("/brain/unpair", data={"csrf": csrf_of(admin)}, follow_redirects=False)
    assert r.status_code == 303 and brain.get(conn) is None
    assert rpc(bc, token, "ping").status_code == 401
    assert "brain.unpair" in admin.get("/audit").text
    assert "Pair a brain" in admin.get("/brain").text


def test_paired_but_the_link_left_the_config(brain_env):
    admin, bc, conn, sent = brain_env
    paired_token(brain_env)
    admin.app.state.staging.running.write_text(EXAMPLE.read_text())
    page = admin.get("/brain").text
    assert "the link is gone from the config" in page and "Unpair" in page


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


def test_the_permissions_form_without_a_link_is_read_only_and_stages_nothing(env):
    admin, csrf, stage, priv, running = env
    page = admin.get("/brain").text
    assert page.count('type="checkbox"') == 33 and "disabled" in page and "Stage the permissions" not in page
    r = admin.post("/brain/grants", data={"csrf": csrf, "may_enter": "defense", "defense_minutes": "60"})
    assert r.status_code == 400 and "set up the link first" in r.text and stage.load()[0].brain is None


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
    running.write_text(EXAMPLE.read_text() + LINK.replace("address =", 'may_enter = "management"\naddress =') + GRANTS)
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


def test_the_key_pin_survives_a_renewal_with_the_same_key_and_changes_with_a_new_key(brain_env, tmp_path):
    import subprocess
    admin, *_ = brain_env
    console = admin.app.state.state_dir
    first = write_cert(console)
    subprocess.run(["openssl", "req", "-x509", "-days", "2", "-subj", "/CN=fw-renewed", "-key", str(console / "tls.key"),
                    "-out", str(console / "tls.crt")], check=True, capture_output=True)
    assert admin.get("/brain").text.count(first) == 1                      # a new certificate, the same pin
    again = write_cert(console)                                            # a new key
    assert again != first and again in admin.get("/brain").text


def test_the_staged_diff_of_the_direct_link_holds_only_the_new_pieces(bare):
    """The new zone is written like the zone before it; a line diff must not show its lines under that zone's
    name, as if an untouched section had gained keys."""
    admin, csrf, stage, priv, running = bare
    assert 'name = "lab"' in running.read_text()          # the zone the new one is written like
    r = admin.post("/brain/link", data={"csrf": csrf, "link": "direct", "port": "usb0",
                                        "box_address": "198.18.0.1/30", "brain_address": "198.18.0.2"},
                   follow_redirects=False)
    assert r.status_code == 303, r.text
    diff = stage.diff()
    assert [x for x in diff if x.startswith("-") and not x.startswith("---")] == []
    added = [x[1:] for x in diff if x.startswith("+") and not x.startswith("+++")]
    new_pieces = {"", "[[network]]", 'name = "brain"', "ports = [", '    "usb0",', "]", 'zone = "brain"',
                  'proto = "static"', 'address = "198.18.0.1/30"', "[[zone]]", 'input = "reject"',
                  'output = "accept"', 'forward = "reject"', "masquerade = false", "force_dns = false",
                  "[brain]", 'link = "direct"', 'network = "brain"', 'address = "198.18.0.2"'}
    assert set(added) <= new_pieces and added.count("[[network]]") == 1 and added.count("[[zone]]") == 1
    # every added zone line sits in the brain zone's own block: the diff names no other zone as its context
    zone_at = diff.index("+[[zone]]")
    assert diff[zone_at + 1] == '+name = "brain"'
    for at, line in enumerate(diff):
        if line == ' name = "lab"':
            assert not diff[at + 1].startswith("+"), diff[at - 2:at + 4]


def test_a_default_the_admin_wrote_stays_in_the_written_config():
    text = '[[zone]]\nname = "lab"\ninput = "reject"\noutput = "accept"\n'
    cfg, errors = config.loads(text)
    out = config.dumps(cfg)
    assert 'input = "reject"' in out and 'output = "accept"' in out
    assert config.dumps(config.loads(out)[0]) == out
