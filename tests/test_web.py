"""The console end to end, with a fake root helper and a temp running config."""
import threading
from pathlib import Path

from fastapi.testclient import TestClient

from swirlgate import sysinfo
from swirlgate.web.app import FAIL_LIMIT, create_app
from swirlgate.web.staging import Staging
from tests.web_util import PASSWORD, FakePriv, csrf_of, env, viewer  # noqa: F401
from tests.conftest import EXAMPLE


def test_overview_lists_ports(env):
    client, *_ = env
    r = client.get("/")
    assert r.status_code == 200
    assert "lan4" in r.text and "br-srv" in r.text and "missing" in r.text


def test_not_signed_in_redirects(env):
    client, *_ = env
    client.cookies.clear()
    assert client.get("/ports", follow_redirects=False).headers["location"] == "/login"


def test_assign_port_stages_without_touching_running(env):
    client, csrf, stage, priv, running = env
    r = client.post("/ports/assign", data={"csrf": csrf, "port": "lan6", "network": "srv"}, follow_redirects=False)
    assert r.status_code == 303
    cfg, errors = stage.load()
    assert errors == [] and cfg.network("srv").ports == ["lan4", "lan5", "lan6"]
    assert running.read_text() == EXAMPLE.read_text()
    assert "unapplied" in client.get("/ports").text
    assert "+  \"lan6\"," in client.get("/changes").text or "lan6" in client.get("/changes").text


def test_moving_a_port_out_of_a_bridge(env):
    client, csrf, stage, *_ = env
    client.post("/ports/assign", data={"csrf": csrf, "port": "lan5", "network": "home"})
    cfg, _ = stage.load()
    assert cfg.network("srv").ports == ["lan4"] and cfg.network("home").ports == ["lan3", "lan5"]


def test_cannot_strand_a_network(env):
    client, csrf, stage, *_ = env
    r = client.post("/ports/assign", data={"csrf": csrf, "port": "lan2", "network": ""})
    assert r.status_code == 400 and "only port of network" in r.text
    assert not stage.staged_path.exists()


def test_invalid_add_is_refused_and_not_saved(env):
    client, csrf, stage, *_ = env
    r = client.post("/ports/add", data={"csrf": csrf, "name": "lan7", "mac": "02:00:00:00:00:01"})
    assert r.status_code == 400 and "used twice" in r.text
    assert not stage.staged_path.exists()


def test_csrf_is_required(env):
    client, _, stage, *_ = env
    r = client.post("/ports/assign", data={"csrf": "wrong", "port": "lan6", "network": "srv"})
    assert r.status_code == 403 and not stage.staged_path.exists()


def test_cross_origin_post_is_refused(env):
    client, csrf, stage, *_ = env
    r = client.post("/ports/assign", data={"csrf": csrf, "port": "lan6", "network": "srv"},
                    headers={"origin": "https://evil.example"})
    assert r.status_code == 403


def test_apply_confirm_flow(env):
    client, csrf, stage, priv, _ = env
    client.post("/ports/assign", data={"csrf": csrf, "port": "lan6", "network": "srv"})
    r = client.post("/changes/apply", data={"csrf": csrf}, follow_redirects=False)
    assert r.headers["location"] == "/changes/pending"
    page = client.get("/changes/pending").text
    assert "Keep this change?" in page and 'http-equiv="refresh"' in page
    client.post("/changes/confirm", data={"csrf": csrf})
    assert "Applied" in client.get("/changes/pending").text
    assert not stage.staged_path.exists()
    assert priv.calls.count("apply") == 1 and priv.calls.count("confirm") == 1


def test_confirm_kept_with_a_failed_initramfs_still_clears_the_staged_copy(env):
    """confirm exits 1 when the config was kept but update-initramfs failed: the change IS the running
    config, so the staged copy goes, and the audit line says why."""
    client, csrf, stage, priv, _ = env
    client.post("/ports/assign", data={"csrf": csrf, "port": "lan6", "network": "srv"})
    client.post("/changes/apply", data={"csrf": csrf})
    priv.confirm_failures = ["update-initramfs -u failed: no space"]
    client.post("/changes/confirm", data={"csrf": csrf})
    assert not stage.staged_path.exists()


def test_apply_refused_shows_why_and_keeps_staged(env):
    client, csrf, stage, priv, _ = env
    priv.refuse = "nft refused the ruleset: oops"
    client.post("/ports/assign", data={"csrf": csrf, "port": "lan6", "network": "srv"})
    r = client.post("/changes/apply", data={"csrf": csrf})
    assert r.status_code == 400 and "nft refused" in r.text
    assert stage.staged_path.exists()


def test_rollback_keeps_staged_change(env):
    client, csrf, stage, priv, _ = env
    client.post("/ports/assign", data={"csrf": csrf, "port": "lan6", "network": "srv"})
    client.post("/changes/apply", data={"csrf": csrf})
    client.post("/changes/rollback", data={"csrf": csrf})
    assert "Rolled back" in client.get("/changes/pending").text
    assert stage.staged_path.exists()


def test_nothing_to_apply(env):
    client, csrf, _, priv, _ = env
    client.post("/changes/apply", data={"csrf": csrf})
    assert "apply" not in priv.calls


def test_discard(env):
    client, csrf, stage, *_ = env
    client.post("/ports/assign", data={"csrf": csrf, "port": "lan6", "network": "srv"})
    client.post("/changes/discard", data={"csrf": csrf})
    assert not stage.staged_path.exists()


def test_viewer_cannot_edit(env):
    client, csrf, stage, *_ = env
    client.post("/users", data={"csrf": csrf, "username": "eve", "password": PASSWORD, "role": "viewer"})
    client.post("/logout", data={"csrf": csrf})
    client.post("/login", data={"username": "eve", "password": PASSWORD})
    csrf2 = csrf_of(client)
    r = client.post("/ports/assign", data={"csrf": csrf2, "port": "lan6", "network": "srv"})
    assert r.status_code == 403 and not stage.staged_path.exists()
    assert client.get("/ports").status_code == 200


def test_security_headers(env):
    client, *_ = env
    h = client.get("/").headers
    assert "default-src 'self'" in h["content-security-policy"] and h["x-frame-options"] == "DENY"


def test_change_own_password(env):
    client, csrf, *_ = env
    assert 'href="/account"' not in client.get("/").text       # no "My account" in the header

    def post(current, new, new2):
        return client.post("/account/password", data={"csrf": csrf, "current_password": current,
                                                      "new_password": new, "new_password2": new2})

    r = post("not the password", "a fresh long pass1", "a fresh long pass1")
    assert r.status_code == 400 and "current password is wrong" in r.text
    r = post(PASSWORD, "a fresh long pass1", "another new pass2")
    assert r.status_code == 400 and "differ" in r.text

    second = TestClient(client.app, base_url="https://swirlgate.test")     # a second live session
    second.post("/login", data={"username": "admin", "password": PASSWORD})
    assert second.get("/account").status_code == 200

    r = post(PASSWORD, "a fresh long pass1", "a fresh long pass1")
    assert r.status_code == 200 and "Password changed" in r.text
    assert client.get("/account").status_code == 200          # this session stays signed in
    assert second.get("/account", follow_redirects=False).headers["location"] == "/login"
    client.post("/logout", data={"csrf": csrf})
    assert client.post("/login", data={"username": "admin", "password": PASSWORD}).status_code == 401
    r = client.post("/login", data={"username": "admin", "password": "a fresh long pass1"},
                    follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/"


def test_password_guesses_are_rate_limited(env):
    client, csrf, *_ = env
    for _ in range(FAIL_LIMIT):
        r = client.post("/account/password", data={"csrf": csrf, "current_password": "guess",
                                                   "new_password": "a fresh long pass1",
                                                   "new_password2": "a fresh long pass1"})
        assert r.status_code == 400, r.status_code
    r = client.post("/account/password", data={"csrf": csrf, "current_password": PASSWORD,
                                               "new_password": "a fresh long pass1",
                                               "new_password2": "a fresh long pass1"})
    assert r.status_code == 429 and "Too many failed attempts" in r.text


def test_correct_password_resets_the_guess_counter(env):
    client, csrf, *_ = env
    for _ in range(FAIL_LIMIT - 1):                       # one short of the limit
        r = client.post("/account/password", data={"csrf": csrf, "current_password": "guess",
                                                   "new_password": "a fresh long pass1",
                                                   "new_password2": "a fresh long pass1"})
        assert r.status_code == 400
    r = client.post("/account/password", data={"csrf": csrf, "current_password": PASSWORD,
                                               "new_password": "a fresh long pass1",
                                               "new_password2": "a fresh long pass1"})
    assert r.status_code == 200 and "Password changed" in r.text
    for _ in range(FAIL_LIMIT):                           # counter was cleared: these all fit
        r = client.post("/account/password", data={"csrf": csrf, "current_password": "guess",
                                                   "new_password": "another long pass2",
                                                   "new_password2": "another long pass2"})
        assert r.status_code == 400, r.status_code
    r = client.post("/account/password", data={"csrf": csrf, "current_password": "guess",
                                               "new_password": "another long pass2",
                                               "new_password2": "another long pass2"})
    assert r.status_code == 429 and "Too many failed attempts" in r.text


def test_viewer_changes_own_password(viewer):
    client, csrf, stage = viewer
    r = client.post("/account/password", data={"csrf": csrf, "current_password": PASSWORD,
                                               "new_password": "a fresh long pass1",
                                               "new_password2": "a fresh long pass1"})
    assert r.status_code == 200 and "Password changed" in r.text


# --- the own-account parts live on /users; viewers keep their own settings -------------------

def test_account_redirects_to_users(env):
    client, *_ = env
    r = client.get("/account", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/users"
    r = client.get("/account?saved=theme", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/users?saved=theme"


def test_a_viewer_gets_200_on_users_and_sees_only_their_own_sections(viewer):
    client, csrf, *_ = viewer
    r = client.get("/users")
    assert r.status_code == 200
    assert '<details class="own">' in r.text
    assert "<summary>Change password</summary>" in r.text
    assert "<summary>Appearance</summary>" in r.text
    assert "<summary>Language</summary>" in r.text
    # no admin parts: no list, no "Add a user", no role/reset forms
    assert "Add a user" not in r.text
    assert 'action="/users"' not in r.text
    assert "/role" not in r.text and "/delete" not in r.text
    assert "Reset</button>" not in r.text


def test_a_viewer_posting_an_admin_users_route_is_still_refused(viewer):
    client, csrf, *_ = viewer
    r = client.post("/users", data={"csrf": csrf, "username": "mallory",
                                    "password": PASSWORD, "role": "admin"})
    assert r.status_code == 403
    r = client.post("/users/1/role", data={"csrf": csrf, "role": "viewer"})
    assert r.status_code == 403


def test_the_users_menu_entry_shows_for_a_viewer(viewer):
    client, *_ = viewer
    page = client.get("/general").text
    assert 'href="/users"' in page.split("<nav class=\"subnav\">")[1]
    assert 'href="/audit"' not in page


def test_sign_out_is_styled_with_the_menu(env):
    """Sign out stays a POST form with CSRF, but it shares one CSS rule with the nav links."""
    client, *_ = env
    header = client.get("/").text.split("<header>")[1].split("</header>")[0]
    assert '<form method="post" action="/logout"' in header and 'name="csrf"' in header
    assert '<button class="nav-button">' in header and 'class="link"' not in header
    css = (Path(__file__).resolve().parent.parent / "swirlgate" / "web" / "static" / "style.css") \
        .read_text(encoding="utf-8")
    assert "header nav a, header nav .nav-button" in css          # one rule for both
    assert "header nav a:hover, header nav .nav-button:hover" in css
    assert "button.link" not in css                               # no separate style for a link-like button


def test_priv_timeout_is_a_shown_error_not_a_crash(monkeypatch):
    # a root helper that does not answer in time must not become a 500: the console reports it
    from swirlgate.web import staging

    monkeypatch.setattr(staging.privsock, "request",
                        lambda argv, input="": (124, "", "swirlgate-priv apply gave no answer within 150 s"))
    code, out = staging.root_priv("apply")
    assert code == 124 and "no answer within" in out["error"]


def test_an_unreachable_root_helper_is_a_shown_error(tmp_path, monkeypatch):
    from swirlgate import privsock
    from swirlgate.web import staging

    real = privsock.request
    monkeypatch.setattr(privsock, "request",
                        lambda argv, input="": real(argv, input, path=tmp_path / "nothing.sock"))
    code, out = staging.root_priv("state")
    assert code == 1 and "not reachable" in out["error"]


def sampler_threads() -> int:
    # other test modules leave a sampler thread behind on purpose, so count rather than look for one
    return sum(1 for t in threading.enumerate() if t.name == "swirlgate-sampler")


def test_the_console_holds_one_sampler_and_starts_only_its_own(tmp_path):
    # Building the app must not start a thread: a test (or a worker) that hands in its own sampler
    # drives it by calling sample(now). The startup event starts only the one create_app made.
    class Recorder(sysinfo.Sampler):
        def __init__(self, root):
            super().__init__(root)
            self.started = False

        def start(self):
            self.started = True

    running = tmp_path / "etc/swirlgate.toml"
    running.parent.mkdir()
    running.write_text(EXAMPLE.read_text())
    mine = Recorder(tmp_path)
    before = sampler_threads()
    for kwargs in ({}, {"sampler": mine}):
        stage = Staging(tmp_path / "console", running=running, priv=FakePriv())
        app = create_app(tmp_path / "console", stage, sys_root=tmp_path, **kwargs)
        assert sampler_threads() == before
    assert app.state.sampler is mine and mine.started is False


def test_the_sampler_create_app_made_starts_with_the_app(tmp_path):
    running = tmp_path / "etc/swirlgate.toml"
    running.parent.mkdir()
    running.write_text(EXAMPLE.read_text())
    stage = Staging(tmp_path / "console", running=running, priv=FakePriv())
    app = create_app(tmp_path / "console", stage, sys_root=tmp_path)
    before = sampler_threads()
    with TestClient(app):                      # startup runs, the sampler starts sampling
        assert sampler_threads() == before + 1


def test_failed_and_throttled_logins_go_to_the_journal(env, capsys):
    """CrowdSec reads these lines (packaging/crowdsec/parsers/swirlgate-console.yaml)."""
    client, csrf, *_ = env
    client.post("/logout", data={"csrf": csrf})
    capsys.readouterr()
    client.post("/login", data={"username": "admin", "password": "wrong guess"})
    assert capsys.readouterr().err.splitlines() == ["login failed src=testclient user=admin"]
    # a name cannot make the line say something else
    client.post("/login", data={"username": "x src=203.0.113.9 user=y", "password": "wrong"})
    assert capsys.readouterr().err.splitlines() == ["login failed src=testclient user=xsrc203.0.113.9usery"]
    client.post("/login", data={"username": "", "password": "wrong"})
    assert capsys.readouterr().err.splitlines() == ["login failed src=testclient"]
    for _ in range(FAIL_LIMIT):
        client.post("/login", data={"username": "admin", "password": "wrong"})
    assert capsys.readouterr().err.splitlines()[-1] == "login throttled src=testclient user=admin"


def test_successful_login_writes_no_line(env, capsys):
    client, csrf, *_ = env
    client.post("/logout", data={"csrf": csrf})
    capsys.readouterr()
    client.post("/login", data={"username": "admin", "password": PASSWORD})
    assert "login" not in capsys.readouterr().err


def test_crowdsec_parser_pattern_matches_the_log_line(capsys):
    """The grok pattern in the shipped parser, as a Python regex (WORD, IP, SWIRLGATE_USER), against
    what log_login writes: a format change on one side without the other fails here."""
    import re
    from pathlib import Path
    from swirlgate.web.app import log_login
    text = (Path(__file__).parent.parent / "packaging/crowdsec/parsers/swirlgate-console.yaml").read_text()
    assert "'^login %{WORD:outcome} src=%{IP:source_ip}(?: user=%{SWIRLGATE_USER:user})?$'" in text
    pattern = re.compile(r"^login (?P<outcome>\w+) src=(?P<ip>[0-9a-fA-F.:]+)(?: user=(?P<user>[A-Za-z0-9._-]{1,64}))?$")
    for outcome, ip, user in [("failed", "203.0.113.9", "admin"), ("throttled", "2001:db8::7", ""),
                              ("failed", "198.51.100.1", "a b=c" * 20)]:
        log_login(outcome, ip, user)
        m = pattern.match(capsys.readouterr().err.strip())
        assert m and m["outcome"] == outcome and m["ip"] == ip


def test_a_slow_apply_shows_its_progress_then_the_countdown(env, monkeypatch):
    """An apply that starts Suricata or Zeek can take many seconds. Past APPLY_WAIT the POST answers with
    a self-refreshing page that shows the step apply writes, and the countdown page comes once the helper
    is done."""
    from swirlgate.web import app as web_app
    monkeypatch.setattr(web_app, "APPLY_WAIT", 0.05)
    client, csrf, stage, priv, _ = env
    priv.apply_gate = threading.Event()
    client.post("/ports/assign", data={"csrf": csrf, "port": "lan6", "network": "srv"})
    r = client.post("/changes/apply", data={"csrf": csrf}, follow_redirects=False)
    assert r.headers["location"] == "/changes/applying"
    root = Path(client.app.state.sys_root)
    prog = root / "var/lib/swirlgate/apply-progress.json"
    prog.parent.mkdir(parents=True, exist_ok=True)
    prog.write_text('{"step": "restart", "detail": "swirlgate-zeek.service"}')
    page = client.get("/changes/applying").text
    assert "Restarting swirlgate-zeek.service." in page and 'http-equiv="refresh" content="1"' in page
    # a second Apply while the first runs only goes back to the progress page
    r = client.post("/changes/apply", data={"csrf": csrf}, follow_redirects=False)
    assert r.headers["location"] == "/changes/applying" and priv.calls.count("apply") == 1
    priv.apply_gate.set()
    for _ in range(100):
        r = client.get("/changes/applying", follow_redirects=False)
        if r.status_code == 303:
            break
        threading.Event().wait(0.02)
    assert r.headers["location"] == "/changes/pending"
    assert "Keep this change?" in client.get("/changes/pending").text


def test_a_slow_apply_that_is_refused_says_why(env, monkeypatch):
    from swirlgate.web import app as web_app
    monkeypatch.setattr(web_app, "APPLY_WAIT", 0.05)
    client, csrf, stage, priv, _ = env
    priv.apply_gate, priv.refuse = threading.Event(), "suricata refused its config: bad rule"
    client.post("/ports/assign", data={"csrf": csrf, "port": "lan6", "network": "srv"})
    client.post("/changes/apply", data={"csrf": csrf}, follow_redirects=False)
    priv.apply_gate.set()
    for _ in range(100):
        r = client.get("/changes/applying", follow_redirects=False)
        if r.status_code != 200 or "Applying" not in r.text:
            break
        threading.Event().wait(0.02)
    assert r.status_code == 400 and "suricata refused" in r.text and stage.staged_path.exists()
    assert client.get("/changes/applying", follow_redirects=False).headers["location"] == "/changes/pending"


def test_status_shows_the_inspection_cards_only_for_add_ons_that_are_on(env):
    import json as _json
    client, csrf, stage, priv, running = env
    assert "Inspection" not in client.get("/").text
    running.write_text(running.read_text() + '\n[suricata]\nenabled = true\nnetworks = ["home"]\n'
                       '\n[zeek]\nenabled = true\nnetworks = ["home"]\n')
    page = client.get("/").text
    assert "Inspection" in page and "no figures yet" in page
    s = Path(client.app.state.sys_root) / "var/lib/swirlgate/addon-summary.json"
    s.parent.mkdir(parents=True, exist_ok=True)
    s.write_text(_json.dumps({"at": 1, "suricata": {"running": True, "alerts_24h": 7, "high": 1, "medium": 2,
                                                    "low": 4, "last_alert": 1795600000, "drop_pct": 0.0,
                                                    "rules": 53586},
                              "zeek": {"processes": 4, "connections_1h": 1234, "hosts_24h": 9,
                                       "log_bytes": 1048576}}))
    page = client.get("/").text
    assert "7 alerts / 24 h" in page and "1 high · 2 medium · 4 low" in page and "53586 rules" in page
    assert "1234 connections / 1 h" in page and "9 devices in 24 h" in page


# --- the CrowdSec card ---------------------------------------------------------------------

CS_FIGURES = {"running": True, "bouncer": True, "banned": 14457, "community": 14454, "console": 1, "local": 2,
              "alerts_24h": 3, "lists": 2, "top_scenario": {"name": "crowdsecurity/ssh-bf", "count": 2},
              "error": None}


def _cs_card(client, figures):
    """The status page with this crowdsec section in the summary, and its CrowdSec card alone."""
    import json as _json
    import re
    s = Path(client.app.state.sys_root) / "var/lib/swirlgate/addon-summary.json"
    s.parent.mkdir(parents=True, exist_ok=True)
    if figures is None:
        s.unlink(missing_ok=True)
    else:
        s.write_text(_json.dumps({"at": 1, "crowdsec": figures}))
    page = client.get("/").text
    m = re.search(r'<div class="card([^"]*)">\s*<div class="label"><a href="/crowdsec">CrowdSec</a></div>(.*?)\n  </div>',
                  page, re.S)
    return page, (m.group(1).strip(), m.group(2)) if m else None


def test_crowdsec_card_absent_without_the_section(env):
    client, csrf, stage, priv, running = env
    page, card = _cs_card(client, CS_FIGURES)
    assert card is None and "Inspection" not in page


def test_crowdsec_card_alone_brings_the_inspection_heading(env):
    client, csrf, stage, priv, running = env
    running.write_text(running.read_text() + "\n[crowdsec]\n")
    page, card = _cs_card(client, None)
    assert "Inspection" in page and card is not None
    assert card[0] == "" and "no figures yet: they come every minute" in card[1]
    main = page.split("<main>")[1]
    assert 'href="/suricata"' not in main and 'href="/zeek"' not in main


def test_crowdsec_card_figures(env):
    client, csrf, stage, priv, running = env
    running.write_text(running.read_text() + "\n[crowdsec]\n")
    _, (cls, body) = _cs_card(client, CS_FIGURES)
    assert cls == ""
    assert "14457 banned" in body and "2 by this box · 3 alerts / 24 h" in body
    assert "top: crowdsecurity/ssh-bf (2)" in body and "14454 from the community, 2 lists" in body
    assert "not running" not in body and "not enforced" not in body


def test_crowdsec_card_engine_down_is_crit(env):
    client, csrf, stage, priv, running = env
    running.write_text(running.read_text() + "\n[crowdsec]\n")
    _, (cls, body) = _cs_card(client, {"running": False, "bouncer": False, "banned": None,
                                       "error": "CrowdSec is not running (crowdsec.service is inactive)"})
    assert cls == "crit" and "not running" in body and "not enforced" not in body


def test_crowdsec_card_bouncer_down_is_warn(env):
    client, csrf, stage, priv, running = env
    running.write_text(running.read_text() + "\n[crowdsec]\n")
    _, (cls, body) = _cs_card(client, CS_FIGURES | {"bouncer": False})
    assert cls == "warn" and "bans are not enforced: the bouncer is not running" in body
    assert "14457 banned" in body


def test_crowdsec_card_missing_figures_and_no_top_scenario(env):
    """A failed metrics call: the counts it carried are a dash; no scenario in 24 h: no top line."""
    client, csrf, stage, priv, running = env
    running.write_text(running.read_text() + "\n[crowdsec]\n")
    _, (cls, body) = _cs_card(client, CS_FIGURES | {"banned": None, "community": None, "lists": None,
                                                    "top_scenario": None, "error": "metrics: refused"})
    assert "— banned" in body and "— from the community, — lists" in body and "top:" not in body


def test_crowdsec_card_scenario_name_is_escaped(env):
    client, csrf, stage, priv, running = env
    running.write_text(running.read_text() + "\n[crowdsec]\n")
    _, (cls, body) = _cs_card(client, CS_FIGURES | {"top_scenario": {"name": "<b>x</b>", "count": 1}})
    assert "<b>x</b>" not in body and "&lt;b&gt;x&lt;/b&gt;" in body


def test_crowdsec_card_comes_after_suricata_and_zeek(env):
    client, csrf, stage, priv, running = env
    running.write_text(running.read_text() + '\n[suricata]\nenabled = true\nnetworks = ["home"]\n'
                       '\n[zeek]\nenabled = true\nnetworks = ["home"]\n\n[crowdsec]\n')
    page = client.get("/").text.split("<main>")[1]
    assert page.index('href="/suricata"') < page.index('href="/zeek"') < page.index('href="/crowdsec"')
