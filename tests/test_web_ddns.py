"""Network → Dynamic DNS: whom the page asks, what it stages, and that the API token goes to the root helper's stdin
and back out of nothing: not a response, not the staged config, not the audit row. The updater's own logic is
swirlgate/ddns.py's (tests/test_ddns.py); the fake helper in tests/web_util.py stands in for it."""
import sqlite3

from tests.web_util import PASSWORD, csrf_of, env, viewer  # noqa: F401,E402

TOKEN = "cf-token-not-real-0123456789"
NAME = "home.example.org"


def _stage(client, csrf, **kw):
    data = {"csrf": csrf, "enabled": "on", "provider": "cloudflare", "name": NAME, "zone": "", "network": ""} | kw
    return client.post("/ddns/settings", data=data, follow_redirects=False)


def test_the_page_is_under_network_with_its_docs_link_and_says_what_is_off(env):
    client, *_ = env
    page = client.get("/ddns").text
    assert "<h1>Dynamic DNS</h1>" in page and 'href="/ddns"' in page and "nothing: dynamic DNS is off" in page
    assert 'href="/docs/guides/ddns/"' in page or "guides/ddns" in page


def test_admin_stages_the_name_and_the_default_provider_stays_out_of_the_file(env):
    client, csrf, stage, *_ = env
    r = _stage(client, csrf)
    assert r.status_code == 303, r.text
    d = stage.load()[0].ddns
    assert (d.name, d.provider, d.zone, d.network) == (NAME, "cloudflare", None, None)
    text = stage.staged_path.read_text()
    assert "[ddns]" in text and f'name = "{NAME}"' in text and "provider" not in text.split("[ddns]")[1]
    assert f'value="{NAME}"' in client.get("/ddns").text


def test_zone_and_uplink_are_kept_and_switching_off_removes_the_section(env):
    client, csrf, stage, *_ = env
    uplink = next(n.name for n in stage.load()[0].networks if n.gateway)
    r = _stage(client, csrf, zone="example.org", network=uplink)
    assert r.status_code == 303, r.text
    d = stage.load()[0].ddns
    assert d.zone == "example.org" and d.network == uplink
    r = client.post("/ddns/settings", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303 and stage.load()[0].ddns is None


def test_bad_settings_are_refused_with_the_reason_and_nothing_is_staged(env):
    client, csrf, stage, *_ = env
    for kw, word in (({"name": "Home"}, "ddns.name"), ({"name": ""}, "give the name"), ({"zone": "example.net"}, "ddns.zone"),
                     ({"provider": "nonesuch"}, "ddns.provider"), ({"network": "nonesuch"}, "ddns.network")):
        r = _stage(client, csrf, **kw)
        assert r.status_code == 400 and word in r.text, (kw, r.text[:300])
    assert stage.load()[0].ddns is None


def test_a_viewer_sees_the_status_but_has_no_forms_and_cannot_post(viewer):
    client, csrf, stage = viewer[:3]
    page = client.get("/ddns").text
    assert "Applied" in page and 'action="/ddns/token"' not in page and 'action="/ddns/update"' not in page
    for path in ("/ddns/settings", "/ddns/token", "/ddns/token/remove", "/ddns/update"):
        assert client.post(path, data={"csrf": csrf, "token": TOKEN, "enabled": "on", "name": NAME}).status_code in (302, 303, 403)
    assert stage.load()[0].ddns is None


def test_the_status_comes_from_the_helper(env):
    client, csrf, stage, priv, _ = env
    priv.ddns.update({"enabled": True, "name": NAME, "provider": "cloudflare", "local": "203.0.113.9", "secret_set": True,
                      "state": {"ok": True, "address": "203.0.113.9", "checked_at": 1_900_000_000}})
    page = client.get("/ddns").text
    assert NAME in page and "203.0.113.9" in page and "Replace token" in page and "Remove token" in page
    priv.ddns["state"] = {"ok": False, "error": "Cloudflare refused the token (HTTP 403)", "attempt_at": 1_900_000_100}
    assert "Cloudflare refused the token (HTTP 403)" in client.get("/ddns").text


def test_a_private_uplink_address_is_explained(env):
    client, csrf, stage, priv, _ = env
    priv.ddns.update({"enabled": True, "name": NAME, "provider": "cloudflare", "local": "100.64.0.2", "secret_set": True,
                      "problem": "100.64.0.2 is a shared (carrier-grade NAT) address: the uplink has no public address of its own"})
    page = client.get("/ddns").text
    assert "carrier-grade NAT" in page and "The name cannot be kept" in page


def test_a_helper_that_does_not_answer_is_said(env):
    client, csrf, stage, priv, _ = env
    priv.ddns_fail = "boom"
    assert "The root helper did not answer" in client.get("/ddns").text


def test_the_token_goes_to_the_helper_and_is_never_shown_staged_or_audited(env):
    client, csrf, stage, priv, _ = env
    r = client.post("/ddns/token", data={"csrf": csrf, "token": TOKEN})
    assert r.status_code == 200 and "the token is stored on this box" in r.text and TOKEN not in r.text
    assert priv.ddns["secret_set"] is True
    assert TOKEN not in client.get("/ddns").text
    assert "ddns-secret" in priv.calls and priv.inputs[-1] == ("ddns-secret", TOKEN + "\n")
    staged = stage.staged_path.read_text() if stage.staged_path.exists() else ""
    assert TOKEN not in staged
    audit = client.get("/audit").text
    assert "ddns.token" in audit and TOKEN not in audit
    db = sqlite3.connect(client.app.state.state_dir / "swirlgate.db")
    assert TOKEN not in str(db.execute("select * from audit").fetchall())


def test_the_token_is_checked_and_can_be_removed(env):
    client, csrf, stage, priv, _ = env
    assert client.post("/ddns/token", data={"csrf": csrf, "token": ""}).status_code == 400
    r = client.post("/ddns/token", data={"csrf": csrf, "token": "has a space 0123456789"})
    assert r.status_code == 400 and "8-256 characters" in r.text and "has a space" not in r.text
    assert priv.ddns["secret_set"] is False
    client.post("/ddns/token", data={"csrf": csrf, "token": TOKEN})
    r = client.post("/ddns/token/remove", data={"csrf": csrf})
    assert r.status_code == 200 and "removed" in r.text and priv.ddns["secret_set"] is False


def test_update_now_asks_the_helper_and_shows_the_result(env):
    client, csrf, stage, priv, _ = env
    priv.ddns.update({"enabled": True, "name": NAME, "provider": "cloudflare", "local": "198.51.100.7", "secret_set": True})
    r = client.post("/ddns/update", data={"csrf": csrf})
    assert r.status_code == 200 and "checked against the provider" in r.text and "198.51.100.7" in r.text
    assert "ddns-update" in priv.calls


def test_update_now_reports_a_failure_and_a_missing_apply(env):
    client, csrf, stage, priv, _ = env
    r = client.post("/ddns/update", data={"csrf": csrf})
    assert r.status_code == 400 and "apply the [ddns] settings first" in r.text
    priv.ddns.update({"enabled": True, "name": NAME, "provider": "cloudflare", "local": "198.51.100.7"})
    priv.ddns_update_state = {"ok": False, "error": "Cloudflare answered HTTP 502", "attempt_at": 1}
    r = client.post("/ddns/update", data={"csrf": csrf})
    assert r.status_code == 400 and "Cloudflare answered HTTP 502" in r.text


def test_every_post_needs_the_csrf_token(env):
    client, *_ = env
    for path in ("/ddns/settings", "/ddns/token", "/ddns/token/remove", "/ddns/update"):
        r = client.post(path, data={"csrf": "wrong", "token": TOKEN, "name": NAME, "enabled": "on"}, follow_redirects=False)
        assert r.status_code in (400, 403), path
