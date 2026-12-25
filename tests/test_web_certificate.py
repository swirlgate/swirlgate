"""System → Certificate: whom the page asks, what it stages, and that the DNS API token goes to the
root helper's stdin and back out of nothing — not a response, not the staged config, not the audit row.

The verbs' own logic is swirlgate/console_cert.py's (tests/test_console_tls.py); the fake helper in
tests/web_util.py stands in for it. Host names are under example.net.
"""
import sqlite3

from swirlgate import config
from tests.web_util import env, viewer  # noqa: F401,E402

TOKEN = "cf-token-not-real-0123456789"


def _stage(client, csrf, **kw):
    data = {"csrf": csrf, "tls": "acme", "name": "fw.example.net", "provider": "cloudflare",
            "email": "", "cert": "", "key": ""} | kw
    return client.post("/certificate/settings", data=data, follow_redirects=False)


def test_the_page_is_under_system_and_reads_the_helper(env):
    client, *_ = env
    page = client.get("/certificate").text
    assert "<h1>Certificate</h1>" in page and 'href="/certificate"' in page
    assert "The self-signed certificate made at install" in page and "CN=gw-test" in page
    assert "Valid until" in page and "3650 day(s) left" in page
    assert "none yet" not in page                          # self-signed with no attempt: no row


def test_the_names_of_the_certificate_and_its_addresses_are_listed(env):
    client, _, _, priv, _ = env
    row = client.get("/certificate").text.split("Valid for", 1)[1].split("</tr>", 1)[0]
    assert "<code>gw-test</code>, <code>192.0.2.1</code>, <code>2001:db8:0:10::1</code>" in row
    priv.cert["cert"].update(names=[], addresses=[])
    row = client.get("/certificate").text.split("Valid for", 1)[1].split("</tr>", 1)[0]
    assert "<code>" not in row and "—" in row


def test_a_certificate_made_again_for_new_names_is_said_on_the_page_and_after_renew_now(env):
    client, csrf, _, priv, _ = env
    priv.cert["last"] = {"ok": True, "action": "renamed", "at": 1795253471, "ok_at": 1795253471}
    assert "was made again for the box" in client.get("/certificate").text
    priv.cert_renew = {"ok": True, "action": "renamed", "error": None}
    page = client.post("/certificate/renew", data={"csrf": csrf}).text
    assert "with the same key; the console restarts" in page and "asks once more to trust it" in page


def test_admin_stages_acme_and_the_defaults_stay_out_of_the_file(env):
    client, csrf, stage, priv, _ = env
    r = _stage(client, csrf)
    assert r.status_code == 303, r.text
    c = stage.load()[0].console
    assert (c.tls, c.name, c.provider, c.staging, c.email) == ("acme", "fw.example.net", "cloudflare", False, None)
    text = stage.staged_path.read_text()
    assert "[console]" in text and 'tls = "acme"' in text and "provider" not in text
    page = client.get("/certificate").text
    assert 'value="fw.example.net"' in page and '<option value="acme" selected>' in page


def test_staging_and_email_and_file_mode(env):
    client, csrf, stage, *_ = env
    _stage(client, csrf, staging="on", email="ops@example.net")
    c = stage.load()[0].console
    assert c.staging is True and c.email == "ops@example.net"
    # switching to a file drops the acme-only keys instead of failing on them
    r = _stage(client, csrf, tls="file", cert="/srv/certs/c.pem", key="/srv/certs/k.pem")
    assert r.status_code == 303, r.text
    c = stage.load()[0].console
    assert (c.tls, c.cert, c.key, c.staging, c.email) == ("file", "/srv/certs/c.pem", "/srv/certs/k.pem", False, None)
    # and back to self-signed with no name: no section at all
    r = _stage(client, csrf, tls="self-signed", name="")
    assert r.status_code == 303 and stage.load()[0].console is None


def test_refusals_say_what_config_says(env):
    client, csrf, stage, *_ = env
    assert _stage(client, csrf, name="").status_code == 400                       # acme needs a name
    r = _stage(client, csrf, name="Not A Name")
    assert r.status_code == 400 and "fully qualified" in r.text
    r = _stage(client, csrf, tls="file", cert="", key="")
    assert r.status_code == 400 and "console.cert" in r.text
    r = _stage(client, csrf, tls="bogus")
    assert r.status_code == 400
    assert stage.load()[0].console is None


def test_the_token_goes_to_stdin_and_nowhere_else(env):
    client, csrf, stage, priv, _ = env
    _stage(client, csrf)
    r = client.post("/certificate/token", data={"csrf": csrf, "token": TOKEN})
    assert r.status_code == 200 and "the token is stored on this box" in r.text
    assert TOKEN not in r.text
    assert ("acme-secret", "cloudflare") in priv.calls
    assert priv.inputs[-1] == ("acme-secret", TOKEN + "\n")
    assert TOKEN not in stage.staged_path.read_text()
    assert TOKEN not in client.get("/certificate").text
    assert "set (for cloudflare)" in client.get("/certificate").text
    audit = client.get("/audit").text
    assert "cert.token" in audit and TOKEN not in audit
    db = sqlite3.connect(client.app.state.state_dir / "swirlgate.db")
    assert TOKEN not in str(db.execute("select * from audit").fetchall())


def test_a_bad_token_is_refused_and_an_empty_one_is_asked_for(env):
    client, csrf, *_ = env
    r = client.post("/certificate/token", data={"csrf": csrf, "token": "has space"})
    assert r.status_code == 400 and "has space" not in r.text
    r = client.post("/certificate/token", data={"csrf": csrf, "token": "  "})
    assert r.status_code == 400 and "type the token" in r.text


def test_the_token_can_be_removed(env):
    client, csrf, stage, priv, _ = env
    client.post("/certificate/token", data={"csrf": csrf, "token": TOKEN})
    r = client.post("/certificate/token/remove", data={"csrf": csrf})
    assert r.status_code == 200 and "the token is removed from this box" in r.text
    assert priv.inputs[-1] == ("acme-secret", "\n") and priv.cert["secret_set"] is False


def test_renew_now_asks_the_helper_and_says_the_console_restarts(env):
    client, csrf, stage, priv, _ = env
    r = client.post("/certificate/renew", data={"csrf": csrf})
    assert r.status_code == 200 and "A certificate was issued and is in use" in r.text
    assert "you stay signed in" in r.text and "cert-renew" in priv.calls
    assert "cert.renew" in client.get("/audit").text
    priv.cert_renew = {"ok": True, "action": "current", "error": None}
    assert "Nothing was due" in client.post("/certificate/renew", data={"csrf": csrf}).text


def test_a_failed_renewal_shows_why_and_the_status_keeps_the_last_good_time(env):
    client, csrf, stage, priv, _ = env
    priv.cert_renew = {"ok": False, "action": "failed", "error": "Some challenges have failed."}
    r = client.post("/certificate/renew", data={"csrf": csrf})
    assert r.status_code == 400 and "Some challenges have failed." in r.text
    priv.cert.update(mode="acme", name="fw.example.net", secret_set=True, secret_provider="cloudflare",
                     last={"ok": False, "action": "failed", "at": 1795253471, "ok_at": 1795000000,
                           "error": "Some challenges have failed."})
    page = client.get("/certificate").text
    assert "Failed" in page and "The last good one" in page and "keeps serving the certificate it had" in page
    assert "set (for cloudflare)" in page


def test_missing_packages_and_an_expiring_certificate_are_said(env):
    client, _, _, priv, _ = env
    priv.cert.update(mode="acme", missing=["certbot", "python3-certbot-dns-cloudflare"])
    priv.cert["cert"]["days_left"] = 5
    page = client.get("/certificate").text
    assert "apt install certbot python3-certbot-dns-cloudflare" in page and "5 day(s) left" in page
    priv.cert["cert"]["days_left"] = -1
    assert "expired" in client.get("/certificate").text


def test_a_helper_that_does_not_answer_still_renders(env):
    client, _, _, priv, _ = env
    priv.cert_fail = "the helper died"
    r = client.get("/certificate")
    assert r.status_code == 200 and "did not answer" in r.text


def test_viewers_see_the_status_but_have_no_forms_and_cannot_post(viewer):
    client, csrf, *_ = viewer[:3]
    page = client.get("/certificate").text
    assert "In use now" in page and "action=\"/certificate/token\"" not in page and "action=\"/certificate/renew\"" not in page
    for path in ("/certificate/settings", "/certificate/token", "/certificate/token/remove", "/certificate/renew"):
        assert client.post(path, data={"csrf": csrf, "token": TOKEN}).status_code in (302, 303, 403)


def test_a_post_without_csrf_or_from_another_origin_is_refused(env):
    client, csrf, stage, priv, _ = env
    assert client.post("/certificate/renew", data={"csrf": "wrong"}).status_code in (400, 403)
    assert "cert-renew" not in priv.calls
    r = client.post("/certificate/renew", data={"csrf": csrf}, headers={"Origin": "https://evil.example"})
    assert r.status_code == 403 and "cert-renew" not in priv.calls


def test_sessions_survive_the_console_restarting_onto_a_new_certificate(env):
    """The restart that loads a new certificate is a new process on the same state directory: the
    session is a row in its SQLite database, so the browser's cookie still works."""
    from fastapi.testclient import TestClient
    from swirlgate.web.app import create_app
    client, csrf, stage, priv, _ = env
    state_dir = client.app.state.state_dir
    restarted = TestClient(create_app(state_dir, stage, sys_root=client.app.state.sys_root),
                           base_url="https://swirlgate.test", cookies=client.cookies)
    assert restarted.get("/certificate").status_code == 200
    assert "<h1>Certificate</h1>" in restarted.get("/certificate").text


def test_config_lists_the_console_tls_modes():
    assert config.CONSOLE_TLS == ("self-signed", "acme", "file")


def test_a_file_with_another_key_says_the_brain_must_be_switched_off_and_on(env):
    client, _, _, priv, _ = env
    page = client.get("/certificate").text
    assert "The brain&#39;s agent pins the console&#39;s public key" in page or "The brain's agent pins the console's public key" in page
    assert "must be switched off and on again" not in page.split("<h2>Settings</h2>")[0]           # nothing to say about the applied mode
    priv.cert.update(mode="file", own_key=False)
    assert "is not the console&#39;s own, so a brain that was switched on before must be switched off and on again" in client.get("/certificate").text \
        or "is not the console's own, so a brain that was switched on before must be switched off and on again" in client.get("/certificate").text
    priv.cert["own_key"] = True
    assert "that was switched on before must be switched off and on again" not in client.get("/certificate").text
