"""System → Notifications: the page's routes, its two halves, and its one secret.

The verbs (`notify-status`, `notify-test`, `notify-test NAME`, `notify-secret NAME`) belong to
swirlgate/priv.py and swirlgate/notify.py; the console only calls them through the root helper, so
the fake helper in tests/web_util.py stands in for them the way it does for `blockfeed-status` and
`ipsec-psk`. What is checked here is the page's own job: whom it asks, what it stages, and that a
token that arrives from a browser goes to the helper's stdin and back out of nothing — not a
response, not the staged config, not the audit row.

Addresses and names come from the documentation ranges and the repo's own fixtures; the "token" is
a string of the right shape and nothing more.
"""
import re
from pathlib import Path

from tests.web_util import PASSWORD, env, viewer, was  # noqa: F401,E402

ROOT = Path(__file__).resolve().parents[1]

# a bot token's shape, and nothing real; the tests below are about it never coming back
TOKEN = "1234567890:AAExample-token-never-real"

STATE = {"channels": {
    "phone": {"last_success": "2030-01-02T14:00:00Z", "last_error": None, "last_error_at": None,
              "sent": 7, "dropped": 0, "suppressed": 1, "secret": True},
    "hook": {"last_success": None,
             "last_error": "HTTP 502 from https://example.net/hook", "last_error_at": "2030-01-02T14:30:00Z",
             "sent": 0, "dropped": 2, "suppressed": 0, "secret": False}},
    "spool_dropped": 3, "spool": 4}


def _stage_channels(stage, priv):
    """Two channels in the staged config (a telegram and a webhook) and the helper's state for them."""
    cfg, _ = stage.load()
    from swirlgate.config import Notify
    cfg.notify = [Notify(name="phone", kind="telegram", chat="-100200300"),
                  Notify(name="hook", kind="webhook", url="https://example.net/hook",
                         min_severity="info", events=["system", "actions"], enabled=False)]
    stage.save(cfg)
    priv.nt = {"channels": {name: dict(rec) for name, rec in STATE["channels"].items()},
               "spool_dropped": STATE["spool_dropped"], "spool": STATE["spool"]}
    priv.nt_secrets = {"phone"}


def _add(client, csrf, **kw):
    data = {"name": "phone", "kind": "telegram", "chat": "-100200300", "url": "",
            "min_severity": "warn", "events": ["system", "actions", "brain"], "enabled": "on"}
    return client.post("/notifications/add", data={"csrf": csrf} | (kw or data), follow_redirects=False)


def test_admin_stages_a_telegram_and_a_webhook_channel(env):
    client, csrf, stage, priv, _ = env
    r = _add(client, csrf)
    assert r.status_code == 303, r.text
    assert stage.load()[0].notify[0].name == "phone"
    assert client.post("/notifications/add", data={
        "csrf": csrf, "name": "hook", "kind": "webhook", "chat": "",
        "url": "http://192.0.2.9:8080/hook", "min_severity": "urgent",
        "events": ["actions"], "enabled": "on"}, follow_redirects=False).status_code == 303
    hook = stage.load()[0].notify[1]
    assert (hook.kind, hook.url, hook.min_severity, hook.events, hook.enabled) == \
        ("webhook", "http://192.0.2.9:8080/hook", "urgent", ["actions"], True)
    assert "[[notify]]" in stage.staged_path.read_text()
    page = client.get("/notifications").text
    assert "phone" in page and "192.0.2.9" in page and "No channels yet" not in page
    # a channel with no state yet (the helper has never sent through it) still shows, with blanks
    assert "not set" in page


def test_the_live_half_comes_from_the_helper(env):
    client, csrf, stage, priv, _ = env
    _stage_channels(stage, priv)
    page = client.get("/notifications").text
    assert "2030-01-02" in page                       # the telegram channel's last success
    assert "HTTP 502 from https://example.net/hook" in page
    assert "sent 7" in page and "suppressed 1" in page
    assert "The spool holds 4 message(s) now." in page
    assert "3 message(s) were dropped because the spool was full." in page
    assert "Turned off" in page                        # the webhook channel is disabled
    # the secret is reported as a fact, never as a value
    assert "Replace secret" in page and "Set secret" in page and TOKEN not in page
    assert "200300" in page                            # the chat id is a setting, shown back


def test_the_helper_not_answering_is_said(env):
    client, csrf, stage, priv, _ = env
    _stage_channels(stage, priv)
    priv.nt_fail = "the root helper is not reachable"
    page = client.get("/notifications").text
    assert "The root helper did not answer" in page and "phone" in page
    assert "sent 0" in page                            # the config's channels still show


def test_edit_and_delete_stage(env):
    client, csrf, stage, priv, _ = env
    _stage_channels(stage, priv)
    r = client.post("/notifications/phone/edit", data={
        "csrf": csrf, "was": was(stage, "notify", "phone"), "kind": "telegram", "chat": "100200300", "url": "",
        "min_severity": "urgent", "events": ["brain"], "enabled": ""}, follow_redirects=False)
    assert r.status_code == 303, r.text
    phone = next(c for c in stage.load()[0].notify if c.name == "phone")
    assert (phone.chat, phone.min_severity, phone.events, phone.enabled) == \
        ("100200300", "urgent", ["brain"], False)
    # kind webhook: the chat field goes, the url belongs
    r = client.post("/notifications/hook/edit", data={
        "csrf": csrf, "was": was(stage, "notify", "hook"), "kind": "webhook", "chat": "100200300", "url": "https://example.net/other",
        "min_severity": "warn", "events": ["system"], "enabled": "on"}, follow_redirects=False)
    assert r.status_code == 303, r.text
    hook = next(c for c in stage.load()[0].notify if c.name == "hook")
    assert (hook.chat, hook.url, hook.enabled) == (None, "https://example.net/other", True)
    assert client.post("/notifications/phone/delete", data={"csrf": csrf},
                       follow_redirects=False).status_code == 303
    assert [c.name for c in stage.load()[0].notify] == ["hook"]
    assert client.post("/notifications/phone/delete", data={"csrf": csrf}).status_code == 400


def test_a_refused_channel_is_not_staged_and_says_why(env):
    client, csrf, stage, priv, _ = env
    for kw, why in (({"name": "Phone!"}, "notify[0].name"),
                    ({"name": "phone", "kind": "telegram", "chat": "@chan"}, "notify[0].chat"),
                    ({"name": "phone", "kind": "webhook", "chat": "", "url": "http://example.net/h"},
                     "notify[0].url"),
                    ({"name": "phone", "min_severity": "high"}, "notify[0].min_severity"),
                    ({"name": "phone", "events": ["nope"]}, "notify[0].events")):
        r = _add(client, csrf, **kw)
        assert r.status_code == 400, (kw, r.text)
        assert why in r.text, (kw, r.text)
    assert not stage.staged_path.exists()              # none of it was staged
    # the page's own check, before config.validate: a name is needed, and it may not be used twice
    assert "name the channel" in _add(client, csrf, name="").text
    _add(client, csrf)
    assert "already exists" in _add(client, csrf).text
    assert "no channel named &#39;nope&#39;" in client.post("/notifications/nope/test", data={"csrf": csrf}).text


def test_send_test_calls_the_verb(env):
    client, csrf, stage, priv, _ = env
    _stage_channels(stage, priv)
    r = client.post("/notifications/phone/test", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 200
    assert "test message is on its way" in r.text
    assert ("notify-test", "phone") in priv.calls
    assert ("notify-test", "phone", TOKEN) not in priv.calls
    assert "sent 7" in r.text
    assert "notify.test" in client.get("/audit").text and "phone" in client.get("/audit").text
    priv.nt_test = {"error": "no notification channel 'phone' in the applied configuration"}
    r = client.post("/notifications/phone/test", data={"csrf": csrf})
    assert r.status_code == 400 and "in the applied configuration" in r.text


def test_the_secret_goes_to_stdin_and_never_comes_back(env):
    client, csrf, stage, priv, _ = env
    _stage_channels(stage, priv)
    before = stage.staged_path.read_text()
    r = client.post("/notifications/hook/secret", data={"csrf": csrf, "secret": TOKEN},
                    follow_redirects=False)
    assert r.status_code == 200, r.text
    assert "stored on this box" in r.text and TOKEN not in r.text
    assert priv.inputs == [("notify-secret", TOKEN + "\n")]
    assert ("notify-secret", "hook") in priv.calls and (TOKEN,) not in priv.calls
    assert stage.staged_path.read_text() == before and TOKEN not in before
    # every answer the page can give, and every page that shows what it did
    texts = [client.get("/notifications").text, client.get("/audit").text, client.get("/changes").text,
             client.get("/").text, client.get("/history").text]
    for part in texts:
        assert TOKEN not in part, part[:200]
    audit = client.get("/audit").text
    assert "notify.secret" in audit and "hook" in audit and TOKEN not in audit
    # the row holds the channel name and nothing else: no token, no path to a file holding it
    row = re.search(r"<code>notify\.secret</code></td><td>([^<]*)</td>", audit)
    assert row and row[1].strip() == "hook"
    # an empty secret is refused before the helper is asked, and a refused one says the helper's reason
    n = len(priv.inputs)
    assert client.post("/notifications/hook/secret", data={"csrf": csrf, "secret": "  "}).status_code == 400
    assert len(priv.inputs) == n
    r = client.post("/notifications/gone/secret", data={"csrf": csrf, "secret": TOKEN})
    assert r.status_code == 400 and "no channel named &#39;gone&#39;" in r.text and TOKEN not in r.text


def test_the_secret_can_be_removed_from_the_page(env):
    client, csrf, stage, priv, _ = env
    _stage_channels(stage, priv)
    page = client.get("/notifications").text
    # only a channel that has a secret offers the button
    assert page.count("Remove secret") == 1 and 'action="/notifications/phone/secret/remove"' in page
    r = client.post("/notifications/phone/secret/remove", data={"csrf": csrf})
    assert r.status_code == 200 and "removed from this box" in r.text
    assert priv.inputs == [("notify-secret", "\n")] and ("notify-secret", "phone") in priv.calls
    assert "phone" not in priv.nt_secrets and "Remove secret" not in client.get("/notifications").text
    audit = client.get("/audit").text
    row = re.search(r"<code>notify\.secret</code></td><td>([^<]*)</td>", audit)
    assert row and row[1].strip() == "phone (removed)"
    # a channel the config does not have, a missing CSRF token
    assert client.post("/notifications/gone/secret/remove", data={"csrf": csrf}).status_code == 400
    assert client.post("/notifications/phone/secret/remove", data={"csrf": "x"}).status_code in (400, 403)


def test_viewer_sees_the_list_without_forms_and_is_refused_every_post(viewer):
    client, csrf, stage = viewer
    _stage_channels(stage, stage.priv)
    page = client.get("/notifications").text
    assert "phone" in page and "HTTP 502" in page and "sent 7" in page
    for action in ("Add a channel", "Send test", "Set secret", "Delete", "Save"):
        assert action not in page
    assert 'action="/notifications' not in page
    for url, data in (("/notifications/add", {"name": "phone", "kind": "telegram", "chat": "1"}),
                      ("/notifications/phone/edit", {"kind": "telegram", "chat": "1"}),
                      ("/notifications/phone/delete", {}),
                      ("/notifications/phone/test", {}),
                      ("/notifications/phone/secret", {"secret": TOKEN}),
                      ("/notifications/phone/secret/remove", {})):
        r = client.post(url, data={"csrf": csrf, **data})
        assert r.status_code == 403, url
        assert TOKEN not in r.text
    assert stage.priv.calls.count("notify-secret") == 0
    assert "Remove secret" not in page


def test_the_nav_and_the_group(env):
    """The three lines a page needs to appear, checked without a running console (as in
    test_web_mdns): the group after Backup, the System sub-menu's link, the module registered."""
    from swirlgate.web import app as webapp
    assert webapp.group_of("/notifications") == "system"
    assert webapp.group_of("/notifications/phone/secret") == "system"
    base = (Path(webapp.__file__).parent / "templates" / "base.html").read_text()
    assert '("/notifications", "Notifications")' in base
    assert base.index('("/backup", "Backup")') < base.index('("/notifications", "Notifications")')
    pages = (Path(webapp.__file__).parent / "pages.py").read_text()
    assert "pages_notify.register(app)" in pages
    template = (Path(webapp.__file__).parent / "templates" / "notify.html").read_text()
    assert 'action="/notifications/add"' in template and 'name="secret"' in template


def test_the_page_links_from_the_system_menu(env):
    client, *_ = env
    sub = client.get("/backup").text.split('<nav class="subnav">')[1].split("</nav>")[0]
    assert 'href="/notifications"' in sub


def test_the_telegram_help_line_is_there(env):
    """The line under the form: what a message may hold and who carries it."""
    client, csrf, *_ = env
    page = client.get("/notifications").text
    assert ("Messages can contain device names and addresses, and they are delivered by "
            "Telegram's servers.") in page


# --- every visible string goes through gettext, and the shipped catalog knows it -------------------

def _asked_by_the_template() -> set[str]:
    """What notify.html asks the catalog for, in the shape the catalog keys it ({{ x }} -> %(x)s)."""
    text = (ROOT / "swirlgate" / "web" / "templates" / "notify.html").read_text(encoding="utf-8")
    asked = set()
    for body in re.findall(r"{% trans %}(.*?){% endtrans %}|{% trans [^%]*%}(.*?){% endtrans %}",
                           text, re.S):
        s = " ".join((body[0] or body[1]).split())
        if "{{" in s:
            s = s.replace("%", "%%")
        asked.add(re.sub(r"\{\{\s*(\w+)\s*\}\}", r"%(\1)s", s))
    return asked


def test_every_string_the_page_asks_for_is_in_the_catalog():
    """A tr user must not read English here: each sentence the template wraps has a msgid."""
    from tools.msgfmt import parse_po
    catalog = set(parse_po((ROOT / "swirlgate/web/locale/tr/LC_MESSAGES/swirlgate.po")
                            .read_text(encoding="utf-8"))) - {""}
    assert _asked_by_the_template() - catalog == set()


def test_a_tr_user_reads_the_page_in_turkish(env, tmp_path, monkeypatch):
    """The repo's own tr catalog over the page. The two lines the routes hand over (the test's
    answer and the secret's) are the route's own sentences and stay English, as the Networks
    page's refusals do."""
    import subprocess
    import sys
    from swirlgate.web import app as web_app

    d = tmp_path / "locale"
    lc_dir = d / "tr" / "LC_MESSAGES"
    lc_dir.mkdir(parents=True, exist_ok=True)
    src = ROOT / "swirlgate/web/locale/tr/LC_MESSAGES/swirlgate.po"
    r = subprocess.run([sys.executable, str(ROOT / "tools/msgfmt.py"), str(src),
                        str(lc_dir / "swirlgate.mo")], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    monkeypatch.setattr(web_app, "LOCALE_DIR", d)
    monkeypatch.setattr(web_app, "_catalogs", {})

    client, csrf, stage, priv, _ = env
    _stage_channels(stage, priv)
    assert client.post("/account/language", data={"csrf": csrf, "language": "tr"},
                       follow_redirects=False).status_code == 303
    page = client.get("/notifications").text
    assert "<h1>Bildirimler</h1>" in page and "<h1>Notifications</h1>" not in page
    assert ">Sil<" in page and ">Ekle<" in page and ">Kaydet<" in page
    assert "Kanal</th>" in page and "Sır</th>" in page
    assert "Son hata</th>" in page and "Son başarı</th>" in page
    assert "Telegram'ın sunucuları" in page
    assert "notify-secret" not in page and "notify-test" not in page   # the verbs are not words on the page


def test_two_tabs_cannot_overwrite_a_channel(env):
    client, csrf, stage, priv, _ = env
    _stage_channels(stage, priv)
    opened = was(stage, "notify", "phone")                       # both tabs opened the form here
    mine = {"csrf": csrf, "was": opened, "kind": "telegram", "chat": "100200300", "min_severity": "urgent",
            "events": ["brain"], "enabled": "on"}
    assert client.post("/notifications/phone/edit", data=mine, follow_redirects=False).status_code == 303
    r = client.post("/notifications/phone/edit", data={**mine, "min_severity": "info"})
    assert r.status_code == 400 and "changed since the page was loaded" in r.text
    assert next(c for c in stage.load()[0].notify if c.name == "phone").min_severity == "urgent"
    assert client.post("/notifications/phone/edit", data={**mine, "was": ""}).status_code == 400


def test_a_channels_forms_stay_folded_under_its_row(env):
    client, csrf, stage, priv, _ = env
    _stage_channels(stage, priv)
    page = client.get("/notifications").text
    rows = page.split('<tr class="edit">')[1:]
    assert len(rows) == 2
    for row in rows:
        row = row.split("</tr>")[0]
        folded = row.split("<details>")[1].split("</details>")[0]
        assert "<details open" not in row and "<summary>Edit " in folded
        assert folded.count('action="/notifications/') >= 2          # the settings and the secret
        assert folded.count('type="password"') == 1                  # one place to type the secret


def test_a_channels_two_buttons_share_one_line(env):
    client, csrf, stage, priv, _ = env
    _stage_channels(stage, priv)
    page = client.get("/notifications").text
    cell = page.split('action="/notifications/phone/test"')[0].rsplit("<td>", 1)[1]
    assert '<div class="actions">' in cell
    after = page.split('action="/notifications/phone/test"')[1].split("</td>")[0]
    assert 'action="/notifications/phone/delete" class="inline"' in after


def test_the_edit_forms_carry_the_digest(env):
    client, csrf, stage, priv, _ = env
    _stage_channels(stage, priv)
    assert f'name="was" value="{was(stage, "notify", "phone")}"' in client.get("/notifications").text
