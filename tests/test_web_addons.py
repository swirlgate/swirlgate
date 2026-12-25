"""The Add-ons page. Routes:
  GET  /addons                    every add-on from `priv("addons")`: title, summary, installed or not, versions
  POST /addons/{name}/install     priv("addon-install", name)  (admin, CSRF, check_origin) → 303 /addons
  POST /addons/{name}/remove      priv("addon-remove", name)   (admin, CSRF, check_origin) → 303 /addons, or the page
                                  itself when the helper names data that stays
  POST /addons/{name}/remove-data priv("addon-remove-data", name), the signed-in name on stdin
A refused call (exit code 2) re-renders the page with status 400 and the error. Install and remove
are audited as addon.install / addon.remove with the name as detail; the helper audits a deletion. An installed add-on links to its own page
(/suricata for Suricata).
"""
import pytest

from tests.test_web_i18n import real_tr  # noqa: F401
from tests.web_util import env, viewer  # noqa: F401


def test_list_not_installed(env):
    client, *_ = env
    r = client.get("/addons")
    assert r.status_code == 200 and "Suricata" in r.text and "Not installed" in r.text
    assert 'action="/addons/suricata/install"' in r.text


def test_install_then_shows_version_and_link(env):
    client, csrf, stage, priv, _ = env
    r = client.post("/addons/suricata/install", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/addons"
    assert ("addon-install", "suricata") in priv.calls
    page = client.get("/addons").text
    assert "1:7.0.10-1" in page and 'href="/suricata"' in page and 'action="/addons/suricata/remove"' in page
    assert "addon.install" in client.get("/audit").text


def test_refused_install(env):
    client, csrf, *_ = env
    r = client.post("/addons/netcat/install", data={"csrf": csrf})
    assert r.status_code == 400 and "no add-on named" in r.text


def test_remove(env):
    client, csrf, stage, priv, _ = env
    client.post("/addons/suricata/install", data={"csrf": csrf})
    client.post("/addons/suricata/remove", data={"csrf": csrf})
    assert ("addon-remove", "suricata") in priv.calls
    assert "Not installed" in client.get("/addons").text


def test_viewer_cannot_install(viewer):
    client, csrf, stage = viewer
    assert client.get("/addons").status_code == 200
    assert client.post("/addons/suricata/install", data={"csrf": csrf}).status_code == 403


def test_nav_has_addons(env):
    client, *_ = env
    assert 'href="/addons"' in client.get("/").text


# --- the sub-menu offers only the pages of add-ons that are installed -----------------------

def test_submenu_with_none_one_and_all_installed(env):
    client, csrf, stage, priv, _ = env

    def links():
        page = client.get("/addons").text.split('<nav class="subnav">')[1].split("</nav>")[0]
        return {u: f'href="{u}"' in page for u in ("/addons", "/suricata", "/zeek", "/crowdsec")}

    assert links() == {"/addons": True, "/suricata": False, "/zeek": False, "/crowdsec": False}
    priv.installed.add("zeek")
    assert links() == {"/addons": True, "/suricata": False, "/zeek": True, "/crowdsec": False}
    priv.installed.update({"suricata", "crowdsec"})
    assert links() == {"/addons": True, "/suricata": True, "/zeek": True, "/crowdsec": True}


def test_the_cache_holds_the_answer_but_an_install_busts_it(env, monkeypatch):
    """The menu is on every page, so one helper call covers ~10 s; the install post answers at once."""
    from swirlgate.web import app as web_app
    client, csrf, stage, priv, _ = env
    monkeypatch.setattr(web_app, "ADDONS_CACHE_SECS", 10)
    before = len([c for c in priv.calls if c == "addons"])   # env's first page load filled the cache
    client.get("/")
    client.get("/networks")
    client.get("/")
    assert len([c for c in priv.calls if c == "addons"]) == before   # root was not asked again
    client.post("/addons/suricata/install", data={"csrf": csrf})
    assert 'href="/suricata"' in client.get("/addons").text


def test_a_helper_error_keeps_the_last_menu(env, monkeypatch):
    """A failed `addons` call must not hide every installed add-on for the cache period: the last
    answer stays."""
    from swirlgate.web import app as web_app
    client, csrf, stage, priv, _ = env
    client.post("/addons/suricata/install", data={"csrf": csrf})
    assert 'href="/suricata"' in client.get("/addons").text
    monkeypatch.setattr(web_app, "ADDONS_CACHE_SECS", -1)          # every page asks again
    real = stage.priv
    monkeypatch.setattr(stage, "priv", lambda verb, *a, **k:
                        (1, {"error": "helper down"}) if verb == "addons" else real(verb, *a, **k))
    assert 'href="/suricata"' in client.get("/addons").text.split("<nav class=\"subnav\">")[1]


# --- the AI add-on is listed with the others -------------------------------------------------

def test_ai_is_listed_and_installs_like_the_others(env, ai_addon):
    client, csrf, stage, priv, _ = env
    ai_addon.on = False
    page = client.get("/addons").text
    assert "MCP access for AI clients" in page and 'action="/addons/ai/install"' in page
    r = client.post("/addons/ai/install", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303 and ("addon-install", "ai") in priv.calls
    page = client.get("/addons").text
    assert ai_addon.on and '<a href="/mcp-tokens">AI</a>' in page and 'action="/addons/ai/remove"' in page
    audit = client.get("/audit").text
    assert "addon.install" in audit and ">ai<" in audit


def test_a_refused_ai_remove_says_what_uses_it(env, ai_addon):
    client, csrf, stage, priv, _ = env
    priv.ai_in_use = "the AI add-on is in use: 1 MCP token (revoke it on Add-ons → MCP)"
    r = client.post("/addons/ai/remove", data={"csrf": csrf})
    assert r.status_code == 400 and "the AI add-on is in use: 1 MCP token" in r.text
    assert ai_addon.on and "addon.remove" in client.get("/audit").text


def _answers_kept(monkeypatch, priv, kept):
    original = type(priv).__call__

    def call(self, verb, *args, input=None):
        if verb == "addon-remove":
            self.calls.append((verb, *args))
            self.installed.discard(args[0])
            return 0, {"name": args[0], "installed": False, "kept": kept}
        return original(self, verb, *args, input=input)
    monkeypatch.setattr(type(priv), "__call__", call)


def test_a_removal_that_leaves_data_says_where(env, monkeypatch):
    client, csrf, stage, priv, _ = env
    client.post("/addons/crowdsec/install", data={"csrf": csrf})
    _answers_kept(monkeypatch, priv, ["/etc/crowdsec", "/var/lib/crowdsec"])
    r = client.post("/addons/crowdsec/remove", data={"csrf": csrf})
    assert r.status_code == 200
    assert "Its settings and data stay on this box: /etc/crowdsec, /var/lib/crowdsec." in r.text
    assert "apt autoremove" in r.text
    assert "Not installed" in r.text


def test_a_removal_that_leaves_nothing_redirects_as_before(env, monkeypatch):
    client, csrf, stage, priv, _ = env
    client.post("/addons/crowdsec/install", data={"csrf": csrf})
    _answers_kept(monkeypatch, priv, [])
    r = client.post("/addons/crowdsec/remove", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/addons"


def test_the_notice_is_in_turkish(env, monkeypatch, real_tr):
    from tests.test_web_i18n import set_language
    client, csrf, stage, priv, _ = env
    set_language(client, csrf, "tr")
    client.post("/addons/crowdsec/install", data={"csrf": csrf})
    _answers_kept(monkeypatch, priv, ["/etc/crowdsec"])
    r = client.post("/addons/crowdsec/remove", data={"csrf": csrf})
    assert "Ayarları ve verileri bu kutuda kalır: /etc/crowdsec." in r.text


# --- remove and also delete its data: a question first, the deletion only on the second POST ----------------

PATHS = ["/etc/swirlgate/openvpn", "/etc/openvpn"]


def asked(priv):
    return [c[0] if isinstance(c, tuple) else c for c in priv.calls]


def test_the_remove_form_offers_the_choice_to_installed_add_ons_with_data(env):
    client, csrf, stage, priv, _ = env
    client.post("/addons/suricata/install", data={"csrf": csrf})
    page = client.get("/addons").text
    assert 'name="delete_data"' in page and "Delete its data" in page


def test_the_builtin_add_on_offers_no_data_deletion(env, ai_addon):
    client, csrf, *_ = env
    client.post("/addons/ai/install", data={"csrf": csrf})
    assert 'action="/addons/ai/remove"' in client.get("/addons").text
    assert client.get("/addons").text.count('name="delete_data"') == 0


def test_choosing_deletion_only_asks_and_lists_what_exists_here(env):
    client, csrf, stage, priv, _ = env
    client.post("/addons/crowdsec/install", data={"csrf": csrf})
    priv.data_paths = ["/etc/crowdsec", "/var/lib/crowdsec", "/etc/swirlgate/sources/crowdsec"]
    r = client.post("/addons/crowdsec/remove", data={"csrf": csrf, "delete_data": "1"})
    assert r.status_code == 200
    for p in priv.data_paths:
        assert f"<code>{p}</code>" in r.text
    assert "decisions database" in r.text and "enrolment" in r.text and "Secrets stored for this add-on" in r.text
    assert 'action="/addons/crowdsec/remove-data"' in r.text and "Remove and delete its data" in r.text
    assert "addon-remove" not in asked(priv) and "addon-remove-data" not in asked(priv)
    assert "Installed" in client.get("/addons").text                      # nothing was removed yet


@pytest.mark.parametrize("name,words", [("openvpn", "certificate authority"), ("ipsec", "pre-shared keys"),
                                        ("suricata", "rules that were downloaded"), ("zeek", "Zeek's logs"),
                                        ("crowdsec", "decisions database")])
def test_each_add_on_says_in_plain_words_what_is_lost(env, name, words):
    client, csrf, stage, priv, _ = env
    priv.installed.add(name)
    r = client.post(f"/addons/{name}/remove", data={"csrf": csrf, "delete_data": "1"})
    assert words in r.text


def test_the_second_post_deletes_and_reports_what_went(env):
    client, csrf, stage, priv, _ = env
    priv.installed.add("openvpn")
    priv.data_paths = PATHS
    r = client.post("/addons/openvpn/remove-data", data={"csrf": csrf})
    assert r.status_code == 200 and "is removed." in r.text and "Deleted: /etc/swirlgate/openvpn, /etc/openvpn." in r.text
    assert ("addon-remove-data", "openvpn") in priv.calls and ("addon-remove", "openvpn") not in priv.calls
    verb, who = priv.inputs[-1]
    assert verb == "addon-remove-data" and who.endswith("\n") and who.strip() and "/" not in who   # the signed-in name
    assert "Not installed" in r.text


def test_a_path_that_could_not_be_deleted_is_named_and_the_removal_stands(env):
    client, csrf, stage, priv, _ = env
    priv.installed.add("zeek")
    priv.data_paths = ["/opt/zeek"]
    priv.data_left = [{"path": "/opt/zeek/logs", "why": "is a mount point: left alone"}]
    r = client.post("/addons/zeek/remove-data", data={"csrf": csrf})
    assert "is removed." in r.text and "These could not be deleted" in r.text
    assert "<code>/opt/zeek/logs</code> — is a mount point: left alone" in r.text


def test_a_configuration_that_still_uses_the_add_on_refuses_at_the_question_and_at_the_deletion(env):
    client, csrf, stage, priv, _ = env
    priv.installed.add("openvpn")
    priv.data_blocked = "the running configuration still has [openvpn]: take it out"
    r = client.post("/addons/openvpn/remove", data={"csrf": csrf, "delete_data": "1"})
    assert r.status_code == 400 and "still has [openvpn]" in r.text and "remove-data" not in r.text
    r = client.post("/addons/openvpn/remove-data", data={"csrf": csrf})
    assert r.status_code == 400 and "still has [openvpn]" in r.text


def test_the_plain_remove_never_deletes_data(env):
    client, csrf, stage, priv, _ = env
    priv.installed.add("openvpn")
    client.post("/addons/openvpn/remove", data={"csrf": csrf})
    assert "addon-remove-data" not in asked(priv) and "addon-data" not in asked(priv)


def test_the_deletion_needs_the_csrf_token_and_the_same_origin(env):
    client, csrf, stage, priv, _ = env
    priv.installed.add("openvpn")
    assert client.post("/addons/openvpn/remove-data", data={"csrf": "wrong"}).status_code == 403
    assert client.post("/addons/openvpn/remove-data", data={"csrf": csrf},
                       headers={"origin": "https://evil.example"}).status_code == 403
    assert "addon-remove-data" not in asked(priv)


def test_a_viewer_can_neither_ask_nor_delete(viewer):
    client, csrf, stage = viewer
    assert client.post("/addons/openvpn/remove", data={"csrf": csrf, "delete_data": "1"}).status_code == 403
    assert client.post("/addons/openvpn/remove-data", data={"csrf": csrf}).status_code == 403
    assert 'name="delete_data"' not in client.get("/addons").text


def test_the_question_and_the_result_are_in_turkish(env, real_tr):
    from tests.test_web_i18n import set_language
    client, csrf, stage, priv, _ = env
    set_language(client, csrf, "tr")
    priv.installed.add("openvpn")
    priv.data_paths = PATHS
    q = client.post("/addons/openvpn/remove", data={"csrf": csrf, "delete_data": "1"}).text
    assert "kaldırılsın ve verileri silinsin mi?" in q and "sertifika otoritesi" in q and "Kaldır ve verilerini sil" in q
    r = client.post("/addons/openvpn/remove-data", data={"csrf": csrf}).text
    assert "kaldırıldı." in r and "Silinenler: /etc/swirlgate/openvpn, /etc/openvpn." in r


def test_the_helper_is_told_who_switched_the_brain(env):
    client, csrf, _, priv, _ = env
    client.post("/addons/brain/install", data={"csrf": csrf})
    client.post("/addons/brain/remove", data={"csrf": csrf})
    assert [i for i in priv.inputs if i[0].startswith("addon-")] == [("addon-install", "admin\n"), ("addon-remove", "admin\n")]
