"""The Add-ons page. Routes:
  GET  /addons                    every add-on from `priv("addons")`: title, summary, installed or not, versions
  POST /addons/{name}/install     priv("addon-install", name)  (admin, CSRF, check_origin) → 303 /addons
  POST /addons/{name}/remove      priv("addon-remove", name)   (admin, CSRF, check_origin) → 303 /addons
A refused call (exit code 2) re-renders the page with status 400 and the error. Both POSTs are audited
as addon.install / addon.remove with the name as detail. An installed add-on links to its own page
(/suricata for Suricata).
"""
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
    assert "MCP access for AI clients and the brain" in page and 'action="/addons/ai/install"' in page
    r = client.post("/addons/ai/install", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303 and ("addon-install", "ai") in priv.calls
    page = client.get("/addons").text
    assert ai_addon.on and '<a href="/brain">AI</a>' in page and 'action="/addons/ai/remove"' in page
    audit = client.get("/audit").text
    assert "addon.install" in audit and ">ai<" in audit


def test_a_refused_ai_remove_says_what_uses_it(env, ai_addon):
    client, csrf, stage, priv, _ = env
    priv.ai_in_use = "the AI add-on is in use: 1 MCP token (revoke it on Add-ons → MCP)"
    r = client.post("/addons/ai/remove", data={"csrf": csrf})
    assert r.status_code == 400 and "the AI add-on is in use: 1 MCP token" in r.text
    assert ai_addon.on and "addon.remove" in client.get("/audit").text
