"""The chosen theme reaches every console page, and the account form sets it.

base.html writes `data-theme` for light, dark, terminal and graphite; Auto writes nothing (the browser decides).
POST /account/theme: csrf + origin, any signed-in role, own account only; an unknown value gets 400
and the page says so. Not staged, not audited.
"""
from swirlgate import db
from fastapi.testclient import TestClient

from tests.web_util import PASSWORD, csrf_of, env, viewer  # noqa: F401


def set_theme(client, csrf, theme):
    return client.post("/account/theme", data={"csrf": csrf, "theme": theme},
                       follow_redirects=False)


def test_a_user_who_picked_light_gets_data_theme_on_every_page(env):
    client, csrf, *_ = env
    assert set_theme(client, csrf, "light").status_code == 303
    for path in ("/", "/account"):
        assert '<html lang="en" data-theme="light">' in client.get(path).text


def test_auto_writes_no_attribute(env):
    client, csrf, *_ = env
    assert '<html lang="en">' in client.get("/account").text
    set_theme(client, csrf, "dark")
    assert '<html lang="en" data-theme="dark">' in client.get("/account").text
    set_theme(client, csrf, "auto")
    assert '<html lang="en">' in client.get("/account").text
    assert 'data-theme' not in client.get("/account").text.split("</head>")[0]


def test_the_choice_survives_a_new_session(env):
    client, csrf, *_ = env
    set_theme(client, csrf, "light")
    client.post("/logout", data={"csrf": csrf})
    client.post("/login", data={"username": "admin", "password": PASSWORD})
    assert '<html lang="en" data-theme="light">' in client.get("/").text


def test_a_viewer_can_set_their_own_theme(viewer):
    client, csrf, *_ = viewer
    assert set_theme(client, csrf, "dark").status_code == 303
    assert '<html lang="en" data-theme="dark">' in client.get("/").text


def test_the_post_without_csrf_is_refused(env):
    client, *_ = env
    r = client.post("/account/theme", data={"theme": "light"})
    assert r.status_code == 403
    assert '<html lang="en">' in client.get("/account").text


def test_the_post_from_another_origin_is_refused(env):
    client, csrf, *_ = env
    r = client.post("/account/theme", data={"csrf": csrf, "theme": "light"},
                    headers={"origin": "https://elsewhere.test"})
    assert r.status_code == 403


def test_an_unknown_value_gets_400_and_the_page_says_so(env):
    client, csrf, *_ = env
    r = set_theme(client, csrf, "neon")
    assert r.status_code == 400
    assert "Auto, Light, Dark, Terminal or Graphite" in r.text
    assert '<html lang="en">' in client.get("/account").text   # nothing changed


def test_one_users_choice_does_not_change_another_s(viewer):
    """eve (from the viewer fixture) picks dark; a second client, signed in as admin, picks light.
    Each page carries its own user's choice, and the stored themes stay apart."""
    eve, eve_csrf, stage, *_ = viewer
    assert '<html lang="en">' in eve.get("/").text                    # eve starts at auto
    set_theme(eve, eve_csrf, "dark")
    assert '<html lang="en" data-theme="dark">' in eve.get("/").text
    admin = TestClient(eve.app, base_url="https://swirlgate.test")
    admin.post("/login", data={"username": "admin", "password": PASSWORD})
    set_theme(admin, csrf_of(admin), "light")
    assert '<html lang="en" data-theme="light">' in admin.get("/").text
    assert '<html lang="en" data-theme="dark">' in eve.get("/account").text
    conn = db.connect(stage.state)
    themes = dict(conn.execute("SELECT username, theme FROM users").fetchall())
    assert themes == {"admin": "light", "eve": "dark"}


def test_the_login_page_stays_auto(env):
    client, csrf, *_ = env
    set_theme(client, csrf, "light")
    client.post("/logout", data={"csrf": csrf})
    assert '<html lang="en">' in client.get("/login").text


def test_the_header_toggle_posts_both_themes_and_comes_back(env):
    """The header carries one form with a light and a dark button (CSS shows one); back_to brings the
    user to the page they clicked on."""
    client, csrf, *_ = env
    page = client.get("/firewall").text
    header = page.split("</header>")[0]
    assert 'action="/account/theme"' in header
    assert 'name="theme" value="light"' in header and 'name="theme" value="dark"' in header
    assert 'name="back_to" value="/firewall"' in header
    r = client.post("/account/theme", data={"csrf": csrf, "theme": "light", "back_to": "/firewall"},
                    follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/firewall"
    assert '<html lang="en" data-theme="light">' in client.get("/firewall").text


def test_back_to_never_leaves_the_console(env):
    client, csrf, *_ = env
    for target in ("https://elsewhere.test/", "//elsewhere.test/", "/\\elsewhere.test", "users"):
        r = client.post("/account/theme", data={"csrf": csrf, "theme": "dark", "back_to": target},
                        follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == "/users?saved=theme", target


def test_terminal_is_offered_on_the_users_page_and_reaches_every_page(env):
    client, csrf, *_ = env
    assert 'name="theme" value="terminal"' in client.get("/users").text
    assert set_theme(client, csrf, "terminal").status_code == 303
    for path in ("/", "/firewall", "/users"):
        assert '<html lang="en" data-theme="terminal">' in client.get(path).text
    assert 'name="theme" value="terminal" checked' in client.get("/users").text


def test_graphite_is_offered_on_the_users_page_and_reaches_every_page(env):
    client, csrf, *_ = env
    assert 'name="theme" value="graphite"' in client.get("/users").text
    assert set_theme(client, csrf, "graphite").status_code == 303
    for path in ("/", "/firewall", "/users"):
        assert '<html lang="en" data-theme="graphite">' in client.get(path).text
    assert 'name="theme" value="graphite" checked' in client.get("/users").text
