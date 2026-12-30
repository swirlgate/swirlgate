"""The chosen theme and mode reach every console page, and the account form sets them.

base.html writes `data-theme` for terminal and graphite and `data-mode` for light and dark; the swirlgate theme
and the auto mode write nothing (the page's own look, the browser's choice).
POST /account/theme: csrf + origin, any signed-in role, own account only; an unknown value gets 400
and the page says so. Not staged, not audited.
"""
import pytest

from swirlgate import db
from fastapi.testclient import TestClient

from tests.web_util import PASSWORD, csrf_of, env, viewer  # noqa: F401

PLAIN = '<html lang="en">'


def set_mode(client, csrf, mode):
    return client.post("/account/theme", data={"csrf": csrf, "mode": mode}, follow_redirects=False)


def set_both(client, csrf, theme, mode):
    return client.post("/account/theme", data={"csrf": csrf, "theme": theme, "mode": mode}, follow_redirects=False)


def test_a_user_who_picked_light_gets_data_mode_on_every_page(env):
    client, csrf, *_ = env
    assert set_mode(client, csrf, "light").status_code == 303
    for path in ("/", "/account"):
        assert '<html lang="en" data-mode="light">' in client.get(path).text


def test_swirlgate_and_auto_write_no_attribute(env):
    client, csrf, *_ = env
    assert PLAIN in client.get("/account").text
    set_mode(client, csrf, "dark")
    assert '<html lang="en" data-mode="dark">' in client.get("/account").text
    set_both(client, csrf, "swirlgate", "auto")
    head = client.get("/account").text.split("</head>")[0]
    assert PLAIN in head and "data-theme" not in head and "data-mode" not in head


def test_every_theme_in_every_mode_reaches_every_page(env):
    client, csrf, *_ = env
    for theme, t_attr in (("swirlgate", ""), ("terminal", ' data-theme="terminal"'), ("graphite", ' data-theme="graphite"')):
        for mode, m_attr in (("auto", ""), ("light", ' data-mode="light"'), ("dark", ' data-mode="dark"')):
            assert set_both(client, csrf, theme, mode).status_code == 303
            for path in ("/", "/firewall", "/users"):
                assert f'<html lang="en"{t_attr}{m_attr}>' in client.get(path).text, (theme, mode, path)
            page = client.get("/users").text
            assert f'name="theme" value="{theme}" checked' in page and f'name="mode" value="{mode}" checked' in page
            assert page.count(" checked>") >= 2


def test_the_users_page_offers_three_themes_and_three_modes(env):
    client, *_ = env
    page = client.get("/users").text
    for theme in ("swirlgate", "terminal", "graphite"):
        assert f'name="theme" value="{theme}"' in page
    for mode in ("auto", "light", "dark"):
        assert f'name="mode" value="{mode}"' in page
    assert 'name="theme" value="light"' not in page and 'name="theme" value="auto"' not in page


def test_the_choice_survives_a_new_session(env):
    client, csrf, *_ = env
    set_both(client, csrf, "graphite", "light")
    client.post("/logout", data={"csrf": csrf})
    client.post("/login", data={"username": "admin", "password": PASSWORD})
    assert '<html lang="en" data-theme="graphite" data-mode="light">' in client.get("/").text


def test_a_viewer_can_set_their_own_appearance(viewer):
    client, csrf, *_ = viewer
    assert set_both(client, csrf, "terminal", "dark").status_code == 303
    assert '<html lang="en" data-theme="terminal" data-mode="dark">' in client.get("/").text


def test_the_post_without_csrf_is_refused(env):
    client, *_ = env
    r = client.post("/account/theme", data={"mode": "light"})
    assert r.status_code == 403
    assert PLAIN in client.get("/account").text


def test_the_post_from_another_origin_is_refused(env):
    client, csrf, *_ = env
    r = client.post("/account/theme", data={"csrf": csrf, "mode": "light"},
                    headers={"origin": "https://elsewhere.test"})
    assert r.status_code == 403


def test_an_unknown_value_gets_400_and_the_page_says_so(env):
    client, csrf, *_ = env
    r = set_both(client, csrf, "neon", "light")
    assert r.status_code == 400 and "Theme: choose Swirlgate, Terminal or Graphite." in r.text
    r = set_both(client, csrf, "graphite", "neon")
    assert r.status_code == 400 and "Mode: choose Auto, Light or Dark." in r.text
    r = client.post("/account/theme", data={"csrf": csrf, "theme": "light"}, follow_redirects=False)
    assert r.status_code == 400                                   # light is a mode now, not a theme
    r = client.post("/account/theme", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 400 and "choose a theme or a mode" in r.text
    assert PLAIN in client.get("/account").text                   # nothing changed, not even the good half


def test_one_users_choice_does_not_change_another_s(viewer):
    """eve (from the viewer fixture) picks graphite in the dark; a second client, signed in as admin, picks light.
    Each page carries its own user's choice, and the stored values stay apart."""
    eve, eve_csrf, stage, *_ = viewer
    assert PLAIN in eve.get("/").text                             # eve starts at swirlgate, auto
    set_both(eve, eve_csrf, "graphite", "dark")
    assert '<html lang="en" data-theme="graphite" data-mode="dark">' in eve.get("/").text
    admin = TestClient(eve.app, base_url="https://swirlgate.test")
    admin.post("/login", data={"username": "admin", "password": PASSWORD})
    set_mode(admin, csrf_of(admin), "light")
    assert '<html lang="en" data-mode="light">' in admin.get("/").text
    assert '<html lang="en" data-theme="graphite" data-mode="dark">' in eve.get("/account").text
    conn = db.connect(stage.state)
    stored = {row["username"]: (row["theme"], row["mode"]) for row in conn.execute("SELECT username, theme, mode FROM users")}
    assert stored == {"admin": ("swirlgate", "light"), "eve": ("graphite", "dark")}


def test_the_sign_in_page_has_the_look_this_browser_last_had(env):
    """Nobody is signed in on that page, so the look comes from a cookie the appearance post and the sign-in leave;
    signing out keeps it."""
    client, csrf, *_ = env
    set_both(client, csrf, "graphite", "light")
    assert client.cookies.get("swirlgate_look") == "graphite.light.en"
    client.post("/logout", data={"csrf": csrf})
    assert '<html lang="en" data-theme="graphite" data-mode="light">' in client.get("/login").text
    wrong = client.post("/login", data={"username": "admin", "password": "not the password"})
    assert wrong.status_code == 401 and 'data-theme="graphite" data-mode="light"' in wrong.text


def test_a_browser_that_never_signed_in_gets_the_plain_sign_in_page(env):
    client, csrf, *_ = env
    set_both(client, csrf, "terminal", "dark")
    stranger = TestClient(client.app, base_url="https://swirlgate.test")
    assert PLAIN in stranger.get("/login").text


def test_signing_in_brings_the_users_own_look_to_the_browser(env):
    """A browser that had no look of its own: after the sign-in its cookie names this user's."""
    client, csrf, *_ = env
    set_both(client, csrf, "terminal", "dark")
    other = TestClient(client.app, base_url="https://swirlgate.test")
    other.post("/login", data={"username": "admin", "password": PASSWORD})
    assert other.cookies.get("swirlgate_look") == "terminal.dark.en"
    r = client.post("/account/theme", data={"csrf": csrf, "mode": "light"}, follow_redirects=False)
    cookie = r.headers["set-cookie"]
    assert "swirlgate_look=terminal.light.en" in cookie and "HttpOnly" in cookie and "Secure" in cookie
    assert "samesite=lax" in cookie.lower()


def test_a_look_cookie_that_names_nothing_known_is_the_plain_page(env):
    client, csrf, *_ = env
    client.post("/logout", data={"csrf": csrf})
    for value in ("neon.dark", "graphite", "graphite.neon", 'x"><script>.dark', "", "light.graphite", "terminal.dark.extra"):
        stranger = TestClient(client.app, base_url="https://swirlgate.test")
        stranger.cookies.set("swirlgate_look", value)
        assert PLAIN in stranger.get("/login").text, value


def test_the_header_toggle_changes_the_mode_keeps_the_theme_and_comes_back(env):
    """The header carries one form with a light and a dark button (CSS shows one). It sends the mode alone, so
    the user's theme stays; back_to brings the user to the page they clicked on."""
    client, csrf, *_ = env
    set_both(client, csrf, "graphite", "dark")
    header = client.get("/firewall").text.split("</header>")[0]
    assert 'action="/account/theme"' in header
    assert 'name="mode" value="light"' in header and 'name="mode" value="dark"' in header
    assert 'name="theme"' not in header
    assert 'name="back_to" value="/firewall"' in header
    r = client.post("/account/theme", data={"csrf": csrf, "mode": "light", "back_to": "/firewall"},
                    follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/firewall"
    assert '<html lang="en" data-theme="graphite" data-mode="light">' in client.get("/firewall").text


def test_back_to_never_leaves_the_console(env):
    client, csrf, *_ = env
    for target in ("https://elsewhere.test/", "//elsewhere.test/", "/\\elsewhere.test", "users"):
        r = client.post("/account/theme", data={"csrf": csrf, "mode": "dark", "back_to": target},
                        follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == "/users?saved=theme", target


@pytest.mark.parametrize("field,sent", [("theme", "graphite\r\nSet-Cookie: x=1"), ("mode", "dark; Path=/x"), ("theme", "nope")])
def test_a_word_that_is_in_neither_list_never_reaches_the_look_cookie(env, field, sent):
    client, csrf, *_ = env
    r = client.post("/account/theme", data={"csrf": csrf, field: sent}, follow_redirects=False)
    assert r.status_code == 400
    assert "swirlgate_look" not in r.headers.get("set-cookie", "") and "x=1" not in r.headers.get("set-cookie", "")


def test_the_pages_before_the_sign_in_are_in_the_language_this_browser_last_had(env):
    client, csrf, *_ = env
    assert client.post("/account/language", data={"csrf": csrf, "language": "tr"}, follow_redirects=False).status_code == 303
    assert client.cookies.get("swirlgate_look").endswith(".tr")
    client.post("/logout", data={"csrf": csrf_of(client)})
    page = client.get("/login").text
    assert '<html lang="tr"' in page             # the words need the compiled catalogue: tests/test_web_i18n.py
    stranger = TestClient(client.app, base_url="https://swirlgate.test")
    assert '<html lang="en"' in stranger.get("/login").text                     # another browser: no cookie, English
    stranger.cookies.set("swirlgate_look", "graphite.dark")                     # a cookie of the earlier shape still gives its look
    old = stranger.get("/login").text
    assert 'data-theme="graphite"' in old and '<html lang="en"' in old
