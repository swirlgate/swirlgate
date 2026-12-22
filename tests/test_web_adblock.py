"""The Adblock page. Routes:
  GET  /adblock                       feeds, never-block list, build status
  POST /adblock/allow                 allow: whitespace- or newline-separated names
  POST /adblock/feeds/add             name, url — or preset (fills both)
  POST /adblock/feeds/{name}/delete
  POST /adblock/feeds/{name}/toggle   flip a feed on/off
  POST /adblock/update                run the daily blocklist job now (priv: blocklist-update)
"""
import json

from swirlgate import blocklist
from tests.web_util import env, viewer  # noqa: F401


def test_page(env):
    client, *_ = env
    r = client.get("/adblock")
    assert r.status_code == 200 and "Feeds" in r.text and "never been built" in r.text


def test_allow(env):
    client, csrf, stage, *_ = env
    r = client.post("/adblock/allow", data={"csrf": csrf, "allow": "cdn.example.com"},
                    follow_redirects=False)
    assert r.status_code == 303
    assert stage.load()[0].dns.allow == ["cdn.example.com"]
    r = client.post("/adblock/allow", data={"csrf": csrf, "allow": "bad!domain"})
    assert r.status_code == 400 and "dns.allow" in r.text
    client.post("/adblock/allow", data={"csrf": csrf, "allow": "cdn.example.com\nads.example.net"},
                follow_redirects=False)
    page = client.get("/adblock").text                   # the textarea round-trips one name per line
    assert '<textarea name="allow"' in page and "cdn.example.com\nads.example.net" in page


def test_feed_forms(env):
    client, csrf, stage, *_ = env
    r = client.post("/adblock/feeds/add", data={"csrf": csrf, "name": "Main",
                                                "url": "https://lists.example/a.txt"},
                    follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/adblock"
    feeds = stage.load()[0].dns.feed
    assert [(f.name, f.url, f.enabled) for f in feeds] == [("main", "https://lists.example/a.txt", True)]
    r = client.post("/adblock/feeds/add", data={"csrf": csrf, "name": "Main",
                                                "url": "https://lists.example/b.txt"})
    assert r.status_code == 400 and "already exists" in r.text
    r = client.post("/adblock/feeds/add", data={"csrf": csrf, "name": "b", "url": "http://insecure.example/x"})
    assert r.status_code == 400 and "dns.feed" in r.text
    r = client.post("/adblock/feeds/add", data={"csrf": csrf, "name": "Bad Name!",
                                                "url": "https://lists.example/c.txt"})
    assert r.status_code == 400 and "dns.feed" in r.text
    post = lambda url, **kw: client.post(url, data={"csrf": csrf}, follow_redirects=False, **kw)
    assert post("/adblock/feeds/main/toggle").status_code == 303
    assert stage.load()[0].dns.feed[0].enabled is False
    assert post("/adblock/feeds/nope/toggle").status_code == 400
    assert post("/adblock/feeds/main/delete").status_code == 303
    assert stage.load()[0].dns.feed == []
    assert post("/adblock/feeds/main/delete").status_code == 400


def test_add_feed_by_preset(env):
    client, csrf, stage, *_ = env
    r = client.post("/adblock/feeds/add", data={"csrf": csrf, "preset": "stevenblack"},
                    follow_redirects=False)
    assert r.status_code == 303
    f = stage.load()[0].dns.feed[-1]
    assert f.name == "stevenblack" and f.url == blocklist.PRESETS["stevenblack"][1]
    r = client.post("/adblock/feeds/add", data={"csrf": csrf, "name": "two", "preset": "oisd-small"},
                    follow_redirects=False)
    assert r.status_code == 303
    f = stage.load()[0].dns.feed[-1]
    assert f.name == "two" and f.url == blocklist.PRESETS["oisd-small"][1]
    r = client.post("/adblock/feeds/add", data={"csrf": csrf, "preset": "stevenblack",
                                                "url": "https://other.example/x"})
    assert r.status_code == 400 and "not both" in r.text
    assert client.post("/adblock/feeds/add", data={"csrf": csrf, "name": "y"}).status_code == 400
    assert client.post("/adblock/feeds/add", data={"csrf": csrf, "preset": "bogus"}).status_code == 400
    assert "StevenBlack" in client.get("/adblock").text


def test_the_ai_preset_adds_a_builtin_feed_and_the_page_says_it_is_best_effort(env):
    client, csrf, stage, *_ = env
    r = client.post("/adblock/feeds/add", data={"csrf": csrf, "preset": "ai-services"}, follow_redirects=False)
    assert r.status_code == 303
    f = stage.load()[0].dns.feed[-1]
    assert f.name == "ai-services" and f.url == "builtin:ai-services"
    page = client.get("/adblock").text
    assert "Block AI services (best effort)" in page and "block_doh" in page


def test_viewer_sees_feeds_read_only(viewer):
    client, csrf, stage = viewer
    page = client.get("/adblock")
    assert page.status_code == 200 and "/adblock/feeds/add" not in page.text and "No feeds" in page.text
    assert client.post("/adblock/feeds/add", data={"csrf": csrf, "name": "x",
                                                   "url": "https://lists.example/x"}).status_code == 403
    assert client.post("/adblock/update", data={"csrf": csrf}).status_code == 403
    assert client.post("/adblock/allow", data={"csrf": csrf, "allow": ""}).status_code == 403


def test_blocklist_status_table(env, tmp_path):
    client, csrf, stage, priv, _ = env
    assert "never been built" in client.get("/adblock").text
    client.post("/adblock/feeds/add", data={"csrf": csrf, "name": "ads",
                                            "url": "https://adblock.example.org/hosts.txt"},
                follow_redirects=False)
    p = tmp_path / "var/lib/swirlgate/dns-block/state.json"
    p.parent.mkdir(parents=True)
    p.write_text(json.dumps({"built_at": 1763600000, "entries": 7,
                             "feeds": {"ads": {"url": "https://adblock.example.org/hosts.txt",
                                               "fetched_at": 1763590000, "entries": 9,
                                               "error": None, "from_cache": True}}}))
    text = client.get("/adblock").text
    assert "7 names" in text and "from cache" in text
    p.write_text(json.dumps({"built_at": 1763600000, "entries": 400000,
                             "feeds": {"ads": {"url": "https://adblock.example.org/hosts.txt",
                                               "fetched_at": None, "entries": None,
                                               "error": "timeout", "from_cache": False}}}))
    text = client.get("/adblock").text
    assert "300 000" in text and "timeout" in text


def test_update_now(env):
    client, csrf, stage, priv, _ = env
    priv.bl = {"built_at": 1763600000, "entries": 3, "feeds": {}}
    r = client.post("/adblock/update", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303 and "blocklist-update" in priv.calls
    assert "blocklist.update" in client.get("/audit").text
    priv.bl_fail = "the update unit failed"
    r = client.post("/adblock/update", data={"csrf": csrf})
    assert r.status_code == 400 and "update unit failed" in r.text


def test_a_feed_rows_two_buttons_share_one_line(env):
    """Turn off and Remove sit in one `.actions` group, the shape every other table's row buttons have: as two
    stacked forms they made each feed row two buttons tall."""
    client, csrf, *_ = env
    client.post("/adblock/feeds/add", data={"csrf": csrf, "name": "main", "url": "https://lists.example/a.txt"})
    page = client.get("/adblock").text
    cell = page[page.index('<div class="actions">'):page.index("/adblock/feeds/main/delete")]
    assert "/adblock/feeds/main/toggle" in cell and "</div>" not in cell and "</td>" not in cell
    assert 'action="/adblock/feeds/main/toggle" class="inline"' in page
    assert 'action="/adblock/feeds/main/delete" class="inline"' in page
