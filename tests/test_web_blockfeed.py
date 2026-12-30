from swirlgate import sources
from tests.web_util import env, viewer  # noqa: F401


def test_add_toggle_delete_update(env):
    client, csrf, stage, priv, _ = env
    r = client.post("/firewall/feeds/add", data={"csrf": csrf, "name": "drop", "url": "https://lists.example/d.txt",
                                                 "kind": "ip", "every": "1d"}, follow_redirects=False)
    assert r.status_code == 303 and stage.load()[0].block_feeds[0].name == "drop"
    page = client.get("/firewall/feeds").text
    assert "812" in page and "lists.example" in page
    client.post("/firewall/feeds/toggle", data={"csrf": csrf, "name": "drop"})
    assert stage.load()[0].block_feeds[0].enabled is False
    assert client.post("/firewall/feeds/update", data={"csrf": csrf}, follow_redirects=False).status_code == 303
    assert "blockfeed-update" in priv.calls
    client.post("/firewall/feeds/delete", data={"csrf": csrf, "name": "drop"})
    assert stage.load()[0].block_feeds == []


def test_refused(env):
    client, csrf, stage, *_ = env
    for data in ({"name": "a", "url": "http://lists.example/x", "kind": "ip", "every": "1d"},
                 {"name": "a", "url": "https://x/y", "kind": "url", "every": "1d"},
                 {"name": "a", "url": "https://x/y", "kind": "ip", "every": "10s"}):
        assert client.post("/firewall/feeds/add", data={"csrf": csrf} | data).status_code == 400
    assert client.post("/firewall/feeds/delete", data={"csrf": csrf, "name": "nope"}).status_code == 400
    assert not stage.staged_path.exists()


def test_viewer(viewer):
    client, csrf, stage = viewer
    assert 'action="/firewall/feeds/add"' not in client.get("/firewall/feeds").text
    assert client.post("/firewall/feeds/update", data={"csrf": csrf}).status_code == 403


def test_the_page_says_how_each_feed_stands(env):
    client, csrf, stage, priv, _ = env
    for name in ("signed", "bare", "waits"):
        client.post("/firewall/feeds/add", data={"csrf": csrf, "name": name, "url": f"https://lists.example/{name}",
                                                 "kind": "ip", "every": "1d"})
    rows = [sources.row("block_feed", "signed", updated=1, entries=5, error="HTTP Error 401: Unauthorized", error_at=2,
                        secret=True),
            sources.row("block_feed", "bare", secret=False)]
    real = stage.priv
    stage.priv = lambda verb, *a, **k: (0, {"sources": rows}) if verb == "sources-status" else real(verb, *a, **k)
    page = client.get("/firewall/feeds").text
    signed, bare, waits = page.split("<tbody>")[1].split("</tbody>")[0].split("</tr>")[:3]
    assert ">late<" in signed and "HTTP Error 401" in signed and "credential stored" in signed
    assert "no credential stored" in bare and "never fetched" in bare
    assert "not applied yet" in waits
    stage.priv = lambda verb, *a, **k: (1, {}) if verb == "sources-status" else real(verb, *a, **k)
    page = client.get("/firewall/feeds").text
    assert "The root helper did not answer" in page and "not applied yet" not in page


def test_the_edit_form_leaves_auth_as_it_is(env):
    client, csrf, stage, *_ = env
    stage.write_text(stage.running_text() + '\n[[block_feed]]\nname = "drop"\nurl = "https://lists.example/d"\nauth = "bearer"\n')
    page = client.get("/firewall/feeds?edit=drop").text
    was = page.split('name="was" value="')[1].split('"')[0]
    data = {"csrf": csrf, "was": was, "name": "drop", "url": "https://lists.example/e", "kind": "ip", "every": "1d"}
    assert client.post("/firewall/feeds/drop/edit", data=data, follow_redirects=False).status_code == 303
    feed = stage.load()[0].block_feeds[0]
    assert (feed.url, feed.auth) == ("https://lists.example/e", "bearer")
