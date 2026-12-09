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
