from tests.web_util import env, viewer  # noqa: F401


def test_on_off_and_refused(env):
    client, csrf, stage, *_ = env
    r = client.post("/backup", data={"csrf": csrf, "enabled": "on", "dir": "/srv/backup/swirlgate", "keep": "7"},
                    follow_redirects=False)
    assert r.status_code == 303 and stage.load()[0].backup.keep == 7
    assert "/srv/backup/swirlgate" in client.get("/backup").text
    for data in ({"dir": "/etc/swirlgate"}, {"dir": "/srv/b", "keep": "x"}, {"dir": "/srv/b", "keep": "0"}):
        assert client.post("/backup", data={"csrf": csrf, "enabled": "on"} | data).status_code == 400
    client.post("/backup", data={"csrf": csrf, "dir": "/srv/backup/swirlgate"})
    assert stage.load()[0].backup is None


def test_viewer(viewer):
    client, csrf, stage = viewer
    assert 'action="/backup"' not in client.get("/backup").text
    assert client.post("/backup", data={"csrf": csrf, "enabled": "on", "dir": "/srv/b"}).status_code == 403
