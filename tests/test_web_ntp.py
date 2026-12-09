"""NTP page. POST /ntp/settings. POST /ntp/settings: managed ("on"), servers (list), serve (checkboxes)."""
from tests.web_util import env, viewer  # noqa: F401


def test_manage_and_release(env):
    client, csrf, stage, *_ = env
    r = client.post("/ntp/settings", data={"csrf": csrf, "managed": "on", "servers": "100.64.0.1 time.example.net",
                                       "serve": ["home", "iot", "ghost"]}, follow_redirects=False)
    assert r.status_code == 303
    ntp = stage.load()[0].ntp
    assert ntp.servers == ["100.64.0.1", "time.example.net"] and ntp.serve == ["iot", "home"]   # config order
    page = client.get("/ntp").text
    assert 'name="serve" value="iot" checked' in page
    client.post("/ntp/settings", data={"csrf": csrf})
    assert stage.load()[0].ntp is None


def test_bad_server(env):
    client, csrf, stage, *_ = env
    r = client.post("/ntp/settings", data={"csrf": csrf, "managed": "on", "servers": "not_a host!"})
    assert r.status_code == 400 and not stage.staged_path.exists()


def test_status_shown(env):
    client, csrf, stage, priv, _ = env
    priv.ntp = {"running": True, "tracking": {"synced": True, "stratum": 3, "offset": 0.0021,
                                               "reference": "100.64.0.1"},
                "sources": [{"name": "100.64.0.1", "state": "selected", "stratum": 2, "reach": 255}]}
    page = client.get("/ntp").text
    assert "Synchronised" in page and "2.100 ms" in page and "255/255" in page


def test_viewer(viewer):
    client, csrf, stage = viewer
    assert 'action="/ntp/settings"' not in client.get("/ntp").text
    assert client.post("/ntp/settings", data={"csrf": csrf, "managed": "on"}).status_code == 403
