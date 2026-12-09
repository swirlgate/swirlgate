"""SQM sub-page. POST /networks/sqm: enabled, network, download, upload, overhead (optional)."""
from tests.web_util import env, viewer  # noqa: F401


def test_on_and_off(env):
    client, csrf, stage, *_ = env
    r = client.post("/networks/sqm", data={"csrf": csrf, "enabled": "on", "network": "wan", "download": "940",
                                           "upload": "74", "overhead": "44"}, follow_redirects=False)
    assert r.status_code == 303
    q = stage.load()[0].sqm
    assert (q.network, q.download, q.upload, q.overhead) == ("wan", 940, 74, 44)
    assert 'value="940"' in client.get("/networks/sqm").text
    client.post("/networks/sqm", data={"csrf": csrf, "network": "wan", "download": "940", "upload": "74"})
    assert stage.load()[0].sqm is None


def test_empty_overhead_means_conservative(env):
    client, csrf, stage, *_ = env
    assert 'name="overhead" value=""' in client.get("/networks/sqm").text   # starts empty, not 44
    r = client.post("/networks/sqm", data={"csrf": csrf, "enabled": "on", "network": "wan", "download": "940",
                                           "upload": "74", "overhead": ""}, follow_redirects=False)
    assert r.status_code == 303
    q = stage.load()[0].sqm
    assert q.overhead is None
    assert "overhead" not in stage.staged_path.read_text()
    page = client.get("/networks/sqm").text
    assert 'name="overhead" value=""' in page              # still empty after saving without one
    assert "cake's conservative" in page


def test_refused(env):
    client, csrf, stage, *_ = env
    for data in ({"download": "fast", "upload": "1"}, {"download": "0", "upload": "1"},
                 {"download": "10", "upload": "10", "network": "mars"},
                 {"download": "10", "upload": "10", "overhead": "wide"}):
        r = client.post("/networks/sqm", data={"csrf": csrf, "enabled": "on", "network": "wan"} | data)
        assert r.status_code == 400
    assert not stage.staged_path.exists()


def test_viewer(viewer):
    client, csrf, stage = viewer
    assert 'action="/networks/sqm"' not in client.get("/networks").text
    assert 'action="/networks/sqm"' not in client.get("/networks/sqm").text
    assert client.post("/networks/sqm", data={"csrf": csrf, "enabled": "on"}).status_code == 403
