"""The Zeek page — same shape as the Suricata page (tests/test_web_suricata.py).
  GET  /zeek    not installed (priv("addons")) → 303 /addons (no error page, the menu hides it too).
                Installed → settings form (enabled + one name="networks" checkbox per network) and, from
                priv("zeek-status"), a node table (name, type, status, pid) and a current-logs table (name, size).
  POST /zeek    (admin, CSRF, check_origin) via `edit`: cfg.extra["zeek"] = {"enabled": bool, "networks": [...]}
                in config order → 303 /zeek.
"""
from tests.web_util import env, viewer  # noqa: F401


def test_not_installed(env):
    client, *_ = env
    r = client.get("/zeek", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/addons"


def test_enable_and_status(env):
    client, csrf, stage, priv, _ = env
    priv.installed.add("zeek")
    priv.zeek = {"nodes": [{"name": "worker-iot", "type": "worker", "status": "crashed", "pid": None},
                           {"name": "manager", "type": "manager", "status": "running", "pid": 1240}],
                 "logs": [{"name": "conn", "bytes": 2048}, {"name": "dns", "bytes": 0}]}
    r = client.get("/zeek")
    assert "worker-iot" in r.text and "crashed" in r.text and "1240" in r.text and "conn" in r.text
    r = client.post("/zeek", data={"csrf": csrf, "enabled": "on", "networks": ["srv", "iot"]}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/zeek"
    assert stage.load()[0].extra["zeek"] == {"enabled": True, "networks": ["iot", "srv"]}


def test_enabled_without_networks_is_refused(env):
    client, csrf, stage, priv, _ = env
    priv.installed.add("zeek")
    r = client.post("/zeek", data={"csrf": csrf, "enabled": "on"})
    assert r.status_code == 400 and "pick at least one network" in r.text


def test_viewer(viewer):
    client, csrf, stage = viewer
    stage.priv.installed.add("zeek")          # an installed add-on's page is readable by a viewer
    assert client.get("/zeek").status_code == 200
    assert client.post("/zeek", data={"csrf": csrf, "networks": ["iot"]}).status_code == 403
