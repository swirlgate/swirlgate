"""The Zeek page — same shape as the Suricata page (tests/test_web_suricata.py).
  GET  /zeek    not installed (priv("addons")) → 303 /addons (no error page, the menu hides it too).
                Installed → settings form (enabled + one name="networks" checkbox per network) and, from
                priv("zeek-status"), a node table (name, type, status, pid) and a current-logs table (name, size).
  POST /zeek    (admin, CSRF, check_origin) via `edit`: cfg.extra["zeek"] = {"enabled": bool, "networks": [...]}
                in config order → 303 /zeek.
"""
from swirlgate import sources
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


def test_a_feeds_row_its_matches_and_a_save_that_keeps_it(env):
    client, csrf, stage, priv, _ = env
    priv.installed.add("zeek")
    assert "No feeds." in client.get("/zeek").text and "zeek-intel" not in priv.calls
    feeds = [{"name": "vendor", "url": "https://feeds.example/i?key=hush"}, {"name": "second", "url": "https://feeds.example/j"}]
    cfg, _ = stage.load()
    cfg.extra["zeek"] = {"enabled": True, "networks": ["iot"], "intel": feeds}
    stage.save(cfg)
    rows = [sources.row("zeek_intel", "vendor", url=feeds[0]["url"], updated=1700000000, entries=812, interval=3600,
                        error="HTTP Error 503: <b>Service</b> Unavailable", error_at=1700000100)]
    real = stage.priv
    stage.priv = lambda verb, *a, **k: (0, {"sources": rows}) if verb == "sources-status" else real(verb, *a, **k)
    priv.zeek_intel = {"available": True, "complete": True, "matches": {"vendor": 41}, "skipped": {"vendor": 7}}
    text = client.get("/zeek").text
    assert "<td>41</td>" in text and "<td>812</td>" in text and "<td>7</td>" in text and "late" in text
    assert "HTTP Error 503" in text and "<b>Service" not in text and "hush" not in text
    assert "second" in text and "not applied yet" in text
    priv.zeek_intel["complete"] = False
    assert "at least 41" in client.get("/zeek").text
    r = client.post("/zeek", data={"csrf": csrf, "enabled": "on", "networks": ["iot", "srv"]}, follow_redirects=False)
    assert r.status_code == 303
    assert stage.load()[0].extra["zeek"] == {"enabled": True, "networks": ["iot", "srv"], "intel": feeds}
    r = client.post("/zeek", data={"csrf": csrf, "networks": ["iot"]})
    assert r.status_code == 400 and "contradict each other" in r.text
    assert stage.load()[0].extra["zeek"]["enabled"] is True


def test_a_helper_that_does_not_answer_leaves_the_page_standing(env):
    client, csrf, stage, priv, _ = env
    priv.installed.add("zeek")
    cfg, _ = stage.load()
    cfg.extra["zeek"] = {"enabled": True, "networks": ["iot"], "intel": [{"name": "vendor", "url": "https://feeds.example/i"}]}
    stage.save(cfg)
    real = stage.priv
    stage.priv = lambda verb, *a, **k: (2, {"error": "x"}) if verb in ("sources-status", "zeek-intel") else real(verb, *a, **k)
    r = client.get("/zeek")
    assert r.status_code == 200 and "vendor" in r.text and "The root helper did not answer" in r.text
