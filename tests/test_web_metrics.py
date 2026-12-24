"""The Metrics page: behind the add-on, staged through the module's own checks, and the addresses to scrape."""
from tests.web_util import env, viewer  # noqa: F401

UP = {"swirlgate-node-exporter.service": "active", "swirlgate-metrics.service": "active"}


def test_not_installed_goes_back_and_the_menu_hides_it(env):
    client, _, _, priv, _ = env
    r = client.get("/metrics", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/addons"
    assert 'href="/metrics"' not in client.get("/export").text


def test_save_shows_the_addresses_and_the_snippet(env):
    client, csrf, stage, priv, _ = env
    priv.installed.add("metrics")
    page = client.get("/metrics").text
    assert "scrape_configs" not in page and 'href="/metrics"' in page and "/docs/guides/metrics/" in page
    assert 'value="wan"' not in page                                    # an uplink is not offered
    r = client.post("/metrics", data={"csrf": csrf, "enabled": "on", "networks": ["srv", "iot"], "allow": ""},
                    follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/metrics"
    cfg = stage.load()[0]
    assert cfg.extra["metrics"] == {"enabled": True, "networks": ["iot", "srv"]}
    page = client.get("/metrics").text
    for name in ("iot", "srv"):
        ip = cfg.network(name).interface.ip
        assert f"http://{ip}:9100/metrics" in page and f"http://{ip}:10099/metrics" in page
    assert "scrape_configs:" in page and "job_name: swirlgate" in page
    assert "Neither exporter has a password" in page


def test_the_sources_are_split_and_kept(env):
    client, csrf, stage, priv, _ = env
    priv.installed.add("metrics")
    net = stage.load()[0].network("srv").interface.network
    a, b = net.network_address + 9, net.network_address + 11
    client.post("/metrics", data={"csrf": csrf, "enabled": "on", "networks": ["srv"], "allow": f" {a}, {b}\n"})
    assert stage.load()[0].extra["metrics"]["allow"] == [str(a), str(b)]
    assert f'value="{a}, {b}"' in client.get("/metrics").text


def test_a_refused_save_says_why_and_stages_nothing(env):
    client, csrf, stage, priv, _ = env
    priv.installed.add("metrics")
    before = stage.text()
    for data, words in (({"enabled": "on"}, "pick at least one inside network"),
                        ({"enabled": "on", "networks": ["wan"]}, "is an uplink"),
                        ({"enabled": "on", "networks": ["srv"], "allow": "me"}, "not an IPv4 address or network")):
        r = client.post("/metrics", data={"csrf": csrf, **data})
        assert r.status_code == 400 and words in r.text
    assert stage.text() == before


def test_what_runs_now(env):
    client, _, _, priv, _ = env
    priv.installed.add("metrics")
    priv.metrics = {"configured": True, "units": UP, "missing": [], "elsewhere": [], "snapshot_age": 2, "last_scrape": 1}
    assert "Both exporters are running." in client.get("/metrics").text and "Last scrape:" in client.get("/metrics").text
    priv.metrics = {**priv.metrics, "units": {**UP, "swirlgate-metrics.service": "failed"}}
    page = client.get("/metrics").text
    assert "Configured, but not running:" in page and "swirlgate-metrics.service" in page
    priv.metrics = None
    assert "the root helper did not answer" in client.get("/metrics").text


def test_a_viewer_reads_and_does_not_change(viewer):
    client, csrf, stage = viewer
    stage.priv.installed.add("metrics")
    page = client.get("/metrics")
    assert page.status_code == 200 and 'action="/metrics"' not in page.text
    assert client.post("/metrics", data={"csrf": csrf, "networks": ["srv"]}).status_code == 403
