"""The Ports page lists NICs that are not in the config."""
from tests.test_discovery import nic
from tests.web_util import env, viewer  # noqa: F401


def test_unconfigured_nic_is_offered(env, tmp_path):
    client, csrf, stage, *_ = env
    nic(tmp_path, "enp7s0", "02:e2:69:00:00:08", driver="igc")
    r = client.get("/ports")
    assert "Detected, not configured" in r.text and "enp7s0" in r.text and "02:e2:69:00:00:08" in r.text
    assert 'name="mac" value="02:e2:69:00:00:08"' in r.text
    client.post("/ports/add", data={"csrf": csrf, "name": "lan7", "mac": "02:e2:69:00:00:08"})
    assert "lan7" in [p.name for p in stage.load()[0].ports]
    assert "enp7s0" not in client.get("/ports").text.split("Detected, not configured")[-1]


def test_viewer_sees_no_add_form(viewer, tmp_path):
    client, csrf, stage = viewer
    nic(tmp_path, "enp7s0", "02:e2:69:00:00:08")
    r = client.get("/ports")
    assert "enp7s0" in r.text and 'name="mac" value="02:e2:69:00:00:08"' not in r.text
