"""Every page shows a reboot banner while a port rename is pending."""
from tests.test_discovery import nic
from tests.web_util import env  # noqa: F401


def test_banner_when_rename_pending(env, tmp_path):
    client, *_ = env
    nic(tmp_path, "enp2s0", "02:00:00:00:00:01")      # the example's lan1 MAC under its old kernel name
    for path in ("/", "/ports", "/changes"):
        r = client.get(path)
        assert "Reboot required" in r.text and "enp2s0 → lan1" in r.text, path


def test_no_banner_otherwise(env, tmp_path):
    client, *_ = env
    nic(tmp_path, "lan1", "02:00:00:00:00:01")
    assert "Reboot required" not in client.get("/").text
