"""The login screen's console line (packaging/lib/issue) names the device the console is reached on."""
import os
import subprocess
import sys
from pathlib import Path

from swirlgate import factory
from swirlgate.status import Nic

REPO = Path(__file__).resolve().parent.parent


def _snippet() -> str:
    text = (REPO / "packaging/lib/issue").read_text()
    return text.split("python3 -c '", 1)[1].split("' 2>/dev/null", 1)[0]


def _device(tmp_path, cfg_text: str) -> str:
    conf = tmp_path / "swirlgate.toml"
    conf.write_text(cfg_text)
    code = _snippet().replace("/etc/swirlgate/swirlgate.toml", str(conf))
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                       env={**os.environ, "PYTHONPATH": str(REPO)})
    assert r.returncode == 0, r.stderr
    return r.stdout.strip()


def test_router_factory_shows_the_lan_port(tmp_path):
    nics = [Nic(f"e{i}", f"02:00:00:00:00:0{i}") for i in range(3)]
    assert _device(tmp_path, factory.factory_config(nics)) == "nic1"


def test_one_nic_box_shows_its_management_port(tmp_path):
    assert _device(tmp_path, factory.factory_config([Nic("e0", "02:00:00:00:00:01")])) == "nic0"
