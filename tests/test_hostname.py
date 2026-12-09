"""[system] hostname → /etc/hostname + the live name (modules/hostname.py, packaging/lib/hostname)."""
import os
import subprocess
from pathlib import Path

from swirlgate import config
from swirlgate.modules import all_modules
from swirlgate.modules.hostname import HELPER, HOSTNAME, MODULE

HELPER_SRC = Path(__file__).resolve().parents[1] / "packaging" / "lib" / "hostname"


def load(text):
    cfg, errors = config.loads(text)
    assert not errors, errors
    return cfg


def test_no_key_renders_nothing():
    cfg = load("")
    assert cfg.system.hostname is None
    assert MODULE.render(cfg) == {}


def test_key_renders_etc_hostname():
    cfg = load('[system]\nhostname = "edge-01"\n')
    assert MODULE.render(cfg) == {HOSTNAME: "edge-01\n"}


def test_bad_name_is_refused():
    _, errors = config.loads('[system]\nhostname = "Edge_01"\n')
    assert any(e.path == "system.hostname" for e in errors)


def test_reload_runs_the_helper_only_when_the_file_changed():
    assert MODULE.reload({HOSTNAME}) == [[HELPER]]
    assert MODULE.reload({Path("/run/swirlgate/dnsmasq.conf")}) == []


def test_module_is_registered_first():
    assert all_modules()[0] is MODULE


def test_dumps_round_trip_keeps_an_unset_name_unset():
    cfg = load("")
    again, errors = config.loads(config.dumps(cfg))
    assert not errors and again.system.hostname is None


def run_helper(root: Path):
    env = {"PATH": "/usr/bin:/bin", "SWIRLGATE_ROOT": str(root)}
    return subprocess.run(["sh", str(HELPER_SRC)], env=env, capture_output=True, text=True)


def make_root(tmp_path, name, hosts):
    (tmp_path / "etc").mkdir()
    (tmp_path / "etc/hostname").write_text(name + "\n")
    if hosts is not None:
        (tmp_path / "etc/hosts").write_text(hosts)
    return tmp_path


def test_helper_rewrites_debians_line_and_keeps_the_domain(tmp_path):
    root = make_root(tmp_path, "edge-01",
                     "127.0.0.1\tlocalhost\n127.0.1.1\tswirlgate.lan\tswirlgate\n\n::1     localhost\n")
    r = run_helper(root)
    assert r.returncode == 0, r.stderr
    assert (root / "etc/hosts").read_text() == \
        "127.0.0.1\tlocalhost\n127.0.1.1\tedge-01.lan\tedge-01\n\n::1     localhost\n"
    assert oct(os.stat(root / "etc/hosts").st_mode & 0o777) == "0o644"


def test_helper_adds_the_line_when_there_is_none(tmp_path):
    root = make_root(tmp_path, "edge-01", "127.0.0.1\tlocalhost\n")
    assert run_helper(root).returncode == 0
    assert (root / "etc/hosts").read_text() == "127.0.0.1\tlocalhost\n127.0.1.1\tedge-01\n"


def test_helper_keeps_one_line_and_no_domain(tmp_path):
    root = make_root(tmp_path, "edge-01", "127.0.1.1\told\n127.0.1.1\tstray\n")
    assert run_helper(root).returncode == 0
    assert (root / "etc/hosts").read_text() == "127.0.1.1\tedge-01\n"


def test_helper_refuses_a_name_it_did_not_render(tmp_path):
    root = make_root(tmp_path, "bad name; rm -rf /", "127.0.1.1\told\n")
    r = run_helper(root)
    assert r.returncode != 0
    assert (root / "etc/hosts").read_text() == "127.0.1.1\told\n"
