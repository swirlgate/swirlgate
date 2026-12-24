"""doctor's `zeek` check: the add-on, the unit and the cluster's nodes."""
import subprocess

import pytest

from swirlgate import apply, doctor
from tests.conftest import EXAMPLE

ZEEK = '\n[zeek]\nenabled = true\nnetworks = ["lab"]\n'
NODES = """Name         Type    Host          Status    Pid    Started
logger-1     logger  localhost     running   101    09 Dec 04:31:48
manager      manager localhost     running   102    09 Dec 04:31:48
proxy-1      proxy   localhost     running   103    09 Dec 04:31:48
worker-lab   worker  localhost     {worker}   104    09 Dec 04:31:48
"""


def runner(state="active", result="success", worker="running", nodes=True):
    def run(argv):
        if argv[:2] == ["systemctl", "is-active"]:
            return subprocess.CompletedProcess(argv, 0 if state == "active" else 3, state + "\n", "")
        if argv[:2] == ["systemctl", "show"]:
            return subprocess.CompletedProcess(argv, 0, result + "\n", "")
        if argv[-1] == "status":
            return subprocess.CompletedProcess(argv, 0, NODES.format(worker=worker) if nodes else "", "")
        raise AssertionError(argv)
    return run


def box(tmp_path, extra=ZEEK):
    paths = apply.Paths(root=tmp_path)
    paths.running.parent.mkdir(parents=True)
    paths.running.write_text(EXAMPLE.read_text() + extra)
    return paths


@pytest.fixture
def installed(addon_files):
    addon_files.missing = set()
    return addon_files


def test_running_cluster_is_ok(tmp_path, installed):
    box(tmp_path)
    c = doctor.check_zeek(tmp_path, runner(), is_root=True)
    assert (c.name, c.level, c.detail) == ("zeek", "ok", "running; 4 node(s)")


def test_nothing_to_check_without_a_config_or_a_zeek_section(tmp_path, installed):
    assert doctor.check_zeek(tmp_path, runner()).level == "skip"
    box(tmp_path, "")
    assert doctor.check_zeek(tmp_path, runner()).level == "skip"
    box_off = tmp_path / "etc/swirlgate/swirlgate.toml"
    box_off.write_text(EXAMPLE.read_text() + '\n[zeek]\nenabled = false\nnetworks = ["lab"]\n')
    assert doctor.check_zeek(tmp_path, runner()).level == "skip"


def test_a_missing_add_on_names_the_install_command(tmp_path, addon_files):
    box(tmp_path)
    addon_files.missing = {"zeek"}
    c = doctor.check_zeek(tmp_path, runner(), is_root=True)
    assert c.level == "warn" and "not installed" in c.detail and "addon-install zeek" in c.fix


def test_a_half_configured_package_says_how_to_finish_it(tmp_path):
    import importlib

    from swirlgate.addons import needs
    box(tmp_path)
    (tmp_path / "opt/zeek/bin").mkdir(parents=True)
    (tmp_path / "opt/zeek/bin/zeekctl").write_text("")
    (tmp_path / "var/lib/dpkg").mkdir(parents=True)
    (tmp_path / "var/lib/dpkg/status").write_text("Package: zeek-lts-core\nStatus: install ok half-configured\n")
    importlib.reload(needs)
    try:
        c = doctor.check_zeek(tmp_path, runner(), is_root=True)
    finally:
        importlib.reload(needs)
    assert c.level == "warn" and "not fully installed" in c.detail and c.fix == "sudo dpkg --configure -a"


def test_a_stopped_unit_warns(tmp_path, installed):
    box(tmp_path)
    c = doctor.check_zeek(tmp_path, runner(state="failed"), is_root=True)
    assert c.level == "warn" and "swirlgate-zeek.service is failed" in c.detail
    assert "start-limit" not in c.detail


def test_the_start_limit_is_named_with_the_way_out(tmp_path, installed):
    box(tmp_path)
    c = doctor.check_zeek(tmp_path, runner(state="failed", result="start-limit-hit"), is_root=True)
    assert c.level == "warn" and "too many starts" in c.detail
    assert "reset-failed swirlgate-zeek.service" in c.fix


def test_a_node_that_is_not_running_is_named(tmp_path, installed):
    box(tmp_path)
    c = doctor.check_zeek(tmp_path, runner(worker="crashed"), is_root=True)
    assert c.level == "warn" and c.detail == "Zeek nodes not running: worker-lab"


def test_an_active_unit_without_nodes_warns_and_a_non_root_run_reads_the_unit_only(tmp_path, installed):
    box(tmp_path)
    assert doctor.check_zeek(tmp_path, runner(nodes=False), is_root=True).level == "warn"
    c = doctor.check_zeek(tmp_path, runner(worker="crashed"), is_root=False)
    assert c.level == "ok" and "is active" in c.detail


def test_the_check_is_never_a_failure(tmp_path, installed):
    """A `fail` becomes a box.fail signal for the paired brain; a stopped Zeek is a warning."""
    box(tmp_path)
    for kw in ({"state": "failed"}, {"worker": "crashed"}, {"nodes": False}):
        assert doctor.check_zeek(tmp_path, runner(**kw), is_root=True).level != "fail"


@pytest.mark.parametrize("unreadable", [False, True])
def test_no_hint_runs_zeekctl_as_root(tmp_path, installed, unreadable):
    """An empty or unreadable node list is a state a taken-over Zeek can bring about, and zeekctl
    sources shell from the directory it writes."""
    box(tmp_path)

    def run(argv, inner=runner(nodes=False)):
        if unreadable and argv[-1] == "status":
            raise OSError("unreadable")
        return inner(argv)
    c = doctor.check_zeek(tmp_path, run, is_root=True)
    assert c.level == "warn" and c.fix == "sudo -u swirlgate-zeek /opt/zeek/bin/zeekctl status"


def test_a_failed_prepare_unit_is_named_with_its_own_journal(tmp_path, installed):
    box(tmp_path)

    def run(argv, inner=runner(state="inactive")):
        if argv[:2] == ["systemctl", "show"] and argv[-1] == "swirlgate-zeek-prepare.service":
            return subprocess.CompletedProcess(argv, 0, "failed\n", "")
        return inner(argv)
    c = doctor.check_zeek(tmp_path, run, is_root=True)
    assert c.level == "warn" and c.fix.startswith("journalctl -u swirlgate-zeek-prepare.service;")
