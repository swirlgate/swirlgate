from swirlgate import apply, config
from swirlgate.modules import zeek
from tests.conftest import EXAMPLE
from tests.golden_util import assert_same, golden

ON = '\n[zeek]\nenabled = true\nnetworks = ["iot", "home", "srv"]\n'


def load(extra):
    cfg, errors = config.loads(EXAMPLE.read_text() + extra)
    return cfg, errors + zeek.MODULE.validate(cfg)


def test_golden():
    cfg, errors = load(ON)
    assert errors == []
    assert_same(zeek.MODULE.render(cfg), golden("zeek", "/run/swirlgate/zeek/"))


def test_one_worker_per_network_with_its_own_fanout_id():
    node = zeek.MODULE.render(load(ON)[0])[zeek.NODE]
    assert "[worker-srv]\ntype=worker\nhost=localhost\ninterface=af_packet::br-srv\n" in node
    assert node.count("af_packet_fanout_id=") == 3 and "af_packet_fanout_id=32" in node


def test_broker_stays_on_loopback():
    assert 'redef Broker::default_listen_address = "127.0.0.1";' in zeek.MODULE.render(load(ON)[0])[zeek.LOCAL]


def test_disabled_renders_nothing_and_validation():
    assert zeek.MODULE.render(load('\n[zeek]\nenabled = false\nnetworks = ["iot"]\n')[0]) == {}
    errs = [str(e) for e in load('\n[zeek]\nenabled = true\nnetworks = []\n')[1]]
    assert "zeek.networks: pick at least one network to watch" in errs


def test_files_in_the_subdirectory_are_managed_and_reload(tmp_path):
    paths = apply.Paths(tmp_path)
    cfg, _ = load(ON)
    files = zeek.MODULE.render(cfg)
    changed, _ = apply.install(files, paths)
    assert changed == set(files)
    _, removed = apply.install({}, paths)
    assert removed == set(files)
    assert ["systemctl", "stop", "swirlgate-zeek.service"] in apply.reload_commands({}, set(), removed, modules=[])
    assert zeek.MODULE.reload({zeek.NODE}) == [["systemctl", "restart", "swirlgate-zeek.service"]]


def test_a_stop_without_node_cfg_does_not_fail_the_unit():
    """[zeek] removed: node.cfg is gone before zeekctl stop runs; the stop's error must not leave
    the unit failed (systemd ends the cgroup's processes anyway)."""
    from pathlib import Path
    unit = (Path(__file__).resolve().parent.parent / "packaging/systemd/swirlgate-zeek.service").read_text()
    assert "\nExecStop=-/opt/zeek/bin/zeekctl stop\n" in unit and "KillMode=none" not in unit
