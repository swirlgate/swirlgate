from pathlib import Path
from types import SimpleNamespace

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


def test_switched_on_renders_the_marker_the_unit_waits_for():
    assert zeek.ON in zeek.MODULE.render(load(ON)[0])
    unit = (Path(__file__).resolve().parent.parent / "packaging/systemd/swirlgate-zeek.service").read_text()
    assert f"\nConditionPathExists={zeek.ON}\n" in unit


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
    assert zeek.MODULE.reload({zeek.NODE})[-1] == ["systemctl", "restart", "swirlgate-zeek.service"]


def test_a_restart_clears_the_start_counter_first_and_only_for_a_changed_file():
    """Applies and rollbacks in quick succession each start Zeek once; the unit's rate limit (three
    starts in five minutes) must not turn them into a failed unit."""
    assert zeek.MODULE.reload({zeek.NETWORKS}) == [["systemctl", "reset-failed", "swirlgate-zeek.service"],
                                                   ["systemctl", "restart", "swirlgate-zeek.service"]]
    assert zeek.MODULE.reload({Path("/run/swirlgate/nftables.nft")}) == []


def test_the_counter_reset_is_silent_and_its_failure_is_not_an_apply_failure():
    ran, steps = [], []

    def run(argv):
        ran.append(argv)
        return SimpleNamespace(returncode=1 if argv[1] == "reset-failed" else 0, stdout="", stderr="no")
    failures = apply._run_all(zeek.MODULE.reload({zeek.NODE}), run, lambda *a: steps.append(a))
    assert failures == []
    assert [a[1] for a in ran] == ["reset-failed", "restart"]
    assert steps == [("restart", "swirlgate-zeek.service")]


def test_a_restart_that_fails_is_still_reported_after_the_reset():
    def run(argv):
        return SimpleNamespace(returncode=1 if argv[1] == "restart" else 0, stdout="", stderr="start failed")
    failures = apply._run_all(zeek.MODULE.reload({zeek.NODE}), run)
    assert failures == ["systemctl restart swirlgate-zeek.service: start failed"]


def test_the_unit_keeps_a_start_limit_for_a_crash_loop():
    unit = (Path(__file__).resolve().parent.parent / "packaging/systemd/swirlgate-zeek.service").read_text()
    assert "StartLimitBurst=3" in unit and "Restart=on-failure" in unit


def test_a_stop_without_node_cfg_does_not_fail_the_unit():
    """[zeek] removed: node.cfg is gone before zeekctl stop runs; the stop's error must not leave
    the unit failed (systemd ends the cgroup's processes anyway)."""
    from pathlib import Path
    unit = (Path(__file__).resolve().parent.parent / "packaging/systemd/swirlgate-zeek.service").read_text()
    assert "\nExecStop=-/opt/zeek/bin/zeekctl stop\n" in unit and "KillMode=none" not in unit


OFF = '\n[zeek]\nenabled = false\nnetworks = ["iot"]\n'


def _installed(monkeypatch, tmp_path):
    """The package's program is there; the vendor paths are links into `run` as the add-on's install makes them."""
    prog = tmp_path / "opt/zeek/bin/zeekctl"
    prog.parent.mkdir(parents=True)
    prog.write_text("")
    monkeypatch.setattr(zeek, "ZEEKCTL", prog)
    return prog


def test_off_with_the_package_installed_renders_placeholders_for_the_three_linked_files(monkeypatch, tmp_path):
    """The vendor package's own scripts change the mode of what the links point at: the files must exist
    whether Zeek is on or not, and must not be what switches the unit on."""
    _installed(monkeypatch, tmp_path)
    for extra in ("", OFF):
        files = zeek.MODULE.render(load(extra)[0])
        assert set(files) == {zeek.NODE, zeek.NETWORKS, zeek.LOCAL}
        assert all(t.strip() and t.startswith("#") and "switched off" in t for t in files.values())
        assert zeek.ON not in files


def test_off_without_the_package_renders_nothing(monkeypatch, tmp_path):
    monkeypatch.setattr(zeek, "ZEEKCTL", tmp_path / "none")
    monkeypatch.setattr(zeek, "VENDOR_LINKS", (tmp_path / "no-link",))
    assert zeek.MODULE.render(load("")[0]) == {}


def test_a_link_left_by_a_removed_package_still_gets_its_file(monkeypatch, tmp_path):
    link = tmp_path / "local.zeek"
    link.symlink_to(tmp_path / "run/local.zeek")
    monkeypatch.setattr(zeek, "ZEEKCTL", tmp_path / "none")
    monkeypatch.setattr(zeek, "VENDOR_LINKS", (link,))
    assert zeek.LOCAL in zeek.MODULE.render(load("")[0])


def test_a_dangling_link_is_healed_by_the_render_and_the_vendor_chmod_then_works(monkeypatch, tmp_path):
    """A box that had Zeek installed and off before the links were backed by files: re-rendering the confirmed
    config (the upgrade and every boot do) makes the targets, so the package's chmod succeeds."""
    import subprocess
    paths = apply.Paths(tmp_path)
    run = tmp_path / "run/swirlgate/zeek"
    link = tmp_path / "opt/zeek/share/zeek/site/local.zeek"
    link.parent.mkdir(parents=True)
    link.symlink_to(run / "local.zeek")
    assert not link.exists()
    assert subprocess.run(["chmod", "0664", str(link)], capture_output=True).returncode != 0
    monkeypatch.setattr(zeek, "ZEEKCTL", tmp_path / "none")
    monkeypatch.setattr(zeek, "VENDOR_LINKS", (link,))
    apply.install(zeek.MODULE.render(load("")[0]), paths)
    assert link.exists()
    assert subprocess.run(["chmod", "0664", str(link)], capture_output=True).returncode == 0


def test_switching_off_replaces_the_files_and_removes_only_the_marker(monkeypatch, tmp_path):
    _installed(monkeypatch, tmp_path)
    paths = apply.Paths(tmp_path)
    apply.install(zeek.MODULE.render(load(ON)[0]), paths)
    changed, removed = apply.install(zeek.MODULE.render(load(OFF)[0]), paths)
    assert removed == {zeek.ON} and changed == {zeek.NODE, zeek.NETWORKS, zeek.LOCAL}
    assert ["systemctl", "stop", "swirlgate-zeek.service"] in apply.reload_commands({}, changed, removed, modules=[])
    _, removed = apply.install(zeek.MODULE.render(load("")[0]), paths)
    assert removed == set()


def test_the_setup_script_writes_the_text_the_render_writes_while_off():
    import re
    script = (Path(__file__).resolve().parent.parent / "packaging/lib/zeek-setup").read_text()
    m = re.search(r"<<'TXT'\n(.*?)TXT\n", script, re.S)
    assert m and m.group(1) == zeek.PLACEHOLDER
    assert "[ -e /run/swirlgate/zeek/$f ] ||" in script


INTEL = '\n[[zeek.intel]]\nname = "vendor"\nurl = "https://feeds.example/i"\n\n[[zeek.intel]]\nname = "b-2"\nurl = "https://feeds.example/j"\n'


def test_the_intel_framework_is_loaded_with_the_first_feed_only():
    files = zeek.MODULE.render(load(ON)[0])
    assert "intel" not in files[zeek.LOCAL].lower() and zeek.INTEL_ON not in files
    files = zeek.MODULE.render(load(ON + INTEL)[0])
    local = files[zeek.LOCAL]
    assert local.startswith(zeek.LOCAL_ZEEK) and zeek.INTEL_ON in files
    for script in ("frameworks/intel/seen", "frameworks/intel/do_notice", "frameworks/intel/removal", "frameworks/files/hash-all-files"):
        assert f"\n@load policy/{script}\n" in local
    assert local.endswith('redef Intel::read_files += {\n    "/var/lib/swirlgate/zeek-intel/vendor.dat",\n'
                          '    "/var/lib/swirlgate/zeek-intel/b-2.dat"\n};\n')
    assert "feeds.example" not in "".join(files.values())


def test_a_changed_address_of_a_feed_does_not_restart_zeek():
    first = zeek.MODULE.render(load(ON + INTEL)[0])
    assert zeek.MODULE.render(load(ON + INTEL.replace("example/i", "example/k"))[0]) == first
