"""A boot that runs a management network only, or none: the wait-online no-op it writes is still there once the
boot has installed its own files, and goes with the next normal apply."""
import subprocess
from pathlib import Path

import tomli_w

from swirlgate import apply, config
from tests.test_lifeline import LAN_MAC, WAN_MAC, box, doc, nics


class Calls:
    def __init__(self):
        self.calls = []

    def __call__(self, argv):
        self.calls.append(list(argv))
        return subprocess.CompletedProcess(argv, 0, "", "")

    def ran(self, prefix):
        return any(c[:len(prefix)] == prefix for c in self.calls)


def last_resort(tmp_path, running, history=(), modules=()):
    p = box(tmp_path, running, history)
    nics(tmp_path, nic0=LAN_MAC, nic1=WAN_MAC)
    p.boot_failed.parent.mkdir(parents=True, exist_ok=True)
    p.boot_failed.write_text("the running config is invalid\n")
    run = Calls()
    failures = apply.boot_state(p, run, list(modules) if modules is not None else None)
    return p, run, failures


def test_the_drop_in_is_still_there_after_the_management_network_was_installed(tmp_path):
    p, run, _ = last_resort(tmp_path, doc(address=5), modules=None)
    assert apply.read_state(p)["boot_fallback"]["lifeline"]
    drop = p.real(apply.NO_UPLINK_WAIT)
    assert drop.is_file() and "ExecStart=\nExecStart=/bin/true" in drop.read_text()
    assert any(f.name.startswith("40-swirlgate") for f in p.real(Path("/run/systemd/network")).iterdir())


def test_the_drop_in_is_still_there_after_a_boot_with_no_network_configuration(tmp_path):
    p, run, _ = last_resort(tmp_path, {"network": "x"})
    assert apply.read_state(p)["boot_fallback"]["used"] is None
    assert p.real(apply.NO_UPLINK_WAIT).is_file()


def test_the_next_normal_apply_removes_the_drop_in(tmp_path):
    p, run, _ = last_resort(tmp_path, doc(address=5))
    cfg, errors = config.loads(tomli_w.dumps(doc()))
    assert errors == []
    apply.activate(cfg, p, Calls(), [])
    assert not p.real(apply.NO_UPLINK_WAIT).exists()


def test_a_normal_boot_never_writes_the_drop_in(tmp_path):
    p = box(tmp_path, doc())
    nics(tmp_path, nic0=LAN_MAC, nic1=WAN_MAC)
    apply.boot(p, [])
    apply.boot_state(p, Calls(), [])
    assert not p.real(apply.NO_UPLINK_WAIT).exists()


def test_a_boot_on_an_earlier_configuration_keeps_nothing_of_it(tmp_path):
    bad = doc()
    bad["network"][0]["address"] = 5
    p, run, _ = last_resort(tmp_path, bad, (doc(),))
    assert not p.real(apply.NO_UPLINK_WAIT).exists()


def test_removing_the_drop_in_is_followed_by_one_daemon_reload(tmp_path):
    p, run, _ = last_resort(tmp_path, doc(address=5))
    cfg, errors = config.loads(tomli_w.dumps(doc()))
    assert errors == []
    after = Calls()
    apply.activate(cfg, p, after, [])
    assert not p.real(apply.NO_UPLINK_WAIT).exists()
    assert after.calls.count(["systemctl", "daemon-reload"]) == 1


def test_an_activation_that_removes_no_unit_file_does_not_reload_systemd(tmp_path):
    p = box(tmp_path, doc())
    nics(tmp_path, nic0=LAN_MAC, nic1=WAN_MAC)
    cfg, errors = config.loads(tomli_w.dumps(doc()))
    assert errors == []
    after = Calls()
    apply.activate(cfg, p, after, [])
    assert not after.ran(["systemctl", "daemon-reload"])


def test_a_module_that_reloads_systemd_itself_is_not_reloaded_twice():
    gone = {Path("/run/systemd/system/systemd-journal-upload.service.d/swirlgate.conf")}
    cmds = apply.reload_commands({}, set(), gone, [])
    assert cmds == [["systemctl", "daemon-reload"]]
    from swirlgate.modules import journal_export
    both = apply.reload_commands({}, set(), gone, [journal_export.MODULE])
    assert both.count(["systemctl", "daemon-reload"]) == 1


def test_the_later_part_of_a_management_network_boot_activates_nothing_and_leaves_the_drop_in(tmp_path, monkeypatch):
    """The management network's config is not one the code can read back (`_running_config` has no file for it), so
    the unit that finishes a fallback has no config to activate and the drop-in stays."""
    p, run, _ = last_resort(tmp_path, doc(address=5), modules=None)
    assert apply.read_state(p)["boot_fallback"]["lifeline"]
    seen = []
    monkeypatch.setattr(apply, "activate", lambda *a, **k: seen.append(k) or [])
    apply.finish_fallback(p, Calls(), None)
    assert seen == [] and p.real(apply.NO_UPLINK_WAIT).is_file()


def test_the_later_part_of_a_boot_on_an_earlier_configuration_does_not_keep_the_drop_in(tmp_path, monkeypatch):
    bad = doc()
    bad["network"][0]["address"] = 5
    p, run, _ = last_resort(tmp_path, bad, (doc(),), modules=None)
    seen = []
    monkeypatch.setattr(apply, "activate", lambda *a, **k: seen.append(k) or [])
    apply.finish_fallback(p, Calls(), None)
    assert seen == [{"keep": frozenset()}]
