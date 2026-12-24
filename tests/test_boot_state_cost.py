"""What a boot that cannot render the config keeps out of the unit the console waits for, and how little it does
per history entry."""
import subprocess

import tomli_w

from swirlgate import apply, config
from swirlgate.apply import Paths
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


def test_the_initramfs_rebuild_leaves_the_boot_unit_when_a_unit_of_its_own_takes_the_rest(tmp_path):
    p, run, _ = last_resort(tmp_path, doc(address=5), modules=None)
    assert run.ran(["systemd-run", "--no-block", "--collect", "--unit=swirlgate-boot-fallback-rest"])
    assert not run.ran(["update-initramfs"])
    later = Calls()
    assert apply.finish_fallback(p, later, None) == []
    assert later.ran(["update-initramfs", "-u", "-k", "all"])


def test_the_rebuild_stays_in_the_boot_unit_when_the_unit_of_its_own_could_not_be_started(tmp_path):
    p = box(tmp_path, doc(address=5))
    nics(tmp_path, nic0=LAN_MAC, nic1=WAN_MAC)
    p.boot_failed.parent.mkdir(parents=True, exist_ok=True)
    p.boot_failed.write_text("x\n")
    calls = []

    def run(argv):
        calls.append(list(argv))
        return subprocess.CompletedProcess(argv, 1 if argv[0] == "systemd-run" else 0, "", "no manager")
    failures = apply.boot_state(p, run, None)
    assert any(c[0] == "update-initramfs" for c in calls)
    assert any("could not be started" in f for f in failures)


def test_a_normal_boot_still_rebuilds_the_initramfs_in_its_own_unit(tmp_path):
    p = box(tmp_path, doc())
    nics(tmp_path, nic0=LAN_MAC, nic1=WAN_MAC)
    run = Calls()
    apply.boot_state(p, run, [])
    assert run.ran(["update-initramfs"])


def _history(tmp_path, usable: list[bool]):
    """Entries oldest first; a False one is TOML this code refuses to load."""
    p = Paths(tmp_path)
    p.running.parent.mkdir(parents=True)
    p.history.mkdir(parents=True)
    for i, ok in enumerate(usable):
        text = tomli_w.dumps(doc()) if ok else "[[port]\nnot toml"
        (p.history / f"2025{i // 28 + 1:02d}{i % 28 + 1:02d}-100000.toml").write_text(text)
    p.boot_failed.parent.mkdir(parents=True, exist_ok=True)
    p.boot_failed.write_text("x\n")
    return p


def _count(monkeypatch):
    n = {"loads": 0, "renders": 0}
    real_loads, real_render = config.loads, apply.render
    monkeypatch.setattr(config, "loads", lambda *a, **k: (n.__setitem__("loads", n["loads"] + 1), real_loads(*a, **k))[1])
    monkeypatch.setattr(apply, "render", lambda *a, **k: (n.__setitem__("renders", n["renders"] + 1), real_render(*a, **k))[1])
    return n


def test_the_walk_stops_at_the_newest_entry_that_renders(tmp_path, monkeypatch):
    p = _history(tmp_path, [True] * 40)
    n = _count(monkeypatch)
    record, cfg = apply._pick_fallback(p, [])
    assert record["used"].startswith("2025") and cfg is not None
    assert n == {"loads": 1, "renders": 1}


def test_an_entry_that_cannot_be_loaded_is_never_rendered(tmp_path, monkeypatch):
    p = _history(tmp_path, [True] + [False] * 39)
    n = _count(monkeypatch)
    nics(tmp_path, nic0=LAN_MAC)
    record, _ = apply._pick_fallback(p, [])
    assert record["used"] is not None
    assert n["loads"] == 40 and n["renders"] == 1


def test_a_history_with_nothing_usable_renders_nothing(tmp_path, monkeypatch):
    p = _history(tmp_path, [False] * 40)
    n = _count(monkeypatch)
    nics(tmp_path, nic0=LAN_MAC)
    record, _ = apply._pick_fallback(p, [])
    assert record["used"] is None
    assert n["renders"] == 0 and n["loads"] <= 41
