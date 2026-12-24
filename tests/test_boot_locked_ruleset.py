"""A boot that cannot render the configuration must not leave a window in which the network is up and nothing
filters it: a locked ruleset is loaded before the network exists, and the fallback's own ruleset replaces it."""
import re
from pathlib import Path

from swirlgate import apply
from swirlgate.apply import Paths
from swirlgate.modules import firewall
from tests.test_apply import GOOD, FakeModule, Runner

UNITS = Path(__file__).resolve().parent.parent / "packaging/systemd"
NEWER = GOOD + '\n[system]\nflux_capacitor = true\n'


def box(tmp_path, running):
    p = Paths(tmp_path)
    p.running.parent.mkdir(parents=True)
    p.running.write_text(running)
    p.history.mkdir(parents=True)
    return p


def test_an_early_render_that_fails_leaves_the_locked_ruleset_for_the_firewall_unit(tmp_path):
    p = box(tmp_path, NEWER)
    apply.boot(p, [FakeModule()], notes=[])
    assert p.real(firewall.PATH).read_text() == firewall.LOCKED
    assert p.boot_failed.exists()


def test_an_early_render_that_works_leaves_no_locked_ruleset(tmp_path):
    p = box(tmp_path, GOOD)
    apply.boot(p, [FakeModule()], notes=[])
    assert not p.real(firewall.PATH).exists() and not p.boot_failed.exists()


def test_the_locked_ruleset_accepts_only_the_loopback_in_every_direction():
    hooks = dict(re.findall(r"chain (\w+) \{ type filter hook \w+ priority filter; policy (\w+);", firewall.LOCKED))
    assert hooks == {"input": "drop", "forward": "drop", "output": "drop"}
    assert firewall.LOCKED.count("accept") == 2 and 'iifname "lo" accept' in firewall.LOCKED
    assert 'oifname "lo" accept' in firewall.LOCKED


def test_the_locked_ruleset_is_replaced_by_the_real_one_in_one_transaction():
    head = ["table inet swirlgate", "delete table inet swirlgate"]
    lines = [ln for ln in firewall.LOCKED.splitlines() if ln and not ln.startswith("#")]
    assert lines[:2] == head


def test_the_ruleset_is_loaded_before_the_network_and_the_actions_leave_it_alone():
    fw = (UNITS / "swirlgate-firewall.service").read_text()
    assert "Before=network-pre.target" in fw and "ConditionPathExists=/run/swirlgate/nftables.nft" in fw
    assert "ExecStart=/usr/sbin/nft -f /run/swirlgate/nftables.nft" in fw
    actions = (UNITS / "swirlgate-actions.service").read_text()
    assert "ConditionPathExists=!/run/swirlgate-boot-failed" in actions


def test_the_fallback_replaces_the_locked_ruleset_with_its_own(tmp_path):
    p = box(tmp_path, NEWER)
    (p.history / "20251101-100000.toml").write_text(GOOD)
    apply.boot(p, [FakeModule()], notes=[])
    apply.boot_state(p, Runner(), [FakeModule()])
    assert not p.boot_failed.exists()
