"""Leases of a network that left the configuration are dropped when the change is confirmed, never when it is
only applied (a rollback must find them), and dnsmasq is stopped around the edit."""

import pytest

from swirlgate import apply, config, leases, status
from swirlgate.apply import Paths
from tests.test_apply import GOOD, FakeModule, Runner

TWO = GOOD + '''
[[port]]
name = "lan2"
mac = "02:00:00:00:00:02"
[[zone]]
name = "guest"
[[network]]
name = "guest"
ports = ["lan2"]
address = "192.168.20.1/24"
zone = "guest"
'''
RENUMBERED = GOOD.replace("192.168.10.1/24", "198.51.100.1/24") + TWO[len(GOOD):]

FILE = (
    "duid 00:01:00:01:30:a1:b2:c3:02:00:00:00:00:01\n"
    "1893456000 02:aa:00:00:00:01 192.168.10.50 kept-lan *\n"           # lan: kept
    "1893456000 02:aa:00:00:00:02 192.168.20.60 guest-device 01:02:aa:00:00:00:02\n"   # guest: kept or dropped
    "1893456000 02:aa:00:00:00:03 192.168.2.130 factory-device *\n"      # a network that never was here
    "0 02:aa:00:00:00:04 192.168.10.51 infinite *\n"                      # no expiry, in lan: kept
    "1893456000 3232235777 fd00:1::5 v6-device 00:01:00:01:aa\n"          # IPv6: left alone
    "not a lease at all\n"
)


def cfg_of(text):
    c, errors = config.loads(text)
    assert errors == []
    return c


def names(text):
    return [f[3] for f in (line.split() for line in text.splitlines()) if len(f) == 5 and "." in f[2]]


def test_a_lease_of_no_configured_network_is_dropped_and_the_rest_is_copied_through():
    new, dropped = leases.split(FILE, cfg_of(TWO))
    assert [d.split()[3] for d in dropped] == ["factory-device"]
    assert new == FILE.replace("1893456000 02:aa:00:00:00:03 192.168.2.130 factory-device *\n", "")


def test_a_removed_network_loses_its_leases_and_a_kept_one_keeps_them():
    new, dropped = leases.split(FILE, cfg_of(GOOD))
    assert sorted(d.split()[3] for d in dropped) == ["factory-device", "guest-device"]
    assert "kept-lan" in new and "infinite" in new


def test_a_renumbered_network_loses_the_leases_of_its_old_range():
    new, dropped = leases.split(FILE, cfg_of(RENUMBERED))
    assert sorted(d.split()[3] for d in dropped) == ["factory-device", "infinite", "kept-lan"]
    assert "guest-device" in new


def test_ipv6_lines_the_duid_and_unparsable_lines_are_never_touched():
    new, dropped = leases.split(FILE, cfg_of(config_without_networks()))
    assert "duid 00:01:00:01:30:a1:b2:c3:02:00:00:00:00:01\n" in new
    assert "fd00:1::5 v6-device" in new and "not a lease at all\n" in new
    assert all("fd00" not in d and "duid" not in d for d in dropped)


def config_without_networks():
    return "[[port]]\nname = \"lan1\"\nmac = \"02:00:00:00:00:01\"\n"


def test_the_file_is_unchanged_when_nothing_is_stale():
    new, dropped = leases.split("1893456000 02:aa:00:00:00:01 192.168.10.50 x *\n", cfg_of(GOOD))
    assert dropped == [] and new == "1893456000 02:aa:00:00:00:01 192.168.10.50 x *\n"


# --- through apply, confirm and rollback ------------------------------------------------------------

@pytest.fixture
def box(tmp_path):
    p = Paths(tmp_path)
    p.running.parent.mkdir(parents=True)
    p.running.write_text(TWO)
    apply.boot(p, [FakeModule()])
    lease_file = tmp_path / status.LEASE_FILE
    lease_file.parent.mkdir(parents=True)
    lease_file.write_text(FILE)
    return p, lease_file


def test_apply_leaves_the_file_alone_and_confirm_drops_the_stale_leases(box):
    p, lease_file = box
    run = Runner()
    apply.apply(GOOD, p, run, modules=[FakeModule()])
    assert lease_file.read_text() == FILE                         # on trial: nothing is lost yet
    assert not run.ran("systemctl stop swirlgate-dnsmasq")
    out = apply.confirm(p, run)
    after = lease_file.read_text()
    assert names(after) == ["kept-lan", "infinite"] and "fd00:1::5" in after and "duid" in after
    assert out["failures"] == []
    assert any("dropped 2 DHCP leases of a network that is no longer configured: 192.168.20.60, 192.168.2.130" in r
               for r in out["removed"])
    stop, start = [a for a in run.calls if a[-1] == "swirlgate-dnsmasq.service" and a[1] in ("stop", "start")]
    assert stop[1] == "stop" and start[1] == "start" and run.calls.index(stop) < run.calls.index(start)


def test_a_rolled_back_change_loses_no_lease(box):
    p, lease_file = box
    run = Runner()
    apply.apply(GOOD, p, run, modules=[FakeModule()])
    apply.rollback(p, run, modules=[FakeModule()])
    assert lease_file.read_text() == FILE
    assert not run.ran("systemctl stop swirlgate-dnsmasq")


def test_the_edit_happens_while_dnsmasq_is_stopped(box):
    p, lease_file = box
    seen = {}

    class Watching(Runner):
        def __call__(self, argv):
            if argv[:2] == ["systemctl", "stop"] and argv[-1] == "swirlgate-dnsmasq.service":
                seen["before_stop"] = lease_file.read_text()
            if argv[:2] == ["systemctl", "start"] and argv[-1] == "swirlgate-dnsmasq.service":
                seen["at_start"] = lease_file.read_text()
            return super().__call__(argv)
    run = Watching()
    apply.apply(GOOD, p, run, modules=[FakeModule()])
    apply.confirm(p, run)
    assert seen["before_stop"] == FILE and "factory-device" not in seen["at_start"]


def test_a_dnsmasq_that_is_not_running_is_not_started(box):
    p, lease_file = box
    run = Runner(fail={"systemctl is-active --quiet swirlgate-dnsmasq.service": "inactive"})
    apply.apply(GOOD, p, run, modules=[FakeModule()])
    apply.confirm(p, run)
    assert "factory-device" not in lease_file.read_text()
    assert not run.ran("systemctl stop swirlgate-dnsmasq") and not run.ran("systemctl start swirlgate-dnsmasq")


def test_a_dnsmasq_that_will_not_stop_leaves_the_file_and_says_so(box):
    p, lease_file = box
    run = Runner(fail={"systemctl stop swirlgate-dnsmasq.service": "busy"})
    apply.apply(GOOD, p, run, modules=[FakeModule()])
    out = apply.confirm(p, run)
    assert lease_file.read_text() == FILE
    assert any("busy" in f for f in out["failures"]) and out["state"] == "idle"


def test_a_confirm_with_no_lease_file_or_nothing_stale_does_nothing(tmp_path):
    p = Paths(tmp_path)
    p.running.parent.mkdir(parents=True)
    p.running.write_text(GOOD)
    apply.boot(p, [FakeModule()])
    run = Runner()
    apply.apply(TWO, p, run, modules=[FakeModule()])
    assert apply.confirm(p, run)["removed"] == []
    assert not run.ran("systemctl stop swirlgate-dnsmasq")
    f = tmp_path / status.LEASE_FILE
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text("1893456000 02:aa:00:00:00:01 192.168.10.50 x *\n")
    apply.boot(p, [FakeModule()])
    run2 = Runner()
    apply.apply(GOOD, p, run2, modules=[FakeModule()])
    apply.confirm(p, run2)
    assert not run2.ran("systemctl stop swirlgate-dnsmasq")


def test_the_file_keeps_its_mode(box):
    p, lease_file = box
    lease_file.chmod(0o640)
    run = Runner()
    apply.apply(GOOD, p, run, modules=[FakeModule()])
    apply.confirm(p, run)
    assert lease_file.stat().st_mode & 0o777 == 0o640
