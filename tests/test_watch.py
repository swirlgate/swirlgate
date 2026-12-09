"""The hourly doctor watch and the units that run it."""
import inspect
import json
from pathlib import Path

import pytest

from swirlgate import notify, watch
from swirlgate.doctor import Check

REPO = Path(__file__).resolve().parent.parent


class Spy:
    def __init__(self):
        self.sent = []

    def __call__(self, event, severity, title, text, **kw):
        self.sent.append((event, severity, title, text))
        return True


def look(path, levels, spy):
    checks = [Check(n, lv, f"{n} is {lv}", "fix it" if lv == "fail" else "") for n, lv in levels.items()]
    return watch.watch(lambda: checks, path, spy)


@pytest.fixture
def path(tmp_path):
    return tmp_path / "watch.json"


def test_first_run_emits_nothing_and_records(path):
    spy = Spy()
    assert look(path, {"sshd": "fail", "sysctl": "ok"}, spy) == 0
    assert spy.sent == []
    assert json.loads(path.read_text()) == {"sshd": "fail", "sysctl": "ok"}


def test_ok_to_fail_emits_a_warning(path):
    spy = Spy()
    look(path, {"sshd": "ok"}, spy)
    look(path, {"sshd": "fail"}, spy)
    assert len(spy.sent) == 1
    event, severity, title, text = spy.sent[0]
    assert (event, severity) == ("system", "warn")
    assert "sshd" in title and "sshd is fail" in text and "fix it" in text


def test_warn_to_fail_counts_as_a_new_failure(path):
    spy = Spy()
    look(path, {"sshd": "warn"}, spy)
    look(path, {"sshd": "fail"}, spy)
    assert [s[1] for s in spy.sent] == ["warn"]


def test_fail_to_fail_emits_nothing(path):
    spy = Spy()
    look(path, {"sshd": "ok"}, spy)
    look(path, {"sshd": "fail"}, spy)
    look(path, {"sshd": "fail"}, spy)
    assert len(spy.sent) == 1


def test_fail_to_ok_emits_the_recovery_as_info(path):
    spy = Spy()
    look(path, {"sshd": "ok"}, spy)
    look(path, {"sshd": "fail"}, spy)
    look(path, {"sshd": "ok"}, spy)
    assert [s[:2] for s in spy.sent] == [("system", "warn"), ("system", "info")]
    assert "recovered" in spy.sent[1][2] and "sshd" in spy.sent[1][2]
    look(path, {"sshd": "ok"}, spy)
    assert len(spy.sent) == 2


def test_fail_to_skip_is_a_recovery_too(path):
    spy = Spy()
    look(path, {"notify": "fail"}, spy)
    look(path, {"notify": "skip"}, spy)
    assert [s[1] for s in spy.sent] == ["info"]


def test_a_failing_check_that_disappears_is_a_recovery_and_is_forgotten(path):
    spy = Spy()
    look(path, {"sshd": "fail", "sysctl": "ok"}, spy)
    look(path, {"sysctl": "ok"}, spy)
    assert [s[1] for s in spy.sent] == ["info"]
    assert "no longer" in spy.sent[0][3]
    assert "sshd" not in json.loads(path.read_text())
    look(path, {"sysctl": "ok"}, spy)
    assert len(spy.sent) == 1


def test_a_healthy_check_that_disappears_emits_nothing(path):
    spy = Spy()
    look(path, {"sshd": "ok", "sysctl": "ok"}, spy)
    look(path, {"sysctl": "ok"}, spy)
    assert spy.sent == []


def test_a_new_check_that_starts_failing_emits(path):
    spy = Spy()
    look(path, {"sysctl": "ok"}, spy)
    look(path, {"sysctl": "ok", "ipsec": "fail"}, spy)
    assert len(spy.sent) == 1 and "ipsec" in spy.sent[0][2]


@pytest.mark.parametrize("junk", ["{not json", "[]", '{"sshd": 3}', ""])
def test_a_broken_watch_json_is_a_first_run(path, junk):
    path.write_text(junk)
    spy = Spy()
    assert look(path, {"sshd": "fail"}, spy) == 0
    assert spy.sent == []
    assert json.loads(path.read_text()) == {"sshd": "fail"}


def test_the_default_emit_is_notify_emit():
    assert inspect.signature(watch.watch).parameters["emit"].default is notify.emit


def test_units_ship_and_postinst_enables_the_timers():
    systemd = REPO / "packaging" / "systemd"
    for name in ("swirlgate-notify.service", "swirlgate-notify.timer",
                 "swirlgate-watch.service", "swirlgate-watch.timer"):
        assert (systemd / name).is_file(), name
    svc = (systemd / "swirlgate-notify.service").read_text()
    assert "ExecStart=/usr/bin/python3 -m swirlgate.notify send" in svc
    assert "User=swirlgate" in svc and "Type=oneshot" in svc
    assert "ExecStart=/usr/bin/python3 -m swirlgate.watch" in (systemd / "swirlgate-watch.service").read_text()
    postinst = (REPO / "packaging" / "debian" / "postinst").read_text()
    lines = postinst.splitlines()
    enable = next(x for x in lines if "systemctl enable" in x and "blockfeed.timer" in x)
    start = next(x for x in lines if "systemctl start" in x and "blockfeed.timer" in x)
    for line in (enable, start):
        assert "swirlgate-notify.timer" in line and "swirlgate-watch.timer" in line
    assert "install -d -m 2770 -o root -g swirlgate /var/lib/swirlgate/notify /var/lib/swirlgate/notify/spool" in postinst
    assert "install -d -m 750 -o root -g swirlgate /etc/swirlgate/notify" in postinst
