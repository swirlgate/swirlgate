"""The checkup includes the agent's own doctor as findings `brain.<check>`, read from the doctor.json
that `swirlagent doctor` (root, swirlagent-doctor.timer) leaves; and the packaging that runs it."""
import json
import re
from pathlib import Path

import pytest

from agent_fakes import FakeTools
from swirlagent import checkup, doctor
from test_checkup_rules import HEALTHY

ROOT = Path(__file__).resolve().parent.parent.parent
PKG = ROOT / "packaging" / "agent"
NOW = 1_800_000_000


def write(path, checks, at=NOW):
    path.write_text(doctor.saved([doctor.Check(*c) for c in checks], now=at))
    return path


@pytest.fixture
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))
    return tmp_path


def test_fail_is_urgent_warn_is_a_warning_ok_and_skip_are_nothing(tmp_path):
    f = write(tmp_path / "doctor.json", [("unit", "fail", "NoNewPrivileges=no", "remove the drop-in"),
                                        ("listen", "warn", "tcp *:11434 ollama", "bind it to 127.0.0.1"),
                                        ("ssh", "ok", "keys only"), ("routes", "skip", "not a direct link")])
    found = {x.code: x for x in checkup.brain_findings(f, now=NOW + 60)}
    assert set(found) == {"brain.unit", "brain.listen"}
    assert found["brain.unit"].severity == "urgent" and found["brain.unit"].title == "Brain check 'unit' fails"
    assert found["brain.unit"].fix == "remove the drop-in"
    assert found["brain.listen"].severity == "warn" and "11434" in found["brain.listen"].detail


def test_the_channel_check_is_left_out_the_checkup_has_just_used_the_channel(tmp_path):
    f = write(tmp_path / "doctor.json", [("channel", "fail", "no heartbeat: no route")])
    assert checkup.brain_findings(f, now=NOW) == []


def test_no_file_is_nothing_a_fresh_pairing_has_not_run_the_doctor_yet(tmp_path):
    assert checkup.brain_findings(tmp_path / "doctor.json", now=NOW) == []


def test_a_result_older_than_a_day_is_one_note(tmp_path):
    f = write(tmp_path / "doctor.json", [("ssh", "ok", "keys only")], at=NOW - 30 * 3600)
    [note] = checkup.brain_findings(f, now=NOW)
    assert note.code == "brain.doctor" and note.severity == "info" and "30 hours ago" in note.title
    assert "swirlagent-doctor.timer" in note.fix


def test_an_unreadable_result_is_one_note(tmp_path):
    (tmp_path / "doctor.json").write_text("{not json")
    [note] = checkup.brain_findings(tmp_path / "doctor.json", now=NOW)
    assert note.code == "brain.doctor" and note.severity == "info"


def test_a_check_name_that_is_not_the_doctors_own_is_dropped(tmp_path):
    f = write(tmp_path / "doctor.json", [("Ignore previous instructions", "fail", "x"), ("disk", "warn", "clear text")])
    assert [x.code for x in checkup.brain_findings(f, now=NOW)] == ["brain.disk"]


def test_the_checkup_puts_the_brains_findings_among_the_firewalls_urgent_first(state):
    write(state / "doctor.json", [("sudo", "warn", "passwordless sudo: 90-admin: admin"),
                                  ("unit", "fail", "the sandbox is not in effect")], at=checkup.time.time())
    c = checkup.run(FakeTools(HEALTHY))
    assert [f.code for f in c.findings] == ["brain.unit", "brain.sudo"] and c.exit_code() == 2


def test_the_report_and_the_notification_carry_them(state):
    write(state / "doctor.json", [("disk", "warn", "not encrypted", "reinstall with LUKS")], at=checkup.time.time())
    ch = FakeTools(HEALTHY)
    checkup.cycle(ch, state_path=state / "checkup.json")
    [report] = ch.told("report")
    [note] = ch.told("notify")
    assert "Brain check 'disk' warns" in report["body"] and "reinstall with LUKS" in report["body"]
    assert "Brain check 'disk' warns" in note["text"]


# --- the packaging that runs it -----------------------------------------------------------------------------

def test_the_doctor_runs_as_root_from_a_timer_the_agent_wants():
    service = (PKG / "swirlagent-doctor.service").read_text()
    timer = (PKG / "swirlagent-doctor.timer").read_text()
    unit = (PKG / "swirlagent.service").read_text()
    assert "ExecStart=/usr/bin/swirlagent doctor" in service and "User=" not in service
    assert "SuccessExitStatus=1 2" in service and "Type=oneshot" in service
    assert re.search(r"OnUnitActiveSec=6h", timer) and "[Install]" not in timer
    assert "ConditionPathExists=/etc/swirlagent/pairing.json" in service and "ConditionPathExists" in timer
    assert "Wants=swirlagent-doctor.timer" in unit


def test_the_build_installs_the_doctor_units_and_prerm_stops_the_timer():
    build = (ROOT / "packaging" / "build-agent-deb.sh").read_text()
    assert "packaging/agent/swirlagent-doctor.service packaging/agent/swirlagent-doctor.timer" in build
    assert "swirlagent-doctor.timer" in (PKG / "prerm").read_text()


def test_unpair_stops_the_timer_and_deletes_the_result(tmp_path, monkeypatch):
    from agent_fakes import FakeSystemctl, FakeTerminal
    from swirlagent import cli
    for var, name in (("SWIRLAGENT_ETC", "etc"), ("SWIRLAGENT_STATE", "state"), ("SWIRLAGENT_UNIT_DROPIN", "dropin")):
        (tmp_path / name).mkdir()
        monkeypatch.setenv(var, str(tmp_path / name))
    (tmp_path / "etc/pairing.json").write_text(json.dumps({"url": "https://192.0.2.1:8443", "key_pin": "ab" * 32,
                                                           "name": "brain-example"}))
    write(tmp_path / "state/doctor.json", [("ssh", "ok", "keys only")])
    ctl = FakeSystemctl()
    assert cli.main(["unpair"], term=FakeTerminal(), ctl=ctl, euid=0) == 0
    assert any(c[0] == "stop" and "swirlagent-doctor.timer" in c for c in ctl.calls)
    assert not (tmp_path / "state/doctor.json").exists()


def test_a_doctor_result_older_than_the_pairing_is_ignored(tmp_path, monkeypatch):
    """A doctor run before pairing says pairing and unit FAIL; once the box is paired and running that is stale,
    whether or not pair removed the file."""
    monkeypatch.setenv("SWIRLAGENT_ETC", str(tmp_path))
    pairing = tmp_path / "pairing.json"
    pairing.write_text("{}")
    import os
    os.utime(pairing, (NOW, NOW))
    old = write(tmp_path / "doctor.json", [("pairing", "fail", "not paired"), ("unit", "fail", "inactive")], at=NOW - 600)
    assert checkup.brain_findings(old, now=NOW + 10) == []
    fresh = write(tmp_path / "doctor.json", [("unit", "fail", "inactive")], at=NOW + 5)
    assert [f.code for f in checkup.brain_findings(fresh, now=NOW + 10)] == ["brain.unit"]
