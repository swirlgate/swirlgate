"""What the "silent" message says about the agent's service: systemd's answer in words, each with what to do."""
import subprocess
from pathlib import Path

import pytest

from swirlgate import brain, brain_unit
from tests.test_brain import NOW, Sent, brain_client, cfg, conn, paired, sent  # noqa: F401 (fixtures)

REPO = Path(__file__).resolve().parent.parent
MONO = 100_000.0


def props(active="active", sub="running", load="loaded", result="success", restarts=0, age=50_000):
    return {"LoadState": load, "ActiveState": active, "SubState": sub, "Result": result, "NRestarts": str(restarts),
            "ExecMainStartTimestampMonotonic": str(int((MONO - age) * 1e6)) if age is not None else "0"}


@pytest.mark.parametrize("found, kind, words", [
    (props("failed", "failed", result="exit-code", restarts=5, age=9), "failed", ["given up", "ended with an error", "run sudo systemctl restart swirlagent.service"]),
    (props("failed", "failed", result="start-limit-hit"), "failed", ["started too often"]),
    (props("inactive", "dead", load="masked", age=None), "masked", ["is not running", "masked", "Run sudo systemctl unmask swirlagent.service, then sudo systemctl start swirlagent.service"]),
    (props("failed", "failed", load="masked", result="signal"), "masked", ["sudo systemctl unmask"]),
    (props("inactive", "dead", load="not-found", age=None), "absent", ["Add-ons"]),
    (props("inactive", "dead"), "stopped", ["is not running", "run sudo systemctl start swirlagent.service"]),
    (props("activating", "auto-restart", result="watchdog", restarts=7, age=4), "restarting",
     ["again and again (7 times)", "it hung and was killed", "journalctl"]),
    (props(restarts=3, age=20), "restarting", ["again and again (3 times)"]),
    (props(restarts=1, age=20), "running", ["does not reach the console", "swirlgate-web"]),
    (props(restarts=40, age=5000), "running", ["does not reach the console"]),
    (props("activating", "auto-restart", result="exit-code", restarts=1, age=4), "running", ["journalctl"]),
    ({}, "unknown", ["systemd did not say"]),
])
def test_each_state_has_its_words(found, kind, words):
    assert brain_unit.kind(found, MONO) == kind
    text = brain_unit.explain(found, MONO)
    assert all(w in text for w in words), text


def test_look_reads_the_unit_and_a_systemd_that_does_not_answer_is_no_state():
    asked = []

    def run(argv):
        asked.append(argv)
        return subprocess.CompletedProcess(argv, 0, "LoadState=loaded\nActiveState=failed\n", "")

    def broken(argv):
        raise subprocess.TimeoutExpired(argv, 15)
    assert brain_unit.look(run) == {"LoadState": "loaded", "ActiveState": "failed"}
    assert asked[0][:3] == ["systemctl", "show", "swirlagent.service"]
    assert brain_unit.look(broken) == {}
    assert brain_unit.look(lambda a: subprocess.CompletedProcess(a, 1, "ActiveState=active", "no bus")) == {}


def test_the_one_urgent_message_carries_the_cause_and_systemd_is_asked_only_then(conn, cfg, sent):    # noqa: F811
    token = paired(conn, cfg, sent)
    asked = []

    def unit():
        asked.append(1)
        return props("failed", "failed", result="exit-code")
    assert brain.watch(conn, now=NOW + 60, emit=sent, unit=unit) == 0 and asked == []
    for minute in range(2, 8):
        brain.watch(conn, now=NOW + 60 * minute, emit=sent, unit=unit)
    assert asked == [1]
    (_, severity, title, text, _), = sent.msgs
    assert severity == "urgent" and title.startswith("The brain is silent since ")
    assert "given up starting it" in text and text.endswith("The firewall works without it.")
    brain.heartbeat(conn, brain_client(conn, cfg, token), {}, now=NOW + 500, emit=sent)
    assert [m[2] for m in sent.msgs[1:]] == ["The brain is back"]


def test_the_command_asks_systemd(monkeypatch, tmp_path):
    seen = {}
    monkeypatch.setenv("SWIRLGATE_STATE_DIR", str(tmp_path))
    from swirlgate import db
    from swirlgate.addons import ai
    db.connect().close()
    monkeypatch.setattr(ai, "installed", lambda: True)
    monkeypatch.setattr(brain, "watch", lambda conn, **kw: seen.update(kw))
    assert brain.main(["watch"]) == 0 and seen["unit"] is brain_unit.look


def test_the_watch_does_not_need_the_console_and_may_ask_the_system_bus():
    unit = (REPO / "packaging/systemd/swirlgate-brain-watch.service").read_text()
    timer = (REPO / "packaging/systemd/swirlgate-brain-watch.timer").read_text()
    sender = (REPO / "packaging/systemd/swirlgate-notify.service").read_text()
    assert not any("swirlgate-web" in t for t in (unit, timer, sender))
    assert "RestrictAddressFamilies=AF_UNIX\n" in unit
