"""The agent's own commands with the terminal and systemctl faked."""
import json
import time

import pytest

from agent_fakes import FAKE_TOKEN, FakeSystemctl, FakeTerminal, firewall  # noqa: F401
from swirlagent import cli, paths


@pytest.fixture
def box(tmp_path, monkeypatch):
    for var, name in (("SWIRLAGENT_ETC", "etc"), ("SWIRLAGENT_STATE", "state"), ("SWIRLAGENT_UNIT_DROPIN", "dropin")):
        (tmp_path / name).mkdir()
        monkeypatch.setenv(var, str(tmp_path / name))
    return tmp_path


def paired(firewall):
    """The files the firewall's root helper writes when the brain is switched on (swirlgate/brain_local.py)."""
    paths.token_file().write_text(FAKE_TOKEN + "\n")
    paths.token_file().chmod(0o400)
    paths.pairing_file().write_text(json.dumps({"url": firewall.url, "key_pin": firewall.fingerprint, "name": "brain"}))


@pytest.mark.parametrize("gone", ["pair", "unpair", "doctor", "apply-apt"])
def test_the_firewall_pairs_checks_and_updates_not_the_agent(box, gone, capsys):
    with pytest.raises(SystemExit):
        cli.main([gone], term=FakeTerminal(), ctl=FakeSystemctl(), euid=0)
    assert "invalid choice" in capsys.readouterr().err


def test_status_with_the_brain_switched_off_says_where_to_switch_it_on(box):
    term = FakeTerminal()
    assert cli.main(["status"], term=term, ctl=FakeSystemctl()) == 0
    assert "The brain is switched off" in term.said() and "Add-ons → Brain" in term.said()


def test_status_shows_the_pairing_the_service_and_the_heartbeat_but_never_the_token(box, firewall):
    paired(firewall)
    now = 1_795_000_000
    paths.state_file().write_text(json.dumps({"last_ok": now - 20, "mode": "management",
                                              "last_error": "the firewall did not answer (timed out)",
                                              "last_error_at": now - 60}))
    term = FakeTerminal()
    with pytest.MonkeyPatch.context() as mp:                      # the clock of the status line only
        mp.setattr(cli.time, "time", lambda: float(now))
        assert cli.main(["status"], term=term, ctl=FakeSystemctl()) == 0
    out = term.said()
    assert firewall.url in out and "as 'brain'" in out and "active" in out
    assert "20 s ago" in out and "management" in out and "timed out" in out
    assert paths.show_fingerprint(firewall.fingerprint) in out
    assert FAKE_TOKEN not in out


def test_status_before_any_heartbeat(box, firewall):
    paired(firewall)
    term = FakeTerminal()
    assert cli.main(["status"], term=term, ctl=FakeSystemctl(active="inactive")) == 0
    assert "none yet" in term.said() and "inactive" in term.said()


def test_status_works_without_any_access_to_the_token_file(box, firewall):
    paired(firewall)
    paths.token_file().chmod(0)                                 # what a group member sees: nothing
    term = FakeTerminal()
    assert cli.main(["status"], term=term, ctl=FakeSystemctl()) == 0
    assert firewall.url in term.said() and FAKE_TOKEN not in term.said()
    paths.token_file().unlink()                                 # not even there
    assert cli.main(["status"], term=FakeTerminal(), ctl=FakeSystemctl()) == 0


def test_the_token_loader_refuses_a_loose_or_missing_file_without_echoing_it(box):
    import pytest
    with pytest.raises(paths.PairingError, match="missing"):
        paths.load_token()
    paths.token_file().write_text(FAKE_TOKEN)
    paths.token_file().chmod(0o440)
    with pytest.raises(paths.PairingError) as e:
        paths.load_token()
    assert FAKE_TOKEN not in str(e.value) and "0400" in str(e.value)
    paths.token_file().chmod(0o400)
    assert paths.load_token() == FAKE_TOKEN


# --- online and offline in status and in the log ------------------------------------------------------

def stamp(ts):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


@pytest.fixture
def utc(monkeypatch):
    monkeypatch.setenv("TZ", "UTC")
    time.tzset()
    yield
    monkeypatch.undo()
    time.tzset()


def status_with(firewall, **state):
    if not paths.pairing_file().exists():
        paired(firewall)
    paths.state_file().write_text(json.dumps({"last_ok": int(time.time()) - 20, "mode": "management", **state}))
    term = FakeTerminal()
    assert cli.main(["status"], term=term, ctl=FakeSystemctl()) == 0
    return term.said()


def test_status_says_online_since_when(box, firewall, utc):
    since = int(time.time())                                         # now: today, whatever the hour
    out = status_with(firewall, online=True, online_since=stamp(since), offline_at=None)
    assert f"Firewall says:   online since {time.strftime('%H:%M', time.gmtime(since))}" in out.splitlines()


def test_status_says_offline_and_that_there_is_nothing_to_fix(box, firewall, utc):
    off = int(time.time())
    out = status_with(firewall, online=False, online_since=None, offline_at=stamp(off))
    assert (f"Firewall says:   offline since {time.strftime('%H:%M', time.gmtime(off))} "
            "(switched off on the firewall — nothing to fix here)") in out.splitlines()


def test_status_gives_the_date_when_it_is_not_today_and_nothing_before_a_heartbeat(box, firewall, utc):
    out = status_with(firewall, online=True, online_since="2026-11-01T06:30:00Z")
    assert "Firewall says:   online since 2026-11-01 06:30" in out
    out = status_with(firewall)                                       # no answer with a state yet
    assert "Firewall says" not in out


def test_the_log_has_one_line_per_change_never_one_per_beat(tmp_path, capsys):
    from agent_fakes import heartbeat_answer
    from test_agent_daemon import run

    def behaviour(t):
        if t < 60:
            return heartbeat_answer("online", online_since="2026-11-27T07:00:00Z")
        if t < 300:
            return heartbeat_answer("offline", offline_at="2026-11-27T08:00:00Z")
        return heartbeat_answer("online", online_since="2026-11-27T09:00:00Z", offline_at="2026-11-27T08:00:00Z")
    run(tmp_path, behaviour=behaviour, seconds=400)
    lines = [ln for ln in capsys.readouterr().err.splitlines() if ln.split(" ")[0] in ("online", "offline")]
    assert lines == ["online online_since=2026-11-27T07:00:00Z", "offline offline_at=2026-11-27T08:00:00Z",
                     "online online_since=2026-11-27T09:00:00Z"]


def test_status_after_a_refused_key_marks_the_mode_as_old_and_shows_the_whole_remedy(box, firewall, utc):
    """*Last problem* shows the whole remedy (not cut at 200 characters before the command), and the mode and the
    online state of the last good heartbeat are marked as old, not read as current."""
    from swirlagent import channel
    ok = int(time.time()) - 300
    msg = channel.PIN_MISMATCH.format(seen="15b9d72162615d3e")
    out = status_with(firewall, last_ok=ok, mode="defense", online=True, online_since=stamp(ok - 600),
                      last_error=msg, last_error_at=ok + 200).splitlines()
    as_of = f"(as of {time.strftime('%H:%M', time.gmtime(ok))}, not connected)"
    assert f"Firewall mode:   defense {as_of}" in out
    assert any(ln.startswith("Firewall says:   online since") and ln.endswith(as_of) for ln in out)
    problem = next(ln for ln in out if ln.startswith("Last problem:"))
    assert msg in problem


def test_status_with_a_problem_older_than_the_last_heartbeat_marks_nothing(box, firewall):
    out = status_with(firewall, last_error="cable out", last_error_at=int(time.time()) - 600)
    assert "not connected" not in out and "Firewall mode:   management" in out


def test_status_says_how_the_model_did_at_the_last_heartbeat(box, firewall):
    assert "Model:" not in status_with(firewall)                       # none set, or one that is not probed
    assert "Model:           does not answer" in status_with(firewall, model_ok=False).splitlines()
    assert "Model:           answers" in status_with(firewall, model_ok=True).splitlines()
    assert "does not list the model example-7b" in status_with(firewall, model_ok=True, model_unlisted="example-7b")


def test_status_into_a_closed_pipe_is_no_traceback(tmp_path):
    """`swirlagent status | head` prints no BrokenPipeError traceback."""
    import os
    import subprocess
    import sys
    r, w = os.pipe()
    os.close(r)                                                     # the reader is gone before a byte is written
    env = {**os.environ, "SWIRLAGENT_ETC": str(tmp_path), "SWIRLAGENT_STATE": str(tmp_path)}
    p = subprocess.run([sys.executable, "-c", "import sys; from swirlagent.cli import main; sys.exit(main(['status']))"],
                       stdout=w, stderr=subprocess.PIPE, text=True, env=env, timeout=60)
    os.close(w)
    assert "Traceback" not in p.stderr and "BrokenPipeError" not in p.stderr and p.returncode == 1
