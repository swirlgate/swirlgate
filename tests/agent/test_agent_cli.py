"""`swirlagent status` and who the commands run as, with the terminal and systemctl faked."""
import json
import time

import pytest

from agent_fakes import FAKE_TOKEN, FakeSystemctl, FakeTerminal, unit_token  # noqa: F401
from swirlagent import cli, paths


@pytest.fixture
def box(tmp_path, monkeypatch):
    (tmp_path / "state").mkdir()
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path / "state"))
    return tmp_path


@pytest.mark.parametrize("gone", ["pair", "unpair", "doctor", "apply-apt", "apply-allow"])
def test_the_firewall_pairs_checks_and_updates_not_the_agent(box, gone, capsys):
    with pytest.raises(SystemExit):
        cli.main([gone], term=FakeTerminal(), ctl=FakeSystemctl())
    assert "invalid choice" in capsys.readouterr().err


def test_status_shows_the_service_and_the_heartbeat_but_never_the_token(box, unit_token, monkeypatch):
    now = 1_795_000_000
    paths.state_file().write_text(json.dumps({"last_ok": now - 20, "mode": "management",
                                              "last_error": "the firewall did not answer (timed out)",
                                              "last_error_at": now - 60}))
    term = FakeTerminal()
    monkeypatch.setattr(cli.time, "time", lambda: float(now))
    assert cli.main(["status"], term=term, ctl=FakeSystemctl()) == 0
    out = term.said()
    assert "active" in out and "20 s ago" in out and "management" in out and "timed out" in out
    assert FAKE_TOKEN not in out


def test_status_before_any_heartbeat(box):
    term = FakeTerminal()
    assert cli.main(["status"], term=term, ctl=FakeSystemctl(active="inactive")) == 0
    assert "none yet" in term.said() and "inactive" in term.said()


def test_run_without_the_units_token_says_so_and_ends(box, monkeypatch, capsys):
    monkeypatch.delenv("CREDENTIALS_DIRECTORY", raising=False)
    assert cli.main(["run"], term=FakeTerminal(), ctl=FakeSystemctl()) == 1
    assert "no pairing token" in capsys.readouterr().err


# --- root gives itself up ------------------------------------------------------------------------------

@pytest.fixture
def as_root(monkeypatch):
    """This process believes it is root; what it does to change that is recorded."""
    import types
    did = []
    monkeypatch.setenv("CREDENTIALS_DIRECTORY", "/nowhere")
    monkeypatch.setattr(cli.os, "geteuid", lambda: 0)
    monkeypatch.setattr(cli.pwd, "getpwnam", lambda name: types.SimpleNamespace(pw_uid=990, pw_gid=991))
    for f in ("setgroups", "setgid", "setuid"):
        monkeypatch.setattr(cli.os, f, lambda v, f=f: did.append((f, v)))
    return did


@pytest.mark.parametrize("command", ["status", "checkup"])
def test_root_becomes_the_agents_user_before_the_command_starts(as_root, monkeypatch, command):
    monkeypatch.setitem(cli.COMMANDS, command, lambda *a: as_root.append(cli.os.environ["CREDENTIALS_DIRECTORY"]) or 0)
    assert cli.main([command], term=FakeTerminal(), ctl=FakeSystemctl()) == 0
    assert as_root == [("setgroups", []), ("setgid", 991), ("setuid", 990), "/run/credentials/swirlagent.service"]


def test_without_the_agents_user_root_does_nothing(as_root, monkeypatch):
    def unknown(name):
        raise KeyError(name)
    monkeypatch.setattr(cli.pwd, "getpwnam", unknown)
    term = FakeTerminal()
    assert cli.main(["checkup"], term=term, ctl=FakeSystemctl()) == 1
    assert "no user 'swirlagent'" in term.said() and as_root == []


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


def status_with(**state):
    paths.state_file().write_text(json.dumps({"last_ok": int(time.time()) - 20, "mode": "management", **state}))
    term = FakeTerminal()
    assert cli.main(["status"], term=term, ctl=FakeSystemctl()) == 0
    return term.said()


def test_status_says_online_since_when(box, utc):
    since = int(time.time())                                         # now: today, whatever the hour
    out = status_with(online=True, online_since=stamp(since), offline_at=None)
    assert f"Firewall says:   online since {time.strftime('%H:%M', time.gmtime(since))}" in out.splitlines()


def test_status_says_offline_and_that_there_is_nothing_to_fix(box, utc):
    off = int(time.time())
    out = status_with(online=False, online_since=None, offline_at=stamp(off))
    assert (f"Firewall says:   offline since {time.strftime('%H:%M', time.gmtime(off))} "
            "(switched off on the firewall — nothing to fix here)") in out.splitlines()


def test_status_gives_the_date_when_it_is_not_today_and_nothing_before_a_heartbeat(box, utc):
    out = status_with(online=True, online_since="2026-11-01T06:30:00Z")
    assert "Firewall says:   online since 2026-11-01 06:30" in out
    out = status_with()                                       # no answer with a state yet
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


def test_status_after_a_refused_token_marks_the_mode_as_old_and_shows_the_whole_remedy(box, utc):
    """*Last problem* shows the whole remedy (not cut at 200 characters before the command), and the mode and the
    online state of the last good heartbeat are marked as old, not read as current."""
    from swirlagent import channel
    ok = int(time.time()) - 300
    msg = channel.TOKEN_REFUSED
    out = status_with(last_ok=ok, mode="defense", online=True, online_since=stamp(ok - 600),
                      last_error=msg, last_error_at=ok + 200).splitlines()
    as_of = f"(as of {time.strftime('%H:%M', time.gmtime(ok))}, not connected)"
    assert f"Firewall mode:   defense {as_of}" in out
    assert any(ln.startswith("Firewall says:   online since") and ln.endswith(as_of) for ln in out)
    problem = next(ln for ln in out if ln.startswith("Last problem:"))
    assert msg in problem


def test_status_with_a_problem_older_than_the_last_heartbeat_marks_nothing(box):
    out = status_with(last_error="cable out", last_error_at=int(time.time()) - 600)
    assert "not connected" not in out and "Firewall mode:   management" in out


def test_status_says_how_the_model_did_at_the_last_heartbeat(box):
    assert "Model:" not in status_with()                       # none set, or one that is not probed
    assert "Model:           does not answer" in status_with(model_ok=False).splitlines()
    assert "Model:           answers" in status_with(model_ok=True).splitlines()
    assert "does not list the model example-7b" in status_with(model_ok=True, model_unlisted="example-7b")


def test_status_into_a_closed_pipe_is_no_traceback(tmp_path):
    """`swirlagent status | head` prints no BrokenPipeError traceback."""
    import os
    import subprocess
    import sys
    r, w = os.pipe()
    os.close(r)                                                     # the reader is gone before a byte is written
    env = {**os.environ, "SWIRLAGENT_STATE": str(tmp_path)}
    p = subprocess.run([sys.executable, "-c", "import sys; from swirlagent.cli import main; sys.exit(main(['status']))"],
                       stdout=w, stderr=subprocess.PIPE, text=True, env=env, timeout=60)
    os.close(w)
    assert "Traceback" not in p.stderr and "BrokenPipeError" not in p.stderr and p.returncode == 1
