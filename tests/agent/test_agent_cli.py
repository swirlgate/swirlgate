"""Pair / unpair / status with the terminal and systemctl faked."""
import json
import stat
import time

import pytest

from agent_fakes import FAKE_CODE, FAKE_TOKEN, FakeSystemctl, FakeTerminal, firewall  # noqa: F401
from swirlagent import cli, paths


@pytest.fixture
def box(tmp_path, monkeypatch):
    for var, name in (("SWIRLAGENT_ETC", "etc"), ("SWIRLAGENT_STATE", "state"), ("SWIRLAGENT_UNIT_DROPIN", "dropin")):
        (tmp_path / name).mkdir()
        monkeypatch.setenv(var, str(tmp_path / name))
    return tmp_path


def pair(firewall, *args, term=None, ctl=None, euid=0):
    term = term or FakeTerminal(answers=["y"])
    ctl = ctl or FakeSystemctl()
    rc = cli.main(["pair", firewall.url, *args], term=term, ctl=ctl, euid=euid)
    return rc, term, ctl


def mode(path):
    return stat.S_IMODE(path.stat().st_mode)


def test_the_fingerprint_is_shown_before_the_code_is_asked(box, firewall):
    rc, term, ctl = pair(firewall)
    assert rc == 0
    kinds = [k for k, _ in term.events]
    shown = next(i for i, (k, t) in enumerate(term.events) if k == "say" and paths.show_fingerprint(firewall.fingerprint) in t)
    asked = kinds.index("ask")
    secret = kinds.index("secret")
    assert shown < asked < secret
    assert "Brain page" in term.events[asked][1]


def test_pair_writes_the_pairing_and_the_dropin_with_their_modes(box, firewall):
    rc, term, ctl = pair(firewall)
    assert rc == 0
    p = json.loads(paths.pairing_file().read_text())
    assert p == {"url": firewall.url, "key_pin": firewall.fingerprint, "name": p["name"]}     # no token in it
    assert FAKE_TOKEN not in paths.pairing_file().read_text()
    assert mode(paths.pairing_file()) == 0o640
    assert paths.token_file().read_text().strip() == FAKE_TOKEN
    drop = paths.dropin_file().read_text()
    assert "[Service]" in drop and "IPAddressAllow=127.0.0.1" in drop
    assert mode(paths.dropin_file()) == 0o644
    assert ("daemon-reload",) in ctl.calls and ("enable", "--now", "swirlagent.service") in ctl.calls
    assert ctl.calls.index(("daemon-reload",)) < ctl.calls.index(("enable", "--now", "swirlagent.service"))


def test_the_code_and_the_token_are_never_in_what_is_said_or_sent_as_argv(box, firewall):
    rc, term, ctl = pair(firewall)
    assert FAKE_CODE not in term.said() and FAKE_TOKEN not in term.said()
    assert all(FAKE_TOKEN not in str(c) and FAKE_CODE not in str(c) for c in ctl.calls)
    assert all(FAKE_TOKEN not in t and FAKE_CODE not in t for k, t in term.events if k != "secret")
    path, headers, body = firewall.requests[-1]
    assert path == "/brain/pair" and body["code"] == FAKE_CODE and body["agent_version"]


def test_the_name_goes_to_the_firewall(box, firewall):
    rc, *_ = pair(firewall, "--name", "brain-1")
    assert rc == 0 and firewall.requests[-1][2]["name"] == "brain-1"
    assert json.loads(paths.pairing_file().read_text())["name"] == "brain-1"


def test_a_bad_name_is_refused_before_anything_is_fetched(box, firewall):
    rc, term, _ = pair(firewall, "--name", "has space")
    assert rc == 2 and firewall.requests == []


def test_saying_no_to_the_fingerprint_pairs_nothing(box, firewall):
    rc, term, ctl = pair(firewall, term=FakeTerminal(answers=["n"]))
    assert rc == 1 and not paths.pairing_file().exists() and ctl.calls == []
    assert "secret" not in [k for k, _ in term.events]          # the code was never asked
    assert firewall.requests == []


def test_fingerprint_flag_matching_skips_the_question(box, firewall):
    fp = paths.show_fingerprint(firewall.fingerprint)
    rc, term, _ = pair(firewall, "--fingerprint", fp.lower())
    assert rc == 0
    assert "ask" not in [k for k, _ in term.events]


def test_fingerprint_flag_mismatch_refuses_and_never_asks_for_the_code(box, firewall):
    rc, term, ctl = pair(firewall, "--fingerprint", "00" * 32)
    assert rc == 1
    assert "NOT" in term.said()
    assert [k for k, _ in term.events if k in ("ask", "secret")] == []
    assert firewall.requests == [] and not paths.pairing_file().exists() and ctl.calls == []


def test_code_file_replaces_the_prompt(box, firewall, tmp_path):
    f = tmp_path / "code"
    f.write_text(FAKE_CODE + "\n")
    f.chmod(0o600)
    rc, term, _ = pair(firewall, "--code-file", str(f))
    assert rc == 0 and "secret" not in [k for k, _ in term.events]


def test_a_code_file_others_can_read_is_refused(box, firewall, tmp_path):
    f = tmp_path / "code"
    f.write_text(FAKE_CODE)
    f.chmod(0o644)
    rc, term, _ = pair(firewall, "--code-file", str(f))
    assert rc == 1 and "0600" in term.said() and firewall.requests == []


def test_a_wrong_code_is_refused_and_leaves_nothing(box, firewall):
    rc, term, ctl = pair(firewall, term=FakeTerminal(answers=["y"], code="XXXX-XXXX-XXXX"))
    assert rc == 1 and "refused" in term.said()
    assert not paths.pairing_file().exists() and not paths.dropin_file().exists() and ctl.calls == []


def test_an_already_paired_box_is_refused_until_unpaired(box, firewall):
    assert pair(firewall)[0] == 0
    rc, term, ctl = pair(firewall)
    assert rc == 1 and "unpair" in term.said() and ctl.calls == []
    n = len(firewall.requests)
    assert cli.main(["unpair"], term=FakeTerminal(), ctl=FakeSystemctl(), euid=0) == 0
    assert pair(firewall)[0] == 0 and len(firewall.requests) > n


def test_a_name_instead_of_an_address_is_refused(box):
    term = FakeTerminal()
    rc = cli.main(["pair", "https://firewall.example:8443"], term=term, ctl=FakeSystemctl(), euid=0)
    assert rc == 1 and "address" in term.said()


def test_pair_and_unpair_need_root(box, firewall):
    for argv in (["pair", firewall.url], ["unpair"]):
        term = FakeTerminal()
        assert cli.main(argv, term=term, ctl=FakeSystemctl(), euid=1000) == 1
        assert "root" in term.said()
    assert firewall.requests == []


def test_an_unreachable_firewall_is_reported(box, firewall):
    url = firewall.url
    firewall.stop()
    term = FakeTerminal()
    assert cli.main(["pair", url], term=term, ctl=FakeSystemctl(), euid=0) == 1
    assert "Cannot pair" in term.said()


def test_unpair_stops_the_unit_and_deletes_both_files(box, firewall):
    pair(firewall)
    ctl = FakeSystemctl()
    term = FakeTerminal()
    assert cli.main(["unpair"], term=term, ctl=ctl, euid=0) == 0
    assert ("disable", "--now", "swirlagent.service") in ctl.calls
    assert not paths.pairing_file().exists() and not paths.dropin_file().exists()
    assert not paths.token_file().exists()
    assert "console" in term.said()


def test_unpair_of_a_box_that_is_not_paired_says_so(box):
    term = FakeTerminal()
    assert cli.main(["unpair"], term=term, ctl=FakeSystemctl(), euid=0) == 0
    assert "not paired" in term.said()


def test_status_when_not_paired(box):
    term = FakeTerminal()
    assert cli.main(["status"], term=term, ctl=FakeSystemctl()) == 0
    assert "not paired" in term.said()


def test_status_shows_the_pairing_the_service_and_the_heartbeat_but_never_the_token(box, firewall):
    pair(firewall, "--name", "brain-1")
    paths.state_file().write_text(json.dumps({"last_ok": int(time.time()) - 20, "mode": "management",
                                              "last_error": "the firewall did not answer (timed out)",
                                              "last_error_at": int(time.time()) - 60}))
    term = FakeTerminal()
    assert cli.main(["status"], term=term, ctl=FakeSystemctl()) == 0
    out = term.said()
    assert firewall.url in out and "brain-1" in out and "active" in out
    assert "20 s ago" in out and "management" in out and "timed out" in out
    assert paths.show_fingerprint(firewall.fingerprint) in out
    assert FAKE_TOKEN not in out


def test_status_before_any_heartbeat(box, firewall):
    pair(firewall)
    term = FakeTerminal()
    assert cli.main(["status"], term=term, ctl=FakeSystemctl(active="inactive")) == 0
    assert "none yet" in term.said() and "inactive" in term.said()


def test_the_token_has_a_file_of_its_own_that_only_its_owner_can_read(box, firewall):
    pair(firewall)
    st = paths.token_file().stat()
    assert stat.S_IMODE(st.st_mode) == 0o400                    # no group bit: a member of the group reads nothing
    assert st.st_mode & 0o077 == 0
    assert st.st_uid == __import__("os").getuid()               # (as root, pair gives it to swirlagent:swirlagent)
    assert not list(paths.etc().glob("*.tmp"))
    assert paths.token_file().name == "token" and paths.token_file() != paths.pairing_file()


def test_status_works_without_any_access_to_the_token_file(box, firewall):
    pair(firewall)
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
        pair(firewall)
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


def test_pair_removes_a_doctor_and_a_checkup_result_left_before_it(box, firewall):
    """`sudo swirlagent doctor` before pairing leaves a result that says "not paired"; the first checkup after
    pairing must not read it, and must not count against a checkup that ran before."""
    paths.doctor_file().write_text("{}")
    paths.checkup_file().write_text("{}")
    assert pair(firewall)[0] == 0
    assert not paths.doctor_file().exists() and not paths.checkup_file().exists()


def test_unpair_stops_the_path_units_and_leaves_no_state_or_empty_dropin_directory(box, firewall):
    """The units the service Wants= keep running after `disable --now` of the service, so unpair stops them too,
    and it removes state.json, pin.json and the empty drop-in directory (they would stay until purge)."""
    pair(firewall)
    paths.state_file().write_text("{}")
    paths.pin_file().write_text("{}")
    ctl = FakeSystemctl()
    assert cli.main(["unpair"], term=FakeTerminal(), ctl=ctl, euid=0) == 0
    stopped = [a for a in ctl.calls if a[0] == "stop"]
    assert stopped and {"swirlagent-allow.path", "swirlagent-apt.path", "swirlagent-doctor.timer"} <= set(stopped[0])
    assert not paths.state_file().exists() and not paths.pin_file().exists() and not paths.dropin_dir().exists()


def test_unpair_removes_what_belongs_to_the_pairing_that_is_gone(box, firewall):
    """A leftover allow-request would keep the next pairing's agent from asking for its model's address, and the
    incident book would carry the old pairing's incidents into the new one."""
    from swirlagent import allow
    pair(firewall)
    for f in (allow.request_file(), paths.incidents_file(), paths.state_dir() / "runs.jsonl",
              paths.state_dir() / "runs.jsonl.1"):
        f.write_text("x\n")
    assert cli.main(["unpair"], term=FakeTerminal(), ctl=FakeSystemctl(), euid=0) == 0
    assert not allow.request_file().exists() and not paths.incidents_file().exists()
    assert not (paths.state_dir() / "runs.jsonl").exists() and not (paths.state_dir() / "runs.jsonl.1").exists()


def test_pair_removes_an_allow_request_and_an_incident_book_left_behind(box, firewall):
    from swirlagent import allow
    allow.request_file().write_text("127.0.0.1\n")
    paths.incidents_file().write_text('{"version": 1, "incidents": []}')
    assert pair(firewall)[0] == 0
    assert not allow.request_file().exists() and not paths.incidents_file().exists()


def test_unpair_keeps_a_dropin_directory_that_holds_something_else(box, firewall):
    pair(firewall)
    other = paths.dropin_dir() / "20-mine.conf"
    other.write_text("[Service]\n")
    assert cli.main(["unpair"], term=FakeTerminal(), ctl=FakeSystemctl(), euid=0) == 0
    assert other.exists() and not paths.dropin_file().exists()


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
    assert msg in problem and "sudo swirlagent unpair, then pair; if not, something sits in between" in problem


def test_status_with_a_problem_older_than_the_last_heartbeat_marks_nothing(box, firewall):
    out = status_with(firewall, last_error="cable out", last_error_at=int(time.time()) - 600)
    assert "not connected" not in out and "Firewall mode:   management" in out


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
