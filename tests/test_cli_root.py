"""The verbs the help marks (root) say so up front, before they ask for a secret.

Each one checks its euid first, so a normal user is not asked for a password or a key only to fail on the
write: it returns 2, names sudo on stderr, and reads nothing from stdin (a stdin that raises if touched
proves it, as does a getpass that raises)."""
import io
import json

import pytest

from swirlgate import cli

VERBS = [
    ["pppoe-password"],
    ["crowdsec-enroll"],
    ["crowdsec-reload"],
    ["suricata-source-secret", "et/pro"],
    ["block-feed-secret", "drop"],
    ["zeek-intel-secret", "vendor"],
    ["suricata-stats"],
    ["wg-psk", "wg0", "phone"],
    ["openvpn-profile", "laptop"],
    ["ipsec-psk", "office"],
    ["backup"],
    ["updates"],
    ["upgrade"],
    ["action", "list"],
    ["doctor"],
    ["config", "repair"],
    ["apply", "/nonexistent/new.toml"],
    ["confirm"],
    ["rollback"],
    ["addon-remove", "openvpn", "--delete-data", "--yes"],
]


class ForbiddenIO(io.StringIO):
    """Any read — prompt path or stdin path — is a failure in these tests."""

    def readline(self, *a, **kw):
        raise AssertionError("stdin was read")

    def read(self, *a, **kw):
        raise AssertionError("stdin was read")

    def isatty(self):
        return False


@pytest.fixture(autouse=True)
def normal_user(monkeypatch):
    """Not root, a stdin that raises if read, and a getpass that raises if prompted."""
    monkeypatch.setattr("os.geteuid", lambda: 1000)
    monkeypatch.setattr("sys.stdin", ForbiddenIO("hunter2\n"))
    import getpass
    monkeypatch.setattr(getpass, "getpass",
                        lambda *a, **kw: (_ for _ in ()).throw(AssertionError("a prompt was shown")))
    return monkeypatch


@pytest.mark.parametrize("argv", VERBS, ids=[v[0] for v in VERBS])
def test_a_root_verb_refuses_a_normal_user_before_it_asks(argv, capsys):
    assert cli.main(argv) == 2
    err = capsys.readouterr().err
    assert "sudo" in err
    assert argv[0] in err                       # the message names the verb the user typed


def test_the_message_shows_the_sudo_form(capsys):
    cli.main(["suricata-source-secret", "et/pro"])
    assert "swirlgate suricata-source-secret needs root: sudo swirlgate suricata-source-secret …" \
        in capsys.readouterr().err


def test_pppoe_password_help_says_root():
    """Its help line says (root), like the other root verbs."""
    help_text = cli.__doc__
    assert "swirlgate pppoe-password" in help_text
    line = next(l for l in help_text.splitlines() if "swirlgate pppoe-password" in l)
    assert "(root)" in line


@pytest.mark.parametrize("argv", VERBS, ids=[v[0] for v in VERBS])
def test_the_same_verb_runs_for_root(argv, monkeypatch, capsys, tmp_path):
    """Root is not refused: the refusal is only about the uid."""
    monkeypatch.setattr("os.geteuid", lambda: 0)
    monkeypatch.setattr("sys.stdin", io.StringIO("hunter2\n"))   # root may read it
    # Each verb's own work is faked to a value that makes it return, so only the euid path is tested.
    if argv[0] == "pppoe-password":
        from swirlgate import pppoe_secret
        monkeypatch.setattr(pppoe_secret, "set_and_restart",
                            lambda root, pw, run: {"restarted": False})
        assert cli.main(argv) == 0
        assert "stored" in capsys.readouterr().out
    elif argv[0] == "suricata-source-secret":
        from swirlgate import suricata_sources
        monkeypatch.setattr(suricata_sources, "set_secret",
                            lambda root, name, code: {"set": True, "source": name})
        assert cli.main(argv) == 0
    elif argv[0] == "suricata-stats":
        from swirlgate import suricata_stats
        monkeypatch.setattr(suricata_stats, "EVE", tmp_path / "none.json")
        assert cli.main(argv) == 0
        assert "no inline counters" in capsys.readouterr().out
    elif argv[0] in ("crowdsec-enroll", "crowdsec-reload"):
        from swirlgate import crowdsec_console
        monkeypatch.setattr(crowdsec_console, "enroll", lambda root, key, run: {})
        monkeypatch.setattr(crowdsec_console, "reload", lambda run: {})
        assert cli.main(argv) == 0
    elif argv[0] == "wg-psk":
        from swirlgate import wireguard_secrets
        monkeypatch.setattr(wireguard_secrets, "read", lambda *a: "PSK")
        assert cli.main(argv) == 0
        assert capsys.readouterr().out == "PSK\n"
    elif argv[0] == "backup":
        from swirlgate import backup
        monkeypatch.setattr(backup, "make", lambda root, out: out)
        monkeypatch.setattr(backup, "name", lambda host, t: "a.tar.gz")
        assert cli.main(argv) == 0
    elif argv[0] == "updates":
        from swirlgate import updates
        monkeypatch.setattr(updates, "status", lambda run: {
            "pending": [], "security_count": 0, "lists_age": None, "kept_back": [], "held": [],
            "new": [], "last_auto": None, "last_manual": None,
            "upgrade": {"interrupted": None}, "busy": {"busy": False, "reasons": []},
            "reboot": {"required": False, "packages": []}, "errors": []})
        assert cli.main(argv) == 0
    elif argv[0] == "action":
        from swirlgate import privsock
        monkeypatch.setattr(privsock, "request", lambda argv, input="": (0, '{"live": [], "recent": []}', ""))
        assert cli.main(argv) == 0
        assert "running: none" in capsys.readouterr().out
    elif argv[0] == "upgrade":
        from swirlgate import updates
        monkeypatch.setattr(updates, "start_upgrade", lambda run: {"started": True})
        monkeypatch.setattr(updates, "wait", lambda run, since=None: {
            "finished": True, "log": "", "result": updates.read_record({"outcome": "ok", "packages": []})})
        assert cli.main(argv) == 0
    elif argv[0] == "doctor":
        from swirlgate import doctor
        monkeypatch.setattr(doctor, "run_all", lambda: [])
        assert cli.main(argv) in (0, 1)
    elif argv[0] in ("apply", "confirm", "rollback"):
        # past the euid check each goes on to its own work (test_cli_changes_audit.py)
        from swirlgate import priv
        monkeypatch.setattr(priv, "_audit", lambda *a, **k: True)
        monkeypatch.setattr(cli.apply, "apply", lambda *a, **k: {"failures": []})
        monkeypatch.setattr(cli.apply, "confirm", lambda *a, **k: {"failures": []})
        monkeypatch.setattr(cli.apply, "rollback", lambda *a, **k: {"failures": []})
        monkeypatch.setattr(cli.apply, "read_state", lambda p: {"state": "pending"})
        if argv[0] == "apply":
            f = tmp_path / "new.toml"
            f.write_text('[system]\nhostname = "gw"\n')
            argv = ["apply", str(f)]
        assert cli.main(argv) == 0


def test_every_verb_the_help_marks_root_is_refused_to_a_normal_user(capsys):
    """A new `(root)` verb that forgets its euid check ends in a traceback for a normal user (a PermissionError
    deep in apply, the console's database or /etc): list it in VERBS above."""
    sub = next(a for a in cli.build_parser()._actions if a.dest == "cmd")
    marked = {c.dest for c in sub._choices_actions if (c.help or "").startswith("(root)")}
    assert marked - {v[0] for v in VERBS} == {"brain"}          # brain's verbs: tests/test_brain.py
    assert {"doctor", "apply", "confirm", "rollback"} <= marked


def test_validate_runs_the_module_checks_too(tmp_path, capsys):
    """`swirlgate validate` refuses what apply refuses: a module's own check (here [suricata]'s
    et/pro next to et/open)."""
    from tests.conftest import EXAMPLE
    f = tmp_path / "s.toml"
    f.write_text(EXAMPLE.read_text() + '\n[suricata]\nenabled = true\nsources = ["et/open", "et/pro"]\n')
    assert cli.main(["validate", str(f)]) == 2
    assert "et/pro replaces et/open" in capsys.readouterr().err
    f.write_text(EXAMPLE.read_text())
    assert cli.main(["validate", str(f)]) == 0


def test_validate_warns_when_the_ceiling_would_shorten_every_isolation(tmp_path, capsys):
    """Valid (rc 0), but said in words an owner understands."""
    from tests.conftest import EXAMPLE
    f = tmp_path / "s.toml"
    f.write_text(EXAMPLE.read_text() + '\n[brain]\n'
                 'max_action_minutes = 10\n\n[brain.grants]\ndefense = ["health", "block", "isolate"]\n')
    assert cli.main(["validate", str(f)]) == 0
    err = capsys.readouterr().err
    assert err.startswith("warning: brain.max_action_minutes: 10 is below the 30 minutes") and "block, isolate" in err

# --- swirlgate action ... ---------------------------------------------------------------------

class FakeHelper:
    """privsock.request replaced: records (argv, input) and answers with a prepared (code, out)."""
    def __init__(self, monkeypatch, code=0, out="{}"):
        from swirlgate import privsock
        self.calls = []
        self.answer = (code, out)
        monkeypatch.setattr(privsock, "request", self)
        monkeypatch.setattr("os.geteuid", lambda: 0)

    def __call__(self, argv, input=""):
        self.calls.append((argv, input))
        return self.answer[0], self.answer[1], ""


ACTION = {"id": 4, "kind": "block_ip", "target": "203.0.113.7", "seconds_left": 1795, "actor": "root",
          "reason": "scan", "released_at": None, "released_by": None}


def test_action_block_sends_one_json_request_with_actor_root(monkeypatch, capsys):
    h = FakeHelper(monkeypatch, out=json.dumps({"action": ACTION}))
    assert cli.main(["action", "block", "203.0.113.7", "--minutes", "30", "--reason", "scan"]) == 0
    argv, text = h.calls[0]
    assert argv == ["action-add"]
    assert json.loads(text) == {"kind": "block_ip", "target": "203.0.113.7", "minutes": 30, "reason": "scan",
                                "actor": "root"}
    assert "action 4: 203.0.113.7 blocked for 30 minutes" in capsys.readouterr().out


def test_action_isolate_and_force(monkeypatch, capsys):
    h = FakeHelper(monkeypatch, out=json.dumps({"action": {**ACTION, "kind": "isolate_device",
                                                           "target": "02:00:00:aa:bb:cc"}}))
    assert cli.main(["action", "isolate", "02:00:00:aa:bb:cc", "--force"]) == 0
    req = json.loads(h.calls[0][1])
    assert req["kind"] == "isolate_device" and req["force"] is True and req["minutes"] == 30
    assert "isolated (DHCP only)" in capsys.readouterr().out
    cli.main(["action", "block", "203.0.113.7"])
    assert "force" not in json.loads(h.calls[1][1])


def test_action_pair_sends_both_ends_as_one_target(monkeypatch, capsys):
    pair = "192.0.2.10,203.0.113.7"
    h = FakeHelper(monkeypatch, out=json.dumps({"action": {**ACTION, "kind": "block_pair", "target": pair}}))
    assert cli.main(["action", "pair", "192.0.2.10", "203.0.113.7", "--minutes", "30", "--force"]) == 0
    assert json.loads(h.calls[0][1]) == {"kind": "block_pair", "target": pair, "minutes": 30, "reason": "",
                                         "actor": "root", "force": True}
    assert f"action 4: {pair} blocked for 30 minutes" in capsys.readouterr().out


def test_action_release_sends_the_id_and_the_actor(monkeypatch, capsys):
    h = FakeHelper(monkeypatch, out=json.dumps({"action": ACTION}))
    assert cli.main(["action", "release", "4"]) == 0
    assert h.calls == [(["action-release", "4"], "root\n")]
    assert "released action 4" in capsys.readouterr().out
    with pytest.raises(SystemExit):
        cli.main(["action", "release", "four"])


def test_action_list_prints_the_live_and_the_ended(monkeypatch, capsys):
    ended = {**ACTION, "id": 3, "released_at": 5, "released_by": "alice", "seconds_left": 0}
    FakeHelper(monkeypatch, out=json.dumps({"live": [ACTION], "recent": [ended]}))
    assert cli.main(["action", "list"]) == 0
    out = capsys.readouterr().out
    assert "running: 1" in out and "29m55s left" in out and "203.0.113.7" in out
    assert "ended: 1" in out and "released by alice" in out


def test_action_list_does_not_print_a_ceiling_as_the_time_left(monkeypatch, capsys):
    FakeHelper(monkeypatch, out=json.dumps({"live": [{**ACTION, "time_is_a_ceiling": True}, {**ACTION, "id": 5}],
                                            "recent": []}))
    assert cli.main(["action", "list"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert any(" 4 " in ln and "up to 29m55s left" in ln for ln in lines)
    assert any(" 5 " in ln and "29m55s left" in ln and "up to" not in ln for ln in lines)


def test_action_list_says_when_the_box_is_locked(monkeypatch, capsys):
    FakeHelper(monkeypatch, out=json.dumps({"live": [ACTION], "recent": []}))
    monkeypatch.setattr(cli.apply, "read_state", lambda paths: {"state": "idle", "boot_fallback": {"locked": True}})
    assert cli.main(["action", "list"]) == 0
    out = capsys.readouterr().out
    assert "this box is locked: nothing is enforced" in out and "not in force until it is repaired" in out
    assert "running: 1" in out
    monkeypatch.setattr(cli.apply, "read_state", lambda paths: {"state": "idle", "boot_fallback": {"used": "h1"}})
    assert cli.main(["action", "list"]) == 0
    assert "locked" not in capsys.readouterr().out


def test_action_refusal_prints_the_helpers_sentence_and_exits_2(monkeypatch, capsys):
    FakeHelper(monkeypatch, code=2, out=json.dumps({"error": "127.0.0.1 is loopback: it is never a block target"}))
    assert cli.main(["action", "block", "127.0.0.1"]) == 2
    assert "loopback" in capsys.readouterr().err


def test_action_needs_a_verb():
    with pytest.raises(SystemExit):
        cli.main(["action"])


def test_a_closed_pipe_is_no_traceback(tmp_path):
    """`swirlgate … | head` ends quietly when the reader closes the pipe, as the agent does."""
    import os
    import subprocess
    import sys
    (tmp_path / "c.toml").write_text("")
    r, w = os.pipe()
    os.close(r)
    p = subprocess.run([sys.executable, "-c", "import sys; from swirlgate.cli import main; sys.exit(main(['render', sys.argv[1]]))",
                        str(tmp_path / "c.toml")], stdout=w, stderr=subprocess.PIPE, text=True, timeout=60)
    os.close(w)
    assert "Traceback" not in p.stderr and "BrokenPipeError" not in p.stderr and p.returncode == 1


# --- swirlgate priv brain-model-key: stdin is forwarded; no input is not "remove" -------------------

def test_priv_brain_model_key_forwards_stdin(monkeypatch, capsys):
    h = FakeHelper(monkeypatch, out='{"set": true}')
    monkeypatch.setattr("sys.stdin", io.StringIO("sk-test-0000\n"))
    assert cli.main(["priv", "brain-model-key"]) == 0
    assert h.calls == [(["brain-model-key"], "sk-test-0000\n")]
    assert "sk-test-0000" not in capsys.readouterr().out


def test_priv_brain_model_key_without_input_is_refused_and_asks_nothing(monkeypatch, capsys):
    h = FakeHelper(monkeypatch)
    monkeypatch.setattr("sys.stdin", io.StringIO(""))
    assert cli.main(["priv", "brain-model-key"]) == 2
    assert h.calls == [] and "got none" in capsys.readouterr().err


def test_priv_brain_model_key_an_empty_line_still_removes(monkeypatch):
    h = FakeHelper(monkeypatch, out='{"set": false}')
    monkeypatch.setattr("sys.stdin", io.StringIO("\n"))
    assert cli.main(["priv", "brain-model-key"]) == 0
    assert h.calls == [(["brain-model-key"], "\n")]


@pytest.mark.parametrize("flag", ["--version", "-V"])
def test_version_flag_prints_the_version_and_needs_neither_root_nor_a_config(flag, capsys, monkeypatch):
    """`swirlgate --version` answers without a verb, without root and without reading any config."""
    from swirlgate import __version__
    monkeypatch.setattr(cli.os, "geteuid", lambda: 1000)
    with pytest.raises(SystemExit) as e:
        cli.main([flag])
    assert e.value.code == 0
    assert capsys.readouterr().out.strip() == f"swirlgate {__version__}"
