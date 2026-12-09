"""Notification channel secrets, the three verbs, removal on apply, backup."""
import io
import json
import os
import subprocess
import tarfile

import pytest

from swirlgate import apply, backup, config, notify, notify_secret, priv, privsock
from swirlgate.apply import Paths

TOKEN = "123456:FAKE-token_for-tests"

TOML = '''
[[notify]]
name = "phone"
kind = "telegram"
chat = "100200300"

[[notify]]
name = "hook"
kind = "webhook"
url = "https://example.net/h"
enabled = false
'''


class Runner:
    def __init__(self):
        self.calls = []

    def __call__(self, argv):
        self.calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, "", "")


@pytest.fixture
def box(tmp_path):
    p = Paths(root=tmp_path)
    p.running.parent.mkdir(parents=True)
    p.running.write_text(TOML)
    return p


def stdin(monkeypatch, text):
    monkeypatch.setattr("sys.stdin", io.StringIO(text))


def secret_file(box, name):
    return box.root / "etc/swirlgate/notify" / f"{name}.secret"


def test_secret_is_written_0640_one_line_owner_set(box):
    owned = []
    cfg = config.loads(TOML)[0]
    out = notify_secret.set_secret(box.root, cfg, "phone", TOKEN, chown=owned.append)
    f = secret_file(box, "phone")
    assert out == {"set": True, "channel": "phone"}
    assert f.read_text() == TOKEN + "\n"
    assert f.stat().st_mode & 0o777 == 0o640
    assert f.parent.stat().st_mode & 0o777 == 0o750
    assert owned[0] == f.parent and owned[-1].name.startswith(".phone.secret.") and owned[-1].name.endswith(".tmp")   # the directory, then the file
    assert not list(f.parent.glob(".*.tmp"))


@pytest.mark.parametrize("bad", ["a b", "a\tb", "x" * 257, "ğ", "two\nlines"])
def test_bad_secret_refused(box, bad):
    with pytest.raises(notify_secret.SecretError):
        notify_secret.write(box.root, "phone", bad, chown=lambda p: None)
    assert not secret_file(box, "phone").exists()


def test_verb_reads_stdin_never_argv_or_output(box, monkeypatch, capsys):
    run = Runner()
    stdin(monkeypatch, TOKEN + "\n")
    assert priv.main(["notify-secret", "phone"], paths=box, run=run) == 0
    cap = capsys.readouterr()
    assert TOKEN not in cap.out + cap.err and json.loads(cap.out) == {"set": True, "channel": "phone"}
    assert secret_file(box, "phone").read_text() == TOKEN + "\n"
    assert run.calls == []
    assert priv.main(["notify-secret", "phone", TOKEN], paths=box, run=run) == 2     # not as an argument


def test_unknown_channel_refused(box, monkeypatch, capsys):
    stdin(monkeypatch, TOKEN + "\n")
    assert priv.main(["notify-secret", "nope"], paths=box, run=Runner()) == 2
    assert "nope" in json.loads(capsys.readouterr().out)["error"]
    assert not (box.root / "etc/swirlgate/notify").exists()
    assert priv.main(["notify-test", "nope"], paths=box, run=Runner()) == 2


def test_bad_secret_through_verb_is_not_echoed(box, monkeypatch, capsys):
    stdin(monkeypatch, "has space\n")
    assert priv.main(["notify-secret", "phone"], paths=box, run=Runner()) == 2
    assert "has space" not in capsys.readouterr().out


def test_empty_line_removes_the_secret(box, monkeypatch, capsys):
    stdin(monkeypatch, TOKEN + "\n")
    priv.main(["notify-secret", "hook"], paths=box, run=Runner())
    capsys.readouterr()
    stdin(monkeypatch, "\n")
    assert priv.main(["notify-secret", "hook"], paths=box, run=Runner()) == 0
    assert json.loads(capsys.readouterr().out) == {"set": False, "channel": "hook"}
    assert not secret_file(box, "hook").exists()
    stdin(monkeypatch, "")                                  # nothing there already: still fine
    assert priv.main(["notify-secret", "hook"], paths=box, run=Runner()) == 0


def test_status_lists_every_channel(box, monkeypatch, capsys):
    stdin(monkeypatch, TOKEN + "\n")
    priv.main(["notify-secret", "phone"], paths=box, run=Runner())
    capsys.readouterr()
    assert priv.main(["notify-status"], paths=box, run=Runner()) == 0
    out = json.loads(capsys.readouterr().out)
    assert set(out["channels"]) == {"phone", "hook"}
    assert out["channels"]["phone"]["secret"] is True and out["channels"]["hook"]["secret"] is False
    assert out["spool"] == 0 and TOKEN not in json.dumps(out)


def test_notify_test_emits_for_that_channel_and_starts_the_unit(box, capsys):
    run = Runner()
    assert priv.main(["notify-test", "hook"], paths=box, run=run) == 0
    assert run.calls == [["systemctl", "start", "--no-block", "swirlgate-notify.service"]]
    files = notify._spool_files(box.real(notify.SPOOL_DIR))
    assert len(files) == 1
    msg = json.loads(files[0].read_text())
    assert msg["only"] == "hook" and msg["event"] == "system" and msg["severity"] == "info"
    assert msg["title"] == "Swirlgate test"
    assert json.loads(capsys.readouterr().out) == {"queued": True, "channel": "hook"}


def test_no_applied_config(tmp_path):
    assert priv.main(["notify-status"], paths=Paths(root=tmp_path), run=Runner()) == 2


def test_verbs_are_console_verbs():
    assert "notify-status" in privsock.SIMPLE_VERBS
    assert {"notify-secret", "notify-test"} <= privsock.NAMED_VERBS
    argv, text = privsock.check_request(json.dumps({"argv": ["notify-secret", "phone"], "input": "x\n"}).encode())
    assert argv == ["notify-secret", "phone"] and text == "x\n"
    with pytest.raises(privsock.Refused):
        privsock.check_request(json.dumps({"argv": ["notify-test"]}).encode())


def test_prune_removes_secrets_of_deleted_channels(box):
    for n in ("phone", "hook", "gone"):
        notify_secret.write(box.root, n, TOKEN, chown=lambda p: None)
    (box.root / "etc/swirlgate/notify/keep.txt").write_text("not a secret file\n")
    cfg = config.loads(TOML)[0]
    assert notify_secret.prune(box.root, cfg) == ["gone"]
    assert not secret_file(box, "gone").exists() and secret_file(box, "phone").exists()
    assert (box.root / "etc/swirlgate/notify/keep.txt").exists()


def test_activate_never_prunes(box):
    # activate also runs for a change on trial; only the confirmed config decides
    notify_secret.write(box.root, "phone", TOKEN, chown=lambda p: None)
    notify_secret.write(box.root, "hook", TOKEN, chown=lambda p: None)
    cfg = config.Config(notify=[config.Notify(name="phone", kind="telegram", chat="100200300")])
    apply.activate(cfg, box, Runner(), modules=[])
    assert secret_file(box, "phone").exists() and secret_file(box, "hook").exists()


def test_a_trial_without_a_channel_and_its_rollback_keep_its_secret(box):
    notify_secret.write(box.root, "hook", TOKEN, chown=lambda p: None)
    before = secret_file(box, "hook").read_bytes()
    apply.apply(TOML.split("[[notify]]")[0], box, Runner(), modules=[])
    assert secret_file(box, "hook").read_bytes() == before
    apply.rollback(box, Runner(), modules=[])
    assert secret_file(box, "hook").read_bytes() == before


def test_a_confirmed_removal_takes_the_secret_and_says_so(box):
    notify_secret.write(box.root, "phone", TOKEN, chown=lambda p: None)
    notify_secret.write(box.root, "hook", TOKEN, chown=lambda p: None)
    rows = []
    apply.apply(TOML.split("[[notify]]")[0], box, Runner(), modules=[])
    apply.confirm(box, Runner(), audit=lambda action, detail: rows.append((action, detail)))
    assert not secret_file(box, "phone").exists() and not secret_file(box, "hook").exists()
    assert sorted(rows) == [("notify.secret", "hook (removed: the channel left the configuration)"),
                            ("notify.secret", "phone (removed: the channel left the configuration)")]


def test_backup_carries_and_restores_the_secrets(tmp_path):
    root = tmp_path / "root"
    notify_secret.write(root, "phone", TOKEN, chown=lambda p: None)
    (root / "etc/swirlgate/swirlgate.toml").write_text(TOML)
    out = backup.make(root, tmp_path / "out" / "b.tar.gz")
    with tarfile.open(out) as tar:
        m = tar.getmember("etc/swirlgate/notify/phone.secret")
        assert m.mode & 0o777 == 0o640 and m.uid == os.getuid()
        tar.extract(m, tmp_path / "restored", filter="data")
    r = tmp_path / "restored/etc/swirlgate/notify/phone.secret"
    assert r.read_text() == TOKEN + "\n" and r.stat().st_mode & 0o777 == 0o640
