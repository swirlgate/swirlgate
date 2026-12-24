"""`swirlgate rollback` and the console's Roll back with nothing on trial, the set-aside directory, and a restore of
an archive made before the confirmed copy existed."""
import tarfile
import time

import pytest

from swirlgate import apply, backup, cli, priv
from swirlgate.apply import Paths
from tests.test_apply import GOOD, OTHER, FakeModule, Runner
from tests.web_util import env  # noqa: F401

MODS = [FakeModule()]
EDITED = GOOD.replace("192.168.10.1/24", "192.168.30.1/24")


@pytest.fixture
def box(tmp_path):
    p = Paths(tmp_path)
    p.running.parent.mkdir(parents=True)
    p.running.write_text(GOOD)
    apply.apply(GOOD, p, Runner(), modules=MODS)
    apply.confirm(p, Runner())
    return p


@pytest.fixture
def root_cli(box, monkeypatch):
    monkeypatch.setattr("os.geteuid", lambda: 0)
    monkeypatch.setattr(priv, "_audit", lambda *a, **k: True)

    class Here(Paths):
        def __init__(self, *a, **k):
            super().__init__(box.root)
    monkeypatch.setattr(apply, "Paths", Here)
    real = apply.rollback
    monkeypatch.setattr(apply, "rollback", lambda p, run=apply.system_run, **k: real(p, Runner(), modules=MODS, **k))
    return box


# --- the CLI ---------------------------------------------------------------------------------------------------

def test_a_change_on_trial_is_rolled_back_with_its_own_words_and_exit_code(root_cli, capsys):
    apply.apply(OTHER, root_cli, Runner(), modules=MODS)
    assert cli.main(["rollback"]) == 0
    assert "the change on trial was rolled back" in capsys.readouterr().out


def test_an_edited_file_is_not_replaced_without_a_yes_where_there_is_no_terminal(root_cli, capsys, monkeypatch):
    root_cli.running.write_text(EDITED)
    monkeypatch.setattr("sys.stdin.isatty", lambda: False)
    assert cli.main(["rollback"]) == 2
    io = capsys.readouterr()
    assert "--yes" in io.err and root_cli.running.read_text() == EDITED and not root_cli.set_aside.exists()


def test_an_edited_file_is_replaced_after_a_typed_yes_and_the_exit_code_says_it_was_not_a_change(root_cli, capsys, monkeypatch):
    root_cli.running.write_text(EDITED)
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda *a: "y")
    assert cli.main(["rollback"]) == cli.EXIT_FILE_RESTORED
    out = capsys.readouterr().out
    assert "was not applied" in out and "yours is kept in" in out and str(root_cli.set_aside) in out
    assert root_cli.running.read_text() == GOOD
    assert "rolled back: the change on trial" not in out


def test_a_no_to_the_question_leaves_the_file(root_cli, capsys, monkeypatch):
    root_cli.running.write_text(EDITED)
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda *a: "")
    assert cli.main(["rollback"]) == 2 and root_cli.running.read_text() == EDITED


def test_yes_answers_for_a_script(root_cli, capsys, monkeypatch):
    root_cli.running.write_text(EDITED)
    monkeypatch.setattr("sys.stdin.isatty", lambda: False)
    assert cli.main(["rollback", "--yes"]) == cli.EXIT_FILE_RESTORED and root_cli.running.read_text() == GOOD


def test_the_helper_itself_refuses_to_replace_an_edited_file_that_nobody_asked_about(box):
    box.running.write_text(EDITED)
    with pytest.raises(apply.ApplyError, match="explicitly"):
        apply.rollback(box, Runner(), modules=MODS)
    assert box.running.read_text() == EDITED
    apply.rollback(box, Runner(), modules=MODS, restore_file=True)
    assert box.running.read_text() == GOOD


# --- the console -------------------------------------------------------------------------------------------------

def test_the_console_button_does_nothing_when_no_change_is_on_trial(env):
    client, csrf, stage, fake, running = env
    fake.state = {"state": "idle"}
    r = client.post("/changes/rollback", data={"csrf": csrf})
    assert "rollback" not in fake.calls
    assert "nothing to roll back" in r.text and "No change is on trial" in r.text


def test_the_console_button_rolls_a_change_on_trial_back(env):
    client, csrf, stage, fake, running = env
    client.post("/ports/assign", data={"csrf": csrf, "port": "lan6", "network": "srv"})
    client.post("/changes/apply", data={"csrf": csrf})
    client.post("/changes/rollback", data={"csrf": csrf})
    assert fake.calls.count("rollback") == 1
    client.post("/changes/rollback", data={"csrf": csrf})                # a second click after it
    assert fake.calls.count("rollback") == 1


# --- the set-aside directory -----------------------------------------------------------------------------------------

def test_the_file_just_set_aside_is_never_the_one_the_cap_removes(box, monkeypatch):
    box.set_aside.mkdir(parents=True)
    for i in range(apply.SET_ASIDE_KEEP):
        f = box.set_aside / f"2030010{1 + i % 9}-1000{i:02d}.toml"
        f.write_text(f"older {i}\n")
    monkeypatch.setattr(time, "time", lambda: 946684800 + 3600)          # a boot whose clock is years behind
    kept = apply.set_aside(box, b"new\n")
    assert kept.read_text() == "new\n"
    assert len(list(box.set_aside.glob("*.toml"))) == apply.SET_ASIDE_KEEP


def test_the_oldest_by_the_order_of_writing_goes_first(box):
    names = []
    for i in range(apply.SET_ASIDE_KEEP + 2):
        names.append(apply.set_aside(box, f"text {i}\n".encode()))
    left = sorted(f.read_text() for f in box.set_aside.glob("*.toml"))
    assert len(left) == apply.SET_ASIDE_KEEP and "text 0\n" not in left and "text 1\n" not in left
    assert f"text {apply.SET_ASIDE_KEEP + 1}\n" in left


def test_the_same_text_is_not_set_aside_twice_in_a_row(box):
    first = apply.set_aside(box, b"kept\n")
    assert apply.set_aside(box, b"kept\n") == first
    assert len(list(box.set_aside.glob("*.toml"))) == 1
    other = apply.set_aside(box, b"another\n")
    assert other != first and apply.set_aside(box, b"kept\n") not in (first, other)


def test_retried_rollbacks_do_not_push_older_texts_out_of_the_cap(box):
    for i in range(apply.SET_ASIDE_KEEP):
        apply.set_aside(box, f"text {i}\n".encode())
    for _ in range(5):
        apply.set_aside(box, b"retried\n")
    left = sorted(f.read_text() for f in box.set_aside.glob("*.toml"))
    assert len(left) == apply.SET_ASIDE_KEEP and "text 1\n" in left and left.count("retried\n") == 1


# --- a restore -------------------------------------------------------------------------------------------------------

def test_a_restore_of_an_archive_without_the_copy_makes_the_restored_file_what_a_rollback_returns_to(box, tmp_path):
    """The step the guide gives after extracting: the box's own copy goes when the archive brought none."""
    src = Paths(tmp_path / "old")
    src.running.parent.mkdir(parents=True)
    src.running.write_text(EDITED)
    apply.write_history(src, EDITED)
    out = backup.make(src.root, tmp_path / "a.tar.gz")           # an older version's archive has no confirmed.toml
    with tarfile.open(out) as tar:
        names = tar.getnames()
        tar.extractall(box.root, filter="data")
    assert "var/lib/swirlgate/confirmed.toml" not in names and box.confirmed.read_text() == GOOD
    backup.after_restore(box.root, names)
    apply.apply(OTHER, box, Runner(), modules=MODS)
    apply.rollback(box, Runner(), modules=MODS)
    assert box.running.read_text() == EDITED


def test_a_restore_of_an_archive_with_the_copy_keeps_the_copy_of_the_archive(box, tmp_path):
    src = Paths(tmp_path / "new")
    src.running.parent.mkdir(parents=True)
    src.running.write_text(EDITED)
    apply.record_confirmed(src, EDITED)
    out = backup.make(src.root, tmp_path / "b.tar.gz")
    with tarfile.open(out) as tar:
        names = tar.getnames()
        tar.extractall(box.root, filter="data")
    backup.after_restore(box.root, names)
    assert box.confirmed.read_text() == EDITED
