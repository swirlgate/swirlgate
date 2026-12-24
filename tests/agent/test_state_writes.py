"""The state directory belongs to the agent's user and root writes there too: no write goes through a link."""
import json
import os
import stat

import pytest

from swirlagent import checkup, loop, paths
from swirlagent.checkup import Checkup


def test_a_write_replaces_the_file_with_its_mode_and_leaves_nothing_else(tmp_path):
    p = tmp_path / "a.json"
    p.write_text("old")
    os.chmod(p, 0o600)
    paths.write_atomic(p, "new", 0o640)
    assert p.read_text() == "new" and stat.S_IMODE(p.stat().st_mode) == 0o640
    assert [f.name for f in tmp_path.iterdir()] == ["a.json"]


def test_a_link_waiting_under_the_old_temporary_name_is_not_followed(tmp_path):
    victim = tmp_path / "victim"
    victim.write_text("keep")
    state = tmp_path / "state"
    state.mkdir()
    (state / "checkup.json.tmp").symlink_to(victim)
    checkup.save_known(Checkup(findings=[]), state / "checkup.json", now=1)
    assert victim.read_text() == "keep"
    assert not (state / "checkup.json").is_symlink() and json.loads((state / "checkup.json").read_text())["at"] == 1


def test_a_link_in_the_files_place_is_replaced_not_written_through(tmp_path):
    victim = tmp_path / "victim"
    victim.write_text("keep")
    p = tmp_path / "doctor.json"
    p.symlink_to(victim)
    paths.write_atomic(p, "report", 0o640)
    assert victim.read_text() == "keep" and not p.is_symlink() and p.read_text() == "report"


def test_a_link_under_the_temporary_name_itself_is_an_error_and_the_target_is_untouched(tmp_path, monkeypatch):
    victim = tmp_path / "victim"
    victim.write_text("keep")
    monkeypatch.setattr(paths.secrets, "token_hex", lambda n: "known")
    (tmp_path / ".a.json.known.tmp").symlink_to(victim)
    with pytest.raises(FileExistsError):
        paths.write_atomic(tmp_path / "a.json", "new")
    assert victim.read_text() == "keep" and not (tmp_path / "a.json").exists()


def test_the_owner_is_set_on_the_new_file_itself(tmp_path, monkeypatch):
    seen = []
    monkeypatch.setattr(paths.os, "fchown", lambda fd, uid, gid: seen.append((os.fstat(fd).st_ino, uid, gid)))
    monkeypatch.setattr(paths.os, "chown", lambda *a, **k: pytest.fail("the owner is never set by a path"))
    p = tmp_path / "a.json"
    paths.write_atomic(p, "new", uid=7, gid=None)
    assert seen == [(p.stat().st_ino, 7, -1)]


def test_the_run_log_is_not_appended_through_a_link(tmp_path, monkeypatch):
    victim = tmp_path / "victim"
    victim.write_text("keep")
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path / "state"))
    (tmp_path / "state").mkdir()
    loop.runs_file().symlink_to(victim)
    loop.record_run("checkup", loop.Outcome(ok=True))
    assert victim.read_text() == "keep"
