"""The doctor's `backup` check: quiet without [backup], then the directory, the newest archive and the last run."""
import json
import os
import subprocess
from pathlib import Path

import pytest

from swirlgate import backup, doctor
from tests.conftest import EXAMPLE

NOW = 1_800_000_000.0
DAY = 86400


def box(root: Path, section: str | None = '[backup]\ndir = "/srv/backup"\n') -> Path:
    f = root / doctor.CONFIG_FILE
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(EXAMPLE.read_text() + ("\n" + section if section else ""))
    return root / "srv/backup"


def archive(directory: Path, age_s: float, name: str = "swirlgate-box-20300101-000000.tar.gz") -> None:
    directory.mkdir(parents=True, exist_ok=True)
    p = directory / name
    p.write_bytes(b"x")
    os.utime(p, (NOW - age_s, NOW - age_s))


def runner(failed=False):
    def run(argv):
        assert argv == ["systemctl", "is-failed", "swirlgate-backup.service"]
        return subprocess.CompletedProcess(argv, 0 if failed else 1, "failed\n" if failed else "active\n", "")
    return run


def check(root, **kw):
    return doctor.check_backup(root, runner(**kw), NOW)


def test_it_is_quiet_without_a_config_or_a_backup_section(tmp_path):
    assert check(tmp_path).level == "skip"
    box(tmp_path, None)
    c = check(tmp_path)
    assert (c.level, c.detail) == ("skip", "no [backup] configured")


def test_a_missing_directory_warns_and_names_the_fix(tmp_path):
    box(tmp_path)
    c = check(tmp_path)
    assert c.level == "warn" and "/srv/backup does not exist" in c.detail and "mount" in c.fix


@pytest.mark.skipif(os.geteuid() == 0, reason="root writes anywhere")
def test_a_directory_nobody_may_write_warns(tmp_path):
    d = box(tmp_path)
    archive(d, 3600)
    d.chmod(0o555)
    try:
        c = check(tmp_path)
    finally:
        d.chmod(0o755)
    assert c.level == "warn" and "/srv/backup is not writable" in c.detail


def test_an_empty_directory_warns(tmp_path):
    box(tmp_path).mkdir(parents=True)
    c = check(tmp_path)
    assert c.level == "warn" and c.detail == "no backup archive exists yet"


def test_an_old_archive_warns_and_a_recent_one_is_ok(tmp_path):
    d = box(tmp_path)
    archive(d, 4 * DAY)
    c = check(tmp_path)
    assert c.level == "warn" and "the newest backup is 4 days old" in c.detail
    archive(d, 5 * 3600, "swirlgate-box-20300102-000000.tar.gz")
    c = check(tmp_path)
    assert (c.level, c.detail) == ("ok", "2 archive(s) in /srv/backup, the newest 5 hour(s) old. "
                                    "This is the box's own disk: the archives are lost with it")


def test_a_directory_that_was_a_mounted_disk_and_is_not_now_warns(tmp_path, monkeypatch):
    archive(box(tmp_path), 3600)
    state = tmp_path / str(backup.STATE_PATH)[1:]
    state.parent.mkdir(parents=True)
    state.write_text(json.dumps({"id": "dir:/srv/backup", "last": {"ok": True}, "archives": [], "own_disk": False}))
    c = check(tmp_path)
    assert c.level == "warn" and "the disk or share is not mounted there" in c.detail
    monkeypatch.setattr(backup, "on_own_disk", lambda *a: False)
    assert (check(tmp_path).level, check(tmp_path).detail) == ("ok", "1 archive(s) in /srv/backup, the newest 1 hour(s) old")


def test_the_threshold_is_the_brains(tmp_path):
    from swirlagent import checkup
    assert backup.STALE_AFTER_S == checkup.BACKUP_STALE_S
    d = box(tmp_path)
    archive(d, backup.STALE_AFTER_S - 60)
    assert check(tmp_path).level == "ok"


def test_a_failed_last_run_warns_even_with_a_recent_archive(tmp_path):
    archive(box(tmp_path), 3600)
    c = check(tmp_path, failed=True)
    assert c.level == "warn" and c.detail == "the last backup run failed" and "journalctl -u swirlgate-backup" in c.fix


def test_problems_are_reported_together(tmp_path):
    archive(box(tmp_path), 5 * DAY)
    c = check(tmp_path, failed=True)
    assert "5 days old" in c.detail and "the last backup run failed" in c.detail


def test_old_archives_that_stay_are_one_finding_whatever_their_names(tmp_path):
    archive(box(tmp_path), 3600)
    state = tmp_path / str(backup.STATE_PATH)[1:]
    state.parent.mkdir(parents=True)
    state.write_text(json.dumps({"id": "dir:/srv/backup", "last": {"ok": True, "warning": "a.tar.gz stays"}, "archives": []}))
    c = check(tmp_path)
    assert (c.level, c.detail, c.key) == ("warn", "a.tar.gz stays", "backup:prune")


def test_the_check_runs_in_the_doctor():
    import inspect
    assert "check_backup(root, run)" in inspect.getsource(doctor.run_all)
