"""The apply verbs share one lock, and the files a power cut
must not empty are written whole (fsio.atomic_write)."""
import os
import stat
import threading
import time

import pytest

from swirlgate import apply, fsio
from swirlgate.apply import ApplyError, Paths
from swirlgate.web.staging import Staging
from test_apply import GOOD, OTHER, FakeModule, Runner


@pytest.fixture
def paths(tmp_path):
    p = Paths(tmp_path)
    p.running.parent.mkdir(parents=True)
    p.running.write_text(GOOD)
    apply.record_confirmed(p, GOOD)
    apply.boot(p, [FakeModule()])
    return p


def test_atomic_write_replaces_whole_with_mode_and_no_temp(tmp_path, monkeypatch):
    synced = []
    real = os.fsync
    monkeypatch.setattr(os, "fsync", lambda fd: (synced.append(fd), real(fd)))
    target = tmp_path / "sub/a.toml"
    fsio.atomic_write(target, "one\n", mode=0o600)
    fsio.atomic_write(target, "two\n", mode=0o600)
    assert target.read_text() == "two\n"
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert os.listdir(target.parent) == ["a.toml"]
    assert len(synced) == 4                              # file + directory, each time


def test_atomic_write_failure_keeps_the_old_file(tmp_path, monkeypatch):
    target = tmp_path / "a.toml"
    target.write_text("old\n")

    def boom(fd):
        raise OSError("disk gone")
    monkeypatch.setattr(os, "fsync", boom)
    with pytest.raises(OSError):
        fsio.atomic_write(target, "new\n")
    assert target.read_text() == "old\n" and os.listdir(tmp_path) == ["a.toml"]


def test_second_apply_is_refused_while_the_first_holds_the_lock(paths):
    with fsio.locked(paths.lock):
        with pytest.raises(ApplyError, match="being applied"):
            apply.apply(OTHER, paths, Runner(), modules=[FakeModule()])
    assert apply.read_state(paths)["state"] == "idle" and not paths.pending.exists()


def test_the_lock_covers_check(paths, monkeypatch):
    """The race: the pending state is written only after check(), which can take tens of seconds."""
    seen = []

    def slow_check(files, run, progress=None, stamp=None):
        with pytest.raises(ApplyError, match="being applied"):
            apply.apply(OTHER, paths, Runner(), modules=[FakeModule()])
        seen.append(True)
    monkeypatch.setattr(apply, "check", slow_check)
    apply.apply(OTHER, paths, Runner(), modules=[FakeModule()])
    assert seen == [True] and apply.read_state(paths)["state"] == "pending"


def test_confirm_is_refused_not_queued_during_an_apply(paths):
    apply.apply(OTHER, paths, Runner(), modules=[FakeModule()])
    with fsio.locked(paths.lock):
        with pytest.raises(ApplyError, match="apply or a rollback is running"):
            apply.confirm(paths, Runner())
    apply.confirm(paths, Runner())
    assert paths.running.read_text() == OTHER


def test_rollback_waits_for_the_lock(paths):
    apply.apply(OTHER, paths, Runner(), modules=[FakeModule()])
    done = threading.Event()
    with fsio.locked(paths.lock):
        t = threading.Thread(target=lambda: (apply.rollback(paths, Runner(), modules=[FakeModule()]),
                                             done.set()))
        t.start()
        time.sleep(0.2)
        assert not done.is_set()                          # held back, not refused
    t.join(5)
    assert done.is_set() and apply.read_state(paths)["state"] == "idle"


def test_the_lock_is_released_after_a_refusal(paths):
    apply.apply(OTHER, paths, Runner(), modules=[FakeModule()])
    with pytest.raises(ApplyError, match="waiting for confirmation"):
        apply.apply(GOOD, paths, Runner(), modules=[FakeModule()])
    with fsio.locked(paths.lock, wait=False):
        pass


def test_confirmed_files_keep_their_modes(paths):
    apply.apply(OTHER, paths, Runner(), modules=[FakeModule()])
    assert stat.S_IMODE(paths.pending.stat().st_mode) == 0o600
    apply.confirm(paths, Runner())
    assert stat.S_IMODE(paths.running.stat().st_mode) == 0o640
    (hist,) = paths.history.glob("*.toml")
    assert stat.S_IMODE(hist.stat().st_mode) == 0o640 and hist.read_text() == OTHER
    assert stat.S_IMODE((paths.history / "index.json").stat().st_mode) == 0o640
    assert stat.S_IMODE(paths.state_file.stat().st_mode) == 0o640


def test_staging_writes_whole_with_its_mode(tmp_path):
    s = Staging(tmp_path / "console", running=tmp_path / "running.toml")
    s.write_text(GOOD)
    assert s.staged_path.read_text() == GOOD
    assert stat.S_IMODE(s.staged_path.stat().st_mode) == 0o640
    assert sorted(os.listdir(s.state)) == ["staged.base.toml", "staged.toml"]      # the start, and no temp file left
    assert stat.S_IMODE(s.base_path.stat().st_mode) == 0o640


def test_timer_rollback_stands_down_after_the_apply_rearmed(paths):
    """The timer fired during the restarts, waited on the lock, and the apply then restarted the
    countdown: that queued rollback must not undo the change whose new window has just begun."""
    apply.apply(OTHER, paths, Runner(), modules=[FakeModule()])
    out = apply.rollback(paths, Runner(), modules=[FakeModule()], only_if_due=True)
    assert out["skipped"] and apply.read_state(paths)["state"] == "pending"


def test_timer_rollback_runs_once_the_deadline_passed(paths):
    apply.apply(OTHER, paths, Runner(), window=30, modules=[FakeModule()])
    st = apply.read_state(paths)
    apply._write_state(paths, **(st | {"deadline": st["deadline"] - 60}))
    out = apply.rollback(paths, Runner(), modules=[FakeModule()], only_if_due=True)
    assert not out.get("skipped") and apply.read_state(paths)["state"] == "idle"
    assert not paths.pending.exists()


def test_timer_rollback_leaves_a_confirmed_change(paths):
    apply.apply(OTHER, paths, Runner(), modules=[FakeModule()])
    apply.confirm(paths, Runner())
    run = Runner()
    assert apply.rollback(paths, run, modules=[FakeModule()], only_if_due=True)["skipped"]
    assert run.calls == [] and paths.running.read_text() == OTHER


def test_the_timer_runs_rollback_due(paths):
    run = Runner()
    apply.apply(OTHER, paths, run, modules=[FakeModule()])
    timer = next(a for a in run.calls if a[0] == "systemd-run")
    assert timer[-2:] == ["/usr/sbin/swirlgate-priv", "rollback-due"]


def test_priv_rollback_due_verb(paths):
    from swirlgate import priv
    apply.apply(OTHER, paths, Runner(), modules=[FakeModule()])
    assert priv.main(["rollback-due"], paths=paths, run=Runner()) == 0
    assert apply.read_state(paths)["state"] == "pending"


def test_atomic_write_threads_never_share_a_temp_file(tmp_path):
    target = tmp_path / "staged.toml"
    texts = [f"{i}\n" * 2000 for i in range(8)]
    threads = [threading.Thread(target=fsio.atomic_write, args=(target, t)) for t in texts]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert target.read_text() in texts and os.listdir(tmp_path) == ["staged.toml"]


def test_a_directory_that_cannot_fsync_is_not_an_error(tmp_path, monkeypatch):
    import errno
    real = os.fsync

    def no_dir_fsync(fd):
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError(errno.EINVAL, "Invalid argument")
        return real(fd)
    monkeypatch.setattr(os, "fsync", no_dir_fsync)
    fsio.atomic_write(tmp_path / "a", "x")
    assert (tmp_path / "a").read_text() == "x"


def test_boot_state_waits_for_the_lock(paths):
    done = threading.Event()
    with fsio.locked(paths.lock):
        t = threading.Thread(target=lambda: (apply.boot_state(paths, Runner()), done.set()))
        t.start()
        time.sleep(0.2)
        assert not done.is_set()
    t.join(5)
    assert done.is_set()


def test_the_lock_is_released_when_rollback_fails(paths, monkeypatch):
    def broken(*a, **k):
        raise RuntimeError("activate broke")
    monkeypatch.setattr(apply, "activate", broken)
    with pytest.raises(RuntimeError):
        apply.rollback(paths, Runner(), modules=[FakeModule()])
    with fsio.locked(paths.lock, wait=False):
        pass


def test_a_rollback_is_visible_to_the_console_while_it_runs_and_not_after(paths, monkeypatch):
    seen = []
    real = apply.activate

    def watching(*a, **k):
        seen.append((apply.rollback_running(paths), apply.apply_running(paths)))
        return real(*a, **k)
    monkeypatch.setattr(apply, "activate", watching)
    apply.apply(OTHER, paths, Runner(), modules=[FakeModule()])
    seen.clear()
    apply.rollback(paths, Runner(), modules=[FakeModule()])
    assert seen == [(True, False)]
    assert not paths.progress.exists() and not apply.rollback_running(paths)


def test_the_rollback_record_is_gone_also_when_the_rollback_fails(paths, monkeypatch):
    def broken(*a, **k):
        assert apply.rollback_running(paths)
        raise RuntimeError("activate broke")
    monkeypatch.setattr(apply, "activate", broken)
    with pytest.raises(RuntimeError):
        apply.rollback(paths, Runner(), modules=[FakeModule()])
    assert not paths.progress.exists()


def test_a_rollback_that_stands_down_leaves_no_record(paths):
    apply.rollback(paths, Runner(), modules=[FakeModule()], only_if_due=True)
    assert not paths.progress.exists()
