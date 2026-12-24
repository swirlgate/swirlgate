"""swirlgate/safefs.py, the add-ons' log directories: what root does when the directory's owner is hostile."""
import os
import shutil
import signal
from pathlib import Path

import pytest

from swirlgate import safefs


@pytest.fixture(autouse=True)
def no_hang():
    """A blocked open must fail the test, not stop the run."""
    def late(*_):
        raise AssertionError("an open or a read blocked")
    old = signal.signal(signal.SIGALRM, late)
    signal.alarm(20)
    yield
    signal.alarm(0)
    signal.signal(signal.SIGALRM, old)


@pytest.fixture
def tree(tmp_path):
    (tmp_path / "outside").mkdir()
    (tmp_path / "outside" / "secret").write_text("secret")
    (tmp_path / "logs" / "sub").mkdir(parents=True)
    (tmp_path / "logs" / "a.log").write_text("line\n")
    (tmp_path / "logs" / "sub" / "b.log").write_text("line\n")
    return tmp_path


def listed(top):
    fd = safefs.descend(top)
    try:
        return {"/".join((*e.parts, e.name)): e for e in safefs.walk(fd)}
    finally:
        os.close(fd)


def test_a_regular_file_is_read(tree):
    with safefs.open_log(tree / "logs" / "a.log") as f:
        assert f.read() == b"line\n"
    assert safefs.stat_log(tree / "logs" / "a.log").st_size == 5


def test_anything_but_a_regular_file_is_not_there(tree):
    logs = tree / "logs"
    (logs / "link").symlink_to(tree / "outside" / "secret")
    (logs / "dangling").symlink_to(tree / "nothing")
    os.mkfifo(logs / "fifo")
    for name in ("link", "dangling", "fifo", "sub", "missing"):
        with pytest.raises(FileNotFoundError):
            safefs.open_log(logs / name)
        assert not safefs.is_log(logs / name)


@pytest.mark.skipif(os.geteuid() != 0, reason="making a device node needs root")
def test_a_device_node_is_not_there(tree):
    os.mknod(tree / "logs" / "zero", 0o20666, os.makedev(1, 5))
    with pytest.raises(FileNotFoundError):
        safefs.open_log(tree / "logs" / "zero")


def test_a_file_swapped_for_a_link_after_the_listing_is_not_read(tree):
    logs = tree / "logs"
    assert "a.log" in listed(logs)
    (logs / "a.log").unlink()
    (logs / "a.log").symlink_to(tree / "outside" / "secret")
    with pytest.raises(FileNotFoundError):
        safefs.open_log(logs / "a.log")


def test_the_top_may_be_a_link_the_administrator_made(tree):
    (tree / "moved").symlink_to(tree / "logs")
    assert set(listed(tree / "moved")) == {"a.log", "sub/b.log"}
    assert safefs.is_log(tree / "moved" / "a.log")


def test_a_link_in_place_of_a_directory_is_not_entered(tree):
    (tree / "logs" / "way-out").symlink_to(tree / "outside")
    with pytest.raises(OSError):
        safefs.descend(tree / "logs", ("way-out",))
    assert set(listed(tree / "logs")) == {"a.log", "sub/b.log"}


def test_a_directory_swapped_for_a_link_loses_nothing_outside(tree):
    logs = tree / "logs"
    entry = listed(logs)["sub/b.log"]
    (tree / "outside" / "b.log").write_text("not a log")
    shutil.rmtree(logs / "sub")
    (logs / "sub").symlink_to(tree / "outside")
    with pytest.raises(OSError):
        safefs.unlink_entry(logs, entry)
    with pytest.raises(OSError):
        safefs.rename_entry(logs, entry, "b.log.1")
    assert sorted(p.name for p in (tree / "outside").iterdir()) == ["b.log", "secret"]


def test_a_file_that_was_replaced_since_the_listing_stays(tree):
    logs = tree / "logs"
    entry = listed(logs)["a.log"]
    (logs / "new").write_text("a new live log")
    os.rename(logs / "new", logs / "a.log")
    with pytest.raises(OSError):
        safefs.unlink_entry(logs, entry)
    assert (logs / "a.log").read_text() == "a new live log"


def test_a_rename_replaces_a_link_and_not_its_target(tree):
    logs = tree / "logs"
    (logs / "a.log.1").symlink_to(tree / "outside" / "secret")
    safefs.rename_entry(logs, listed(logs)["a.log"], "a.log.1")
    assert (tree / "outside" / "secret").read_text() == "secret"
    assert not (logs / "a.log.1").is_symlink() and (logs / "a.log.1").read_text() == "line\n"


def test_another_filesystem_is_not_entered(tree, monkeypatch):
    logs = tree / "logs"
    entry = listed(logs)["sub/b.log"]
    sub = (logs / "sub").stat().st_ino
    real = os.fstat

    def fstat(fd):
        st = real(fd)
        return os.stat_result((*st[:2], st.st_dev + 1, *st[3:10])) if st.st_ino == sub else st
    monkeypatch.setattr(safefs.os, "fstat", fstat)
    assert set(listed(logs)) == {"a.log"}
    with pytest.raises(safefs.Unsafe):
        safefs.unlink_entry(logs, entry)
    assert (logs / "sub" / "b.log").exists()


def test_a_very_deep_tree_uses_a_bounded_number_of_descriptors(tree):
    fd = safefs.descend(tree / "logs")
    here = fd
    for _ in range(safefs.MAX_DEPTH + 20):
        os.mkdir("d", dir_fd=here)
        nxt = os.open("d", os.O_RDONLY | os.O_DIRECTORY, dir_fd=here)
        with open(os.open("deep.log", os.O_WRONLY | os.O_CREAT, dir_fd=nxt), "w") as f:
            f.write("x")
        if here != fd:
            os.close(here)
        here = nxt
    os.close(here)
    assert max(len(e.parts) for e in safefs.walk(fd)) == safefs.MAX_DEPTH
    os.close(fd)


def zeek_dirs(tmp_path) -> tuple[Path, Path]:
    logs, spool = tmp_path / "zeek/logs", tmp_path / "zeek/spool"
    logs.mkdir(parents=True)
    (spool / "logger-1").mkdir(parents=True)
    (spool / "logger-1" / "conn.log").write_text("x")
    return logs, spool


def test_the_link_to_the_current_logs_leads_into_the_spool_only(tmp_path):
    logs, spool = zeek_dirs(tmp_path)
    for target in (spool / "logger-1", "../spool/logger-1", f"{spool}/logger-1/"):
        (logs / "current").symlink_to(target)
        fd, linked = safefs.open_linked_dir(logs, "current", spool)
        assert linked and os.listdir(fd) == ["conn.log"]
        os.close(fd)
        (logs / "current").unlink()

    outside = tmp_path / "outside" / "logger-1"          # the same last name, another place
    outside.mkdir(parents=True)
    (spool / "hop").symlink_to(outside)
    (spool / "logger-1" / "below").mkdir()
    for target in (outside, spool / "hop", spool / "logger-1" / "below", spool, spool / "..", "/", "nothing"):
        (logs / "current").symlink_to(target)
        with pytest.raises(FileNotFoundError):
            safefs.open_linked_dir(logs, "current", spool)
        (logs / "current").unlink()


def test_a_plain_directory_in_place_of_the_link_is_taken(tmp_path):
    logs, spool = zeek_dirs(tmp_path)
    with pytest.raises(FileNotFoundError):
        safefs.open_linked_dir(logs, "current", spool)
    (logs / "current").mkdir()
    fd, linked = safefs.open_linked_dir(logs, "current", spool)
    os.close(fd)
    assert not linked


def test_no_descriptor_is_left_open(tree):
    logs = tree / "logs"
    (logs / "link").symlink_to("a.log")
    before = len(os.listdir("/proc/self/fd"))
    for _ in range(5):
        entries = listed(logs)
        safefs.is_log(logs / "link")
        safefs.is_log(logs / "a.log")
        safefs.lstat_beside(logs, entries["sub/b.log"], "b.log")
        with pytest.raises(FileNotFoundError):
            safefs.open_linked_dir(logs, "link", tree)
    assert len(os.listdir("/proc/self/fd")) == before
