"""Writing files that must survive a power cut, and the lock the apply verbs share.

`atomic_write` is the one way swirlgate writes a file it cannot lose: a temp file beside the target,
fsynced, renamed over it, then the directory fsynced so the rename itself is on disk. Without the
fsyncs a power cut just after `confirm` can leave `swirlgate.toml` zero bytes long (ext4 and btrfs
both may commit the rename before the data), and the box boots with no config.

`locked` serialises apply, confirm, rollback and reactivate: `apply` checks "is a change pending" but
writes the pending state only after `check()`, which can run for tens of seconds (Suricata's rule
test), so without the lock a second apply from the CLI or another admin would pass the same check."""
from __future__ import annotations

import contextlib
import errno
import fcntl
import os
import tempfile
from collections.abc import Callable, Iterator
from pathlib import Path


def fsync_dir(path: Path) -> None:
    """Make a rename or unlink in `path` durable. A filesystem that cannot fsync a directory
    (EINVAL/ENOTSUP: some tmpfs and FUSE mounts) has nothing to make durable; the data file itself
    was already fsynced, so that is not worth failing an early-boot render over."""
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    except OSError as e:
        if e.errno not in (errno.EINVAL, errno.ENOTSUP, errno.EOPNOTSUPP):
            raise
    finally:
        os.close(fd)


def atomic_write(path: Path, data: str | bytes, mode: int = 0o644,
                 prepare: Callable[[Path], None] | None = None) -> None:
    """Replace `path` with `data` so a reader, or the next boot, sees the old file or the new one,
    whole. Each call gets its own temp file (mkstemp), so two writers — two processes, or two
    threads of the console — never share one. `prepare(tmp)` runs on the finished temp file just before
    the rename (a chown: the file is never visible with the wrong owner)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = data.encode() if isinstance(data, str) else data
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    tmp = Path(name)
    try:
        try:
            os.fchmod(fd, mode)          # mkstemp creates 0600
            view = memoryview(raw)
            while view:
                view = view[os.write(fd, view):]
            os.fsync(fd)
        finally:
            os.close(fd)
        if prepare is not None:
            prepare(tmp)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise
    fsync_dir(path.parent)


class Busy(Exception):
    """The lock is held and the caller asked not to wait."""


@contextlib.contextmanager
def locked(lock_file: Path, wait: bool = True) -> Iterator[None]:
    """Hold an exclusive flock on `lock_file` for the block. The kernel drops it when the process
    dies, so a crashed apply never leaves the box locked."""
    lock_file.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(lock_file, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | (0 if wait else fcntl.LOCK_NB))
        except OSError as e:
            if e.errno in (errno.EWOULDBLOCK, errno.EAGAIN):
                raise Busy(str(lock_file)) from None
            raise
        yield
    finally:
        os.close(fd)
