"""Reading and writing files in a directory that an unprivileged user can also write, from a root process.

The console runs as the `swirlgate` user and owns /var/lib/swirlgate/console. Anything that user can create
there is hostile input to root: a symbolic link to a root-only file, a hard link, a FIFO, a file swapped in
between two steps. The rules, in one place:

  * a directory is opened once (O_NOFOLLOW | O_DIRECTORY) and its owner is checked on the descriptor; every later
    step names a file relative to that descriptor, so a component swapped for a link afterwards changes nothing;
  * a file is opened O_NOFOLLOW | O_NONBLOCK, and judged on the descriptor (fstat), not on its name: a regular
    file, one name only (a hard link to a root-only file has two), owned by root or by the console's user, and
    not larger than the caller's limit;
  * a new file is made exclusively (O_EXCL, no link followed) in the directory it ends in and renamed over its name
    with rename(2) on that one descriptor, which replaces whatever stands at the name (a link included) and follows
    nothing.

Tests run as an ordinary user, so the process's own user counts as trusted too.

The second half is for the log directories of the add-ons, which belong to the users the engines run as
(/var/log/suricata, /opt/zeek/logs, /opt/zeek/spool). Everything in them may be hostile, whoever owns it, so an
owner says nothing there; what counts is that root never leaves the directory and never waits:

  * the directory itself is named by root and reached through root's directories: a link on that way is the
    administrator's and is followed. Below it no link is, one component at a time, each step on a descriptor;
  * only a regular file is opened for reading (a FIFO would block, a link lead out). Anything else is "not there":
    FileNotFoundError. The caller bounds what it reads, since a sparse file has any size;
  * a delete or a rename names one entry in an open directory, and only while it is still the file that was listed."""
from __future__ import annotations

import contextlib
import errno
import os
import pwd
import secrets
import sqlite3
import stat
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import BinaryIO, NamedTuple

SERVICE_USER = "swirlgate"
READ_LIMIT = 1 << 20
MAX_DEPTH = 32               # directories below an add-on's log directory that are entered (one descriptor each)


class Unsafe(OSError):
    """The file or directory is not what a root step may touch (a link, a device, someone else's, shared)."""


def trusted_uids() -> frozenset[int]:
    uids = {0, os.geteuid()}
    with contextlib.suppress(KeyError):
        uids.add(pwd.getpwnam(SERVICE_USER).pw_uid)
    return frozenset(uids)


def service_ids() -> tuple[int, int] | None:
    """(uid, gid) of the console's user, or None when it does not exist (a test, a box before the install)."""
    try:
        p = pwd.getpwnam(SERVICE_USER)
    except KeyError:
        return None
    return p.pw_uid, p.pw_gid


def open_dir(path: Path | str, *, owners: frozenset[int] | None = None) -> int:
    """A descriptor for the directory itself (never what a link there points to). FileNotFoundError when it is
    missing, Unsafe when it is not a directory of a trusted owner."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as e:
        if e.errno in (40, 20):                       # ELOOP, ENOTDIR: a link, or not a directory
            raise Unsafe(e.errno, f"{path} is not a plain directory") from None
        raise
    st = os.fstat(fd)
    if st.st_uid not in (trusted_uids() if owners is None else owners):
        os.close(fd)
        raise Unsafe(1, f"{path} belongs to another user")
    return fd


def open_root_dir(path: Path | str) -> int:
    """A directory only this process may write: owned by it, no group or other write. Made 0700 when it is missing
    or the mode drifted (a restore from an archive creates parents with the default mode)."""
    me = os.geteuid()
    p = Path(path)
    p.mkdir(parents=True, exist_ok=True)
    fd = open_dir(p, owners=frozenset({me}))
    try:
        if os.fstat(fd).st_mode & 0o077:
            os.fchmod(fd, 0o700)
    except OSError:
        os.close(fd)
        raise
    return fd


def read_bytes(dir_fd: int, name: str, *, limit: int = READ_LIMIT,
               owners: frozenset[int] | None = None) -> bytes:
    """The content of `name` in the directory, if it is a plain file of a trusted owner. FileNotFoundError when
    absent; Unsafe for a link, a special file, a second hard link, a stranger's file or one over `limit`."""
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dir_fd)
    except OSError as e:
        if e.errno in (40, 6):                       # ELOOP, ENXIO
            raise Unsafe(e.errno, f"{name} is not a plain file") from None
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise Unsafe(1, f"{name} is not a plain file")
        if st.st_uid not in (trusted_uids() if owners is None else owners):
            raise Unsafe(1, f"{name} belongs to another user")
        if st.st_size > limit:
            raise Unsafe(1, f"{name} is larger than {limit} bytes")
        chunks = []
        got = 0
        while True:
            b = os.read(fd, 65536)
            if not b:
                break
            got += len(b)
            if got > limit:
                raise Unsafe(1, f"{name} is larger than {limit} bytes")
            chunks.append(b)
        return b"".join(chunks)
    finally:
        os.close(fd)


def read_path(path: Path | str, *, limit: int = READ_LIMIT) -> bytes:
    """`read_bytes` for a full path: the last directory is opened without following links, then the file."""
    p = Path(path)
    dfd = open_dir(p.parent)
    try:
        return read_bytes(dfd, p.name, limit=limit)
    finally:
        os.close(dfd)


def is_plain(path: Path | str) -> bool:
    """Is the path a plain file of a trusted owner with one name (for handing to a library that wants a path)?"""
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_uid in trusted_uids()


def sqlite_ro(path: Path | str, timeout: float = 5) -> sqlite3.Connection:
    """A read-only connection to a database in a directory the console's user can write. A link (to another
    database root can read) is refused: sqlite3.Error, which the callers already handle."""
    if not is_plain(path):
        raise sqlite3.OperationalError(f"{path} is not a plain database file")
    return sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=timeout)


@contextlib.contextmanager
def memory_file(data: bytes) -> Iterator[str]:
    """A path for bytes that must reach a library which wants a file name, with no file on any disk: an anonymous
    memory file, named through /proc/self/fd (only this process can open it)."""
    fd = os.memfd_create("swirlgate", os.MFD_CLOEXEC)
    try:
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view):]
        yield f"/proc/self/fd/{fd}"
    finally:
        os.close(fd)


def install(dir_fd: int, name: str, data: bytes, mode: int, owner: tuple[int, int] | None = None) -> None:
    """Make `name` in the directory hold `data`: written to a new file made exclusively in the same directory
    (a name nobody else can have made, never followed), given its owner and mode, flushed, then renamed over the
    name. The rename stays inside one directory, so it works where two directories are separate mounts (a unit's
    sandbox makes each writable path its own) and cannot be a copy. A link, a file or a half-written copy standing
    at the name is replaced, never followed: rename(2) moves the new file onto the name itself."""
    tmp = f".new-{secrets.token_hex(8)}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dir_fd)
    try:
        try:
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view):]
            os.fchmod(fd, mode)
            if owner is not None and os.geteuid() == 0:
                os.fchown(fd, *owner)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.rename(tmp, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp, dir_fd=dir_fd)
        raise
    with contextlib.suppress(OSError):
        os.fsync(dir_fd)


# The add-ons' log directories.

_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def _absent(name: object) -> FileNotFoundError:
    return FileNotFoundError(errno.ENOENT, "not there, or not what is expected there", str(name))


def descend(top: Path | str, parts: Sequence[str] = (), *, one_filesystem: bool = False) -> int:
    """A descriptor for the directory `parts` below `top`. `top` may be reached through links; no part of `parts` may
    be one (OSError: ELOOP or ENOTDIR). `one_filesystem`: a mount point on the way is refused too."""
    fd = os.open(top, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        dev = os.fstat(fd).st_dev
        for part in parts:
            nxt = os.open(part, _DIR, dir_fd=fd)
            os.close(fd)
            fd = nxt
            if one_filesystem and os.fstat(fd).st_dev != dev:
                raise Unsafe(errno.EXDEV, f"{part} is a mount point")
        return fd
    except BaseException:
        os.close(fd)
        raise


def open_regular(name: str, dir_fd: int) -> BinaryIO:
    """The regular file `name` in the open directory, for reading. FileNotFoundError for anything else."""
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC, dir_fd=dir_fd)
    except OSError as e:
        if e.errno in (errno.ELOOP, errno.ENXIO, errno.ENODEV):         # a link, a socket, a device without a driver
            raise _absent(name) from None
        raise
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise _absent(name)
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def open_log(path: Path | str) -> BinaryIO:
    """`open_regular` for a file directly in an add-on's log directory, by its full path."""
    p = Path(path)
    fd = descend(p.parent)
    try:
        return open_regular(p.name, fd)
    finally:
        os.close(fd)


def stat_log(path: Path | str) -> os.stat_result:
    with open_log(path) as f:
        return os.fstat(f.fileno())


def is_log(path: Path | str) -> bool:
    try:
        stat_log(path)
    except OSError:
        return False
    return True


def open_linked_dir(parent: Path | str, name: str, spool: Path | str) -> tuple[int, bool]:
    """The directory `name` in `parent`, or the one it links to if that is directly in `spool` (Zeek's `logs/current`
    is such a link). Returns (descriptor, was it a link); FileNotFoundError for anything else.

    Of the link's text only the last name is used, looked up in `spool` without following anything. That what the
    link leads to is that same directory is then decided by device and inode."""
    try:
        fd = descend(parent)
    except OSError:
        raise _absent(parent) from None
    try:
        try:
            return os.open(name, _DIR, dir_fd=fd), False
        except OSError:
            pass
        try:
            last = os.path.basename(os.readlink(name, dir_fd=fd).rstrip("/"))
            if last in ("", ".", ".."):
                raise _absent(name)
            target = descend(spool, (last,))
        except OSError:
            raise _absent(name) from None
        try:
            if not os.path.samestat(os.stat(name, dir_fd=fd), os.fstat(target)):
                raise _absent(name)
        except OSError:
            os.close(target)
            raise _absent(name) from None
        return target, True
    finally:
        os.close(fd)


class Entry(NamedTuple):
    parts: tuple[str, ...]          # the directories below the top
    name: str
    st: os.stat_result              # of the entry itself, never of what a link points to


def walk(dir_fd: int) -> Iterator[Entry]:
    """Every regular file below the open directory. No link is followed, no other filesystem entered, nothing below
    MAX_DEPTH looked at; what cannot be read is left out."""
    yield from _walk(dir_fd, (), os.fstat(dir_fd).st_dev)


def _walk(dir_fd: int, parts: tuple[str, ...], dev: int) -> Iterator[Entry]:
    subdirs = []
    try:
        with os.scandir(dir_fd) as entries:
            for e in entries:
                try:
                    st = e.stat(follow_symlinks=False)
                except OSError:
                    continue
                if stat.S_ISREG(st.st_mode):
                    yield Entry(parts, e.name, st)
                elif stat.S_ISDIR(st.st_mode):
                    subdirs.append(e.name)
    except OSError:
        pass
    if len(parts) >= MAX_DEPTH:
        return
    for name in subdirs:
        try:
            fd = os.open(name, _DIR, dir_fd=dir_fd)
        except OSError:
            continue                                    # gone, or a link by now
        try:
            if os.fstat(fd).st_dev == dev:
                yield from _walk(fd, (*parts, name), dev)
        finally:
            os.close(fd)


def _still(entry: Entry, fd: int) -> None:
    st = os.stat(entry.name, dir_fd=fd, follow_symlinks=False)
    if not os.path.samestat(st, entry.st):
        raise Unsafe(errno.ESTALE, f"{entry.name} is another file now")


def lstat_beside(top: Path | str, entry: Entry, name: str) -> os.stat_result:
    """`name` in the entry's directory, itself (a link is not followed)."""
    fd = descend(top, entry.parts, one_filesystem=True)
    try:
        return os.stat(name, dir_fd=fd, follow_symlinks=False)
    finally:
        os.close(fd)


def unlink_entry(top: Path | str, entry: Entry) -> None:
    """Delete a file `walk` listed under `top`. OSError when it, or a directory on the way, is another one now.

    The owner can still swap the name between the check and the unlink. What goes is then another name in that same
    directory, which it can delete itself."""
    fd = descend(top, entry.parts, one_filesystem=True)
    try:
        _still(entry, fd)
        os.unlink(entry.name, dir_fd=fd)
    finally:
        os.close(fd)


def rename_entry(top: Path | str, entry: Entry, new: str) -> None:
    """Rename a file `walk` listed under `top` within its directory, over whatever file or link has the new name."""
    fd = descend(top, entry.parts, one_filesystem=True)
    try:
        _still(entry, fd)
        os.rename(entry.name, new, src_dir_fd=fd, dst_dir_fd=fd)
    finally:
        os.close(fd)
