"""Backup targets: a USB disk or an NFS share that the nightly run mounts itself, writes one archive to and lets go.

`run` is called inside swirlgate-backup.service, whose mount namespace is its own: what is mounted here no other
process sees, and the kernel drops it with the last process of the unit. The settings come from backup.json.

A stick is somebody else's filesystem and an export somebody else's server, and root writes there. So everything goes by
descriptor (swirlgate/safefs.py): no link is followed, only regular files with this box's own archive name are
counted or deleted, and nothing else on the target is read. The reasons are in dev/NOTES-backup-targets.md."""
from __future__ import annotations

import contextlib
import errno
import json
import os
import re
import secrets
import stat
import subprocess
import tarfile
from collections.abc import Callable, Iterator
from pathlib import Path

from swirlgate import backup, safefs, textclean
from swirlgate.backup import BackupError

Run = Callable[[list[str]], subprocess.CompletedProcess]

MOUNT_POINT = Path("/run/swirlgate-backup")       # the unit's RuntimeDirectory (swirlgate/modules/backup.py)
FILESYSTEMS = ("ext4", "vfat", "exfat")
COMMAND_TIMEOUT = 150                             # seconds for one mount or umount; NFS gives up by itself after about 60
MAX_ENTRIES = 20000                               # names looked at in the folder; a server can list for ever
NOTHING_RUNS = "nosuid,nodev,noexec"
MOUNT_NFS = "usr/sbin/mount.nfs"

# errors=remount-ro: an ext4 superblock can ask for a kernel panic instead.
_FAT = "uid=0,gid=0,fmask=0177,dmask=0077"
USB_OPTIONS = {"ext4": f"{NOTHING_RUNS},nosymfollow,noatime,errors=remount-ro",
               "vfat": f"{NOTHING_RUNS},nosymfollow,noatime,errors=remount-ro,{_FAT}",
               "exfat": f"{NOTHING_RUNS},nosymfollow,noatime,errors=remount-ro,{_FAT}"}
# timeo is in tenths of a second. soft: a server that went away is an error, not a process that waits for it for good.
# vers=4.1 is exactly 4.1. A plain 4 lets the server choose 4.0, for which the kernel opens a port on this box for the
# server's calls; from 4.1 on they come over the connection this box made. No option says "at least 4.1", and 4.2 adds
# nothing that writing one file uses.
NFS_OPTIONS = f"{NOTHING_RUNS},noatime,vers=4.1,sec=sys,soft,timeo=100,retrans=2,retry=0"

LSBLK = ["lsblk", "--json", "--bytes", "--list",
         "-o", "NAME,PATH,PKNAME,FSTYPE,UUID,LABEL,SIZE,MODEL,TRAN,HOTPLUG,RM,MOUNTPOINTS"]


def _system_run(argv: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(argv, capture_output=True, text=True, errors="replace", stdin=subprocess.DEVNULL,
                          timeout=COMMAND_TIMEOUT, env={**os.environ, "LC_ALL": "C"})


def nfs_client(root: Path = Path("/")) -> bool:
    return (root / MOUNT_NFS).exists()


# The disks

def _devices(run: Run) -> list[dict]:
    """lsblk's rows. Labels and models are whatever the disk says: they are cleaned before anyone sees them."""
    try:
        try:
            r = run(LSBLK)
        except UnicodeDecodeError:                # a label in an old code page, and a `run` that takes only UTF-8
            r = _system_run(LSBLK)
        rows = json.loads(r.stdout)["blockdevices"] if r.returncode == 0 else None
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError):
        rows = None
    if not isinstance(rows, list):
        raise BackupError("the disks of this box could not be listed (lsblk)")
    return [d for d in rows if isinstance(d, dict) and isinstance(d.get("name"), str)]


def _mounted_at(d: dict) -> list[str]:
    return [m for m in d.get("mountpoints") or [] if m]


def _removable(d: dict, by_name: dict[str, dict]) -> bool:
    for _ in range(8):                            # a partition, its disk, and whatever is stacked between them
        if d.get("rm") or d.get("hotplug") or d.get("tran") == "usb":
            return True
        parent = by_name.get(d.get("pkname") or "")
        if parent is None:
            return False
        d = parent
    return False


def disks(run: Run) -> list[dict]:
    """The filesystems on removable disks, for the page: {uuid, label, fstype, size, model, problem}. `problem` is None for
    one that can be chosen, else "filesystem", "mounted" or "twice". [] when the disks cannot be listed."""
    try:
        rows = _devices(run)
    except BackupError:
        return []
    by_name = {d["name"]: d for d in rows}
    uuids = [d.get("uuid") for d in rows]
    out = []
    for d in rows:
        if not d.get("fstype") or not _removable(d, by_name):
            continue
        disk = by_name.get(d.get("pkname") or "", d)
        uuid = d.get("uuid") if isinstance(d.get("uuid"), str) else ""
        problem = ("filesystem" if d["fstype"] not in FILESYSTEMS or not uuid else
                   "mounted" if _mounted_at(d) else "twice" if uuids.count(uuid) > 1 else None)
        out.append({"uuid": textclean.clean(uuid, 64), "label": textclean.clean(d.get("label"), 40),
                    "fstype": textclean.clean(d["fstype"], 20), "size": d["size"] if isinstance(d.get("size"), int) else 0,
                    "model": textclean.clean(disk.get("model"), 40), "problem": problem})
    return out


def find_disk(uuid: str, run: Run) -> tuple[str, str]:
    """(device, filesystem) of the one filesystem with this UUID; BackupError says why there is none to use."""
    found = [d for d in _devices(run) if isinstance(d.get("uuid"), str) and d["uuid"].lower() == uuid.lower()]
    if not found:
        raise BackupError(f"the backup disk (filesystem {uuid}) is not plugged in")
    if len(found) > 1:
        raise BackupError(f"{len(found)} filesystems have the UUID {uuid}: unplug the one that is not the backup disk")
    d = found[0]
    if d.get("fstype") not in FILESYSTEMS:
        raise BackupError(f"the backup disk has the filesystem {textclean.clean(d.get('fstype'), 20) or 'unknown'}; "
                          f"swirlgate writes to {', '.join(FILESYSTEMS)}")
    if _mounted_at(d):
        raise BackupError(f"the backup disk is already mounted on this box, at {textclean.clean(_mounted_at(d)[0], 100)}: "
                          "unmount it, or name that directory with `dir` instead of `target`")
    return str(d["path"]), d["fstype"]


# The mount

def mount_argv(conf: dict, point: Path, run: Run) -> list[str]:
    if conf["target"] == "usb":
        device, fstype = find_disk(conf["usb_uuid"], run)
        # -w: without it a write-protected disk is mounted read-only, with success
        return ["mount", "-w", "-t", fstype, "-o", USB_OPTIONS[fstype], device, str(point)]
    server = conf["nfs_server"]
    server = f"[{server}]" if ":" in server else server
    return ["mount", "-t", "nfs", "-o", NFS_OPTIONS, f"{server}:{conf['nfs_export']}", str(point)]


def _what(conf: dict) -> str:
    return "the backup disk" if conf["target"] == "usb" else f"the NFS share {conf['nfs_server']}:{conf['nfs_export']}"


@contextlib.contextmanager
def mounted(conf: dict, point: Path, run: Run) -> Iterator[None]:
    """The target at `point` for the block."""
    argv = mount_argv(conf, point, run)
    before = os.stat(point)
    try:
        try:
            r = run(argv)
        except subprocess.TimeoutExpired:
            raise BackupError(f"{_what(conf)} did not answer") from None
        except OSError as e:
            raise BackupError(f"{_what(conf)} could not be mounted: {e}") from None
        if r.returncode != 0:
            lines = [x for x in (textclean.clean(x, 200) for x in (r.stderr or "").splitlines()) if x]
            why = lines[0] if lines else f"mount ended with {r.returncode}"
            if conf.get("target") == "nfs" and "Protocol not supported" in why:    # mount.nfs's words for it
                why += " (the server offers no NFS version 4.1)"
            raise BackupError(f"{_what(conf)} could not be mounted: {why}")
        if os.path.samestat(before, os.stat(point)):          # else the archive would go to the box's own disk
            raise BackupError(f"{_what(conf)} is not mounted although mount said so")
        yield
    finally:
        # After a failed mount there is nothing to take away and umount only says so. One that fails is settled by the
        # end of the unit, which takes the namespace with it.
        with contextlib.suppress(OSError, subprocess.SubprocessError):
            run(["umount", str(point)])


# The files

def _archives(folder: int, pat: re.Pattern[str], limited: bool = True) -> list[tuple[str, os.stat_result]]:
    """The regular files in the open folder whose whole name matches; a link or a pipe with such a name is not one."""
    out = []
    with os.scandir(folder) as entries:
        for n, e in enumerate(entries):
            if limited and n >= MAX_ENTRIES:
                raise BackupError(f"the folder on the target holds more than {MAX_ENTRIES} entries: give this box one of its own")
            if pat.match(e.name) and stat.S_ISREG((st := e.stat(follow_symlinks=False)).st_mode):
                out.append((e.name, st))
    return out


def _partial_name(host: str) -> str:
    return f".{backup.PREFIX}{backup.safe_host(host)}-{secrets.token_hex(8)}.partial"


def _partials(host: str) -> re.Pattern[str]:
    return re.compile(rf"^\.{re.escape(backup.PREFIX + backup.safe_host(host))}-[0-9a-f]{{16}}\.partial\Z")


def _write(folder: int, root: Path, host: str, name: str) -> None:
    """The archive under a name nobody can have made before, flushed to the disk, then renamed."""
    tmp = _partial_name(host)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=folder)
    try:
        with os.fdopen(fd, "wb") as f:
            with tarfile.open(fileobj=f, mode="w:gz") as tar:
                backup._write(tar, root)
            f.flush()
            os.fsync(f.fileno())
        os.rename(tmp, name, src_dir_fd=folder, dst_dir_fd=folder)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp, dir_fd=folder)
        raise
    _flush(folder)


def _flush(folder: int) -> None:
    """Put a rename or a deletion in the open folder on the disk. Nothing old may be deleted before this has worked."""
    try:
        os.fsync(folder)
    except OSError as e:                          # some filesystems cannot, and have nothing to flush here
        if e.errno not in (errno.EINVAL, errno.ENOTSUP, errno.EOPNOTSUPP):
            raise


def store(top: Path, folder_name: str, root: Path, host: str, keep: int, now: float) -> dict:
    """One archive into `folder_name` on the filesystem at `top`, then the oldest of this box's beyond `keep` deleted."""
    with contextlib.suppress(FileExistsError):
        fd = safefs.descend(top)
        try:
            os.mkdir(folder_name, 0o700, dir_fd=fd)
        finally:
            os.close(fd)
    try:
        folder = safefs.descend(top, (folder_name,), one_filesystem=True)
    except OSError as e:
        if e.errno in (errno.ELOOP, errno.ENOTDIR, errno.EXDEV):
            raise BackupError(f"{folder_name} on the target is not a plain directory") from None
        raise
    try:
        return fill(top, (folder_name,), folder, root, host, keep, now)
    finally:
        os.close(folder)


def fill(top: Path, parts: tuple[str, ...], folder: int, root: Path, host: str, keep: int, now: float,
         limited: bool = True) -> dict:
    """One archive into the open directory `folder` (`parts` below `top`), then the oldest of this box's beyond `keep`
    deleted. `limited`: give up on a listing of more than MAX_ENTRIES names. A place that lets nothing be deleted (an
    append-only share) is a sensible one: the backup is good, and `warning` in the answer says what stayed."""
    stayed: list[str] = []

    def delete(files: list[tuple[str, os.stat_result]]) -> set[str]:
        gone = set()
        for name, st in files:
            try:
                safefs.unlink_entry(top, safefs.Entry(parts, name, st))
                gone.add(name)
            except OSError as e:
                stayed.append(f"{name}: {e.strerror or e}")
                if e.errno not in (errno.EACCES, errno.EPERM):    # a place that is failing, not one file that is held
                    break
        return gone

    delete(_archives(folder, _partials(host), limited))         # left by a run that was cut off
    new = backup.name(host, now)
    _write(folder, root, host, new)
    pat = backup.archive_pattern(host)
    found = sorted(_archives(folder, pat, limited), key=lambda f: (pat.match(f[0]).group(1), f[0]))
    # The one just written stays whatever the others are called: a clock set back, or names from the future.
    older = [f for f in found if f[0] != new]
    names = delete(older[:-(keep - 1)] if keep > 1 else older)
    _flush(folder)
    warning = (f"{new} was written, but old files there could not be deleted, so more than the number to keep stay "
               f"({stayed[0]}{f', and {len(stayed) - 1} more' if len(stayed) > 1 else ''})") if stayed else None
    return {"warning": warning, "archive": "/".join((*parts, new)), "pruned": ["/".join((*parts, n)) for n, _ in older if n in names],
            "archives": backup.listing([f for f in found if f[0] not in names])}


_REASONS = {errno.ENOSPC: "is full", errno.EDQUOT: "has no quota left for this box", errno.EROFS: "is read-only",
            errno.EACCES: "does not let this box write", errno.EPERM: "does not let this box write",
            errno.ETIMEDOUT: "stopped answering", errno.EIO: "gave an input/output error"}


def default_folder(host: str) -> str:
    return backup.safe_host(host).lstrip(".-") or "box"


def run(conf: dict, root: Path, host: str, keep: int, now: float, run: Run = _system_run, point: Path = MOUNT_POINT) -> dict:
    if os.environ.get("RUNTIME_DIRECTORY") != str(point):
        # from a shell the mount would be the whole box's, and nothing would take it away
        raise BackupError(f"a backup to a disk or a share runs in its own service: sudo systemctl start {backup.UNIT}")
    if conf["target"] == "nfs" and not nfs_client(root):
        raise BackupError("the NFS client is not installed: install it on Add-ons")
    with mounted(conf, point, run):
        try:
            return store(point, conf.get("folder") or default_folder(host), root, host, keep, now)
        except OSError as e:
            if isinstance(e.filename, str) and e.filename.startswith("/") and not Path(e.filename).is_relative_to(point):
                raise                              # a file of this box could not be read: not the target's fault
            raise BackupError(f"{_what(conf)} {_REASONS.get(e.errno, f'could not be written: {e.strerror or e}')}") from e
