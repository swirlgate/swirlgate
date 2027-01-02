"""The box's own state in one archive: `swirlgate backup` (root), nightly with `[backup]`.

What goes in, with owners and modes kept (restore with `tar --numeric-owner -xpzf … -C /`):
  etc/swirlgate/                     swirlgate.toml and every secret kept there: WireGuard keys, the PPPoE password,
                                 the IPsec keys, the notification channels' secrets (notify/*.secret), the
                                 credentials of feeds, DDNS, ACME and the UPS, the brain's model key,
                                 port-drivers.json, initramfs-links and appliance (small state files kept there)
  var/lib/swirlgate/history/         the confirmed configs
  var/lib/swirlgate/confirmed.toml   the last confirmed config, what a rollback goes back to
  var/lib/swirlgate/console/swirlgate.db the console's accounts, tokens and audit log — copied through
                                 SQLite's backup API, so a write in progress never tears it
  var/lib/swirlgate/console/tls.crt, tls.key; var/lib/swirlgate/console-keys/selfsigned.crt, selfsigned.key
                                 the console's certificate and its private key: browsers that trust the
                                 certificate go on trusting the restored box
Not in it: /run (rendered from swirlgate.toml), the blocklist caches (downloaded again), leases, and the brain's
pairing (etc/swirlgate/brain-agent/).

The archive holds secrets: it is written 0600, root-owned, and the directory is the admin's to
protect (docs/guides/backup.md).

The nightly run writes into a directory the admin mounted (`dir`) or onto a target it mounts itself
(swirlgate/backup_target.py). How it went is kept in STATE_PATH, which the page, the doctor and the MCP tool read."""
from __future__ import annotations

import io
import json
import os
import re
import signal
import socket
import sqlite3
import sys
import tarfile
import tempfile
import time
from collections.abc import Callable
from pathlib import Path

from swirlgate import brain_local, fsio, notify, private_files, safefs, textclean

PATH = Path("/run/swirlgate/backup.json")          # rendered by modules/backup.py when [backup] is set
STATE_PATH = Path("/var/lib/swirlgate/backup/state.json")
UNIT = "swirlgate-backup.service"
PREFIX = "swirlgate-"
SUFFIX = ".tar.gz"
# The console download travels as one base64 line through the root helper's socket (privsock.MAX_ANSWER,
# 8 MiB): 5 MiB of archive is 6.7 MiB of text.
MAX_DOWNLOAD = 5 * 1024 * 1024


class BackupError(Exception):
    pass


# The brain's pairing is one box's own: its token is a credential for that box's console, and switching the brain on makes
# a new one. After a restore the owner switches it off and on once (docs/guides/backup.md).
LEFT_OUT = str(Path(brain_local.TOKEN).parent)


def _add_tree(tar: tarfile.TarFile, root: Path, rel: str) -> None:
    src = root / rel
    if src.exists():
        tar.add(src, arcname=rel, recursive=True, filter=lambda m: None if m.name == LEFT_OUT else m)


# The console's certificate files next to its database (swirlgate/console_cert.py). Named one by one: the
# directory also holds the database's journal files, which the backup API image replaces.
CONSOLE_TLS = ("tls.crt", "tls.key", "selfsigned.crt", "selfsigned.key")
# The saved install-time pair lives where only root can write (swirlgate/console_cert.py KEEP_DIR).
KEPT_TLS = ("selfsigned.crt", "selfsigned.key")


def _db_bytes(db: Path) -> bytes:
    """The console database as one consistent image, never touching a disk: SQLite's backup API into
    memory, then serialised. A write in progress never tears it."""
    src = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    dst = sqlite3.connect(":memory:")
    try:
        src.backup(dst)
        return dst.serialize()
    finally:
        src.close()
        dst.close()


def _write(tar: tarfile.TarFile, root: Path) -> None:
    """The archive's members: the one place that decides what a backup holds (CLI, nightly, console)."""
    _add_tree(tar, root, "etc/swirlgate")
    _add_tree(tar, root, "var/lib/swirlgate/history")
    _add_tree(tar, root, "var/lib/swirlgate/confirmed.toml")
    db = root / "var/lib/swirlgate/console/swirlgate.db"
    if safefs.is_plain(db):            # the console's user writes that directory: a link there is not followed
        image = _db_bytes(db)
        info = tarfile.TarInfo("var/lib/swirlgate/console/swirlgate.db")
        st = db.stat()
        info.size, info.mtime = len(image), int(time.time())
        info.uid, info.gid, info.mode = st.st_uid, st.st_gid, st.st_mode & 0o7777
        tar.addfile(info, io.BytesIO(image))
    for n in CONSOLE_TLS:
        if safefs.is_plain(root / f"var/lib/swirlgate/console/{n}"):
            _add_tree(tar, root, f"var/lib/swirlgate/console/{n}")
    for n in KEPT_TLS:
        _add_tree(tar, root, f"var/lib/swirlgate/console-keys/{n}")
    meta = json.dumps({"made": int(time.time()), "host": socket.gethostname()}).encode()
    info = tarfile.TarInfo("swirlgate-backup.json")
    info.size, info.mtime, info.mode = len(meta), int(time.time()), 0o600
    tar.addfile(info, io.BytesIO(meta))


def after_restore(root: Path, members: list[str]) -> dict:
    """The step after extracting an archive over a box: a restore is the owner's choice of config, so what a rollback
    returns to must be the restored file. An archive made by a version that kept no confirmed copy brings none, and the
    box's own copy (of the config it ran before the restore) would stay next to the restored /etc; it is removed, and the
    rule for a box with no copy (swirlgate/apply.py `_basis`) takes the restored file.
    The configuration and its history came with the modes and the group number of the box the archive was made on: they
    are given this one's, or the console could not read them. Returns {"copy_removed": was the box's own copy removed,
    "settled": the files whose owner or mode changed, "problems": the ones that could not be given theirs}."""
    settled, problems = private_files.settle(root)
    out = {"copy_removed": False, "settled": settled, "problems": problems}
    if "var/lib/swirlgate/confirmed.toml" in members or "./var/lib/swirlgate/confirmed.toml" in members:
        return out
    copy = root / "var/lib/swirlgate/confirmed.toml"
    out["copy_removed"] = copy.exists()
    copy.unlink(missing_ok=True)
    return out


def make(root: Path, out: Path) -> Path:
    """Write the archive to `out` (atomically: a partial archive never has the final name)."""
    out.parent.mkdir(parents=True, exist_ok=True) if not out.parent.exists() else None
    fd, tmp = tempfile.mkstemp(prefix=".swirlgate-backup-", dir=out.parent)
    try:
        with os.fdopen(fd, "wb") as f:                 # by descriptor: the directory's owner can put another file at the name
            os.fchmod(f.fileno(), 0o600)
            with tarfile.open(fileobj=f, mode="w:gz") as tar:
                _write(tar, root)
        os.replace(tmp, out)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
    return out


class _Capped(io.BytesIO):
    """An in-memory file that refuses to grow past `limit` bytes."""

    def __init__(self, limit: int) -> None:
        super().__init__()
        self.limit = limit

    def write(self, b) -> int:
        if self.tell() + len(b) > self.limit:
            raise BackupError(f"the archive is over {self.limit // (1024 * 1024)} MiB: "
                              "make it on the box with `sudo swirlgate backup`")
        return super().write(b)


def make_bytes(root: Path, limit: int | None = None) -> bytes:
    """The same archive as `make`, in memory and nowhere else (the console's download): no temporary
    file, so nothing is left behind whatever happens to the caller."""
    buf = _Capped(MAX_DOWNLOAD if limit is None else limit)
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        _write(tar, root)
    return buf.getvalue()


def safe_host(host: str) -> str:
    """The host part of a file name: letters, digits, '.' and '-' only, at most 63 characters (a valid
    hostname is unchanged). The console's download checks the name against exactly this alphabet."""
    return re.sub(r"[^A-Za-z0-9.-]", "-", host)[:63] or "box"


def name(host: str, now: float) -> str:
    return f"{PREFIX}{safe_host(host)}-{time.strftime('%Y%m%d-%H%M%S', time.localtime(now))}{SUFFIX}"


def archive_pattern(host: str) -> re.Pattern[str]:
    """The whole name of an archive of this host, the time stamp as group 1. The one place that knows it for deleting.

    A name is `swirlgate-<host>-YYYYMMDD-HHMMSS.tar.gz`, matched whole with the time stamp anchored, so the
    archives of `box-2` or `box-2-old` are never taken for those of `box` in a shared directory. Two
    exact host parts count as this host's: the sanitised one (`safe_host`) and, when it differs, the raw
    hostname an older version wrote. Hosts whose names differ only in characters outside letters, digits,
    '.' and '-' (`my_host`, `my-host`) share one name, and so one set of archives."""
    parts = {safe_host(host), host} - {""}
    return re.compile(rf"^{re.escape(PREFIX)}(?:{'|'.join(re.escape(x) for x in sorted(parts))})"
                      rf"-(\d{{8}}-\d{{6}}){re.escape(SUFFIX)}\Z", re.ASCII)


# The nightly timer runs once a day, so an archive older than this means more than one night was missed. The brain's
# checkup (swirlagent/checkup.py, a separate package) keeps the same number; tests/test_doctor.py holds them equal.
STALE_AFTER_S = 3 * 86400


def newest_archive(directory: Path) -> tuple[int, float | None]:
    """How many archives `directory` holds and the modification time of the newest (None when there is none).
    Raises OSError when the directory cannot be read. The console's backup tool and `swirlgate doctor` both use it."""
    files = [p for p in directory.glob(f"{PREFIX}*{SUFFIX}") if p.is_file()]
    return len(files), max((p.stat().st_mtime for p in files), default=None)


def target_id(b) -> str:
    """Which place a [backup] section names, as one string: a result kept for another place is not this one's."""
    if b.target == "usb":
        return f"usb:{b.usb_uuid}/{b.folder or ''}"
    if b.target == "nfs":
        return f"nfs:{b.nfs_server}:{b.nfs_export}/{b.folder or ''}"
    return f"dir:{b.dir}"


def _settings(root: Path) -> dict:
    """[backup] as rendered into /run/swirlgate/backup.json."""
    try:
        conf = json.loads((root / str(PATH).lstrip("/")).read_text())
    except (OSError, ValueError):
        raise BackupError("no [backup] section applied") from None
    return conf


def _place(conf: dict) -> str:
    return conf.get("id") or f"dir:{conf.get('dir')}"


def applied_id(root: Path = Path("/")) -> str | None:
    """`target_id` of the [backup] in force, None when there is none."""
    try:
        return _place(_settings(root))
    except BackupError:
        return None


def _unescaped(mount_point: str) -> str:
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), mount_point)


def _source(path: str, mounts: str) -> str:
    """The device that `path` (no links in it) is on, from the text of /proc/mounts; the last mount on a directory counts."""
    by_point = {_unescaped(f[1]): f[0] for f in (line.split() for line in mounts.splitlines()) if len(f) > 2}
    while path not in by_point and path != "/":
        path = os.path.dirname(path)
    return by_point.get(path, "")


def on_own_disk(directory: Path, root: Path = Path("/")) -> bool:
    """Is `directory` on the filesystem that the box itself runs from? btrfs gives each subvolume a device number of its
    own, so there the device in /proc/mounts decides."""
    if os.stat(directory).st_dev == os.stat(root).st_dev:
        return True
    try:
        mounts = (root / "proc/mounts").read_text()
    except OSError:
        return False
    own = _source("/", mounts)
    inside = os.path.relpath(os.path.realpath(directory), os.path.realpath(root))
    return own.startswith("/") and own == _source(os.path.normpath(f"/{inside}"), mounts)


NOT_MOUNTED = ("is on the box's own disk now and was not at the last good backup: the disk or share is not mounted there. "
               "To back up to the box's own disk, name another directory")


def scheduled(root: Path = Path("/"), now: float | None = None) -> dict:
    """One nightly run: the archive's path, what was pruned, and the archives of this box that are there now."""
    conf = _settings(root)
    host, keep, t = socket.gethostname(), int(conf["keep"]), now or time.time()
    from swirlgate import backup_target
    if conf.get("target"):
        return backup_target.run(conf, root, host, keep, t)
    directory = Path(conf["dir"])
    if not directory.is_dir():
        # not created here: a missing directory usually means the disk or share is not mounted,
        # and writing to the root filesystem instead would fill it unnoticed
        raise BackupError(f"{directory} does not exist (is the disk or share mounted?)")
    folder = safefs.descend(directory)
    try:
        # A mount point stays there when nothing is mounted on it. The box's own disk is a place one may choose, so only
        # a directory that was elsewhere before is refused.
        own_disk = on_own_disk(directory)
        if own_disk and read_state(root, _place(conf)).get("own_disk") is False:
            raise BackupError(f"{directory} {NOT_MOUNTED}")
        out = backup_target.fill(directory, (), folder, root, host, keep, t, limited=False)
    finally:
        os.close(folder)
    return out | {"archive": str(directory / out["archive"]), "pruned": [str(directory / p) for p in out["pruned"]],
                  "own_disk": own_disk}


def listing(files: list[tuple[str, os.stat_result]]) -> list[dict]:
    """Name, size and time of each archive, the newest first."""
    return [{"name": n, "size": st.st_size, "at": int(st.st_mtime)} for n, st in sorted(files, key=lambda f: f[0], reverse=True)]


def read_state(root: Path = Path("/"), place: str | None = None) -> dict:
    """What the last run left: {id, last: {at, ok, error, archive, warning?}, failing, good, archives, own_disk}. `own_disk`
    is where `dir` was at the last good run (None for a target, or when no run has said). `ok` is None while a run goes on, and
    stays None when one was killed; `failing` is what the last run that was not killed came to. {} when there is none, it
    cannot be read, or it is about another place than `place`."""
    try:
        st = json.loads((root / str(STATE_PATH).lstrip("/")).read_text())
    except (OSError, ValueError):
        return {}
    if not isinstance(st, dict) or not isinstance(st.get("last"), dict) or not isinstance(st.get("archives"), list) \
            or (place is not None and st.get("id") != place):
        return {}
    return st


def _stopped(signum, frame) -> None:
    raise BackupError("stopped before it was done (the time limit of the service, or systemctl stop)")


def run_scheduled(root: Path = Path("/"), now: float | None = None, emit: Callable[..., bool] = notify.emit) -> dict:
    """`scheduled`, with its result kept in STATE_PATH and a failure told through the notification channels."""
    conf = _settings(root)
    place, t = _place(conf), int(now or time.time())
    before = read_state(root, place)
    # what the last run that came to an end said: one that was killed leaves `ok` None and says nothing
    failed_before = before.get("failing", before.get("last", {}).get("ok") is False) is True

    def keep(ok: bool | None, error: str | None = None, out: dict | None = None) -> None:
        archive = Path(out["archive"]).name if out else None
        st = {"id": place, "last": {"at": t, "ok": ok, "error": error, "archive": archive,
                                       **({"warning": out["warning"]} if out and out.get("warning") else {})},
              "failing": failed_before if ok is None else not ok, "good": t if ok else before.get("good"),
              "archives": out["archives"] if out else before.get("archives", []),
              "own_disk": (out or before).get("own_disk")}
        try:
            fsio.atomic_write(root / str(STATE_PATH).lstrip("/"), json.dumps(st) + "\n", mode=0o644)
        except OSError as e:              # the backup itself is what counts
            print(f"the result could not be kept: {e}", file=sys.stderr)

    keep(None)
    old = signal.signal(signal.SIGTERM, _stopped)
    try:
        out = scheduled(root, now)
    except (BackupError, OSError, tarfile.TarError, sqlite3.Error) as e:
        why = textclean.clean(str(e), 300) or type(e).__name__
        keep(False, why)
        if not failed_before:             # told once: the nights that follow fail for the same reason, and the doctor warns
            emit("system", "warn", "The backup failed", f"{why}. System → Maintenance → Backup shows the last run and the last good one.",
                 source="swirlgate-backup", opens="backup")
        raise BackupError(why) from e
    finally:
        signal.signal(signal.SIGTERM, old)
    keep(True, out=out)
    if failed_before:
        emit("system", "info", "The backup works again", f"{Path(out['archive']).name} was written.",
             source="swirlgate-backup", answers="backup")
    return out
