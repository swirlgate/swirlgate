"""The box's own state in one archive: `swirlgate backup` (root), nightly with `[backup]`.

What goes in, with owners and modes kept (restore with `tar --numeric-owner -xpzf … -C /`):
  etc/swirlgate/                     swirlgate.toml and the secrets: WireGuard keys, the PPPoE password,
                                 the notification channels' secrets (notify/*.secret), the brain's model key,
                                 port-drivers.json, initramfs-links and appliance (small state files kept there)
  var/lib/swirlgate/history/         the confirmed configs
  var/lib/swirlgate/confirmed.toml   the last confirmed config, what a rollback goes back to
  var/lib/swirlgate/console/swirlgate.db the console's accounts, tokens and audit log — copied through
                                 SQLite's backup API, so a write in progress never tears it
  var/lib/swirlgate/console/tls.crt, tls.key; var/lib/swirlgate/console-keys/selfsigned.crt, selfsigned.key
                                 the console's certificate and its private key: a paired brain pins that key,
                                 so a restored box must serve the same one
Not in it: /run (rendered from swirlgate.toml), the blocklist caches (downloaded again), leases.

The archive holds secrets: it is written 0600, root-owned, and the directory is the admin's to
protect (docs/guides/backup.md)."""
from __future__ import annotations

import io
import json
import os
import re
import socket
import sqlite3
import tarfile
import tempfile
import time
from pathlib import Path

from swirlgate import safefs

PATH = Path("/run/swirlgate/backup.json")          # rendered by modules/backup.py when [backup] is set
PREFIX = "swirlgate-"
SUFFIX = ".tar.gz"
# The console download travels as one base64 line through the root helper's socket (privsock.MAX_ANSWER,
# 8 MiB): 5 MiB of archive is 6.7 MiB of text.
MAX_DOWNLOAD = 5 * 1024 * 1024


class BackupError(Exception):
    pass


def _add_tree(tar: tarfile.TarFile, root: Path, rel: str) -> None:
    src = root / rel
    if src.exists():
        tar.add(src, arcname=rel, recursive=True)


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


def after_restore(root: Path, members: list[str]) -> bool:
    """The step after extracting an archive over a box: a restore is the owner's choice of config, so what a rollback
    returns to must be the restored file. An archive made by a version that kept no confirmed copy brings none, and the
    box's own copy (of the config it ran before the restore) would stay next to the restored /etc; it is removed, and the
    rule for a box with no copy (swirlgate/apply.py `_basis`) takes the restored file. Returns whether it was removed."""
    if "var/lib/swirlgate/confirmed.toml" in members or "./var/lib/swirlgate/confirmed.toml" in members:
        return False
    copy = root / "var/lib/swirlgate/confirmed.toml"
    existed = copy.exists()
    copy.unlink(missing_ok=True)
    return existed


def make(root: Path, out: Path) -> Path:
    """Write the archive to `out` (atomically: a partial archive never has the final name)."""
    out.parent.mkdir(parents=True, exist_ok=True) if not out.parent.exists() else None
    fd, tmp = tempfile.mkstemp(prefix=".swirlgate-backup-", dir=out.parent)
    os.close(fd)
    os.chmod(tmp, 0o600)
    try:
        with tarfile.open(tmp, "w:gz") as tar:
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


def prune(directory: Path, host: str, keep: int) -> list[Path]:
    """Delete all but the newest `keep` archives of this host; only names this module wrote.

    A name is `swirlgate-<host>-YYYYMMDD-HHMMSS.tar.gz`, matched whole with the time stamp anchored, so the
    archives of `box-2` or `box-2-old` are never taken for those of `box` in a shared directory. Two
    exact host parts count as this host's: the sanitised one (`safe_host`) and, when it differs, the raw
    hostname an older version wrote. Hosts whose names differ only in characters outside letters, digits,
    '.' and '-' (`my_host`, `my-host`) share one name, and so one set of archives."""
    parts = {safe_host(host), host} - {""}
    pat = re.compile(rf"^{re.escape(PREFIX)}(?:{'|'.join(re.escape(x) for x in sorted(parts))})"
                     rf"-(\d{{8}}-\d{{6}}){re.escape(SUFFIX)}\Z")
    found = [(m.group(1), p) for p in directory.iterdir() if p.is_file() and (m := pat.match(p.name))]
    mine = [p for _, p in sorted(found, key=lambda t: (t[0], t[1].name))]
    gone = mine[:-keep] if len(mine) > keep else []
    for p in gone:
        p.unlink()
    return gone


# The nightly timer runs once a day, so an archive older than this means more than one night was missed. The brain's
# checkup (swirlagent/checkup.py, a separate package) keeps the same number; tests/test_doctor.py holds them equal.
STALE_AFTER_S = 3 * 86400


def newest_archive(directory: Path) -> tuple[int, float | None]:
    """How many archives `directory` holds and the modification time of the newest (None when there is none).
    Raises OSError when the directory cannot be read. The console's backup tool and `swirlgate doctor` both use it."""
    files = [p for p in directory.glob(f"{PREFIX}*{SUFFIX}") if p.is_file()]
    return len(files), max((p.stat().st_mtime for p in files), default=None)


def scheduled(root: Path = Path("/"), now: float | None = None) -> dict:
    """The nightly run: [backup] as rendered into /run/swirlgate/backup.json."""
    try:
        conf = json.loads((root / str(PATH).lstrip("/")).read_text())
    except (OSError, ValueError):
        raise BackupError("no [backup] section applied") from None
    directory = Path(conf["dir"])
    if not directory.is_dir():
        # not created here: a missing directory usually means the disk or share is not mounted,
        # and writing to the root filesystem instead would fill it unnoticed
        raise BackupError(f"{directory} does not exist (is the disk or share mounted?)")
    host = socket.gethostname()
    out = make(root, directory / name(host, now or time.time()))
    gone = prune(directory, host, int(conf["keep"]))
    return {"archive": str(out), "pruned": [str(p) for p in gone]}
