"""What has to be true before Suricata and its rule updater can run as their own user: the user exists, and
the directories they write are theirs. Run as root by swirlgate-suricata-prep.service before every start of
either unit, so it covers an upgrade from a box whose files are root's, a fresh add-on install, a deleted
add-on's data and a `suricata-update` run by hand with sudo. Harmless when everything is already in place.

The trees belong to an unprivileged user once this has run, so nothing below a tree's top follows a link: a
link planted by that user must not make root change the owner of a file somewhere else.

Only a user that cannot be made is a failure. Anything that goes wrong with a file is said in one line and
passed over: the units go on, and the one that cannot write what it needs fails by itself and is retried.
"""
from __future__ import annotations

import grp
import os
import pwd
import stat
import subprocess
import sys
from pathlib import Path

USER = "suricata"
LOG_DIR = "var/log/suricata"
LIB_DIR = "var/lib/suricata"
# suricata-update's sources and downloads: an enabled paid source's file holds the vendor's code.
UPDATE_DIR = f"{LIB_DIR}/update"
LOCAL_RULES = "etc/swirlgate/suricata.local.rules"
STALE_PID = "run/swirlgate-suricata.pid"


def ensure_user(run=subprocess.run) -> tuple[int, int]:
    try:
        pwd.getpwnam(USER)
    except KeyError:
        try:
            grp.getgrnam(USER)
            group = ["--gid", USER]
        except KeyError:
            group = ["--user-group"]
        run(["useradd", "--system", "--no-create-home", "--home-dir", "/nonexistent",
             "--shell", "/usr/sbin/nologin", *group, USER], check=True)
    u = pwd.getpwnam(USER)
    return u.pw_uid, u.pw_gid


def say(line: str) -> None:
    print(f"suricata-prep: {line}", file=sys.stderr)


def own_tree(top: Path, uid: int, gid: int) -> None:
    """Give `top` and everything under it to uid:gid. A link is changed itself, never its target, and a
    file with a second name is left alone (the other name may be anywhere). A file that is gone by the time
    it is looked at (the log trim, a running rule update) is passed over."""
    # The top itself may be a link the administrator made (logs on another disk): its parent is root's.
    for _, dirs, files, fd in os.fwalk(os.path.realpath(top), follow_symlinks=False):
        st = os.fstat(fd)
        if (st.st_uid, st.st_gid) != (uid, gid):
            os.fchown(fd, uid, gid)
        for name in (*files, *dirs):
            try:
                st = os.stat(name, dir_fd=fd, follow_symlinks=False)
                if stat.S_ISDIR(st.st_mode) or (stat.S_ISREG(st.st_mode) and st.st_nlink > 1):
                    continue                              # a directory is changed when the walk enters it
                if (st.st_uid, st.st_gid) != (uid, gid):
                    os.chown(name, uid, gid, dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                continue


def _local_rules(root: Path) -> None:
    """The administrator's rules: the rendered config names the file, so it has to exist and be readable."""
    local = root / LOCAL_RULES
    local.parent.mkdir(parents=True, exist_ok=True)
    local.touch()
    mode = stat.S_IMODE(local.stat().st_mode)
    if mode & 0o044 != 0o044:
        local.chmod(mode | 0o044)


def _tree(root: Path, rel: str, uid: int, gid: int) -> None:
    top = root / rel
    if not top.is_dir():
        top.mkdir(parents=True)
        top.chmod(0o755)
    own_tree(top, uid, gid)


def _update_dir(root: Path, uid: int, gid: int) -> None:
    """suricata-update's own directory, closed to other users. A link in its place (moved to another disk by
    the administrator, or planted) is left as it is and never followed."""
    update = root / UPDATE_DIR
    if update.is_symlink():
        say(f"/{UPDATE_DIR} is a link and is left as it is: its target has to belong to {USER} and be writable "
            "for swirlgate-suricata-update.service (ReadWritePaths=)")
        return
    update.mkdir(exist_ok=True)
    fd = os.open(update, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        st = os.fstat(fd)
        if (st.st_uid, st.st_gid) != (uid, gid):
            os.fchown(fd, uid, gid)
        os.fchmod(fd, 0o750)
    finally:
        os.close(fd)


def prepare(uid: int, gid: int, root: Path = Path("/")) -> None:
    """Every step is tried, whatever became of the one before it."""
    steps = (
        ("removing the old pid file", lambda: (root / STALE_PID).unlink(missing_ok=True)),
        (f"/{LOCAL_RULES}", lambda: _local_rules(root)),
        (f"/{LOG_DIR}", lambda: _tree(root, LOG_DIR, uid, gid)),
        (f"/{LIB_DIR}", lambda: _tree(root, LIB_DIR, uid, gid)),
        (f"/{UPDATE_DIR}", lambda: _update_dir(root, uid, gid)),
    )
    for what, step in steps:
        try:
            step()
        except OSError as e:
            say(f"{what}: {e}")


def main() -> int:
    prepare(*ensure_user())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
