"""The mount options that keep a file somebody managed to write from being run as root or run at all.

Three kinds of mount, each made by somebody else:

- **The subvolumes the installer makes** for `/var/log` and `/var/lib/swirlgate`. Their options are in `/etc/fstab`:
  installer/late.sh writes them on a new box, `upgrade` below adds them once on a box an older installer made. It
  touches only the lines that are still exactly what that installer wrote; a line an owner edited is the owner's.
  Nothing on the box is executed from either directory. `/.snapshots` is left out: only root can enter it, so the
  options would keep nobody out and would stop an owner who looks into a snapshot with chroot.
- **`/dev/shm`**, which systemd mounts by itself: `swirlgate-shm.service` adds the option at each boot.
- **The add-ons' log directories in memory** (`[system] logs = "ram"`): swirlgate/storage.py mounts them so.

`/tmp` keeps the right to execute. Installing packages needs it: a maintainer script may write a helper there and run
it, one that cannot leaves its package half-configured, and then every later security update fails too.

The doctor's `mounts` check reads `missing`."""
from __future__ import annotations

import contextlib
import os
import re
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

from swirlgate import fsio, storage

Run = Callable[[list[str]], subprocess.CompletedProcess]

OPTIONS = storage.NOTHING_RUNS
SUBVOLUMES = {"/var/log": "@var_log", "/var/lib/swirlgate": "@var_lib_swirlgate"}
SHM = "/dev/shm"
FSTAB = "etc/fstab"
# fstab as it was before `upgrade` changed it: written before the change, so it says nothing about whether that happened.
BEFORE = "etc/fstab.before-swirlgate"
# The change was made and is in effect; written last. With it an owner who puts the old lines back keeps them; without
# it (a full disk, a power cut in between) the next upgrade starts again. Both files are in /etc, beside the one they
# are about: a rollback of the root takes all three back together.
DONE = "etc/fstab.swirlgate-done"


def _unescape(field: str) -> str:
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), field)


def mounted(root: Path = Path("/")) -> dict[str, tuple[str, list[str]]]:
    """Mount point -> (filesystem type, options) from /proc/mounts; the last mount on a directory is the one seen."""
    try:
        text = (root / "proc/mounts").read_text()
    except (OSError, UnicodeDecodeError):
        return {}
    rows = [line.split() for line in text.splitlines()]
    return {_unescape(r[1]): (r[2], r[3].split(",")) for r in rows if len(r) >= 4}


def missing(root: Path = Path("/")) -> dict[str, list[str]] | None:
    """The options each mount of ours lacks (mount point -> options), {} when all are in effect, None on a box with no
    such mount. A /var/log that is not the installer's subvolume is the owner's own arrangement and is not looked at."""
    from swirlgate.modules import logs
    now = mounted(root)
    ours = [mp for mp, sub in SUBVOLUMES.items() if mp in now and f"subvol=/{sub}" in now[mp][1]]
    ours += [SHM] if SHM in now else []
    ours += [d for spec in logs.ADDON_LOGS.values() for d in spec["dirs"] if now.get(d, ("",))[0] == "tmpfs"]
    if not ours:
        return None
    lacks = {mp: [o for o in OPTIONS if o not in now[mp][1]] for mp in ours}
    return {mp: opts for mp, opts in lacks.items() if opts}


def rewrite(fstab: str) -> tuple[str, list[str]]:
    """`fstab` with the options on the installer's own lines, and the mount points whose line changed. A line counts as
    the installer's when it is, to the byte, what it wrote for this box: the root's device and `defaults`."""
    lines = fstab.splitlines(keepends=True)
    device = next((f[0] for f in (line.split() for line in lines)
                   if len(f) >= 3 and f[1] == "/" and f[2] == "btrfs" and not f[0].startswith("#")), None)
    done = []
    for i, line in enumerate(lines):
        for mp, sub in SUBVOLUMES.items():
            if device and line.rstrip("\n") == f"{device} {mp} btrfs defaults,subvol={sub} 0 0":
                lines[i] = line.replace(" defaults,", f" defaults,{','.join(OPTIONS)},", 1)
                done.append(mp)
    return "".join(lines), done


def remount_argv(target: str, options: list[str], undo: bool = False) -> list[str]:
    """The command that adds the options to a mounted filesystem which has `options` now, or with `undo` gives it back
    those of them it had. `bind` changes this mount alone and leaves the filesystem's own settings (commit=, a tmpfs's
    size); noatime is named again because it is one of this mount's and a remount without it drops it."""
    keep = ["noatime"] if "noatime" in options else []
    ours = [o if o in options else o.removeprefix("no") for o in OPTIONS] if undo else OPTIONS
    return ["mount", "-o", ",".join(["remount", "bind", *ours, *keep]), target]


def _remount(run: Run, target: str, options: list[str], undo: bool = False) -> str | None:
    """Run it; the reason when that failed."""
    argv = remount_argv(target, options, undo)
    try:
        r = run(argv)
    except (OSError, subprocess.SubprocessError) as e:
        return f"{' '.join(argv)}: {e}"
    return None if r.returncode == 0 else f"{' '.join(argv)}: {(r.stderr or '').strip()[:200] or f'exit {r.returncode}'}"


def _take_back(run: Run, restore: Callable[[], None], before: Path, now: dict[str, tuple[str, list[str]]],
               tried: dict[str, str | None]) -> list[str]:
    """A remount was refused: fstab as it was, and the mounts that did take the options (`tried`: None) as they were in
    `now`. What cannot be taken back is told with what it means for the box."""
    refused = "; ".join(why for why in tried.values() if why)
    try:
        restore()
    except OSError as e:
        return [f"a mount refused the new options ({refused}) and /{FSTAB} could not be put back ({e}): it still has "
                f"them, so the next boot mounts with them. To take them out: sudo cp /{BEFORE} /{FSTAB}"]
    with contextlib.suppress(OSError):
        before.unlink()                                      # harmless if it stays: it is not what says "done"
    kept = [mp for mp, why in tried.items() if why is None and _remount(run, mp, now[mp][1], undo=True)]
    return [f"/{FSTAB} is left as it was: {refused}"
            + (f"; {' and '.join(kept)} keeps {','.join(OPTIONS)} until the next boot" if kept else "")]


def upgrade(run: Run, root: Path = Path("/")) -> list[str]:
    """Bring a box an older version installed to what a new one gets, now and for the next boots. Returns what was done
    and what failed, as lines to print. Done once (see DONE). A remount the kernel refuses puts fstab back: the next
    boot must not depend on a line that did not work."""
    fstab, before, finished = root / FSTAB, root / BEFORE, root / DONE
    said: list[str] = []
    for mp, lacks in (missing(root) or {}).items():         # the add-ons' logs in memory: no line in fstab
        if mp not in SUBVOLUMES and mp != SHM and (why := _remount(run, mp, mounted(root)[mp][1])):
            said.append(f"could not add {','.join(lacks)}: {why}")
    if fstab.is_symlink() or os.path.lexists(finished):
        return said
    try:
        old = fstab.read_text()
        st = fstab.stat()
    except (OSError, UnicodeDecodeError):
        return said
    new, done = rewrite(old)

    def write(path: Path, text: str) -> None:
        fsio.atomic_write(path, text, mode=st.st_mode & 0o7777, prepare=lambda tmp: os.chown(tmp, st.st_uid, st.st_gid))

    def finish() -> None:
        try:
            write(finished, "swirlgate added its mount options to /etc/fstab once and does not do it again.\n")
        except OSError as e:
            said.append(f"could not write /{DONE}: {e}; the next upgrade looks at /{FSTAB} again")

    if not done:
        if os.path.lexists(before):                          # an earlier run got as far as fstab and no further
            finish()
        return said
    try:
        write(before, old)
        write(fstab, new)
    except OSError as e:
        with contextlib.suppress(OSError, UnicodeDecodeError):
            if fstab.read_text() == old:
                before.unlink(missing_ok=True)
        return [*said, f"could not change /{FSTAB}: {e}; the next upgrade tries again"]
    now = mounted(root)
    tried = {mp: _remount(run, mp, now[mp][1]) for mp in done if mp in now}
    if any(tried.values()):
        return [*said, *_take_back(run, lambda: write(fstab, old), before, now, tried)]
    finish()
    run(["systemctl", "daemon-reload"])                      # systemd's mount units are made from fstab
    return [*said, f"/{FSTAB}: {' and '.join(done)} now mounted {','.join(OPTIONS)} (the file as it was: /{BEFORE})"]


def main(argv: list[str]) -> int:
    if argv != ["upgrade"]:
        print("usage: python3 -m swirlgate.mounts upgrade", file=sys.stderr)
        return 2
    for line in upgrade(lambda a: subprocess.run(a, capture_output=True, text=True, timeout=60)):
        print(f"swirlgate: {line}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
