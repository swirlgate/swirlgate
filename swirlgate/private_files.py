"""The files that hold the configuration, or a piece of it, and who may read each.

A value of the configuration can be a secret although no key is called one: the address of a block list, a DNS feed or
a webhook may carry a token in its path or query. So the configuration, its history and what is written from those
addresses are not for every user of the box. CONSOLE_FILES are read by the console and the notification sender (user
swirlgate) besides root: root:swirlgate 0640. ROOT_FILES are read by root's own programs only: 0600.

Whoever writes one of these files does it through `write` and names no mode itself. `settle` puts the files already on
disk right: after an upgrade, at every boot (a file placed by hand, before anything was confirmed) and after a restore
(an archive brings the modes, and the group's number, of the box it was made on).

  python3 -I -m swirlgate.private_files [--verbose]     (root) settle, and say how many files were changed; what could
                                                        not be done is named on stderr. --verbose names every file
"""
from __future__ import annotations

import os
import shutil
import stat
import sys
from pathlib import Path

from swirlgate import fsio

GROUP = "swirlgate"
CONSOLE_MODE, ROOT_MODE = 0o640, 0o600
CONSOLE_FILES = ("etc/swirlgate/swirlgate.toml",
                 "var/lib/swirlgate/history/[0-9]*.toml", "var/lib/swirlgate/history/index.json",
                 "var/lib/swirlgate/state.json",               # a refused configuration is recorded with the value refused
                 "var/lib/swirlgate/dns-block/state.json",     # each feed's address
                 "etc/swirlgate/sources/block_feed/*.secret",  # a block feed's credential
                 "etc/swirlgate/sources/zeek_intel/*.secret")  # a Zeek intel feed's
ROOT_FILES = ("var/lib/swirlgate/dns-block/cache/*.names",     # the first line is the feed's address
              "var/lib/swirlgate/block-feed/state.json",       # each feed's address
              "var/lib/swirlgate/zeek-intel/state.json",       # the same
              "run/issue.d/50-swirlgate.issue")                # the setup code (written by packaging/lib/issue)


def _give_to_console(path: Path) -> None:
    if os.geteuid() != 0:                  # a test, or a development checkout
        return
    try:
        shutil.chown(path, user="root", group=GROUP)
    except LookupError:                    # no such group: there is no console user either
        pass


def write(path: Path, data: str | bytes) -> None:
    """Replace a file the console reads (CONSOLE_FILES), whole and never visible with another mode or group."""
    fsio.atomic_write(path, data, mode=CONSOLE_MODE, prepare=_give_to_console)


def write_root(path: Path, data: str | bytes) -> None:
    """Replace a file only root reads (ROOT_FILES)."""
    fsio.atomic_write(path, data, mode=ROOT_MODE)


def _present(root: Path) -> list[tuple[Path, int, int]]:
    """Every such file on the box, the mode it should have and the one it has. Plain files only: what a link leads to is not ours."""
    out = []
    for patterns, mode in ((CONSOLE_FILES, CONSOLE_MODE), (ROOT_FILES, ROOT_MODE)):
        for pattern in patterns:
            for path in sorted(root.glob(pattern)):
                try:
                    now = path.lstat().st_mode
                    if stat.S_ISREG(now):
                        out.append((path, mode, now))
                except OSError:            # gone since it was listed
                    continue
    return out


def wide(root: Path = Path("/")) -> list[str]:
    """The files that users outside their owner and group can read or write, as paths of the box."""
    return ["/" + str(path.relative_to(root)) for path, _, now in _present(root) if now & 0o007]


def settle(root: Path = Path("/")) -> tuple[list[str], list[str]]:
    """Give every such file its owner, group and mode. Returns (the files changed, what could not be done)."""
    changed, problems = [], []
    for path, mode, _ in _present(root):
        name = "/" + str(path.relative_to(root))
        try:
            before = path.lstat()
            if mode == CONSOLE_MODE:
                _give_to_console(path)     # before the mode: the console never loses a file it could read
            elif os.geteuid() == 0:
                os.chown(path, 0, 0)
            path.chmod(mode)
            after = path.lstat()
        except OSError as e:
            problems.append(f"{name}: {e.strerror or type(e).__name__}")
            continue
        if (before.st_mode, before.st_uid, before.st_gid) != (after.st_mode, after.st_uid, after.st_gid):
            changed.append(name)
    return changed, problems


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if args not in ([], ["--verbose"]):
        print("usage: python3 -I -m swirlgate.private_files [--verbose]", file=sys.stderr)
        return 2
    changed, problems = settle()
    for name in changed if args else ():
        print(f"{name}: mode and owner set")
    if changed:
        print(f"swirlgate: mode and owner set on {len(changed)} configuration file{'s' if len(changed) != 1 else ''}")
    for line in problems:
        print(line, file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
