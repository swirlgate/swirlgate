"""The module lock ([system] module_lock): once the box is up, the kernel loads no further module until the next boot.

`python3 -m swirlgate.module_lock` is what swirlgate-module-lock.service runs, at boot and after an apply that switched the
setting on. It loads every module of the rendered list (swirlgate/modules/module_lock.py) and then sets
kernel.modules_disabled. The kernel takes that value one way: neither root nor swirlgate can open the lock again, only a
boot does. So the list holds everything swirlgate can ask for, whatever today's configuration uses."""
from __future__ import annotations

import os
import re
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

Run = Callable[[list[str]], subprocess.CompletedProcess]
LIST = Path("/run/swirlgate/module-lock")        # rendered while the setting is on; the unit's condition
SYSCTL = Path("/proc/sys/kernel/modules_disabled")
UNIT = "swirlgate-module-lock.service"
_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_-]*\Z")


def _at(root: Path, path: Path) -> Path:
    return root / path.relative_to("/")


def switched_on(root: Path = Path("/")) -> bool:
    """Whether the configuration that was activated last has the setting on."""
    return _at(root, LIST).is_file()


def locked(root: Path = Path("/")) -> bool | None:
    """Whether the kernel refuses to load a module now; None when it does not say (a kernel built without modules)."""
    try:
        return _at(root, SYSCTL).read_text().strip() == "1"
    except OSError:
        return None


def names(text: str) -> list[str]:
    """The modules of the rendered list: one a line, `#` starts a comment."""
    found = [line.split("#", 1)[0].strip() for line in text.splitlines()]
    return [n for n in found if _NAME.match(n)]


def _system_run(argv: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(argv, capture_output=True, text=True, timeout=30)


def lock(root: Path = Path("/"), run: Run = _system_run, release: str | None = None) -> int:
    """Load the list, then close the lock. 0 when the kernel is locked at the end."""
    if locked(root):
        print("the kernel is locked already; what the list names and is not loaded can be loaded after the next reboot")
        return 0
    try:
        wanted = names(_at(root, LIST).read_text())
    except OSError as e:
        print(f"the list of modules cannot be read, the lock stays open: {e}", file=sys.stderr)
        return 1
    # Without the directory of the running kernel (its package was removed after an update) every module would count as
    # one the kernel does not have, and the lock would close on a box where the next feature switched on does not work.
    release = release or os.uname().release
    if not (root / "lib/modules" / release / "modules.dep").is_file():
        print(f"/lib/modules/{release} is not there, so nothing can be loaded first: the lock stays open. A reboot into "
              "the installed kernel closes it.", file=sys.stderr)
        return 1
    absent, refused = [], []
    for name in wanted:
        try:
            r = run(["modprobe", "-q", "--", name])
        except FileNotFoundError:
            print("modprobe is not installed, the lock stays open", file=sys.stderr)
            return 1
        except subprocess.SubprocessError:
            refused.append(f"{name} (no answer)")
            continue
        if r.returncode != 0:
            # -q keeps quiet about a name the kernel does not have, and about nothing else
            said = " ".join((r.stderr or "").split())
            if said:
                refused.append(f"{name} ({said[:200]})")
            else:
                absent.append(name)
    if absent:
        print(f"not a module of this kernel, skipped: {', '.join(absent)}")
    if refused:         # such as a driver for an instruction this processor does not have
        print(f"did not load, skipped: {'; '.join(refused)}")
    try:
        _at(root, SYSCTL).write_text("1\n")
    except OSError as e:
        print(f"the lock could not be closed: {e}", file=sys.stderr)
        return 1
    if not locked(root):
        print("the lock could not be closed: the kernel still loads modules", file=sys.stderr)
        return 1
    print("locked: the kernel loads no further module until the next reboot")
    return 0


if __name__ == "__main__":
    sys.exit(lock())
