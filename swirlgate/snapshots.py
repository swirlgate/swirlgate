"""The btrfs root, snapper's snapshots, and the OS rollback they make possible.

An upgrade takes a snapshot first, so a bad one boots back to yesterday's system. The installer
lays down btrfs with subvolumes and Debian's snapper apt hook takes a `pre`/`post` pair around every
apt run, so the snapshots already exist; nothing in this file creates one.

Read half (`status`): what `/` is mounted from, whether snapper is configured for it, which snapshots
exist, whether there is room for more, and whether a rollback is staged.

Write half (`stage`/`cancel`/`drop_old_root`): rollback by **rename**, not `snapper rollback`. Grub's
`10_linux` writes `rootflags=subvol=@rootfs` and fstab names `subvol=@rootfs`, so the default subvolume
snapper switches is never read at boot. Instead: make a writable copy of the snapshot, rename `@rootfs`
out of the way under `@rootfs.before-<n>-<stamp>`, move the copy into its place and reboot (the running
system keeps running on the renamed subvolume until then). `@snapshots`, `@var_log` and
`@var_lib_swirlgate` are top-level subvolumes, so they are not carried away with the root; `layout()`
refuses anything else, because snapshots that live inside `/` would go with the rename.

Every external call goes through `run(argv)`, so the tests fake the commands. Each part of `status` that
fails lands in `errors` and the rest still answers. The verbs raise `RollbackError` with one line the
admin can act on; `status` never raises. snapper's JSON is parsed defensively (`parse_snapshots`): a
missing key becomes blank and an unknown one is ignored."""
from __future__ import annotations

import ctypes
import errno
import json
import os
import re
import subprocess
import time
from collections.abc import Callable
from datetime import datetime
from pathlib import Path

from swirlgate import fsio, updates

Run = Callable[[list[str]], subprocess.CompletedProcess]

# Under a `root` prefix, the way doctor reads a fake tree.
SNAPPER_CONFIG = "etc/snapper/configs/root"
# What we report from that file: how many snapshots are kept, and whether a timer makes them.
SNAPPER_KEYS = ("NUMBER_LIMIT", "NUMBER_LIMIT_IMPORTANT", "SPACE_LIMIT", "FREE_LIMIT", "TIMELINE_CREATE")

# `btrfs qgroup show`'s second column is the group id (`2/0`, `2/1089`); the header's is the word
# Groupid, so requiring a slash in that position is what separates a quota group from a header.
QGROUP_ROW = re.compile(r"^\S+\s+\d+/\d+\s")


def _run(run: Run, argv: list[str]) -> subprocess.CompletedProcess | None:
    try:
        return run(argv)
    except (OSError, subprocess.SubprocessError):
        return None


def _first_line(text: str) -> str:
    return next((line.strip() for line in (text or "").splitlines() if line.strip()), "")


def _blank(value) -> str:
    """snapper's null and a missing key both become the empty string."""
    return "" if value is None else str(value)



def parse_findmnt(text: str) -> dict | None:
    """`findmnt -n -o FSTYPE,SOURCE,OPTIONS /` → {fstype, source, options, subvol}.

    findmnt pads its columns, so three whitespace-separated fields; a source with a space in it
    comes back escaped (`\x20`), which keeps that true. `subvol=` is only on btrfs.
    """
    line = next((line for line in text.splitlines() if line.strip()), "")
    fields = line.split()
    if len(fields) < 3:
        return None
    fstype, source, options = fields[0], fields[1], fields[2]
    subvol = next((o[len("subvol="):] for o in options.split(",") if o.startswith("subvol=")), "")
    return {"fstype": fstype, "source": source, "options": options, "subvol": subvol}



def parse_snapper_config(text: str) -> dict[str, str]:
    """The shell-style `KEY="value"` file snapper keeps per configuration. Quoted or bare values,
    comments and blanks skipped; anything that is not an assignment is left alone."""
    out: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        if not key.replace("_", "").isalnum() or not key[0].isalpha() and key[0] != "_":
            continue
        value = value.strip()
        if len(value) > 1 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        out[key] = value
    return out


def read_snapper_config(root: Path) -> tuple[bool, dict[str, str], str]:
    """(config exists, its keys, error or ""). Reading a file needs no command, so it is read
    directly — and it is what tells us whether asking snapper for a list makes sense at all."""
    path = root / SNAPPER_CONFIG
    if not path.is_file():
        return False, {}, ""
    try:
        return True, parse_snapper_config(path.read_text()), ""
    except OSError as e:
        return True, {}, f"{path}: {e.strerror or e}"
    except UnicodeDecodeError as e:
        return True, {}, f"{path}: not text ({e.reason})"



def parse_snapshots(text: str) -> list[dict]:
    """`snapper --jsonout -c root list` → one dict per snapshot, oldest first.

    snapper 0.10 answers `{"root": [ {...} ]}`; a plain list is accepted too. Snapshot 0 is the
    current state of the filesystem, not a snapshot, so it is skipped. `important` is snapper's
    userdata flag (kept in `userdata`), which decides which snapshots NUMBER_LIMIT may not delete.
    """
    doc = json.loads(text)
    if isinstance(doc, dict):
        rows = doc.get("root", [])
    elif isinstance(doc, list):
        rows = doc
    else:
        rows = []
    out = []
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict):
            continue
        number = row.get("number")
        number = number if isinstance(number, int) else (int(number) if str(number).isdigit() else None)
        if number is None or number == 0:
            continue
        userdata = row.get("userdata")
        important = userdata.get("important", "") if isinstance(userdata, dict) else ""
        out.append({"number": number,
                    "type": _blank(row.get("type")),
                    "pre_number": _blank(row.get("pre-number", row.get("pre_number"))),
                    "date": _blank(row.get("date")),
                    "description": _blank(row.get("description")),
                    "cleanup": _blank(row.get("cleanup")),
                    "important": str(important).lower() == "yes"})
    out.sort(key=lambda s: s["number"])
    return out


def parse_time(value) -> float | None:
    """snapper's date field as seconds since the epoch, or None when it is not a shape we know.

    snapper 0.10 prints "YYYY-MM-DD HH:MM:SS"; a bare epoch, a number as a string, and the ISO form
    are accepted as well. A date with a timezone word on the end is not: the caller reads None as
    "no idea", never as "very old", which is the safe direction for a warning.
    """
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    text = str(value).strip()
    if not text:
        return None
    if text.lstrip("-").isdigit():
        return float(text)
    text = text.replace("T", " ")
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M"):
        try:
            return datetime.strptime(text, fmt).timestamp()
        except ValueError:
            continue
    return None



def parse_usage(text: str) -> dict[str, int]:
    """`btrfs filesystem usage -b /` → the three numbers we care about, in bytes.

    -b prints bare integers; a label the build does not have (or one that prints GiB anyway) simply
    leaves its key out, rather than guessing from a unit.
    """
    want = {"Device size": "device_size", "Used": "used", "Free (estimated)": "free"}
    out: dict[str, int] = {}
    for line in text.splitlines():
        label, _, rest = line.partition(":")
        key = want.get(label.strip())
        if not key:
            continue
        number = next((token for token in rest.split() if token.lstrip("-").isdigit()), None)
        if number is not None and key not in out:      # "(min)" repeats a label: the first line wins
            out[key] = int(number)
    return out


def count_qgroups(text: str) -> int:
    """Rows of `btrfs qgroup show` (each starts with a group id like `2/0`); the header and a blank
    answer count as nothing."""
    return sum(1 for line in text.splitlines() if QGROUP_ROW.match(line.strip()))



ROOT_SUBVOL = "@rootfs"
SNAPSHOT_SUBVOL = "@snapshots"
SNAPSHOT_MOUNT = "/.snapshots"
OLD_ROOT_PREFIX = "@rootfs.before-"
# The fs's top level, mounted only while we work on it. Never under /run/swirlgate, which an apply's
# sweep walks and unlinks what it did not render (it would walk into the mounted top level: the
# running root's files).
TOP_MOUNT = "/run/swirlgate-btrfs-top"
ROLLBACK_STATE = "var/lib/swirlgate/rollback.json"   # in /var/lib/swirlgate, which survives the rollback
# An old root's name is ours, built from the snapshot number and a stamp; anything else is not a
# name the caller may hand us.
OLD_ROOT_RE = re.compile(r"^@rootfs\.before-\d{1,9}-\d{8}-\d{6}\Z")


# A record written before the two renames of the fallback path and removed after them, in the same place as
# ROLLBACK_STATE (it survives the rename): a box that lost power between them has no @rootfs, and this says
# what to finish (`repair_plan`, `python3 -m swirlgate.snapshots repair`, the guide).
INFLIGHT_STATE = "var/lib/swirlgate/rollback-inflight.json"
RENAME_EXCHANGE = 2
AT_FDCWD = -100


def _exchange_subvolumes(a: str, b: str) -> None:
    """Swap two names on one filesystem in one step (renameat2 with RENAME_EXCHANGE): at no moment is either
    missing. OSError when the C library or the kernel cannot (older glibc, a filesystem that does not take it)."""
    libc = ctypes.CDLL(None, use_errno=True)
    fn = getattr(libc, "renameat2", None)
    if fn is None:
        raise OSError(errno.ENOSYS, "renameat2 is not in the C library")
    if fn(AT_FDCWD, os.fsencode(a), AT_FDCWD, os.fsencode(b), RENAME_EXCHANGE) != 0:
        e = ctypes.get_errno()
        raise OSError(e, os.strerror(e))


EXCHANGE: Callable[[str, str], None] = _exchange_subvolumes      # the tests put their own here


class RollbackError(Exception):
    """A rollback request that cannot be honoured: one line for the admin, nothing changed."""


def _why(cp: subprocess.CompletedProcess) -> str:
    """What a failed command said, for an error line."""
    return _first_line(cp.stderr) or f"exited {cp.returncode}"


def parse_snapshot_mount(text: str) -> dict | None:
    """findmnt's line for `/.snapshots`, asked with TARGET (the mount point) as a fourth field.

    Measured on Debian 13: findmnt has no MOUNTPOINT column (that is lsblk's), and for a path that
    is not itself a mountpoint it answers nothing with exit 1 (only `-T` would give the containing
    mount); layout() reads that exit as "nested". `mountpoint` is checked anyway.
    """
    line = next((ln for ln in text.splitlines() if ln.strip()), "")
    fields = line.split()
    if len(fields) < 4:
        return None
    fs = parse_findmnt(line)
    fs["mountpoint"] = fields[3]
    return fs


def parse_subvol_id(text: str) -> int | None:
    """`btrfs subvolume show`'s `Subvolume ID: 256` line, or None when the answer has none."""
    for line in text.splitlines():
        label, _, value = line.partition(":")
        if label.strip().lower() == "subvolume id":
            number = value.strip()
            if number.lstrip("-").isdigit():
                return int(number)
    return None


def parse_subvol_list(text: str) -> list[str]:
    """The paths in `btrfs subvolume list`'s rows, in listing order (`ID … top level 5 path NAME`).
    Paths are relative to the filesystem's top level, so a top-level name has no slash in it."""
    out = []
    for line in text.splitlines():
        _, sep, rest = line.partition(" path ")
        if sep and rest.strip():
            out.append(rest.strip())
    return out


SIZE_UNITS = {"": 1, "B": 1, "KB": 1000, "MB": 1000 ** 2, "GB": 1000 ** 3, "TB": 1000 ** 4,
              "KIB": 1024, "MIB": 1024 ** 2, "GIB": 1024 ** 3, "TIB": 1024 ** 4}


def parse_size(text: str) -> int | None:
    """A size btrfs printed — `9000000000`, `4.00GiB`, `1.5 MB` — in bytes, or None."""
    token = "".join(text.split())
    unit = ""
    while token and (token[-1].isalpha() or token[-1] in ".-"):
        unit = token[-1] + unit
        token = token[:-1]
    unit = unit.upper().rstrip(".")
    if not token or unit not in SIZE_UNITS:
        return None
    try:
        return int(round(float(token) * SIZE_UNITS[unit]))
    except ValueError:
        return None


def parse_qgroup_sizes(text: str) -> dict[str, int | None]:
    """`btrfs qgroup show` rows as {subvolume path: what it alone holds}, in bytes.

    The columns are Quota, Groupid, Group (the path), Referenced, Exclusive, Qgroup; the path is
    written with a leading slash. Exclusive is the number that matters for freeing space — the rest
    is shared with the living filesystem. A size we cannot read stays None: names only, no guessing.
    """
    out: dict[str, int | None] = {}
    for line in text.splitlines():
        row = line.split()
        if not QGROUP_ROW.match(line.strip()) or len(row) < 5:
            continue
        path = row[2].lstrip("/")
        if path:
            out[path] = parse_size(row[4])
    return out


def read_rollback_state(root: Path) -> dict | None:
    """`/var/lib/swirlgate/rollback.json` as a dict, or None when it is not there or not readable. A bad
    file is not an exception: the console shows the layout problem instead of crashing."""
    try:
        doc = json.loads((root / ROLLBACK_STATE).read_text())
    except (OSError, ValueError):
        return None
    return doc if isinstance(doc, dict) else None


def rollback_page_state(root: Path = Path("/"), uptime: float | None = None,
                        now: float | None = None) -> dict:
    """status()'s banner question — staged or done — without asking root anything.

    `status()` answers it from the subvolume ids, which means mounting the top level: far too heavy
    for a page that is opened to look at CPU. The record itself decides, from time alone: it lives
    in /var/lib/swirlgate, which is a subvolume of its own and survives the reboot either way, so a
    record written *after this boot started* is one nobody has rebooted into yet (staged), and one
    written before it belongs to the boot that just happened (done). Cancelling deletes the record,
    so a box that changed its mind says nothing. An unknown uptime says nothing either."""
    record = read_rollback_state(root)
    out = {"staged": None, "done": None}
    if record is None or uptime is None:
        return out
    boot_started = (time.time() if now is None else now) - uptime
    if record.get("staged_at") is not None and record["staged_at"] > boot_started:
        out["staged"] = record
    else:
        out["done"] = record
    return out


def layout(run: Run, fs: dict | None = None) -> dict:
    """Can this box roll back by rename? `{"ok": bool, "reason": str, "source": str}`.

    `fs` is `/`'s findmnt answer when the caller already has one (status reads the mount table once).
    Two things have to hold, both measured on the installed layout: `/` is
    `@rootfs` — because grub and fstab name that subvolume, which is exactly why renaming it is the
    rollback — and the snapshots are a top-level subvolume mounted at `/.snapshots`. If they lived
    inside the root, the rename of `@rootfs` would carry them away with it.
    """
    out = {"ok": False, "reason": "", "source": ""}
    if fs is None:
        r = _run(run, ["findmnt", "-n", "-o", "FSTYPE,SOURCE,OPTIONS", "/"])
        if r is None:
            out["reason"] = "root fs: findmnt did not run"
            return out
        if r.returncode != 0:
            out["reason"] = f"root fs: findmnt: {_why(r)}"
            return out
        fs = parse_findmnt(r.stdout)
        if fs is None:
            out["reason"] = "root fs: findmnt's answer is not readable"
            return out
    if fs["fstype"] != "btrfs":
        out["reason"] = f"root is {fs['fstype']}"
        return out
    # findmnt prints a btrfs subvolume mount as `/dev/sda3[/@rootfs]`; mount wants the device
    out["source"] = fs["source"].split("[", 1)[0]
    # While a rollback is staged the running root has already been renamed, and the kernel reports
    # the new name (measured: subvol=/@rootfs.before-<n>-<stamp>). That is still this layout.
    if fs["subvol"] != f"/{ROOT_SUBVOL}" and not fs["subvol"].startswith(f"/{OLD_ROOT_PREFIX}"):
        if fs["subvol"] in ("", "/"):
            out["reason"] = "root is btrfs on the top-level subvolume: rollback expects @rootfs"
        else:
            out["reason"] = f"root is btrfs on subvolume {fs['subvol']}: rollback expects {ROOT_SUBVOL}"
        return out
    r = _run(run, ["findmnt", "-n", "-o", "FSTYPE,SOURCE,OPTIONS,TARGET", SNAPSHOT_MOUNT])
    if r is None:
        out["reason"] = "snapshots: findmnt did not run"
        return out
    if r.returncode != 0:
        out["reason"] = f"snapshots are nested in the root: rollback by rename would carry them away"
        return out
    snap = parse_snapshot_mount(r.stdout)
    if snap is None:
        out["reason"] = "snapshots: findmnt's answer for /.snapshots is not readable"
        return out
    if snap["mountpoint"] != SNAPSHOT_MOUNT:
        out["reason"] = "snapshots are nested in the root: rollback by rename would carry them away"
        return out
    if snap["subvol"] != f"/{SNAPSHOT_SUBVOL}":
        out["reason"] = f"snapshots are not the top-level {SNAPSHOT_SUBVOL} subvolume"
        return out
    out["ok"] = True
    return out


def _busy_reason(run: Run, root: Path) -> str:
    """Why a rollback must wait, or "" when it may go ahead.

    A rollback renames the root under a running apt, and apt would go on writing into the subvolume
    that is no longer `/`. This is the Updates check (swirlgate/updates.py): the apt units and a non-blocking
    probe of dpkg's frontend lock, the same answer the Updates page and the `reboot` verb refuse
    with: one definition of "apt is busy" for the whole product, not a second one here."""
    try:
        b = updates.busy(run, root)
    except (OSError, subprocess.SubprocessError) as e:
        # updates.busy calls run directly (its own status wraps each part); a helper whose flock or
        # systemctl cannot start is a box we do not rename — read as busy, the safe direction.
        return f"cannot tell whether apt is busy ({e}): refusing to rename the root"
    if not b["busy"]:
        return ""
    return "apt is busy: " + "; ".join(b["reasons"])


def _mount_top(run: Run, source: str, read_only: bool = False) -> None:
    """Mount the filesystem's top level (subvolid=5) at TOP_MOUNT. The caller unmounts it.

    `status` only lists and compares, so it mounts read-only; a rename needs a read-write mount,
    which is what the verbs get.
    """
    if _run(run, ["mkdir", "-p", TOP_MOUNT]) is None:
        raise RollbackError(f"could not create {TOP_MOUNT}")
    options = "subvolid=5,ro" if read_only else "subvolid=5"
    r = _run(run, ["mount", "-o", options, source, TOP_MOUNT])
    if r is None:
        raise RollbackError("mount did not run (btrfs-progs is not installed?)")
    if r.returncode != 0:
        raise RollbackError(f"mounting the top-level subvolume failed: {_why(r)}")


def _umount_top(run: Run) -> str:
    r = _run(run, ["umount", TOP_MOUNT])
    if r is None:
        return f"{TOP_MOUNT} was left mounted: umount did not run"
    if r.returncode != 0:
        return f"{TOP_MOUNT} was left mounted: {_why(r)}"
    return ""


def _subvol_id(run: Run, path: str) -> int | None:
    r = _run(run, ["btrfs", "subvolume", "show", path])
    if r is None or r.returncode != 0:
        return None
    return parse_subvol_id(r.stdout)


def _is_staged(run: Run) -> bool | None:
    """Is `@rootfs` no longer the subvolume `/` runs on? None when btrfs cannot say. TOP_MOUNT must
    already be mounted: this is the definition of staged, and the same answer decides cancel."""
    running = _subvol_id(run, "/")
    current = _subvol_id(run, f"{TOP_MOUNT}/{ROOT_SUBVOL}")
    if running is None or current is None:
        return None
    return running != current


def _staged_or_refuse(run: Run) -> bool:
    """The verbs' version: a box whose subvolume ids btrfs will not name is a box we do not rename.
    Every refusal says what to run to see why."""
    staged = _is_staged(run)
    if staged is None:
        raise RollbackError("btrfs did not report the root subvolume's id: "
                            "btrfs subvolume show / (is btrfs-progs installed?)")
    return staged


def _old_roots(run: Run) -> list[str] | None:
    """The `@rootfs.before-*` names in the top level, or None when the listing failed. Names come
    from here, never from the caller, so a delete can only ever be asked for one of them."""
    r = _run(run, ["btrfs", "subvolume", "list", TOP_MOUNT])
    if r is None or r.returncode != 0:
        return None
    return [name for name in parse_subvol_list(r.stdout)
            if name.startswith(OLD_ROOT_PREFIX) and "/" not in name]


def _snapshot_for_rollback(run: Run, number: str) -> dict:
    """The snapper row a rollback may target, or RollbackError with the reason. Snapshot 0 is
    already gone from the list (it is the current state); a `post` is the after-half of a pair, so
    the system it describes is the one that caused the problem."""
    if not str(number).isdigit():
        raise RollbackError("snapshot number: digits only")
    want = int(number)
    if want == 0:
        raise RollbackError("snapshot 0 is the current state of the filesystem, not a snapshot")
    r = _run(run, ["snapper", "--jsonout", "-c", "root", "list"])
    if r is None:
        raise RollbackError("snapper did not run")
    if r.returncode != 0:
        raise RollbackError(f"snapper: {_why(r)}")
    try:
        snaps = parse_snapshots(r.stdout)
    except ValueError:
        raise RollbackError("snapper's answer is not JSON") from None
    snap = next((s for s in snaps if s["number"] == want), None)
    if snap is None:
        raise RollbackError(f"no snapshot #{want}: check snapper -c root list")
    if snap["type"] == "post":
        pre = f" (its pre is #{snap['pre_number']})" if snap["pre_number"] else ""
        raise RollbackError(f"#{want} is a post snapshot{pre}: roll back to the pre, not the post")
    return snap


def rollback_state(run: Run, root: Path, lay: dict, sizes: dict[str, int | None] | None = None,
                   ) -> tuple[dict, list[str]]:
    """status()'s `rollback` section, and its own error lines. Never raises.

    `staged` is what the rename left behind and nobody rebooted into yet; `done` is the same record
    once the box has rebooted (the record is in /var/lib/swirlgate, which is a subvolume of its own, so
    it survives and the next boot can report the rollback). `sizes` is the qgroup answer from the
    caller's single `btrfs qgroup show` (None when quotas are off): without qgroups btrfs cannot say
    what one subvolume holds, and the old roots are listed by name only.
    """
    section = {"layout_ok": lay["ok"], "reason": lay["reason"], "source": lay["source"],
               "staged": None, "done": None, "old_roots": []}
    errors: list[str] = []
    if not lay["ok"]:
        return section, errors              # a box without the rollback layout: the reason is the report
    record = read_rollback_state(root)
    try:
        _mount_top(run, lay["source"], read_only=True)
    except RollbackError as e:
        return section, [f"rollback: {e}"]
    try:
        staged = _is_staged(run)
        names = _old_roots(run)
    finally:
        left = _umount_top(run)
        if left:
            errors.append(f"rollback: {left}")
    if staged is None:
        errors.append("rollback: btrfs did not report the root subvolume's id")
    elif staged:
        section["staged"] = record if record is not None else {"number": None}
    elif record is not None:
        section["done"] = record
    if names is None:
        errors.append("rollback: btrfs subvolume list did not answer")
    else:
        section["old_roots"] = [{"name": name, "size": (sizes or {}).get(name)} for name in names]
    return section, errors


def _swap_by_renames(run: Run, root: Path, top_root: str, copy: str, old_root: str) -> None:
    """The way for a kernel or filesystem that cannot exchange two names: the root moves aside, then the copy
    moves in, and between the two there is no @rootfs. The in-flight record is written first and removed after
    the second move, so a box that loses power in between says what to finish (repair_plan)."""
    mark = root / INFLIGHT_STATE
    try:
        fsio.atomic_write(mark, json.dumps({"old_root": old_root, "copy": f"{ROOT_SUBVOL}.new"}) + "\n")
    except OSError as e:
        _run(run, ["btrfs", "subvolume", "delete", copy])
        raise RollbackError(f"the in-flight record {mark} could not be written ({e.strerror or e}): "
                            "nothing was changed") from e
    r = _run(run, ["mv", top_root, f"{TOP_MOUNT}/{old_root}"])
    if r is None or r.returncode != 0:
        _run(run, ["btrfs", "subvolume", "delete", copy])
        mark.unlink(missing_ok=True)
        raise RollbackError(f"moving the current root aside failed: "
                            f"{_why(r) if r else 'mv did not run'}")
    r = _run(run, ["mv", copy, top_root])
    if r is None or r.returncode != 0:
        back = _run(run, ["mv", f"{TOP_MOUNT}/{old_root}", top_root])
        if back is not None and back.returncode == 0:
            mark.unlink(missing_ok=True)
            note = ""
        else:
            note = f" — the current root is still named {old_root}, move it back"
        raise RollbackError(f"moving the copy into place failed: "
                            f"{_why(r) if r else 'mv did not run'}{note}")
    mark.unlink(missing_ok=True)


def repair_plan(names: list[str], marker: dict | None) -> tuple[list[tuple[str, str]], str]:
    """What finishes (or undoes) a rollback that was cut in the middle of its two renames, from the top-level
    subvolume names the filesystem has and the in-flight record: ([(from, to), ...], one line saying why).
    Only a box with no `@rootfs` and a record is acted on, and only when the names the record gives are
    there; anything else is left to a person.

      the copy is there, the old root is there   -> the copy becomes @rootfs: the rollback finishes
      only the old root is there                  -> the old root becomes @rootfs: back where it was
      @rootfs is there                            -> nothing to repair (the record is stale)"""
    if not isinstance(marker, dict):
        return [], "no in-flight record: nothing to repair"
    old, copy = marker.get("old_root"), marker.get("copy")
    if not (isinstance(old, str) and OLD_ROOT_RE.match(old) and copy == f"{ROOT_SUBVOL}.new"):
        return [], "the in-flight record is not one this version wrote: nothing was touched"
    if ROOT_SUBVOL in names:
        return [], f"{ROOT_SUBVOL} is there: nothing to repair"
    if copy in names and old in names:
        return [(copy, ROOT_SUBVOL)], f"{ROOT_SUBVOL} is missing: the snapshot's copy takes its place"
    if old in names:
        return [(old, ROOT_SUBVOL)], f"{ROOT_SUBVOL} is missing and no copy was made: the old root goes back"
    return [], f"{ROOT_SUBVOL} is missing and neither {copy} nor {old} is there: a person has to look"


def repair(top: str, run: Run) -> list[str]:
    """Carry out repair_plan on a top-level mount (read-write, from a rescue system or the box itself): the
    in-flight record is read from `<top>/@var_lib_swirlgate`. Returns what was done, one line each."""
    marker_path = Path(top) / "@var_lib_swirlgate" / Path(INFLIGHT_STATE).name
    try:
        marker = json.loads(marker_path.read_text())
    except (OSError, ValueError):
        marker = None
    r = _run(run, ["btrfs", "subvolume", "list", top])
    names = [n for n in parse_subvol_list(r.stdout) if "/" not in n] if r is not None and r.returncode == 0 else []
    plan, why = repair_plan(names, marker)
    done = [why]
    for src, dst in plan:
        r = _run(run, ["mv", f"{top}/{src}", f"{top}/{dst}"])
        if r is None or r.returncode != 0:
            done.append(f"mv {src} {dst} failed: {_why(r) if r else 'mv did not run'}")
            return done
        done.append(f"renamed {src} to {dst}")
    if plan:
        marker_path.unlink(missing_ok=True)
    return done


def main(argv: list[str] | None = None) -> int:
    """`python3 -m swirlgate.snapshots repair TOP`: TOP is the btrfs top level (subvolid=5) mounted read-write."""
    import sys
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 2 or argv[0] != "repair":
        print("usage: python3 -m swirlgate.snapshots repair TOP   (TOP: the btrfs top level, mounted read-write)",
              file=sys.stderr)
        return 2

    def run(a: list[str]) -> subprocess.CompletedProcess:
        return subprocess.run(a, capture_output=True, text=True, timeout=60)
    for line in repair(argv[1], run):
        print(line)
    return 0


def stage(run: Run, number, now: float | None = None, root: Path = Path("/")) -> dict:
    """Stage a rollback to snapshot `number`: rename, and wait for a reboot to finish it.

    The four steps: a **writable** copy of the snapshot,
    the current root renamed out of the way under `@rootfs.before-<n>-<stamp>`, the copy moved into
    its place, and the top level unmounted. The running system keeps running on the subvolume we just
    renamed; grub reads the new `@rootfs`'s own `/boot` at the next boot. Nothing reboots here."""
    lay = layout(run)
    if not lay["ok"]:
        raise RollbackError(lay["reason"])
    snap = _snapshot_for_rollback(run, str(number))
    busy = _busy_reason(run, root)
    if busy:
        raise RollbackError(busy)
    now = time.time() if now is None else float(now)

    warning = None
    _mount_top(run, lay["source"])
    try:
        if _staged_or_refuse(run) is True:
            raise RollbackError("a rollback is already staged: reboot to finish it, "
                                "or swirlgate rollback --cancel")
        stamp = datetime.fromtimestamp(now).strftime("%Y%m%d-%H%M%S")
        old_root = f"{OLD_ROOT_PREFIX}{snap['number']}-{stamp}"
        top_root = f"{TOP_MOUNT}/{ROOT_SUBVOL}"
        copy = f"{top_root}.new"
        r = _run(run, ["btrfs", "subvolume", "snapshot",
                       f"{TOP_MOUNT}/{SNAPSHOT_SUBVOL}/{snap['number']}/snapshot", copy])
        if r is None:
            raise RollbackError("btrfs did not run (btrfs-progs is not installed?)")
        if r.returncode != 0:
            _run(run, ["btrfs", "subvolume", "delete", copy])        # a half-made copy, if any
            raise RollbackError(f"copying snapshot #{snap['number']} failed: {_why(r)}")
        try:
            EXCHANGE(top_root, copy)
        except OSError:
            _swap_by_renames(run, root, top_root, copy, old_root)
        else:
            # @rootfs is the copy now and the old root is at `copy`: a box that loses power here boots the
            # snapshot. Only the old root's name is left to give; never a moment without an @rootfs.
            r = _run(run, ["mv", copy, f"{TOP_MOUNT}/{old_root}"])
            if r is None or r.returncode != 0:
                # The rollback is staged whatever this rename does: the record is written all the same, and the name
                # the old root still carries is a warning, not a failure.
                warning = (f"naming the old root failed: {_why(r) if r else 'mv did not run'}; it is still named "
                           f"{ROOT_SUBVOL}.new (rename it to {old_root})")
    finally:
        _umount_top(run)

    record = {"number": snap["number"], "snapshot_date": snap["date"],
              "description": snap["description"], "old_root": old_root, "staged_at": int(now)}
    if warning:
        record["warning"] = warning
    path = root / ROLLBACK_STATE
    try:
        fsio.atomic_write(path, json.dumps(record) + "\n")
    except OSError as e:
        # The rename is done; the box will boot the snapshot. Without the record we cannot report it
        # or cancel it, so say so plainly rather than pretending the stage failed.
        raise RollbackError(f"staged, but {path} could not be written ({e.strerror or e}): "
                            "reboot to finish, and the old root is " + old_root) from e
    return record


def cancel(run: Run, root: Path = Path("/")) -> dict:
    """Undo a staged rollback: delete the copy, put the old root back, drop the record."""
    lay = layout(run)
    if not lay["ok"]:
        raise RollbackError(lay["reason"])
    _mount_top(run, lay["source"])
    try:
        if not _staged_or_refuse(run):
            raise RollbackError("nothing is staged to cancel: @rootfs is the subvolume this box "
                                "is running on")
        record = read_rollback_state(root)
        names = _old_roots(run)
        if names is None:
            raise RollbackError("btrfs subvolume list did not answer: refusing to guess")
        name = str(record.get("old_root") or "") if record else ""
        if name and name not in names:
            raise RollbackError(f"the staged rollback's old root ({name}) is not in the listing: "
                                f"{', '.join(names) or 'none'}")
        if not name and len(names) == 1:
            name = names[0]
        if not name:
            raise RollbackError("cannot tell which root to put back: "
                                + (f"{len(names)} old roots listed" if names else "none listed"))
        top_root = f"{TOP_MOUNT}/{ROOT_SUBVOL}"
        r = _run(run, ["btrfs", "subvolume", "delete", top_root])
        if r is None or r.returncode != 0:
            raise RollbackError(f"deleting the staged copy failed: "
                                f"{_why(r) if r else 'btrfs did not run'}")
        r = _run(run, ["mv", f"{TOP_MOUNT}/{name}", top_root])
        if r is None or r.returncode != 0:
            raise RollbackError(f"putting {name} back in place of @rootfs failed: "
                                f"{_why(r) if r else 'mv did not run'} — run that mv by hand")
        try:
            (root / ROLLBACK_STATE).unlink(missing_ok=True)
        except OSError:
            pass
    finally:
        _umount_top(run)
    return {"cancelled": record.get("number") if record else None, "old_root": name}


def drop_old_root(run: Run, name: str, root: Path = Path("/")) -> dict:
    """Delete one `@rootfs.before-*` to free its space. The name is checked against the listing, so
    nothing the caller types becomes a path, and `@rootfs` itself can never be asked for."""
    lay = layout(run)
    if not lay["ok"]:
        raise RollbackError(lay["reason"])
    if not OLD_ROOT_RE.match(name or ""):
        raise RollbackError(f"{name!r} is not an old root name: @rootfs.before-<n>-<date>-<time>")
    _mount_top(run, lay["source"])
    try:
        if _staged_or_refuse(run):
            raise RollbackError("a rollback is staged: reboot or cancel it before deleting an "
                                "old root")
        names = _old_roots(run)
        if names is None:
            raise RollbackError("btrfs subvolume list did not answer: refusing to guess")
        if name not in names:
            raise RollbackError(f"{name} is not one of this box's old roots "
                                f"({', '.join(names) or 'none'})")
        r = _run(run, ["btrfs", "subvolume", "delete", f"{TOP_MOUNT}/{name}"])
        if r is None or r.returncode != 0:
            raise RollbackError(f"deleting {name} failed: {_why(r) if r else 'btrfs did not run'}")
        record = read_rollback_state(root)
        if record and record.get("old_root") == name:
            # The record's whole point is the finished rollback and the root it left behind; with the
            # root gone the story is over, so the console stops saying "rolled back to #N".
            try:
                (root / ROLLBACK_STATE).unlink(missing_ok=True)
            except OSError:
                pass
    finally:
        _umount_top(run)
    return {"deleted": name}


def status(run: Run, root: Path = Path("/")) -> dict:
    """The whole picture as one JSON-ready dict: the root, snapper, the space, the rollback state.
    Never raises.

    `root` is the prefix the snapper config file and rollback.json are read under, the way doctor
    reads a fake tree. The commands themselves always look at the live "/": the mount table and the
    filesystem are the kernel's, so a fake tree cannot answer them — the tests fake the commands.
    """
    out: dict = {"errors": [], "root_fs": None,
                 "snapper": {"present": False, "config": {}}, "snapshots": [], "space": None,
                 "rollback": {"layout_ok": False, "reason": "", "source": "",
                              "staged": None, "done": None, "old_roots": []}}

    r = _run(run, ["findmnt", "-n", "-o", "FSTYPE,SOURCE,OPTIONS", "/"])
    if r is None:
        out["errors"].append("root fs: findmnt did not run")
    elif r.returncode != 0:
        out["errors"].append(f"root fs: findmnt: {_first_line(r.stderr) or f'exited {r.returncode}'}")
    else:
        out["root_fs"] = parse_findmnt(r.stdout)
        if out["root_fs"] is None:
            out["errors"].append("root fs: findmnt's answer is not readable")
    btrfs = bool(out["root_fs"] and out["root_fs"]["fstype"] == "btrfs")

    present, config, err = read_snapper_config(root)
    out["snapper"] = {"present": present, "config": {key: config.get(key, "") for key in SNAPPER_KEYS}}
    if err:
        out["errors"].append(f"snapper: {err}")

    if present:                                  # without a root configuration snapper has no list
        r = _run(run, ["snapper", "--jsonout", "-c", "root", "list"])
        if r is None:
            out["errors"].append("snapshots: snapper did not run")
        elif r.returncode != 0:
            out["errors"].append(f"snapshots: snapper: {_first_line(r.stderr) or f'exited {r.returncode}'}")
        else:
            try:
                out["snapshots"] = parse_snapshots(r.stdout)
            except ValueError:
                out["errors"].append("snapshots: snapper's answer is not JSON")

    sizes: dict[str, int | None] | None = None
    if btrfs:
        space: dict = {"device_size": None, "used": None, "free": None, "quotas": False}
        r = _run(run, ["btrfs", "filesystem", "usage", "-b", "/"])
        if r is None:
            out["errors"].append("space: btrfs did not run (btrfs-progs is not installed?)")
        elif r.returncode != 0:
            out["errors"].append(f"space: btrfs filesystem usage: "
                                 f"{_first_line(r.stderr) or f'exited {r.returncode}'}")
        else:
            space.update(parse_usage(r.stdout))
        # qgroups decide whether snapper's SPACE_LIMIT can do anything at all: without quotas the
        # limit is not enforced. A non-zero exit is how btrfs says quotas are off. The same answer,
        # read for its sizes, is what puts a size next to each old root below.
        r = _run(run, ["btrfs", "qgroup", "show", "/"])
        if r is not None and r.returncode == 0:
            space["quotas"] = count_qgroups(r.stdout) > 0
            if space["quotas"]:
                sizes = parse_qgroup_sizes(r.stdout)
        out["space"] = space

    # The rollback half, from the findmnt answer we already have: a box whose root we cannot name has
    # nothing to ask further (and status above already said why), so no second findmnt and no second
    # error line for the same thing.
    if out["root_fs"] is None:
        lay = {"ok": False, "reason": "root is unknown (findmnt did not answer)", "source": ""}
    else:
        lay = layout(run, out["root_fs"])
    section, errs = rollback_state(run, root, lay, sizes)
    out["rollback"] = section
    out["errors"].extend(errs)
    return out



def fmt_size(n: float | None) -> str:
    if n is None:
        return "?"
    for unit, size in (("TiB", 1024 ** 4), ("GiB", 1024 ** 3), ("MiB", 1024 ** 2)):
        if n >= size:
            return f"{n / size:.1f} {unit}"
    return f"{int(n)} B"


def table(st: dict) -> str:
    """`swirlgate snapshots`'s answer: one line per part, plus the errors as their own lines."""
    fs = st.get("root_fs") or {}
    line = f"root      {fs.get('fstype') or '?'}"
    if fs.get("source"):
        line += f" on {fs['source']}"
    if fs.get("subvol"):
        line += f" subvolume {fs['subvol']}"
    lines = [line]

    snapper = st.get("snapper") or {}
    config = snapper.get("config") or {}
    if not snapper.get("present"):
        lines.append("snapper   no root configuration: apt upgrades are not snapshotted")
    else:
        keep = "/".join([config.get("NUMBER_LIMIT") or "?", config.get("NUMBER_LIMIT_IMPORTANT") or "?"])
        timeline = {"yes": "on", "no": "off"}.get(config.get("TIMELINE_CREATE", ""), "?")
        lines.append(f"snapper   keep {keep} (important), space limit {config.get('SPACE_LIMIT') or '?'}, "
                     f"free limit {config.get('FREE_LIMIT') or '?'}, timeline {timeline}")

    snaps = st.get("snapshots") or []
    newest = max(snaps, key=lambda s: s["number"], default=None)
    lines.append(f"snapshots {len(snaps)}" +
                 (f", newest #{newest['number']} {newest['type']} {newest['date']}".rstrip()
                  if newest else ", none"))

    space = st.get("space")
    if space:
        used, total = space.get("used"), space.get("device_size")
        pct = f" ({used / total * 100:.0f}%)" if used is not None and total else ""
        lines.append(f"space     {fmt_size(total)} device, {fmt_size(used)} used{pct}, "
                     f"free {fmt_size(space.get('free'))}, quotas "
                     f"{'on' if space.get('quotas') else 'off'}")

    rb = st.get("rollback") or {}
    if rb.get("reason"):
        lines.append(f"rollback  {rb['reason']}: no OS rollback on this box")
    else:
        staged, done = rb.get("staged"), rb.get("done")
        if staged:
            number = staged.get("number")
            lines.append(f"rollback  staged to snapshot {'?' if number is None else f'#{number}'}: "
                         f"reboot to finish it, or swirlgate rollback --cancel")
        elif done and done.get("number") is not None:
            lines.append(f"rollback  rolled back to snapshot #{done['number']} "
                         f"({done.get('snapshot_date') or '?'})")
        old = rb.get("old_roots") or []
        if old:
            listed = ", ".join(f"{row['name']}" + (f" {fmt_size(row['size'])}" if row.get("size") is not None
                                                   else "")
                               for row in old)
            lines.append(f"old roots {len(old)}: {listed} "
                         f"(swirlgate priv snapshots-drop-old-root NAME frees one)")
    for e in st.get("errors") or []:
        lines.append(f"error     {e}")
    return "\n".join(lines)


if __name__ == "__main__":
    import sys
    sys.exit(main())
