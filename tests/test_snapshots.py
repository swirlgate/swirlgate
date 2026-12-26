"""swirlgate/snapshots.py: every command is faked, every tree is a tmp_path. Nothing touches a box.

The shapes of the command output here are what snapper 0.10 and btrfs-progs print (notes in the
module's docstring; the layout, with the installer's `@rootfs` subvolume holding `/boot`, is described in dev/NOTES-btrfs.md); where the real tool might
answer differently, the test is that we still answer with blanks instead of crashing.

The rollback half runs against `FakeFS` below: a small model of the top-level subvolume — a listing,
subvolume ids, and mv/snapshot/delete that change them — so the rename sequence can be checked as a
sequence, including what it looks like when one of the steps fails.
"""
import json
import subprocess
from datetime import datetime
from pathlib import Path

import pytest

from swirlgate import cli, snapshots, updates

FINDMNT_BTRFS = ("btrfs  /dev/nvme0n1p2  rw,relatime,ssd,space_cache=v2,subvolid=256,subvol=/@\n")
# The installed layout (dev/NOTES-btrfs.md): / on @rootfs. On its own it is not enough —
# snapper's default puts its snapshots inside the root, which the rename would carry away.
FINDMNT_BTRFS_ROOTFS = ("btrfs  /dev/nvme0n1p2  rw,relatime,space_cache=v2,"
                        "subvolid=256,subvol=/@rootfs\n")
FINDMNT_EXT4 = "ext4   /dev/sda2  rw,relatime\n"

SNAPPER_LIST = json.dumps({"root": [
    {"number": 0, "type": "single", "date": "2026-11-22 12:00:00", "cleanup": "", "userdata": {}},
    {"number": 3, "type": "pre", "pre-number": None, "date": "2026-11-20 07:15:02",
     "cleanup": "number", "description": "apt", "userdata": {"important": "yes"},
     "something_new_in_snapper_0_11": "ignored"},
    {"number": 4, "type": "post", "pre-number": 3, "date": "2026-11-20 07:16:40",
     "cleanup": "number", "description": "apt", "userdata": {"important": "yes"}},
    {"number": 5, "type": "single", "date": "2026-11-21 00:00:00", "cleanup": "timeline",
     "description": None, "userdata": {}},
]})

USAGE = """Overall:
    Device size:		 250000000000
    Device allocated:		  12000000000
    Used total:			 8000000000
    Size:			 250000000000
    Used:			 9000000000
    Free (estimated):		238000000000
    Free (estimated): (min)	237000000000
Data chunk attributes:  raid1
"""

QGROUPS = """Quota     Groupid      Group          Referenced  Exclusive  Qgroup
rfer      2/0          /@                4000000000   100000000          0
rfer      2/1089       /@snapshots/4/snapshot  100000000           0          0
"""


def run_with(**answers):
    """A run() that answers each command prefix with (exit, stdout, stderr); silence for the rest.
    It keeps the commands it was asked in .calls, the way test_apply's Runner does."""
    def run(argv):
        run.calls.append(argv)
        key = " ".join(argv)
        for prefix, value in answers.items():
            if key.startswith(prefix):
                value = value if isinstance(value, tuple) else (0, value, "")
                if len(value) == 2:
                    value += ("",)
                return subprocess.CompletedProcess(argv, *value)
        return subprocess.CompletedProcess(argv, 127, "", f"{argv[0]}: command not found")
    run.calls = []
    return run


def btrfs_run(extra=None):
    answers = {"findmnt": FINDMNT_BTRFS, "snapper": SNAPPER_LIST,
               "btrfs filesystem usage": USAGE, "btrfs qgroup": QGROUPS}
    answers.update(extra or {})
    return run_with(**answers)


def snapper_config(root, timeline="no", number_limit="10"):
    p = root / snapshots.SNAPPER_CONFIG
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(
        '# snapper created this file\n'
        f'NUMBER_LIMIT="{number_limit}"\n'
        'NUMBER_LIMIT_IMPORTANT="4"\n'
        'SPACE_LIMIT="0.1"\n'
        'FREE_LIMIT="0.2"\n'
        f'TIMELINE_CREATE="{timeline}"\n'
        'BACKGROUND_TASKS="yes"\n')
    return p


# --- the rollback's world: a model of the top-level subvolume ---------------------------------------
#
# The layout is the installed one (dev/NOTES-btrfs.md): `/` on @rootfs, snapper's snapshots in a
# top-level @snapshots mounted at /.snapshots, and the top level mountable with subvolid=5. FakeFS
# answers the commands the rollback uses and changes its own state, so the rename can be checked as
# a sequence — including the versions where one step fails.

TOP = snapshots.TOP_MOUNT


class FakeFS:
    def __init__(self, *, fstype="btrfs", root_subvol="/@rootfs", snap=True, running=256,
                 names=None, ids=None, busy=(), lock_free=True, fail=None,
                 snap_list=SNAPPER_LIST, usage=USAGE, qgroups=(0, QGROUPS)):
        self.fstype, self.root_subvol, self.snap = fstype, root_subvol, snap
        self.running = running          # the subvolume id this box booted from
        self.names = list(names if names is not None else ["@rootfs", "@snapshots",
                                                           "@var_log", "@var_lib_swirlgate"])
        self.ids = dict(ids if ids is not None else {"@rootfs": 256, "@snapshots": 257,
                                                     "@var_log": 258, "@var_lib_swirlgate": 259})
        self.busy, self.lock_free = set(busy), lock_free
        self.fail, self.next_id = dict(fail or {}), 260
        self.snap_list, self.usage, self.qgroups = snap_list, usage, qgroups
        self.mounted, self.mount_opts, self.calls, self.ops = False, [], [], []

    def _cp(self, argv, rc=0, out="", err=""):
        return subprocess.CompletedProcess(argv, rc, out, err)

    def _name(self, path):
        """The top-level name a path under the mounted top level refers to."""
        return path[len(TOP) + 1:] if path.startswith(TOP + "/") else path

    def __call__(self, argv):
        self.calls.append(list(argv))
        key = " ".join(argv)
        for prefix, spec in self.fail.items():
            if key.startswith(prefix):
                rc, err = spec if isinstance(spec, tuple) else (1, spec)
                return self._cp(argv, rc, "", err)
        if argv[0] == "findmnt":
            if argv[-1] == "/":
                opts = f"rw,relatime,subvolid={self.running},subvol={self.root_subvol}"
                return self._cp(argv, 0, f"{self.fstype}  /dev/nvme0n1p2  {opts}\n")
            if not self.snap:                       # no /.snapshots mount: findmnt names the root
                opts = f"rw,relatime,subvol={self.root_subvol}"
                return self._cp(argv, 0, f"{self.fstype}  /dev/nvme0n1p2  {opts}  /\n")
            return self._cp(argv, 0, "btrfs  /dev/nvme0n1p2  "
                                     "rw,relatime,subvolid=257,subvol=/@snapshots  /.snapshots\n")
        if argv[0] == "mkdir":
            return self._cp(argv)
        if argv[0] == "mount":
            self.mount_opts.append(" ".join(argv))
            self.mounted = True
            return self._cp(argv)
        if argv[0] == "umount":
            self.mounted = False
            return self._cp(argv)
        if argv[:3] == ["btrfs", "subvolume", "show"]:
            if argv[-1] == "/":
                return self._cp(argv, 0, f"Name:                 @rootfs\nSubvolume ID:       {self.running}\n")
            name = self._name(argv[-1])
            if name not in self.names:
                return self._cp(argv, 1, "", f"cannot access {argv[-1]}: No such file or directory")
            return self._cp(argv, 0, f"Name:                 {name}\n"
                                     f"Subvolume ID:       {self.ids.get(name, self.running)}\n")
        if argv[:3] == ["btrfs", "subvolume", "list"]:
            if not self.mounted:
                return self._cp(argv, 1, "", f"cannot access {argv[-1]}: No such file or directory")
            rows = "".join(f"ID {self.ids.get(n, 0)} top level 5 path {n}\n" for n in self.names)
            return self._cp(argv, 0, rows)
        if argv[:3] == ["btrfs", "subvolume", "snapshot"]:
            src, dst = self._name(argv[-2]), self._name(argv[-1])
            self.ops.append(f"snapshot {argv[-2]} -> {argv[-1]}")
            self.names.append(dst)
            self.ids[dst] = self.next_id
            self.next_id += 1
            return self._cp(argv)
        if argv[:3] == ["btrfs", "subvolume", "delete"]:
            name = self._name(argv[-1])
            self.ops.append(f"delete {argv[-1]}")
            if name not in self.names:
                return self._cp(argv, 1, "", f"cannot access {argv[-1]}: No such file or directory")
            self.names.remove(name)
            return self._cp(argv)
        if argv[0] == "mv":
            src, dst = self._name(argv[-2]), self._name(argv[-1])
            self.ops.append(f"mv {argv[-2]} -> {argv[-1]}")
            if src not in self.names:
                return self._cp(argv, 1, "", f"mv: cannot move {argv[-2]}: No such file or directory")
            self.names[self.names.index(src)] = dst
            if src in self.ids:
                self.ids[dst] = self.ids.pop(src)
            return self._cp(argv)
        if argv[:2] == ["systemctl", "is-active"]:
            states = " ".join("active" if u in self.busy else "inactive" for u in argv[2:])
            return self._cp(argv, 3 if self.busy else 0, states + "\n")
        if argv[0] == "flock":
            return self._cp(argv, 0 if self.lock_free else 1, "",
                            "" if self.lock_free else "flock: cannot lock /var/lib/dpkg/lock-frontend")
        if argv[0] == "snapper":
            return self._cp(argv, 0, self.snap_list)
        if argv[:3] == ["btrfs", "filesystem", "usage"]:
            return self._cp(argv, 0, self.usage)
        if argv[:2] == ["btrfs", "qgroup"]:
            rc, out = self.qgroups
            return self._cp(argv, rc, out if rc == 0 else "", "" if rc == 0 else "quota not enabled")
        return self._cp(argv, 127, "", f"{argv[0]}: command not found")


STAMP = 1795253471.0        # 2026-11-21 09:31:11 UTC, a plausible "stage it now" moment
# stage() builds the old root's name from the snapshot number and the moment it ran, so the tests
# compute it the same way rather than hard-coding a stamp the box's timezone would change.
def old_name(number=3, when=STAMP):
    return f"@rootfs.before-{number}-{datetime.fromtimestamp(when).strftime('%Y%m%d-%H%M%S')}"


OLD = old_name()            # what stage() names the root it moved aside, at STAMP


def rebooted_into(number=3, old=None, **kw):
    """A box that has already rebooted into a rollback: `@rootfs` is the snapshot's copy (so nothing
    is staged), the root it replaced is still listed under its before- name, and the record of that
    rollback is in place. This is the state a `drop old root` is asked for."""
    old = old or old_name(number)
    fs = FakeFS(names=["@snapshots", "@var_log", "@var_lib_swirlgate", old, "@rootfs"],
                ids={"@snapshots": 257, "@var_log": 258, "@var_lib_swirlgate": 259, old: 256,
                     "@rootfs": 260}, running=260, **kw)
    return fs


def rollback_json(root, number=3, old_root=None):
    """A staged/done rollback record, written the way stage() writes it."""
    p = root / snapshots.ROLLBACK_STATE
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps({"number": number, "snapshot_date": "2026-11-20 07:15:02",
                             "description": "apt", "old_root": old_name() if old_root is None else old_root,
                             "staged_at": 1795000000}))
    return p


# --- layout ----------------------------------------------------------------------------------------

def test_the_installed_layout_is_the_one_rollback_accepts():
    lay = snapshots.layout(FakeFS())
    assert lay == {"ok": True, "reason": "", "source": "/dev/nvme0n1p2"}


def test_an_ext4_root_is_a_reason_not_an_error():
    assert snapshots.layout(FakeFS(fstype="ext4", root_subvol=""))["reason"] == "root is ext4"


def test_snapshots_inside_the_root_would_be_carried_away_by_the_rename():
    """findmnt answers for /.snapshots with the mount that contains it — the root — which is how we
    learn snapper's snapshots are nested and the rename would take them with it."""
    lay = snapshots.layout(FakeFS(snap=False))
    assert not lay["ok"]
    assert lay["reason"] == "snapshots are nested in the root: rollback by rename would carry them away"


def test_a_root_that_is_not_rootfs_has_no_name_to_rename():
    for subvol, want in (("/", "top-level subvolume"), ("/@", "subvolume /@")):
        lay = snapshots.layout(FakeFS(root_subvol=subvol))
        assert not lay["ok"] and want in lay["reason"] and "@rootfs" in lay["reason"]


def test_snapshots_on_a_differently_named_subvolume_are_not_our_layout():
    fs = FakeFS()
    fs.ids["@snapshots"] = 257

    def run(argv):
        if argv[0] == "findmnt" and argv[-1] == snapshots.SNAPSHOT_MOUNT:
            return subprocess.CompletedProcess(argv, 0, "btrfs  /dev/nvme0n1p2  "
                                                        "rw,subvolid=257,subvol=/@snaps  /.snapshots\n")
        return fs(argv)
    lay = snapshots.layout(run)
    assert not lay["ok"] and "not the top-level @snapshots" in lay["reason"]


def test_a_findmnt_that_cannot_answer_for_the_snapshots_mount_is_reported():
    fs = FakeFS()

    def run(argv):
        if argv[0] == "findmnt" and argv[-1] == snapshots.SNAPSHOT_MOUNT:
            return subprocess.CompletedProcess(argv, 1, "", "findmnt: no such file")
        return fs(argv)
    lay = snapshots.layout(run)
    assert "nested in the root" in lay["reason"]


# --- is apt busy (not our own check) ---------------------------------------------------------

def test_a_running_upgrade_job_blocks_a_rollback():
    # apt-daily-upgrade, not unattended-upgrades: on Debian 13 that unit is the shutdown helper
    # (--wait-for-signal) and is active all the time, so it must not count as busy.
    fs = FakeFS(busy={"apt-daily-upgrade.service"})
    assert snapshots._busy_reason(fs, Path("/")) == "apt is busy: apt-daily-upgrade.service is running"


def test_the_busy_check_is_the_one_the_updates_page_uses():
    fs = FakeFS()
    snapshots._busy_reason(fs, Path("/"))
    asked = [c for c in fs.calls if c[:2] == ["systemctl", "is-active"]]
    assert asked == [["systemctl", "is-active", *updates.UNITS]]
    assert "swirlgate-upgrade.service" in updates.UNITS


def test_the_busy_check_probes_the_dpkg_lock_under_the_root_it_is_given():
    fs = FakeFS(lock_free=False)
    assert "dpkg's lock" in snapshots._busy_reason(fs, Path("/"))
    probed = [c for c in fs.calls if c[0] == "flock"]
    assert len(probed) == 1 and probed[0][2] == "/var/lib/dpkg/lock-frontend"


def test_a_held_package_lock_blocks_a_rollback():
    fs = FakeFS(lock_free=False)
    assert "dpkg's lock" in snapshots._busy_reason(fs, Path("/"))


def test_a_missing_flock_reads_as_busy():
    fs = FakeFS()

    def run(argv):
        if argv[0] == "flock":
            raise OSError("no such file")
        return fs(argv)
    reason = snapshots._busy_reason(run, Path("/"))
    assert "cannot tell whether apt is busy" in reason


def test_a_quiet_box_is_free_to_roll_back():
    assert snapshots._busy_reason(FakeFS(), Path("/")) == ""


# --- parse helpers ---------------------------------------------------------------------------------

def test_the_snapshots_mount_line_carries_its_own_mountpoint():
    snap = snapshots.parse_snapshot_mount("btrfs  /dev/sda2  rw,subvol=/@snapshots  /.snapshots\n")
    assert snap["mountpoint"] == "/.snapshots" and snap["subvol"] == "/@snapshots"
    nested = snapshots.parse_snapshot_mount("btrfs  /dev/sda2  rw,subvol=/@rootfs  /\n")
    assert nested["mountpoint"] == "/"
    assert snapshots.parse_snapshot_mount("") is None


def test_a_subvolume_id_comes_from_the_show_line_and_a_header_does_not():
    assert snapshots.parse_subvol_id("Name:  @rootfs\nSubvolume ID:       256\n") == 256
    assert snapshots.parse_subvol_id("Subvolume ID: not a number\n") is None
    assert snapshots.parse_subvol_id("") is None


def test_subvolume_list_rows_give_paths_and_a_header_gives_nothing():
    assert snapshots.parse_subvol_list("ID 256 top level 5 path @rootfs\n"
                                       "ID 257 top level 5 path @snapshots\n") == ["@rootfs", "@snapshots"]
    assert snapshots.parse_subvol_list("ERROR: not a btrfs filesystem\n") == []


def test_a_qgroup_row_is_read_for_the_space_one_subvolume_alone_holds():
    rows = snapshots.parse_qgroup_sizes(
        "Quota     Groupid      Group                    Referenced  Exclusive  Qgroup\n"
        "rfer      2/0          /@rootfs                 4000000000   100000000          0\n"
        "rfer      2/1089       /@rootfs.before-3-20251120-071502  4000000000   900000000          0\n")
    assert rows == {"@rootfs": 100000000, "@rootfs.before-3-20251120-071502": 900000000}


def test_a_qgroup_size_we_cannot_read_stays_unknown():
    """btrfs prints `?` for a group it cannot total; the name is still worth listing."""
    rows = snapshots.parse_qgroup_sizes("rfer  2/1089  /@rootfs.before-3-20251120-071502  ?  ?  0\n")
    assert rows == {"@rootfs.before-3-20251120-071502": None}


def test_sizes_btrfs_prints_are_read_as_bytes():
    assert snapshots.parse_size("9000000000") == 9000000000
    assert snapshots.parse_size("4.00GiB") == 4 * 1024 ** 3
    assert snapshots.parse_size("1.5 MB") == 1500000
    assert snapshots.parse_size("?") is None and snapshots.parse_size("") is None


def test_fmt_size_pins_todays_output():
    assert snapshots.fmt_size(None) == "?"
    assert snapshots.fmt_size(0) == "0 B"
    assert snapshots.fmt_size(1023) == "1023 B"
    # No KiB step today: values below 1 MiB print as bytes.
    assert snapshots.fmt_size(2048) == "2048 B"
    assert snapshots.fmt_size(1024 ** 2) == "1.0 MiB"
    assert snapshots.fmt_size(1024 ** 3) == "1.0 GiB"
    assert snapshots.fmt_size(1024 ** 4) == "1.0 TiB"
    assert snapshots.fmt_size(1536 * 1024 ** 2) == "1.5 GiB"


# --- findmnt ---------------------------------------------------------------------------------------

def test_findmnt_line_gives_the_filesystem_and_the_subvolume():
    fs = snapshots.parse_findmnt(FINDMNT_BTRFS)
    assert fs["fstype"] == "btrfs" and fs["source"] == "/dev/nvme0n1p2"
    assert fs["subvol"] == "/@"


def test_findmnt_line_without_a_subvol_is_ext4_and_blank():
    fs = snapshots.parse_findmnt(FINDMNT_EXT4)
    assert fs["fstype"] == "ext4" and fs["subvol"] == ""


def test_findmnt_answer_with_too_few_fields_is_not_a_filesystem():
    assert snapshots.parse_findmnt("") is None
    assert snapshots.parse_findmnt("btrfs\n") is None


# --- snapper's config file -------------------------------------------------------------------------

def test_snapper_config_parses_quoted_values_and_skips_comments(tmp_path):
    snapper_config(tmp_path)
    keys = snapshots.parse_snapper_config((tmp_path / snapshots.SNAPPER_CONFIG).read_text())
    assert keys["NUMBER_LIMIT"] == "10" and keys["NUMBER_LIMIT_IMPORTANT"] == "4"
    assert keys["SPACE_LIMIT"] == "0.1" and keys["FREE_LIMIT"] == "0.2"
    assert keys["TIMELINE_CREATE"] == "no"


def test_snapper_config_takes_bare_values_and_ignores_junk():
    keys = snapshots.parse_snapper_config('TIMELINE_CREATE=yes\n\n# comment\nnot an assignment\n'
                                          '9BAD=x\nECHO="a=b"\n')
    assert keys == {"TIMELINE_CREATE": "yes", "ECHO": "a=b"}


def test_read_snapper_config_says_whether_the_file_is_there(tmp_path):
    assert snapshots.read_snapper_config(tmp_path) == (False, {}, "")
    snapper_config(tmp_path)
    present, keys, err = snapshots.read_snapper_config(tmp_path)
    assert present and keys["NUMBER_LIMIT"] == "10" and err == ""
    (tmp_path / snapshots.SNAPPER_CONFIG).write_bytes(b"\xff\xfe")
    present, keys, err = snapshots.read_snapper_config(tmp_path)
    assert present and keys == {} and err            # unreadable, but snapper is installed


# --- the snapshot list -----------------------------------------------------------------------------

def test_snapshot_list_drops_zero_keeps_order_and_reads_important():
    snaps = snapshots.parse_snapshots(SNAPPER_LIST)
    assert [s["number"] for s in snaps] == [3, 4, 5]          # 0 is the current state, not a snapshot
    assert snaps[0] == {"number": 3, "type": "pre", "pre_number": "", "date": "2026-11-20 07:15:02",
                        "description": "apt", "cleanup": "number", "important": True}
    assert snaps[1]["pre_number"] == "3" and snaps[1]["important"] is True
    assert snaps[2]["description"] == "" and snaps[2]["important"] is False


def test_snapshot_list_tolerates_a_plain_list_and_missing_keys():
    snaps = snapshots.parse_snapshots('[{"number": 7}, {"number": 8, "type": "single"}]')
    assert [s["number"] for s in snaps] == [7, 8]
    assert snaps[0] == {"number": 7, "type": "", "pre_number": "", "date": "", "description": "",
                        "cleanup": "", "important": False}


def test_snapshot_list_sorts_and_ignores_rows_that_are_not_snapshots():
    snaps = snapshots.parse_snapshots('{"root": [{"number": "12", "type": "pre"}, '
                                      '{"number": 11}, "junk", {"type": "no number"}]}')
    assert [s["number"] for s in snaps] == [11, 12]


def test_snapshot_list_of_another_key_or_a_stray_answer_is_no_snapshots():
    assert snapshots.parse_snapshots('{"home": [{"number": 2}]}') == []
    assert snapshots.parse_snapshots('{"root": null}') == []
    assert snapshots.parse_snapshots('{}') == []


# --- dates -----------------------------------------------------------------------------------------

def test_a_snapper_date_becomes_seconds():
    assert snapshots.parse_time("2026-11-20 07:15:02") == snapshots.parse_time("2026-11-20T07:15:02")
    assert snapshots.parse_time(1795253471) == 1795253471.0
    assert snapshots.parse_time("1795253471") == 1795253471.0


def test_an_unrecognised_date_is_no_idea_not_a_very_old_snapshot():
    for value in ("", None, "today", "2026-11-20 07:15:02 UTC", True):
        assert snapshots.parse_time(value) is None


# --- space -----------------------------------------------------------------------------------------

def test_usage_gives_size_used_and_free_in_bytes():
    u = snapshots.parse_usage(USAGE)
    assert u == {"device_size": 250000000000, "used": 9000000000, "free": 238000000000}


def test_usage_of_a_build_without_one_of_those_labels_just_omits_it():
    assert snapshots.parse_usage("Device size:   100\nUsed:  40\n") == {"device_size": 100, "used": 40}
    assert snapshots.parse_usage("Device size:\t1.50GiB\n") == {}     # no -b, no bare number


def test_qgroup_rows_are_counted_and_a_header_is_not():
    assert snapshots.count_qgroups(QGROUPS) == 2
    assert snapshots.count_qgroups("Quota     Groupid      Group\n\nno quota groups on this filesystem") == 0


# --- status ----------------------------------------------------------------------------------------

def test_a_btrfs_box_with_snapper_answers_every_part(tmp_path):
    snapper_config(tmp_path)
    st = snapshots.status(btrfs_run(), root=tmp_path)
    assert st["errors"] == []
    assert st["root_fs"]["fstype"] == "btrfs" and st["root_fs"]["subvol"] == "/@"
    assert st["snapper"] == {"present": True,
                             "config": {"NUMBER_LIMIT": "10", "NUMBER_LIMIT_IMPORTANT": "4",
                                        "SPACE_LIMIT": "0.1", "FREE_LIMIT": "0.2",
                                        "TIMELINE_CREATE": "no"}}
    assert [s["number"] for s in st["snapshots"]] == [3, 4, 5]
    assert st["space"] == {"device_size": 250000000000, "used": 9000000000,
                           "free": 238000000000, "quotas": True}


def test_an_ext4_box_reports_its_filesystem_and_no_btrfs_numbers(tmp_path):
    st = snapshots.status(run_with(findmnt=FINDMNT_EXT4), root=tmp_path)
    assert st["errors"] == []
    assert st["root_fs"]["fstype"] == "ext4"
    assert st["snapper"] == {"present": False, "config": {k: "" for k in snapshots.SNAPPER_KEYS}}
    assert st["snapshots"] == [] and st["space"] is None


def test_the_read_asks_its_own_commands_and_stops_at_a_box_that_cannot_roll_back(tmp_path):
    """status() reads; it never renames. This box's / is btrfs on `/@` (snapper's default layout,
    snapshots nested inside), so the rollback half stops at that name and never mounts a top level."""
    snapper_config(tmp_path)
    calls = []
    run = btrfs_run()

    def record(argv):
        calls.append(" ".join(argv))
        return run(argv)
    st = snapshots.status(record, root=tmp_path)
    assert calls == ["findmnt -n -o FSTYPE,SOURCE,OPTIONS /",
                     "snapper --jsonout -c root list",
                     "btrfs filesystem usage -b /",
                     "btrfs qgroup show /"]
    assert st["rollback"]["layout_ok"] is False
    assert st["rollback"]["reason"] == "root is btrfs on subvolume /@: rollback expects @rootfs"


def test_the_read_asks_about_the_snapshots_mount_when_the_root_is_rootfs(tmp_path):
    """A box on the installed layout gets one more read: where /.snapshots actually is."""
    snapper_config(tmp_path)
    calls = []
    run = run_with(**{"findmnt -n -o FSTYPE,SOURCE,OPTIONS /": FINDMNT_BTRFS_ROOTFS,
                      "snapper": SNAPPER_LIST,
                      "btrfs filesystem usage": USAGE, "btrfs qgroup": QGROUPS})

    def record(argv):
        calls.append(" ".join(argv))
        return run(argv)
    st = snapshots.status(record, root=tmp_path)
    assert calls[-1] == f"findmnt -n -o FSTYPE,SOURCE,OPTIONS,TARGET {snapshots.SNAPSHOT_MOUNT}"
    assert st["rollback"]["reason"] == ("snapshots are nested in the root: rollback by rename "
                                        "would carry them away")     # findmnt named the root instead
    assert st["errors"] == []


def test_a_box_with_neither_tool_reports_two_errors_and_still_answers(tmp_path):
    snapper_config(tmp_path)                      # snapper is configured, but its command is gone
    st = snapshots.status(run_with(findmnt=FINDMNT_BTRFS), root=tmp_path)   # nothing else installed
    assert st["root_fs"]["fstype"] == "btrfs"
    assert st["snapper"]["present"] is True and st["snapper"]["config"]["NUMBER_LIMIT"] == "10"
    assert st["space"] == {"device_size": None, "used": None, "free": None, "quotas": False}
    assert len(st["errors"]) == 2 and any("snapper" in e for e in st["errors"]) \
        and any("btrfs" in e for e in st["errors"])


def test_a_failing_command_lands_in_errors_with_its_own_words(tmp_path):
    snapper_config(tmp_path)
    st = snapshots.status(btrfs_run({
        "snapper": (1, "", "unknown configuration root\n"),
        "btrfs filesystem usage": (1, "", "not a btrfs filesystem\n"),
        "btrfs qgroup": (1, "quota not enabled\n")}), root=tmp_path)
    assert st["errors"] == ["snapshots: snapper: unknown configuration root",
                            "space: btrfs filesystem usage: not a btrfs filesystem"]
    assert st["snapshots"] == []
    assert st["space"] == {"device_size": None, "used": None, "free": None, "quotas": False}


def test_a_snapper_answer_that_is_not_json_is_an_error_not_a_crash(tmp_path):
    snapper_config(tmp_path)
    st = snapshots.status(btrfs_run({"snapper": (0, "Usage: snapper [options]\n")}), root=tmp_path)
    assert st["errors"] == ["snapshots: snapper's answer is not JSON"] and st["snapshots"] == []


def test_no_root_configuration_means_snapper_is_not_asked_at_all(tmp_path):
    run = btrfs_run()
    st = snapshots.status(run, root=tmp_path)
    assert st["errors"] == [] and st["snapshots"] == []
    assert not any(a[0] == "snapper" for a in run.calls)


def test_quotas_off_is_reported_as_off(tmp_path):
    snapper_config(tmp_path)
    st = snapshots.status(btrfs_run({"btrfs qgroup": (1, "quota not enabled\n")}), root=tmp_path)
    assert st["space"]["quotas"] is False
    st = snapshots.status(btrfs_run({"btrfs qgroup": (0, "Quota     Groupid      Group\n")}),
                          root=tmp_path)
    assert st["space"]["quotas"] is False


def test_status_never_raises_when_the_runner_itself_cannot_start(tmp_path):
    def boom(argv):
        raise OSError("no such file")
    st = snapshots.status(boom, root=tmp_path)
    assert len(st["errors"]) == 1 and st["errors"][0] == "root fs: findmnt did not run"
    assert st["root_fs"] is None and st["space"] is None


# --- staging a rollback ----------------------------------------------------------------------------

def exchanger(fs):
    """What renameat2(RENAME_EXCHANGE) does to the fake filesystem: the two names swap their subvolumes."""
    def exchange(a, b):
        x, y = fs._name(a), fs._name(b)
        fs.ops.append(f"exchange {a} <-> {b}")
        i, j = fs.names.index(x), fs.names.index(y)
        fs.names[i], fs.names[j] = y, x
        fs.ids[x], fs.ids[y] = fs.ids.get(y), fs.ids.get(x)
    return exchange


def test_stage_renames_the_root_and_leaves_the_snapshots_alone(tmp_path):
    fs = FakeFS()
    record = snapshots.stage(fs, "3", now=STAMP, root=tmp_path)
    assert record == {"number": 3, "snapshot_date": "2026-11-20 07:15:02", "description": "apt",
                      "old_root": old_name(), "staged_at": int(STAMP)}
    assert fs.ops == [
        f"snapshot {TOP}/@snapshots/3/snapshot -> {TOP}/@rootfs.new",
        f"mv {TOP}/@rootfs -> {TOP}/{old_name()}",
        f"mv {TOP}/@rootfs.new -> {TOP}/@rootfs"]
    assert set(fs.names) == {"@snapshots", "@var_log", "@var_lib_swirlgate", old_name(), "@rootfs"}
    assert "@rootfs.new" not in fs.names                 # the copy became @rootfs, nothing left over
    assert fs.ids["@rootfs"] != fs.running             # @rootfs is now the snapshot's copy: staged
    assert fs.ids[old_name()] == 256                   # the subvolume we booted from, renamed aside
    assert not fs.mounted                              # the top level was unmounted in the finally
    assert json.loads((tmp_path / snapshots.ROLLBACK_STATE).read_text()) == record


def test_the_old_root_name_carries_the_snapshot_and_the_moment(tmp_path):
    """The name is what the admin sees after the reboot, and two rollbacks on one day must not
    collide: @rootfs.before-<n>-<YYYYmmdd-HHMMSS>."""
    record = snapshots.stage(FakeFS(), "3", now=STAMP, root=tmp_path)
    assert record["old_root"] == f"@rootfs.before-3-{datetime.fromtimestamp(STAMP):%Y%m%d-%H%M%S}"
    assert snapshots.OLD_ROOT_RE.match(record["old_root"])


def test_stage_mounts_the_top_level_read_write(tmp_path):
    """The rename needs a read-write mount; status() gets a read-only one (test below)."""
    fs = FakeFS()
    snapshots.stage(fs, "3", now=STAMP, root=tmp_path)
    assert fs.mount_opts == [f"mount -o subvolid=5 /dev/nvme0n1p2 {TOP}"]


def test_the_record_lands_under_the_root_the_caller_gave(tmp_path):
    snapshots.stage(FakeFS(), "3", now=STAMP, root=tmp_path)
    assert (tmp_path / snapshots.ROLLBACK_STATE).is_file()


def test_stage_refuses_a_box_whose_layout_is_wrong(tmp_path):
    for fs in (FakeFS(fstype="ext4", root_subvol=""), FakeFS(snap=False)):
        with pytest.raises(snapshots.RollbackError) as e:
            snapshots.stage(fs, "3", root=tmp_path)
        assert e.value.args[0] in ("root is ext4",
                                   "snapshots are nested in the root: rollback by rename would carry them away")
        assert fs.ops == [] and fs.names and not fs.mounted     # nothing was renamed or mounted


def test_stage_refuses_a_post_snapshot_and_names_its_pre():
    fs = FakeFS()
    with pytest.raises(snapshots.RollbackError) as e:
        snapshots.stage(fs, "4", root=Path("/x"))
    assert e.value.args[0] == "#4 is a post snapshot (its pre is #3): roll back to the pre, not the post"
    assert not fs.ops


def test_stage_refuses_a_number_that_is_not_a_snapshot():
    fs = FakeFS()
    for number, want in (("9", "no snapshot #9"), ("0", "snapshot 0 is the current state"),
                         ("three", "digits only"), ("-3", "digits only")):
        with pytest.raises(snapshots.RollbackError) as e:
            snapshots.stage(fs, number, root=Path("/x"))
        assert want in e.value.args[0]
    assert not fs.ops


def test_stage_refuses_while_an_upgrade_is_running():
    fs = FakeFS(busy={"apt-daily.service"})
    with pytest.raises(snapshots.RollbackError) as e:
        snapshots.stage(fs, "3", root=Path("/x"))
    assert e.value.args[0] == "apt is busy: apt-daily.service is running"
    assert not fs.ops


def test_stage_refuses_when_a_rollback_is_already_staged(tmp_path):
    fs = FakeFS()
    snapshots.stage(fs, "3", now=STAMP, root=tmp_path)
    before = list(fs.ops)
    with pytest.raises(snapshots.RollbackError) as e:
        snapshots.stage(fs, "5", now=STAMP + 29, root=tmp_path)
    assert "already staged" in e.value.args[0] and "--cancel" in e.value.args[0]
    assert fs.ops == before


def test_a_snapshot_copy_that_fails_leaves_the_root_alone(tmp_path):
    fs = FakeFS(fail={"btrfs subvolume snapshot": "snapshot failed: No space left on device"})
    with pytest.raises(snapshots.RollbackError) as e:
        snapshots.stage(fs, "3", root=tmp_path)
    assert "copying snapshot #3 failed" in e.value.args[0] and "space left" in e.value.args[0]
    assert fs.names == ["@rootfs", "@snapshots", "@var_log", "@var_lib_swirlgate"]
    assert not (tmp_path / snapshots.ROLLBACK_STATE).exists()
    assert not fs.mounted


def test_a_root_that_cannot_be_moved_aside_undoes_the_copy(tmp_path):
    fs = FakeFS(fail={"mv /run/swirlgate-btrfs-top/@rootfs ": "mv: cross-device link not permitted"})
    with pytest.raises(snapshots.RollbackError) as e:
        snapshots.stage(fs, "3", root=tmp_path)
    assert "moving the current root aside failed" in e.value.args[0]
    assert fs.ops == [f"snapshot {TOP}/@snapshots/3/snapshot -> {TOP}/@rootfs.new",
                      f"delete {TOP}/@rootfs.new"]      # the mv never happened, the copy is undone
    assert fs.ids["@rootfs"] == fs.running and not fs.mounted


def test_a_copy_that_cannot_be_moved_into_place_puts_the_old_root_back(tmp_path):
    fs = FakeFS(fail={"mv /run/swirlgate-btrfs-top/@rootfs.new ": "mv: No such file or directory"})
    with pytest.raises(snapshots.RollbackError) as e:
        snapshots.stage(fs, "3", root=tmp_path)
    assert "moving the copy into place failed" in e.value.args[0]
    assert fs.ids["@rootfs"] == fs.running              # the current root is back where it was
    assert not fs.mounted


def test_a_record_that_cannot_be_written_says_the_stage_happened(tmp_path, monkeypatch):
    """The rename is the rollback; the record only reports it. Losing it must not read as a failure."""
    fs = FakeFS()
    monkeypatch.setattr(snapshots, "EXCHANGE", exchanger(fs))
    state = tmp_path / "var/lib/swirlgate"
    state.mkdir(parents=True)
    state.chmod(0o500)                                  # read-only: writing the record fails
    try:
        with pytest.raises(snapshots.RollbackError) as e:
            snapshots.stage(fs, "3", now=STAMP, root=tmp_path)
        assert "staged, but" in e.value.args[0] and OLD in e.value.args[0]
    finally:
        state.chmod(0o700)


def test_a_failed_last_rename_after_the_exchange_still_records_the_stage_and_warns(tmp_path, monkeypatch):
    """The exchange is the rollback: @rootfs is the snapshot's copy and the box boots it. Only the old root keeps the
    name `@rootfs.new`, which is a warning to act on, not a failed stage with no record."""
    fs = FakeFS(fail={"mv /run/swirlgate-btrfs-top/@rootfs.new ": "mv: Input/output error"})
    monkeypatch.setattr(snapshots, "EXCHANGE", exchanger(fs))
    record = snapshots.stage(fs, "3", now=STAMP, root=tmp_path)
    assert "naming the old root failed" in record["warning"] and "@rootfs.new" in record["warning"]
    assert OLD in record["warning"]
    assert json.loads((tmp_path / snapshots.ROLLBACK_STATE).read_text()) == record
    assert fs.ids["@rootfs"] != fs.running and not fs.mounted


# --- cancelling ------------------------------------------------------------------------------------

def test_cancel_puts_the_old_root_back_and_drops_the_record(tmp_path):
    fs = FakeFS()
    snapshots.stage(fs, "3", now=STAMP, root=tmp_path)
    out = snapshots.cancel(fs, root=tmp_path)
    assert out == {"cancelled": 3, "old_root": OLD}
    assert fs.ops[-2:] == [f"delete {TOP}/@rootfs", f"mv {TOP}/{OLD} -> {TOP}/@rootfs"]
    assert fs.ids["@rootfs"] == fs.running              # `/` and @rootfs are the same subvolume again
    assert not (tmp_path / snapshots.ROLLBACK_STATE).exists()
    assert not fs.mounted


def test_cancel_refuses_when_nothing_is_staged(tmp_path):
    rollback_json(tmp_path)                            # a record from a rollback already rebooted into
    fs = FakeFS()
    with pytest.raises(snapshots.RollbackError) as e:
        snapshots.cancel(fs, root=tmp_path)
    assert "nothing is staged to cancel" in e.value.args[0]
    assert not fs.ops
    assert (tmp_path / snapshots.ROLLBACK_STATE).exists()      # the done record stays


def test_cancel_refuses_when_the_record_names_a_root_that_is_not_there(tmp_path):
    fs = FakeFS()
    snapshots.stage(fs, "3", now=STAMP, root=tmp_path)
    rollback_json(tmp_path, old_root="@rootfs.before-9-20250101-000000")
    with pytest.raises(snapshots.RollbackError) as e:
        snapshots.cancel(fs, root=tmp_path)
    assert "not in the listing" in e.value.args[0]
    assert fs.ops[:3] and len(fs.ops) == 3                     # nothing further was touched


def test_cancel_falls_back_to_the_only_old_root_when_the_record_lost_its_name(tmp_path):
    fs = FakeFS()
    snapshots.stage(fs, "3", now=STAMP, root=tmp_path)
    rollback_json(tmp_path, old_root="")
    out = snapshots.cancel(fs, root=tmp_path)
    assert out["old_root"] == OLD
    assert fs.ids["@rootfs"] == fs.running


def test_a_cancel_that_cannot_delete_the_copy_stops_before_the_rename(tmp_path):
    """Deleting the copy is the first step of the undo: if that fails, the current @rootfs is still
    there and putting the old root back would leave two roots in the way."""
    fs = FakeFS()
    snapshots.stage(fs, "3", now=STAMP, root=tmp_path)
    fs.fail = {"btrfs subvolume delete": "delete failed: quota exceeded"}
    with pytest.raises(snapshots.RollbackError) as e:
        snapshots.cancel(fs, root=tmp_path)
    assert "deleting the staged copy failed" in e.value.args[0]
    assert fs.ops[-1] != f"mv {TOP}/{OLD} -> {TOP}/@rootfs"
    assert (tmp_path / snapshots.ROLLBACK_STATE).exists()       # still staged, still recorded


def test_a_cancel_that_cannot_put_the_root_back_says_the_command_to_run(tmp_path):
    """The half-undone state is the dangerous one: the copy is gone and the real root is still named
    @rootfs.before-*. The error line names the mv to run by hand."""
    fs = FakeFS()
    snapshots.stage(fs, "3", now=STAMP, root=tmp_path)
    fs.fail = {"mv /run/swirlgate-btrfs-top/@rootfs.before": "mv: No such file or directory"}
    with pytest.raises(snapshots.RollbackError) as e:
        snapshots.cancel(fs, root=tmp_path)
    assert f"putting {OLD} back in place of @rootfs failed" in e.value.args[0]
    assert "run that mv by hand" in e.value.args[0]
    assert not fs.mounted


# --- deleting an old root --------------------------------------------------------------------------

def test_drop_old_root_deletes_the_named_root_of_a_rebooted_box(tmp_path):
    fs = rebooted_into()
    rollback_json(tmp_path)
    out = snapshots.drop_old_root(fs, OLD, root=tmp_path)
    assert out == {"deleted": OLD}
    assert fs.ops == [f"delete {TOP}/{OLD}"]
    assert OLD not in fs.names


def test_drop_old_root_refuses_a_name_that_is_not_one_of_the_listed_ones(tmp_path):
    fs = FakeFS(names=["@rootfs", "@snapshots", "@var_log", "@var_lib_swirlgate",
                       OLD])
    for name in ("@rootfs", "@snapshots", "../etc", "@rootfs.before-3-20251120-071502/../@rootfs",
                 "@rootfs.before-3-20251120-071502 ; rm -rf /", "", "@rootfs.before-x"):
        with pytest.raises(snapshots.RollbackError) as e:
            snapshots.drop_old_root(fs, name, root=tmp_path)
        assert e.value.args[0]
    assert fs.ops == []


def test_drop_old_root_refuses_while_a_rollback_is_staged(tmp_path):
    fs = FakeFS()
    snapshots.stage(fs, "3", now=STAMP, root=tmp_path)
    with pytest.raises(snapshots.RollbackError) as e:
        snapshots.drop_old_root(fs, OLD, root=tmp_path)
    assert "rollback is staged" in e.value.args[0] and "cancel" in e.value.args[0]


def test_drop_old_root_drops_the_done_record_when_its_root_goes(tmp_path):
    """The record's point is the finished rollback and the root it left; with the root deleted, the
    console stops saying "rolled back to #3"."""
    fs = rebooted_into()
    rollback_json(tmp_path)                             # a rebooted-into rollback, same old root
    snapshots.drop_old_root(fs, OLD, root=tmp_path)
    assert not (tmp_path / snapshots.ROLLBACK_STATE).exists()


def test_an_old_root_that_cannot_be_deleted_is_said_as_it_is(tmp_path):
    fs = FakeFS(names=["@rootfs", "@snapshots", OLD],
                fail={"btrfs subvolume delete": "delete failed: snapshots still reference it"})
    with pytest.raises(snapshots.RollbackError) as e:
        snapshots.drop_old_root(fs, OLD, root=tmp_path)
    assert f"deleting {OLD} failed" in e.value.args[0]


# --- status's rollback section ---------------------------------------------------------------------

def test_status_reports_the_layout_of_a_box_that_cannot_roll_back(tmp_path):
    st = snapshots.status(FakeFS(fstype="ext4", root_subvol=""), root=tmp_path)
    assert st["rollback"] == {"layout_ok": False, "reason": "root is ext4", "source": "",
                              "staged": None, "done": None, "old_roots": []}
    assert st["errors"] == []


def test_status_says_which_snapshot_is_staged(tmp_path):
    fs = FakeFS()
    snapshots.stage(fs, "3", now=STAMP, root=tmp_path)
    st = snapshots.status(fs, root=tmp_path)
    assert st["rollback"]["staged"]["number"] == 3
    assert st["rollback"]["done"] is None
    assert [r["name"] for r in st["rollback"]["old_roots"]] == [OLD]
    assert st["errors"] == []


def test_status_says_a_rebooted_into_rollback_is_done(tmp_path):
    rollback_json(tmp_path)                             # record there, nothing staged
    st = snapshots.status(FakeFS(), root=tmp_path)
    assert st["rollback"]["staged"] is None
    assert st["rollback"]["done"]["number"] == 3
    assert st["rollback"]["done"]["snapshot_date"] == "2026-11-20 07:15:02"


def test_the_pages_banner_question_comes_from_the_record_and_the_boot_time(tmp_path):
    """rollback_page_state answers staged-or-done without asking root anything: the record is in
    /var/lib/swirlgate, which survives the reboot, so its own stamp against the boot's start is enough.
    Written after this boot began = nobody has rebooted into it yet."""
    rollback_json(tmp_path, number=3)                   # staged_at 1795000000
    staged = snapshots.rollback_page_state(tmp_path, uptime=60.0, now=1795000030.0)
    assert staged["staged"]["number"] == 3 and staged["done"] is None
    done = snapshots.rollback_page_state(tmp_path, uptime=86400.0, now=1795000000.0 + 86400)
    assert done["done"]["number"] == 3 and done["staged"] is None


def test_no_record_is_nothing_to_say(tmp_path):
    (tmp_path / "proc").mkdir()
    (tmp_path / "proc/uptime").write_text("60.0 120.0\n")
    out = snapshots.rollback_page_state(tmp_path, uptime=60.0, now=1795000030.0)
    assert out == {"staged": None, "done": None}
    (tmp_path / "proc/uptime").write_text("nonsense\n")
    rollback_json(tmp_path)
    assert snapshots.rollback_page_state(tmp_path, uptime=None, now=1795000030.0) == out


def test_status_lists_old_roots_with_sizes_only_when_quotas_are_on(tmp_path):
    """A box that rebooted into its rollback: the old root is still there, and its size comes from
    the one `btrfs qgroup show` the space part already asked for — with quotas off, names only."""
    qgroups = ("Quota     Groupid      Group                    Referenced  Exclusive  Qgroup\n"
               f"rfer      2/0          /@rootfs                 4000000000   100000000          0\n"
               f"rfer      2/1089       /{OLD}                   4000000000   900000000          0\n")
    sized = snapshots.status(rebooted_into(qgroups=(0, qgroups)), root=tmp_path)["rollback"]["old_roots"]
    assert sized == [{"name": OLD, "size": 900000000}]
    names_only = snapshots.status(rebooted_into(qgroups=(1, "")), root=tmp_path)["rollback"]["old_roots"]
    assert names_only == [{"name": OLD, "size": None}]


def test_status_reads_the_top_level_read_only_and_unmounts_it(tmp_path):
    fs = FakeFS()
    snapshots.status(fs, root=tmp_path)
    assert fs.mount_opts == [f"mount -o subvolid=5,ro /dev/nvme0n1p2 {TOP}"]
    assert not fs.mounted
    assert fs.ops == []                                  # a read is not a rename


def test_a_box_whose_top_level_cannot_be_mounted_reports_the_reason(tmp_path):
    fs = FakeFS(fail={"mount ": "mount: wrong fs type"})
    st = snapshots.status(fs, root=tmp_path)
    assert st["rollback"]["layout_ok"] is True and st["rollback"]["staged"] is None
    assert st["errors"] == ["rollback: mounting the top-level subvolume failed: mount: wrong fs type"]


def test_a_leftover_mount_is_its_own_error_line(tmp_path):
    fs = FakeFS(fail={"umount ": "umount: /run/swirlgate-btrfs-top: target is busy"})
    st = snapshots.status(fs, root=tmp_path)
    assert st["errors"] == ["rollback: /run/swirlgate-btrfs-top was left mounted: "
                            "umount: /run/swirlgate-btrfs-top: target is busy"]


def test_status_asks_the_same_commands_once(tmp_path):
    snapper_config(tmp_path)                # configured, so the list is asked for — once
    fs = FakeFS()
    snapshots.status(fs, root=tmp_path)
    lines = [" ".join(c) for c in fs.calls]
    for cmd in ("findmnt -n -o FSTYPE,SOURCE,OPTIONS /",
                f"findmnt -n -o FSTYPE,SOURCE,OPTIONS,TARGET {snapshots.SNAPSHOT_MOUNT}",
                "snapper --jsonout -c root list", "btrfs filesystem usage -b /",
                "btrfs qgroup show /"):
        assert lines.count(cmd) == 1, cmd


# --- the verbs (swirlgate-priv) ------------------------------------------------------------------------

def rollback_priv(tmp_path, monkeypatch, argv, fs, actor_input="admin\n"):
    """Run one rollback verb the way swirlgate-priv does: faked commands, tmp_path as the root, the
    console's database under SWIRLGATE_STATE_DIR, and the actor on stdin like the socket passes it."""
    import io
    from swirlgate import priv
    from swirlgate.apply import Paths
    monkeypatch.setenv("SWIRLGATE_STATE_DIR", str(tmp_path / "console"))
    monkeypatch.setattr("sys.stdin", io.StringIO(actor_input))
    code = priv.main(argv, Paths(tmp_path), fs)
    return code


def audit_rows(tmp_path):
    from swirlgate import db
    conn = db.connect(tmp_path / "console")
    try:
        return [(r["actor"], r["action"], r["detail"]) for r in conn.execute(
            "SELECT * FROM audit ORDER BY id")]
    finally:
        conn.close()


def test_the_rollback_verb_stages_and_audits(tmp_path, monkeypatch, capsys):
    from swirlgate import priv
    fs = FakeFS()
    code = rollback_priv(tmp_path, monkeypatch, ["snapshots-rollback", "3"], fs)
    out = json.loads(capsys.readouterr().out)
    assert code == 0 and out["number"] == 3 and snapshots.OLD_ROOT_RE.match(out["old_root"])
    assert fs.ops and not fs.mounted
    # the audit line says which snapshot and which root it left behind — the whole story of the act
    assert audit_rows(tmp_path) == [("admin", "system.rollback",
                                     f"#3 (2026-11-20 07:15:02) old root {out['old_root']}")]
    assert "snapshots-rollback" in priv.__doc__


def test_the_rollback_verb_refuses_a_post_and_audits_nothing(tmp_path, monkeypatch, capsys):
    fs = FakeFS()
    code = rollback_priv(tmp_path, monkeypatch, ["snapshots-rollback", "4"], fs)
    assert code == 2
    assert "post snapshot" in json.loads(capsys.readouterr().out)["error"]
    assert fs.ops == []
    assert audit_rows(tmp_path) == []                    # a refusal that changed nothing is not an act


def test_the_cancel_verb_needs_no_argument_and_audits(tmp_path, monkeypatch, capsys):
    from swirlgate import priv
    fs = FakeFS()
    snapshots.stage(fs, "3", now=STAMP, root=tmp_path)
    code = rollback_priv(tmp_path, monkeypatch, ["snapshots-rollback-cancel"], fs)
    out = json.loads(capsys.readouterr().out)
    assert code == 0 and out["cancelled"] == 3 and out["old_root"] == OLD
    assert audit_rows(tmp_path) == [("admin", "system.rollback_cancel", f"#{3} old root {OLD}")]
    assert "snapshots-rollback-cancel" in priv.__doc__


def test_the_drop_verb_deletes_and_audits_by_name(tmp_path, monkeypatch, capsys):
    from swirlgate import priv
    fs = rebooted_into()
    rollback_json(tmp_path)
    code = rollback_priv(tmp_path, monkeypatch, ["snapshots-drop-old-root", OLD], fs)
    out = json.loads(capsys.readouterr().out)
    assert code == 0 and out == {"deleted": OLD}
    assert audit_rows(tmp_path) == [("admin", "system.drop_old_root", OLD)]
    assert not (tmp_path / snapshots.ROLLBACK_STATE).exists()   # the record's root is gone with it
    assert "snapshots-drop-old-root" in priv.__doc__


def test_the_actor_falls_back_to_root_when_nobody_is_named(tmp_path, monkeypatch, capsys):
    rollback_priv(tmp_path, monkeypatch, ["snapshots-rollback", "3"], FakeFS(), actor_input="")
    assert audit_rows(tmp_path)[0][0] == "root"


def test_a_verb_says_so_when_the_audit_line_cannot_be_written(tmp_path, monkeypatch, capsys):
    """The rename happened; hiding that would be worse than admitting the log failed."""
    (tmp_path / "console").mkdir()
    (tmp_path / "console" / "swirlgate.db").write_text("not a database")   # connect fails
    code = rollback_priv(tmp_path, monkeypatch, ["snapshots-rollback", "3"], FakeFS())
    out = json.loads(capsys.readouterr().out)
    assert code == 0 and "audit line could not be written" in out["audit"]


def test_the_socket_allows_the_three_verbs_with_their_shapes():
    from swirlgate import privsock
    assert privsock.check_request(b'{"argv": ["snapshots-rollback", "7"]}') == (["snapshots-rollback", "7"], "")
    assert privsock.check_request(b'{"argv": ["snapshots-rollback-cancel"]}') == (["snapshots-rollback-cancel"], "")
    assert privsock.check_request(
        b'{"argv": ["snapshots-drop-old-root", "@rootfs.before-3-20251120-071502"]}') == (
        ["snapshots-drop-old-root", "@rootfs.before-3-20251120-071502"], "")
    for bad in (b'{"argv": ["snapshots-rollback", "7", "8"]}',
                b'{"argv": ["snapshots-rollback-cancel", "7"]}',
                b'{"argv": ["snapshots-drop-old-root"]}',
                b'{"argv": ["snapshots-rollback", "-3"]}'):
        with pytest.raises(privsock.Refused):
            privsock.check_request(bad)
    assert privsock.timeout_for("snapshots-rollback") == 120      # a rename, not an apt run


def test_the_actor_travels_as_input_and_never_the_log():
    """The username rides in the request's input, like the PPPoE password does: the socket's log
    line shows the argv only."""
    from swirlgate import privsock
    argv, text = privsock.check_request(
        b'{"argv": ["snapshots-rollback", "3"], "input": "admin\\n"}')
    assert argv == ["snapshots-rollback", "3"] and text == "admin\n"


# --- swirlgate rollback -----------------------------------------------------------------------------

def rollback_env(monkeypatch, staged=None, done=None):
    """Fake the socket for `swirlgate rollback`: the status read answers with a rollback section, and
    every verb is recorded with the input that carried the actor's name."""
    from swirlgate import privsock
    calls = {"status": {"rollback": {"layout_ok": True, "reason": "", "source": "/dev/sda2",
                                     "staged": staged, "done": done, "old_roots": []}},
             "out": {"number": 3, "snapshot_date": "2026-11-20 07:15:02", "description": "apt",
                     "old_root": OLD, "staged_at": int(STAMP)},
             "code": 0}

    def request(argv, input=""):
        calls.setdefault("verbs", []).append((argv, input))
        if argv == ["snapshots-status"]:
            return 0, json.dumps(calls["status"]), ""
        return calls["code"], json.dumps(calls["out"]), ""
    monkeypatch.setattr(privsock, "request", request)
    monkeypatch.setattr("getpass.getuser", lambda: "admin")
    return calls


def verbs_of(calls):
    return [c for c in calls.get("verbs", []) if c[0] != ["snapshots-status"]]


def test_swirlgate_rollback_asks_before_it_stages(monkeypatch, capsys):
    from swirlgate import cli
    calls = rollback_env(monkeypatch)
    monkeypatch.setattr("builtins.input", lambda prompt="": "n")
    assert cli.main(["rollback", "3"]) == 2
    out = capsys.readouterr().out
    assert "roll the operating system back to snapshot #3" in out
    assert "swirlgate rollback --cancel" in out                 # the way back is said up front
    assert verbs_of(calls) == []                               # nothing was asked of the helper


def test_swirlgate_rollback_yes_stages_through_the_socket_and_says_reboot(monkeypatch, capsys):
    calls = rollback_env(monkeypatch)
    assert cli.main(["rollback", "3", "--yes"]) == 0
    assert verbs_of(calls) == [(["snapshots-rollback", "3"], "admin\n")]   # the actor rides along
    out = capsys.readouterr().out
    assert "staged: snapshot #3 will boot in place of the current system" in out
    assert OLD in out and "reboot to finish it" in out


def test_swirlgate_rollback_warns_about_a_stage_that_is_already_in_place(monkeypatch, capsys):
    rollback_env(monkeypatch, staged={"number": 9})
    monkeypatch.setattr("builtins.input", lambda prompt="": "")
    assert cli.main(["rollback", "3"]) == 2
    out = capsys.readouterr().out
    assert "already staged" in out and "#9" in out


def test_swirlgate_rollback_cancel_asks_then_cancels(monkeypatch, capsys):
    calls = rollback_env(monkeypatch, staged={"number": 3})
    monkeypatch.setattr("builtins.input", lambda prompt="": "y")
    assert cli.main(["rollback", "--cancel"]) == 0
    assert verbs_of(calls) == [(["snapshots-rollback-cancel"], "admin\n")]
    out = capsys.readouterr().out          # one readout: capsys empties what it gave
    assert "cancel the staged rollback (to snapshot #3)" in out    # the question names the stage
    assert "cancelled" in out


def test_swirlgate_rollback_alone_is_still_the_config_rollback(monkeypatch, tmp_path):
    """A bare `swirlgate rollback` is the config rollback: README and docs/install.md teach
    `swirlgate apply FILE` then `swirlgate rollback`, and the OS rollback needs a number or --cancel."""
    from swirlgate import apply, priv
    monkeypatch.setattr("os.geteuid", lambda: 0)
    monkeypatch.setattr(priv, "_audit", lambda *a, **k: True)

    class Pending(apply.Paths):                 # it rolls back a change waiting for its confirmation
        def __init__(self, *a, **k):
            super().__init__(tmp_path)
    monkeypatch.setattr(apply, "Paths", Pending)
    monkeypatch.setattr(apply, "read_state", lambda paths: {"state": "pending"})
    Pending().pending.parent.mkdir(parents=True, exist_ok=True)
    Pending().pending.write_text("")
    seen = []
    monkeypatch.setattr(apply, "rollback", lambda paths, *a, **k: seen.append(paths) or {"state": "idle", "failures": [], "removed": []})
    assert cli.main(["rollback"]) == 0
    assert seen


def test_swirlgate_rollback_refuses_a_number_together_with_cancel(monkeypatch, capsys):
    rollback_env(monkeypatch)
    assert cli.main(["rollback", "3", "--cancel", "--yes"]) == 2
    assert "--cancel takes no snapshot number" in capsys.readouterr().err


def test_swirlgate_rollback_without_a_terminal_to_answer_is_a_no(monkeypatch, capsys):
    """`swirlgate rollback 3 < /dev/null` must not stage a rollback: an unanswered question is the
    default, which is N."""
    calls = rollback_env(monkeypatch)

    def no_input(prompt=""):
        raise EOFError
    monkeypatch.setattr("builtins.input", no_input)
    assert cli.main(["rollback", "3"]) == 2
    assert verbs_of(calls) == []
    assert "left as it was" in capsys.readouterr().out


def test_swirlgate_rollback_refuses_a_number_that_is_not_one(monkeypatch, capsys):
    rollback_env(monkeypatch)
    for bad in ("0", "seven"):
        assert cli.main(["rollback", bad, "--yes"]) == 2
    assert "snapshot number" in capsys.readouterr().err


def test_swirlgate_rollback_passes_on_the_helpers_refusal(monkeypatch, capsys):
    calls = rollback_env(monkeypatch)
    calls["code"] = 2
    calls["out"] = {"error": "#4 is a post snapshot (its pre is #3): roll back to the pre, not the post"}
    assert cli.main(["rollback", "4", "--yes"]) == 2
    assert "post snapshot" in capsys.readouterr().err


def test_swirlgate_rollback_says_so_when_the_helper_cannot_be_reached(monkeypatch, capsys):
    from swirlgate import cli, privsock
    monkeypatch.setattr(privsock, "request", lambda argv, input="": (1, "", "the root helper is not reachable\n"))
    monkeypatch.setattr("getpass.getuser", lambda: "admin")
    assert cli.main(["rollback", "3", "--yes"]) == 1
    assert "root helper is not reachable" in capsys.readouterr().err


# --- the verb and the CLI --------------------------------------------------------------------------

def test_the_verb_prints_the_same_dict_the_checks_are_built_from(tmp_path, capsys):
    """The console and doctor read the same answer, so the verb's shape is the contract."""
    from swirlgate import doctor, priv, privsock
    from swirlgate.apply import Paths
    snapper_config(tmp_path)
    assert priv.main(["snapshots-status"], Paths(tmp_path), btrfs_run()) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["root_fs"]["subvol"] == "/@" and [s["number"] for s in out["snapshots"]] == [3, 4, 5]
    assert doctor.check_snapshots(tmp_path, out).level == "ok"
    assert "snapshots-status" in privsock.SIMPLE_VERBS       # read-only, viewer allowed like crowdsec-status
    assert "snapshots-status" in priv.__doc__


def test_the_verb_needs_no_arguments_and_the_socket_allows_it():
    from swirlgate import privsock
    assert privsock.check_request(b'{"argv": ["snapshots-status"]}\n', read_only=True) == (["snapshots-status"], "")
    assert privsock.timeout_for("snapshots-status") == 120


def test_swirlgate_snapshots_prints_the_table_from_the_helpers_answer(tmp_path, monkeypatch, capsys):
    """swirlgate snapshots is the verb's answer as a table, not as JSON: the admin reads it."""
    from swirlgate import cli, privsock
    snapper_config(tmp_path)
    st = snapshots.status(btrfs_run(), root=tmp_path)
    monkeypatch.setattr(privsock, "request",
                        lambda argv, input="": (0, json.dumps(st) + "\n", ""))
    assert cli.main(["snapshots"]) == 0
    text = capsys.readouterr().out
    assert "root      btrfs on /dev/nvme0n1p2 subvolume /@" in text
    assert "snapshots 3, newest #5 single 2026-11-21 00:00:00" in text


def test_swirlgate_snapshots_says_what_the_helper_said_when_it_cannot_answer(monkeypatch, capsys):
    from swirlgate import cli, privsock
    monkeypatch.setattr(privsock, "request",
                        lambda argv, input="": (1, "", "the root helper is not reachable\n"))
    assert cli.main(["snapshots"]) == 1
    err = capsys.readouterr().err
    assert "root helper is not reachable" in err


def test_swirlgate_snapshots_passes_on_an_answer_that_is_not_json(monkeypatch, capsys):
    from swirlgate import cli, privsock
    monkeypatch.setattr(privsock, "request", lambda argv, input="": (0, "snapper: nope\n", ""))
    assert cli.main(["snapshots"]) == 0
    assert capsys.readouterr().out == "snapper: nope\n"


# --- the CLI table ---------------------------------------------------------------------------------

def test_the_table_names_every_part_of_a_btrfs_box(tmp_path):
    snapper_config(tmp_path)
    st = snapshots.status(btrfs_run(), root=tmp_path)
    text = snapshots.table(st)
    assert "root      btrfs on /dev/nvme0n1p2 subvolume /@" in text
    assert "snapper   keep 10/4 (important), space limit 0.1, free limit 0.2, timeline off" in text
    assert "snapshots 3, newest #5 single 2026-11-21 00:00:00" in text
    assert "space     232.8 GiB device, 8.4 GiB used (4%), free 221.7 GiB, quotas on" in text


def test_the_table_of_an_ext4_box_says_what_is_missing(tmp_path):
    st = snapshots.status(run_with(findmnt=FINDMNT_EXT4), root=tmp_path)
    text = snapshots.table(st)
    assert text.startswith("root      ext4 on /dev/sda2")
    assert "no root configuration: apt upgrades are not snapshotted" in text
    assert "snapshots 0, none" in text
    assert "space" not in text and "error" not in text


def test_the_table_prints_its_errors_as_lines(tmp_path):
    snapper_config(tmp_path)                      # configured, but neither command is installed
    st = snapshots.status(run_with(findmnt=FINDMNT_BTRFS), root=tmp_path)
    text = snapshots.table(st)
    assert text.count("error     ") == 2
    assert "snapper: command not found" in text and "btrfs: command not found" in text


# What snapper 0.10.6 on Debian 13 prints (dev/NOTES-btrfs.md): hyphenated keys,
# `userdata` null, snapshot 0 is "current".
REAL_LIST = """{"root": [
 {"subvolume": "/", "number": 0, "default": false, "active": false, "type": "single", "pre-number": null,
  "date": "", "user": "root", "used-space": null, "cleanup": "", "description": "current", "userdata": null},
 {"subvolume": "/", "number": 1, "default": false, "active": false, "type": "pre", "pre-number": null,
  "date": "2026-11-22 20:49:49", "user": "root", "used-space": null, "cleanup": "number",
  "description": "apt", "userdata": null},
 {"subvolume": "/", "number": 2, "default": false, "active": false, "type": "post", "pre-number": 1,
  "date": "2026-11-22 20:49:50", "user": "root", "used-space": null, "cleanup": "number",
  "description": "apt", "userdata": null}]}"""


def test_parse_snapshots_real_snapper_0_10_output():
    snaps = snapshots.parse_snapshots(REAL_LIST)
    assert [s["number"] for s in snaps] == [1, 2]
    assert snaps[1]["type"] == "post" and snaps[1]["pre_number"] == "1"
    assert snaps[0]["important"] is False and snaps[0]["description"] == "apt"


def test_layout_hands_mount_the_device_not_findmnts_subvolume_form():
    """findmnt prints `/dev/sda3[/@rootfs]` for a btrfs subvolume mount (Debian 13);
    `mount` needs `/dev/sda3`."""
    def run(argv):
        if argv[:2] == ["findmnt", "-n"] and argv[-1] == "/":
            return subprocess.CompletedProcess(argv, 0, "btrfs /dev/sda3[/@rootfs] rw,subvolid=256,subvol=/@rootfs\n", "")
        if argv[:2] == ["findmnt", "-n"]:
            return subprocess.CompletedProcess(argv, 0, "btrfs /dev/sda3[/@snapshots] rw,subvolid=258,subvol=/@snapshots /.snapshots\n", "")
        return subprocess.CompletedProcess(argv, 0, "", "")
    lay = snapshots.layout(run)
    assert lay["ok"] and lay["source"] == "/dev/sda3"


def test_layout_is_still_ok_while_a_rollback_is_staged():
    """After the rename findmnt reports the running root under its new name (Debian 13);
    cancel and status must still accept the layout."""
    def run(argv):
        if argv[:2] == ["findmnt", "-n"] and argv[-1] == "/":
            return subprocess.CompletedProcess(argv, 0, "btrfs /dev/sda3[/@rootfs.before-11-20251123-012445] "
                                               "rw,subvolid=256,subvol=/@rootfs.before-11-20251123-012445\n", "")
        if argv[:2] == ["findmnt", "-n"]:
            return subprocess.CompletedProcess(argv, 0, "btrfs /dev/sda3[/@snapshots] rw,subvolid=258,subvol=/@snapshots /.snapshots\n", "")
        return subprocess.CompletedProcess(argv, 0, "", "")
    assert snapshots.layout(run)["ok"]


def test_a_post_snapshot_is_refused_without_the_staging_text(monkeypatch, capsys):
    """`swirlgate rollback <a post>` prints only the refusal, not the "roll the operating system back …
    can be cancelled" text, and asks nothing of the helper."""
    calls = rollback_env(monkeypatch)
    calls["status"]["snapshots"] = [{"number": 4, "type": "post", "pre_number": 3}]
    assert cli.main(["rollback", "4", "--yes"]) == 2
    out, err = capsys.readouterr()
    assert "#4 is a post snapshot (its pre is #3)" in err
    assert "roll the operating system back" not in out and "can be cancelled" not in out
    assert verbs_of(calls) == []
