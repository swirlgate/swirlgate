"""Backups to a USB disk or an NFS share: the settings, the mount, a target that means harm, the result that is kept, and
the sandbox of the service that does it."""
import configparser
import errno
import json
import os
import signal
import stat
import subprocess
import tarfile
from pathlib import Path

import pytest

from swirlgate import apply, backup, backup_target, config, doctor, mcp, notify, priv
from swirlgate.modules import backup as module
from tests.conftest import EXAMPLE
from tests.test_backup import box
from tests.test_mcp_tools import Priv, ctx

UUID = "0b2c6a52-6c1e-4d1f-9a57-3f0e6c1d2b3a"
USB = f'\n[backup]\ntarget = "usb"\nusb_uuid = "{UUID}"\n'
NFS = '\n[backup]\ntarget = "nfs"\nnfs_server = "nas.example.org"\nnfs_export = "/export/backup"\n'
UNIT = Path(__file__).parent.parent / "packaging/systemd/swirlgate-backup.service"
NOW = 1_700_000_000
DAY = 86400


def errors(section):
    return {e.path: e.message for e in config.loads(EXAMPLE.read_text() + "\n[backup]\n" + section)[1]}


# The settings

@pytest.mark.parametrize("section, path, other", [
    ('dir = "/srv/b"\ntarget = "usb"\nusb_uuid = "%s"\n' % UUID, "backup.dir", "backup.target"),
    ('target = "usb"\nusb_uuid = "%s"\nnfs_server = "nas"\n' % UUID, "backup.nfs_server", "backup.target"),
    ('target = "nfs"\nnfs_server = "nas"\nnfs_export = "/x"\nusb_uuid = "%s"\n' % UUID, "backup.usb_uuid", "backup.target"),
    ('dir = "/srv/b"\nusb_uuid = "%s"\n' % UUID, "backup.usb_uuid", "backup.target"),
    ('dir = "/srv/b"\nfolder = "gw"\n', "backup.folder", "backup.target"),
])
def test_two_places_at_once_are_refused_with_both_named(section, path, other):
    got = errors(section)
    assert list(got) == [path] and other in got[path]


@pytest.mark.parametrize("section, path", [
    ("keep = 3\n", "backup.dir"),
    ('target = "smb"\n', "backup.target"),
    ('target = "usb"\n', "backup.usb_uuid"),
    ('target = "nfs"\nnfs_server = "nas"\n', "backup.nfs_export"),
    ('target = "usb"\nusb_uuid = "/dev/sdb1"\n', "backup.usb_uuid"),
    ('target = "nfs"\nnfs_server = "-o x"\nnfs_export = "/x"\n', "backup.nfs_server"),
    ('target = "nfs"\nnfs_server = "nas"\nnfs_export = "/x,exec"\n', "backup.nfs_export"),
    ('target = "nfs"\nnfs_server = "nas"\nnfs_export = "/x/../y"\n', "backup.nfs_export"),
    ('target = "usb"\nusb_uuid = "%s"\nfolder = "a/b"\n' % UUID, "backup.folder"),
    ('target = "usb"\nusb_uuid = "%s"\nfolder = ".."\n' % UUID, "backup.folder"),
])
def test_what_is_missing_or_malformed_is_named(section, path):
    assert list(errors(section)) == [path]


@pytest.mark.parametrize("section", [USB, NFS, USB.replace(UUID, "4A21-9C07") + 'folder = "gw.1"\n',
                                     NFS.replace("nas.example.org", "2001:db8::5")])
def test_a_target_survives_being_written_out(section):
    cfg, bad = config.loads(EXAMPLE.read_text() + section)
    assert bad == [] and cfg.backup.dir is None
    assert config.loads(config.dumps(cfg))[0].backup == cfg.backup


# The mount

def disk(name="sdb1", uuid=UUID, fstype="ext4", mountpoints=(None,), **more):
    return {"name": name, "path": f"/dev/{name}", "pkname": "sdb", "fstype": fstype, "uuid": uuid, "label": None, "size": 1000,
            "model": None, "tran": None, "hotplug": False, "rm": False, "mountpoints": list(mountpoints)} | more


STICK = disk("sdb", None, None, tran="usb", hotplug=True, model="Flash", pkname=None)


class Box:
    """Stands for lsblk, mount and umount. A mount puts the directory `stick` where the mount point is."""

    def __init__(self, tmp_path, devices=None):
        self.devices = [STICK, disk()] if devices is None else devices
        self.stick, self.point = tmp_path / "stick", tmp_path / "point"
        self.away = tmp_path / "empty"
        self.stick.mkdir()
        self.point.mkdir()
        self.calls, self.code, self.stderr, self.pretend = [], 0, "", False

    def __call__(self, argv):
        self.calls.append(argv)
        if argv[0] == "lsblk":
            return subprocess.CompletedProcess(argv, 0, json.dumps({"blockdevices": self.devices}), "")
        if argv[0] == "mount" and not self.code and not self.pretend:
            self.point.rename(self.away)
            self.stick.rename(self.point)
        if argv[0] == "umount" and self.away.exists():
            self.point.rename(self.stick)
            self.away.rename(self.point)
        return subprocess.CompletedProcess(argv, self.code if argv[0] == "mount" else 0, "", self.stderr)

    def names(self):
        return sorted(c[0] for c in self.calls)


@pytest.fixture
def usb(tmp_path, monkeypatch):
    b = Box(tmp_path)
    monkeypatch.setenv("RUNTIME_DIRECTORY", str(b.point))
    b.root = box(tmp_path)
    b.conf = {"target": "usb", "usb_uuid": UUID, "folder": None}

    def go(keep=14, now=NOW, **conf):
        return backup_target.run(b.conf | conf, b.root, "gw", keep, now, run=b, point=b.point)
    b.go = go
    return b


def test_an_archive_lands_in_the_hosts_folder_and_the_disk_is_let_go(usb):
    out = usb.go()
    folder = usb.stick / "gw"
    (made,) = folder.iterdir()
    assert out["archive"] == f"gw/{made.name}" and backup.archive_pattern("gw").match(made.name)
    assert made.stat().st_mode & 0o777 == 0o600 and out["archives"][0]["size"] == made.stat().st_size
    with tarfile.open(made) as tar:
        assert "etc/swirlgate/wireguard/wg0.key" in tar.getnames()
    assert usb.names() == ["lsblk", "mount", "umount"] and list(usb.point.iterdir()) == []


def test_the_mount_options_let_nothing_on_the_target_act(tmp_path):
    for fstype in backup_target.FILESYSTEMS:
        b = lambda argv, f=fstype: subprocess.CompletedProcess(argv, 0, json.dumps({"blockdevices": [disk(fstype=f)]}), "")  # noqa: E731
        argv = backup_target.mount_argv({"target": "usb", "usb_uuid": UUID}, Path("/mnt"), b)
        opts = argv[argv.index("-o") + 1].split(",")
        assert argv[:4] == ["mount", "-w", "-t", fstype] and argv[-2:] == ["/dev/sdb1", "/mnt"]
        assert {"nosuid", "nodev", "noexec", "nosymfollow", "errors=remount-ro"} <= set(opts)
    nfs = {"target": "nfs", "nfs_server": "2001:db8::5", "nfs_export": "/export/backup"}
    argv = backup_target.mount_argv(nfs, Path("/mnt"), None)
    opts = argv[argv.index("-o") + 1].split(",")
    assert {"nosuid", "nodev", "noexec", "soft", "vers=4.1", "retry=0"} <= set(opts) and "hard" not in opts
    assert argv[-2:] == ["[2001:db8::5]:/export/backup", "/mnt"]


@pytest.mark.parametrize("devices, says", [
    ([STICK], "is not plugged in"),
    ([disk(), disk("sdc1")], "2 filesystems have the UUID"),
    ([disk(fstype="ntfs")], "has the filesystem ntfs"),
    ([disk(fstype="btrfs")], "has the filesystem btrfs"),
    ([disk(mountpoints=["/"])], "already mounted on this box, at /"),
])
def test_a_disk_that_cannot_be_used_is_one_clear_line_and_nothing_is_mounted(usb, devices, says):
    usb.devices = devices
    with pytest.raises(backup.BackupError, match=says):
        usb.go()
    assert usb.names() == ["lsblk"]


def test_a_refused_mount_tells_the_first_line_of_the_reason_and_writes_nothing(usb):
    usb.code, usb.stderr = 32, "\nmount: \x1b[31mbad superblock\nmore\n"
    with pytest.raises(backup.BackupError) as e:
        usb.go()
    assert "bad superblock" in str(e.value) and "\x1b" not in str(e.value) and "more" not in str(e.value)
    assert list(usb.point.iterdir()) == [] and list(usb.stick.iterdir()) == []


def test_a_server_without_the_version_asked_for_is_told_as_that(usb):
    """mount.nfs says "Protocol not supported" when the server offers none of the versions it may use."""
    conf = {"target": "nfs", "nfs_server": "192.0.2.9", "nfs_export": "/backup", "folder": None}
    usb.code, usb.stderr = 32, "mount.nfs: Protocol not supported for 192.0.2.9:/backup on /run/x\n"
    with pytest.raises(backup.BackupError, match=r"Protocol not supported.*offers no NFS version 4\.1"):
        with backup_target.mounted(conf, usb.point, usb):
            pass
    usb.conf, usb.stderr = usb.conf, "mount: Protocol not supported\n"
    with pytest.raises(backup.BackupError) as e:
        usb.go()
    assert "NFS" not in str(e.value)


def test_a_mount_that_did_not_happen_never_sends_the_archive_to_the_boxs_own_disk(usb):
    usb.pretend = True
    with pytest.raises(backup.BackupError, match="is not mounted"):
        usb.go()
    assert list(usb.point.iterdir()) == []


def test_a_server_that_does_not_answer(usb):
    (usb.root / "usr/sbin").mkdir(parents=True)
    (usb.root / backup_target.MOUNT_NFS).write_text("")
    conf = {"target": "nfs", "nfs_server": "nas.example.org", "nfs_export": "/export/backup"}

    def run(argv):
        raise subprocess.TimeoutExpired(argv, 1)
    with pytest.raises(backup.BackupError, match="the NFS share nas.example.org:/export/backup did not answer"):
        backup_target.run(conf, usb.root, "gw", 3, NOW, run=run, point=usb.point)


def test_nfs_without_its_client_and_a_run_from_a_shell_are_refused_before_any_mount(usb, monkeypatch):
    with pytest.raises(backup.BackupError, match="NFS client is not installed"):
        usb.go(target="nfs")
    monkeypatch.delenv("RUNTIME_DIRECTORY")
    with pytest.raises(backup.BackupError, match="systemctl start swirlgate-backup.service"):
        usb.go()
    assert usb.calls == []


# A target that means harm

def test_only_this_boxs_own_plain_files_are_pruned(usb, tmp_path):
    outside = tmp_path / "outside"
    outside.write_text("precious")
    folder = usb.stick / "gw"
    folder.mkdir()
    link, pipe, sub = (folder / f"swirlgate-gw-2001010{i}-000000.tar.gz" for i in (1, 2, 3))
    link.symlink_to(outside)
    os.mkfifo(pipe)
    sub.mkdir()
    for other in ("swirlgate-gw-2-20010101-000000.tar.gz", "swirlgate-gw-20010101-000000.tar.gz.bak", "notes \x1b[31m.txt"):
        (folder / other).write_text("not ours")
    for i in range(4):
        out = usb.go(keep=2, now=NOW + i * DAY)
    assert outside.read_text() == "precious" and link.is_symlink() and pipe.exists() and sub.is_dir()
    assert len([p for p in folder.iterdir() if p.is_file() and p.read_bytes() == b"not ours"]) == 3
    assert len(out["archives"]) == 2 and len(out["pruned"]) == 1
    assert [a["name"] for a in out["archives"]] == sorted((a["name"] for a in out["archives"]), reverse=True)


def test_names_from_the_future_cannot_push_out_the_archive_just_written(usb):
    folder = usb.stick / "gw"
    folder.mkdir()
    for y in (2990, 2991):
        (folder / f"swirlgate-gw-{y}0101-000000.tar.gz").write_text("")
    out = usb.go(keep=1)
    assert [a["name"] for a in out["archives"]] == [Path(out["archive"]).name] == [p.name for p in folder.iterdir()]


@pytest.mark.parametrize("plant", ["link", "file"])
def test_a_folder_that_is_not_a_directory_is_refused(usb, tmp_path, plant):
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    if plant == "link":
        (usb.stick / "gw").symlink_to(elsewhere)
    else:
        (usb.stick / "gw").write_text("")
    with pytest.raises(backup.BackupError, match="not a plain directory"):
        usb.go()
    assert list(elsewhere.iterdir()) == [] and usb.names()[-1] == "umount"


def test_a_folder_with_endless_names_ends(usb, monkeypatch):
    monkeypatch.setattr(backup_target, "MAX_ENTRIES", 5)
    (usb.stick / "gw").mkdir()
    for i in range(6):
        (usb.stick / "gw" / str(i)).write_text("")
    with pytest.raises(backup.BackupError, match="more than 5 entries"):
        usb.go()


def test_a_full_disk_leaves_no_partial_file_and_prunes_nothing(usb, monkeypatch):
    usb.go(keep=1)
    before = list((usb.stick / "gw").iterdir())

    def full(fd):
        raise OSError(errno.ENOSPC, "No space left on device")
    monkeypatch.setattr(backup_target.os, "fsync", full)
    with pytest.raises(backup.BackupError, match="the backup disk is full"):
        usb.go(keep=1, now=NOW + DAY)
    assert list((usb.stick / "gw").iterdir()) == before


@pytest.mark.parametrize("error, fails", [(errno.EIO, True), (errno.EINVAL, False), (errno.EOPNOTSUPP, False)])
def test_no_old_archive_goes_before_the_new_name_is_on_the_disk(usb, monkeypatch, error, fails):
    old = Path(usb.go(keep=1)["archive"]).name
    fsync = os.fsync

    def failing(fd):
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError(error, os.strerror(error))
        fsync(fd)
    monkeypatch.setattr(backup_target.os, "fsync", failing)
    if fails:
        with pytest.raises(backup.BackupError, match="input/output error"):
            usb.go(keep=1, now=NOW + DAY)
    else:
        usb.go(keep=1, now=NOW + DAY)
    assert (usb.stick / "gw" / old).exists() is fails


def test_a_file_of_the_box_that_cannot_be_read_is_not_blamed_on_the_disk(usb, monkeypatch):
    def unreadable(tar, root):
        raise PermissionError(errno.EACCES, "Permission denied", str(root / "etc/swirlgate/x"))
    monkeypatch.setattr(backup, "_write", unreadable)
    with pytest.raises(PermissionError):
        usb.go()


def test_what_an_interrupted_run_left_is_cleared_and_another_boxs_is_not(usb):
    folder = usb.stick / "gw"
    folder.mkdir()
    mine, other = folder / ".swirlgate-gw-0123456789abcdef.partial", folder / ".swirlgate-gw2-0123456789abcdef.partial"
    mine.write_text("")
    other.write_text("")
    usb.go()
    assert not mine.exists() and other.exists()


def test_the_disks_the_page_offers():
    devices = [STICK, disk(label="BACK\x1b[31mUP"), disk("sdb2", "AAAA-BBBB", "ntfs"), disk("sdb3", "CCCC-DDDD", "vfat", ["/mnt"]),
               disk("sdb4", "1111-2222", "vfat"), disk("sdb5", "1111-2222", "vfat"),
               disk("sda1", "EEEE-FFFF", "vfat", pkname="sda"), disk("sda", None, None, pkname=None)]
    got = backup_target.disks(lambda argv: subprocess.CompletedProcess(argv, 0, json.dumps({"blockdevices": devices}), ""))
    assert [(d["uuid"], d["problem"]) for d in got] == [
        (UUID, None), ("AAAA-BBBB", "filesystem"), ("CCCC-DDDD", "mounted"), ("1111-2222", "twice"), ("1111-2222", "twice")]
    assert got[0]["model"] == "Flash" and "\x1b" not in got[0]["label"]
    for answer in ("", "[]", '{"blockdevices": null}'):
        assert backup_target.disks(lambda argv, a=answer: subprocess.CompletedProcess(argv, 0, a, "")) == []


def test_a_label_that_is_not_utf_8_hides_no_disk(monkeypatch, tmp_path):
    lsblk = tmp_path / "lsblk"
    raw = json.dumps({"blockdevices": [STICK, disk(label="B@CK")]}).encode().replace(b"@", b"\x8e")
    (tmp_path / "out").write_bytes(raw)
    lsblk.write_text(f"#!/bin/sh\ncat {tmp_path}/out\n")
    lsblk.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ['PATH']}")
    for run in (apply.system_run, doctor._system_run, backup_target._system_run):
        assert [d["uuid"] for d in backup_target.disks(run)] == [UUID]
        assert backup_target.find_disk(UUID, run) == ("/dev/sdb1", "ext4")


# The result that is kept, and who hears of it

@pytest.fixture
def nightly(tmp_path, monkeypatch):
    """[backup] applied for a USB disk; `target.fails` is what the run dies of."""
    root = box(tmp_path)
    cfg = config.loads(EXAMPLE.read_text() + USB)[0]
    (root / "etc/swirlgate/swirlgate.toml").write_text(EXAMPLE.read_text() + USB)
    applied(root, USB)

    class Night:
        fails, told = None, []

        def __call__(self, now):
            return backup.run_scheduled(root, now, emit=lambda *a, **kw: self.told.append(a) or True)

        def state(self):
            return backup.read_state(root, backup.target_id(cfg.backup))
    night = Night()
    night.root, night.told = root, []

    def run(conf, root, host, keep, now):
        if night.fails:
            raise night.fails
        n = backup.name(host, now)
        return {"archive": f"gw/{n}", "pruned": [], "archives": [{"name": n, "size": 5, "at": int(now)}]}
    monkeypatch.setattr(backup_target, "run", run)
    return night


def test_a_failure_is_kept_and_told_and_so_is_the_first_good_run_after_it(nightly):
    nightly(NOW)
    assert nightly.told == [] and nightly.state()["last"]["ok"] is True and nightly.state()["good"] == NOW
    nightly.fails = backup.BackupError("the backup disk is full")
    with pytest.raises(backup.BackupError):
        nightly(NOW + DAY)
    st = nightly.state()
    assert st["last"] == {"at": NOW + DAY, "ok": False, "error": "the backup disk is full", "archive": None}
    assert st["good"] == NOW and len(st["archives"]) == 1
    (event, severity, title, text), = nightly.told
    assert (event, severity) == ("system", "warn") and "the backup disk is full" in text
    with pytest.raises(backup.BackupError):
        nightly(NOW + 2 * DAY)
    assert len(nightly.told) == 1                # the second failing night in a row is not told again
    nightly.fails = None
    nightly(NOW + 3 * DAY)
    assert [t[1] for t in nightly.told] == ["warn", "info"]
    nightly(NOW + 4 * DAY)
    assert len(nightly.told) == 2


def test_a_run_that_was_killed_in_between_does_not_lose_the_good_news(nightly):
    nightly.fails = backup.BackupError("the backup disk is full")
    with pytest.raises(backup.BackupError):
        nightly(NOW)
    nightly.fails = SystemExit()                 # as good as SIGKILL: nothing after the first line of the state is written
    with pytest.raises(SystemExit):
        nightly(NOW + DAY)
    assert nightly.state()["last"]["ok"] is None and len(nightly.told) == 1
    nightly.fails = None
    nightly(NOW + 2 * DAY)
    assert [t[2] for t in nightly.told] == ["The backup failed", "The backup works again"]


def test_a_state_an_older_version_wrote_still_says_that_the_last_run_failed(nightly):
    nightly.fails = backup.BackupError("the backup disk is full")
    with pytest.raises(backup.BackupError):
        nightly(NOW)
    path = nightly.root / str(backup.STATE_PATH)[1:]
    st = json.loads(path.read_text())
    del st["failing"]
    path.write_text(json.dumps(st))
    nightly.fails = None
    nightly(NOW + DAY)
    assert nightly.told[-1][2] == "The backup works again"


def test_nothing_is_written_to_the_boxs_own_disk_when_the_target_fails(nightly):
    nightly.fails = backup.BackupError("the backup disk is not plugged in")
    with pytest.raises(backup.BackupError):
        nightly(NOW)
    assert not [p for p in nightly.root.rglob("*") if ".tar.gz" in p.name or "partial" in p.name]


def test_a_run_that_is_stopped_says_so(nightly, monkeypatch):
    def hang(*a):
        os.kill(os.getpid(), signal.SIGTERM)
        raise AssertionError("the signal did not end the run")
    monkeypatch.setattr(backup_target, "run", hang)
    before = signal.getsignal(signal.SIGTERM)
    with pytest.raises(backup.BackupError, match="stopped before it was done"):
        nightly(NOW)
    assert nightly.state()["last"]["ok"] is False and len(nightly.told) == 1
    assert signal.getsignal(signal.SIGTERM) == before


def test_the_result_of_another_target_says_nothing_about_this_one(nightly):
    nightly(NOW)
    assert backup.read_state(nightly.root, "usb:another/") == {}
    (nightly.root / str(backup.STATE_PATH)[1:]).write_text("[]")
    assert backup.read_state(nightly.root) == {}


def test_the_message_fits_the_channels_event_classes():
    assert "system" in config.NOTIFY_EVENTS and {"warn", "info"} <= set(config.NOTIFY_SEVERITIES) and notify.emit


def look(night, devices=None, active="inactive", now=NOW + 3600):
    def run(argv):
        out = json.dumps({"blockdevices": [disk()] if devices is None else devices}) if argv[0] == "lsblk" else active + "\n"
        return subprocess.CompletedProcess(argv, 0, out, "")
    return doctor.check_backup(night.root, run, now)


def test_the_doctor_on_a_target(nightly):
    assert look(nightly).level == "warn" and "no backup has reached this target yet" in look(nightly).detail
    nightly(NOW)
    c = look(nightly)
    assert c.level == "ok" and "1 archive(s)" in c.detail and "1 hour(s)" in c.detail
    assert look(nightly, now=NOW + backup.STALE_AFTER_S).level == "ok"
    late = look(nightly, now=NOW + backup.STALE_AFTER_S + 1)
    assert late.level == "warn" and "3 days old" in late.detail
    away = look(nightly, devices=[])
    assert away.level == "warn" and "not plugged in" in away.detail and away.key == "backup:disk"
    nightly.fails = backup.BackupError("the backup disk is full")
    with pytest.raises(backup.BackupError):
        nightly(NOW + DAY)
    assert "the last run failed: the backup disk is full" in look(nightly).detail


@pytest.mark.parametrize("error, tried", [(errno.EACCES, 3), (errno.EIO, 1)])
def test_a_share_that_forbids_deleting_still_gets_good_backups(usb, monkeypatch, error, tried):
    for day in range(3):
        usb.go(keep=9, now=NOW + day * DAY)
    calls = []

    def no(top, entry):
        calls.append(entry.name)
        raise OSError(error, os.strerror(error))
    monkeypatch.setattr(backup_target.safefs, "unlink_entry", no)
    out = usb.go(keep=1, now=NOW + 3 * DAY)
    assert len(calls) == tried and out["pruned"] == [] and len(out["archives"]) == 4 == len(list((usb.stick / "gw").iterdir()))
    assert os.strerror(error) in out["warning"] and calls[0] in out["warning"]


def test_what_could_not_be_deleted_is_a_warning_of_a_good_run(nightly, monkeypatch):
    ran = backup_target.run
    monkeypatch.setattr(backup_target, "run", lambda *a: ran(*a) | {"warning": f"old files stay ({a[4]})"})
    for now in (NOW, NOW + DAY):
        nightly(now)
        st, c = nightly.state(), look(nightly, now=now + 3600)
        assert st["last"]["ok"] is True and st["good"] == now and nightly.told == []
        assert c.level == "warn" and f"old files stay ({now})" in c.detail and c.key == "backup:prune"
    monkeypatch.setattr(backup_target, "run", ran)
    nightly(NOW + 2 * DAY)
    assert look(nightly, now=NOW + 2 * DAY).level == "ok"


def test_the_doctor_misses_the_drop_in_that_opens_the_place(nightly):
    nightly(NOW)
    drop_in = nightly.root / str(module.PLACE_DROP_IN)[1:]
    drop_in.unlink()
    c = look(nightly)
    assert (c.level, c.key) == ("warn", "backup:drop-in") and "swirlgate-priv reactivate" in c.fix
    (nightly.root / str(backup.PATH)[1:]).unlink()         # nothing rendered at all: nothing runs at night either
    assert "drop-in" not in look(nightly).key


def test_the_doctor_tells_a_killed_run_from_one_that_goes_on(nightly):
    nightly(NOW)
    path = nightly.root / str(backup.STATE_PATH)[1:]
    st = json.loads(path.read_text())
    st["last"]["ok"] = None
    path.write_text(json.dumps(st))
    assert "did not finish" in look(nightly).detail and look(nightly, active="activating").level == "ok"


def test_the_doctor_misses_the_nfs_client(tmp_path):
    root = box(tmp_path)
    (root / "etc/swirlgate/swirlgate.toml").write_text(EXAMPLE.read_text() + NFS)
    c = doctor.check_backup(root, lambda argv: subprocess.CompletedProcess(argv, 0, "", ""), NOW)
    assert "the NFS client is not installed" in c.detail and "addon-install nfs-client" in c.fix


def test_the_doctor_names_an_rpcbind_that_listens(tmp_path):
    root = box(tmp_path)
    (root / "etc/swirlgate/swirlgate.toml").write_text(EXAMPLE.read_text() + NFS)
    (root / "usr/sbin").mkdir(parents=True)
    (root / backup_target.MOUNT_NFS).write_text("")

    def look(**answers):
        return doctor.check_backup(root, lambda argv: subprocess.CompletedProcess(
            argv, 0, answers.get(argv[1].replace("-", "_"), "") if argv[2].startswith("rpcbind") else "", ""), NOW)
    assert "port 111" in look(is_enabled="enabled\n").detail and "port 111" in look(is_active="active\n").detail
    assert "rpcbind" in look(is_enabled="enabled\n").key
    assert "rpcbind" not in look(is_enabled="masked\n", is_active="inactive\n").detail


def test_the_mcp_tool_reads_the_kept_result(tmp_path):
    cfg = config.loads(EXAMPLE.read_text() + USB)[0]
    path = tmp_path / str(backup.STATE_PATH)[1:]
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps({"id": backup.target_id(cfg.backup), "good": NOW, "archives": [{}, {}],
                                "last": {"at": NOW, "ok": False, "error": "a line from the server"}}))
    out = mcp._backup(ctx(tmp_path, Priv(services_status=(0, {"units": []})), USB), {})
    assert out["kept"] == 2 and out["last_success_at"] == NOW and "server" not in json.dumps(out)


# The root helper

def helper(nightly, verb, capsys, monkeypatch, active="inactive"):
    calls = []

    def run(argv):
        calls.append(argv)
        out = json.dumps({"blockdevices": [STICK, disk()]}) if argv[0] == "lsblk" else active + "\n"
        return subprocess.CompletedProcess(argv, 0, out, "")
    code = priv.main([verb], priv.apply.Paths(nightly.root), run)
    return code, json.loads(capsys.readouterr().out), calls


def test_the_status_verb_mounts_nothing(nightly, capsys, monkeypatch):
    nightly(NOW)
    code, out, calls = helper(nightly, "backup-status", capsys, monkeypatch, "activating")
    assert code == 0 and out["applied"] and out["running"] and out["state"]["good"] == NOW and out["disks"][0]["uuid"] == UUID
    assert out["nfs_client"] is False and not [c for c in calls if c[0] in ("mount", "umount")]
    (nightly.root / "run/swirlgate/backup.json").unlink()
    assert helper(nightly, "backup-status", capsys, monkeypatch)[1]["state"] == {}


def test_the_run_verb_only_starts_the_service(nightly, capsys, monkeypatch):
    code, out, calls = helper(nightly, "backup-run", capsys, monkeypatch)
    assert (code, out) == (0, {"started": True}) and calls == [["systemctl", "start", "--no-block", backup.UNIT]]
    (nightly.root / "run/swirlgate/backup.json").unlink()
    code, out, calls = helper(nightly, "backup-run", capsys, monkeypatch)
    assert code == 2 and "error" in out and calls == []


# The sandbox

def service(text):
    """key -> its values in order, for the [Service] part."""
    part = text.split("[Service]", 1)[1]
    out = {}
    for line in part.splitlines():
        if "=" in line and not line.startswith("#"):
            k, _, v = line.partition("=")
            out.setdefault(k, []).append(v)
    return out


def drop_in(section):
    return service(module.MODULE.render(config.loads(EXAMPLE.read_text() + section)[0])[module.PLACE_DROP_IN])


def test_the_packaged_unit_can_mount_nothing_and_reach_no_device_and_no_network():
    text = UNIT.read_text()
    unit = service(text)
    assert unit["CapabilityBoundingSet"] == ["CAP_DAC_OVERRIDE CAP_FOWNER CAP_CHOWN"]
    assert unit["SystemCallFilter"] == ["@system-service"] and unit["RestrictAddressFamilies"] == ["AF_UNIX"]
    for key in ("PrivateDevices", "PrivateNetwork", "NoNewPrivileges", "ProtectKernelModules", "RestrictNamespaces"):
        assert unit[key] == ["yes"], key
    assert unit["ProtectSystem"] == ["strict"] and int(unit["TimeoutStartSec"][0]) > 3 * backup_target.COMMAND_TIMEOUT
    assert unit["ReadWritePaths"] == ["-/var/lib/swirlgate/console -/var/lib/swirlgate/notify"]
    assert unit["InaccessiblePaths"] == ["-/run/systemd/private -/run/dbus/system_bus_socket"]
    configparser.ConfigParser(strict=False, interpolation=None).read_string(text)


def test_each_place_opens_only_what_it_needs():
    assert drop_in('\n[backup]\ndir = "/srv/b"\n') == {"ReadWritePaths": ["-/srv/b"]}
    mounts = {"RuntimeDirectory": ["swirlgate-backup"], "RuntimeDirectoryMode": ["0700"], "PrivateMounts": ["yes"],
              "CapabilityBoundingSet": ["CAP_SYS_ADMIN"], "SystemCallFilter": ["@mount"]}
    assert drop_in(USB) == mounts | {"PrivateDevices": ["no"], "DevicePolicy": ["closed"], "DeviceAllow": ["block-* rw"]}
    assert drop_in(NFS) == mounts | {"PrivateNetwork": ["no"], "RestrictAddressFamilies": ["AF_INET AF_INET6"]}
    assert str(backup_target.MOUNT_POINT) == "/run/" + mounts["RuntimeDirectory"][0]


def applied(root, section):
    """The files that [backup] renders, as an apply leaves them."""
    for path, text in module.MODULE.render(config.loads(EXAMPLE.read_text() + section)[0]).items():
        path = root / str(path)[1:]
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)


@pytest.mark.parametrize("section, level", [('\n[backup]\ndir = "/srv/b"\n', "warn"), (USB, "ok"), (NFS, "ok")])
def test_the_doctor_lets_the_unit_mount_only_while_there_is_a_target(tmp_path, section, level):
    applied(tmp_path, section)

    def run(argv):
        out = ("User=\nCapabilityBoundingSet=cap_chown cap_dac_override cap_fowner cap_sys_admin\nNoNewPrivileges=yes\n"
               "LoadState=loaded\n") if argv[-1] == backup.UNIT and "User" in argv[3] else ""
        return subprocess.CompletedProcess(argv, 0, out, "")
    c = doctor.check_sandbox(tmp_path, run, lambda _: None)
    assert c.level == level and (level == "ok" or "sys_admin" in c.detail)


DIR = '\n[backup]\ndir = "/srv/b"\n'
SHUT = {"ProtectSystem": "strict", "PrivateNetwork": "yes", "PrivateDevices": "yes", "SystemCallFilter": "read write"}


@pytest.mark.parametrize("section, unit, found", [
    (DIR, {}, None), (USB, {"PrivateDevices": "no"}, None), (NFS, {"PrivateNetwork": "no"}, None),
    (DIR, {"ProtectSystem": "no"}, "ProtectSystem=no"), (USB, {"PrivateNetwork": "no"}, "PrivateNetwork=no"),
    (NFS, {"PrivateDevices": "no"}, "PrivateDevices=no"), (DIR, {"SystemCallFilter": ""}, "no system call filter"),
    (DIR, {"PrivateDevices": "no"}, "PrivateDevices=no"),
])
def test_the_doctor_sees_each_way_the_unit_can_get_wider(tmp_path, section, unit, found):
    applied(tmp_path, section)
    # a drop-in left from a target: what [backup] says counts
    (tmp_path / str(module.PLACE_DROP_IN)[1:]).write_text("[Service]\n" + module.PLACES["usb"])

    def run(argv):
        props = SHUT | unit | {"LoadState": "loaded", "CapabilityBoundingSet": "cap_chown", "NoNewPrivileges": "yes"}
        asked = argv[3].split(",") if argv[-1] == backup.UNIT and argv[1] == "show" else []
        return subprocess.CompletedProcess(argv, 0, "".join(f"{k}={props[k]}\n" for k in asked if k in props), "")
    c = doctor.check_sandbox(tmp_path, run, lambda _: None)
    assert (c.level == "ok") if found is None else (c.level == "warn" and found in c.detail), c.detail


def test_the_filesystems_that_are_never_loaded_stay_so():
    refused = (Path(__file__).parent.parent / "packaging/modprobe/swirlgate.conf").read_text()
    for name in ("hfs", "hfsplus", "udf", "jffs2", "freevxfs"):
        assert f"install {name} /bin/false" in refused and name not in backup_target.FILESYSTEMS


def test_the_nfs_client_brings_nothing_that_listens():
    from swirlgate.addons import REGISTRY, SECTIONS
    a = REGISTRY["nfs-client"]
    assert {"rpcbind.service", "rpcbind.socket", "rpc-statd.service"} <= set(a.mask) and "rpcbind" in a.packages
    assert "nfs-client" not in SECTIONS and a.page == "/backup"
