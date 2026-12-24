"""The mount options of the directories that hold data only (swirlgate/mounts.py): what the doctor reads, and what an
upgrade may do to /etc/fstab, the one file whose mistake leaves a box that does not boot."""
import errno
import os
import re
import subprocess
from pathlib import Path

import pytest

from swirlgate import doctor, mounts

REPO = Path(__file__).resolve().parent.parent
ID = "UUID=0b7c0f5e-1111-4222-8333-444455556666"
OPTS = "nosuid,nodev,noexec"

# what an installed box has: the Debian installer's comments and lines, then the ones the swirlgate installer added
FSTAB = f"""# /etc/fstab: static file system information.
#
# <file system> <mount point>   <type>  <options>       <dump>  <pass>
# / was on /dev/sda2 during installation
{ID} /               btrfs   defaults,subvol=@rootfs 0       0
UUID=AAAA-BBBB  /boot/efi       vfat    umask=0077      0       1
{ID} /.snapshots btrfs defaults,subvol=@snapshots 0 0
{ID} /var/log btrfs defaults,subvol=@var_log 0 0
{ID} /var/lib/swirlgate btrfs defaults,subvol=@var_lib_swirlgate 0 0
"""


def proc_mounts(log="rw,noatime", lib="rw,noatime", shm="rw,nosuid,nodev", extra=""):
    return (f"/dev/sda2 / btrfs rw,noatime,subvolid=256,subvol=/@rootfs 0 0\n"
            f"tmpfs /dev/shm tmpfs {shm} 0 0\n"
            f"/dev/sda2 /.snapshots btrfs rw,noatime,subvolid=258,subvol=/@snapshots 0 0\n"
            f"/dev/sda2 /var/log btrfs {log},subvolid=259,subvol=/@var_log 0 0\n"
            f"/dev/sda2 /var/lib/swirlgate btrfs {lib},subvolid=260,subvol=/@var_lib_swirlgate 0 0\n{extra}")


def box(root, fstab=FSTAB, proc=None):
    (root / "etc").mkdir(parents=True, exist_ok=True)
    (root / "proc").mkdir(exist_ok=True)
    (root / "etc/fstab").write_text(fstab)
    (root / "proc/mounts").write_text(proc_mounts() if proc is None else proc)
    return root


def runner(fail=()):
    def run(argv):
        run.calls.append(argv)
        bad = argv[0] == "mount" and argv[-1] in fail
        return subprocess.CompletedProcess(argv, 32 if bad else 0, "", "mount: refused" if bad else "")
    run.calls = []
    return run


def test_an_upgrade_adds_the_options_to_the_installers_own_lines_and_mounts_them_now(tmp_path):
    root, run = box(tmp_path), runner()
    os.chmod(root / "etc/fstab", 0o644)
    said = mounts.upgrade(run, root)
    want = FSTAB.replace("/var/log btrfs defaults,", f"/var/log btrfs defaults,{OPTS},") \
                .replace("/var/lib/swirlgate btrfs defaults,", f"/var/lib/swirlgate btrfs defaults,{OPTS},")
    assert (root / "etc/fstab").read_text() == want
    assert (root / "etc/fstab").stat().st_mode & 0o777 == 0o644
    assert (root / mounts.BEFORE).read_text() == FSTAB
    assert run.calls == [["mount", "-o", f"remount,bind,{OPTS},noatime", "/var/log"],
                         ["mount", "-o", f"remount,bind,{OPTS},noatime", "/var/lib/swirlgate"],
                         ["systemctl", "daemon-reload"]]
    assert len(said) == 1 and "/etc/fstab.before-swirlgate" in said[0]


@pytest.mark.parametrize("old, new", [
    ("/var/log btrfs defaults,subvol=@var_log 0 0", "/var/log btrfs defaults,compress=zstd,subvol=@var_log 0 0"),
    ("/var/log btrfs defaults,subvol=@var_log 0 0", "/var/log  btrfs defaults,subvol=@var_log 0 0"),
    (f"{ID} /var/log btrfs", "/dev/sdb1 /var/log btrfs"),
    (f"{ID} /var/log btrfs", f"#{ID} /var/log btrfs"),
])
def test_a_line_an_owner_edited_is_left_alone_and_the_doctor_says_so(tmp_path, old, new):
    assert old in FSTAB
    root, run = box(tmp_path, FSTAB.replace(old, new)), runner()
    mounts.upgrade(run, root)
    after = (root / "etc/fstab").read_text()
    assert new + ("\n" if new.endswith("0") else "") in after          # to the byte
    assert f"/var/lib/swirlgate btrfs defaults,{OPTS}," in after        # the other line is still ours
    assert "/var/log" not in [c[-1] for c in run.calls]
    c = doctor.check_mounts(root)
    assert c.level == "warn" and f"/var/log is mounted without {OPTS}" in c.detail and "/etc/fstab" in c.fix


@pytest.mark.parametrize("fstab", [
    "",
    "/dev/sda1 / ext4 errors=remount-ro 0 1\n",
    "UUID=x / btrfs defaults 0 0\nUUID=x /var/log btrfs defaults,subvol=logs 0 0\n",
])
def test_a_box_the_installer_did_not_make_is_not_touched(tmp_path, fstab):
    root, run = box(tmp_path, fstab, "/dev/sda1 / ext4 rw,relatime 0 0\n"), runner()
    assert mounts.upgrade(run, root) == [] and run.calls == []
    assert (root / "etc/fstab").read_text() == fstab and not (root / mounts.BEFORE).exists()
    assert doctor.check_mounts(root).level == "skip"


def test_an_owner_who_puts_the_old_lines_back_keeps_them(tmp_path):
    root = box(tmp_path)
    mounts.upgrade(runner(), root)
    (root / "etc/fstab").write_text(FSTAB)
    run = runner()
    assert mounts.upgrade(run, root) == [] and run.calls == []
    assert (root / "etc/fstab").read_text() == FSTAB


def full_disk(monkeypatch, name, calls=1):
    """Writing /etc/<name> finds no space left, the first `calls` times."""
    real, left = mounts.fsio.atomic_write, [calls]

    def write(path, *a, **kw):
        if path.name == name and left[0]:
            left[0] -= 1
            raise OSError(errno.ENOSPC, "No space left on device")
        real(path, *a, **kw)
    monkeypatch.setattr(mounts.fsio, "atomic_write", write)


@pytest.mark.parametrize("name", ["fstab", "fstab.before-swirlgate"])
def test_a_full_disk_leaves_no_trace_and_the_next_upgrade_does_it(tmp_path, monkeypatch, name):
    root, run = box(tmp_path), runner()
    full_disk(monkeypatch, name)
    said = mounts.upgrade(run, root)
    assert "No space left" in said[0] and "next upgrade tries again" in said[0] and run.calls == []
    assert (root / "etc/fstab").read_text() == FSTAB
    assert not (root / mounts.BEFORE).exists() and not (root / mounts.DONE).exists()
    assert "now mounted" in mounts.upgrade(run, root)[0]
    assert (root / "etc/fstab").read_text() == mounts.rewrite(FSTAB)[0] and (root / mounts.DONE).exists()


def test_a_run_cut_short_before_fstab_changed_starts_again(tmp_path):
    root, run = box(tmp_path), runner()
    (root / mounts.BEFORE).write_text(FSTAB)
    assert "now mounted" in mounts.upgrade(run, root)[0]
    assert (root / "etc/fstab").read_text() == mounts.rewrite(FSTAB)[0]
    assert (root / mounts.BEFORE).read_text() == FSTAB and (root / mounts.DONE).exists()


def test_a_run_cut_short_after_fstab_changed_is_finished(tmp_path):
    """The boot in between mounted by the new lines; what is left is to say so, or an owner's revert would not last."""
    new = mounts.rewrite(FSTAB)[0]
    root, run = box(tmp_path, new, proc_mounts(f"rw,{OPTS}", f"rw,{OPTS}", f"rw,{OPTS}")), runner()
    (root / mounts.BEFORE).write_text(FSTAB)
    assert mounts.upgrade(run, root) == [] and run.calls == []
    assert (root / mounts.DONE).exists() and (root / mounts.BEFORE).read_text() == FSTAB
    (root / "etc/fstab").write_text(FSTAB)
    assert mounts.upgrade(run, root) == [] and (root / "etc/fstab").read_text() == FSTAB


def test_a_box_that_was_new_needs_no_marker(tmp_path):
    new = mounts.rewrite(FSTAB)[0]
    root = box(tmp_path, new, proc_mounts(f"rw,{OPTS}", f"rw,{OPTS}", f"rw,{OPTS}"))
    assert mounts.upgrade(runner(), root) == []
    assert sorted(p.name for p in (root / "etc").iterdir()) == ["fstab"]


def test_a_marker_that_cannot_be_written_is_told(tmp_path, monkeypatch):
    root = box(tmp_path)
    full_disk(monkeypatch, "fstab.swirlgate-done")
    said = mounts.upgrade(runner(), root)
    assert "could not write /etc/fstab.swirlgate-done" in said[0] and "now mounted" in said[1]
    assert mounts.upgrade(runner(), root) == [] and (root / mounts.DONE).exists()


def test_a_refused_remount_puts_fstab_and_the_other_mount_back(tmp_path):
    root, run = box(tmp_path, proc=proc_mounts("rw,nodev,noatime")), runner(fail=("/var/lib/swirlgate",))
    said = mounts.upgrade(run, root)
    # what /var/log had before stays, what it had not goes
    assert run.calls[-1] == ["mount", "-o", "remount,bind,suid,nodev,exec,noatime", "/var/log"]
    assert "until the next boot" not in said[0]
    assert (root / "etc/fstab").read_text() == FSTAB and not (root / mounts.BEFORE).exists()
    assert not (root / mounts.DONE).exists()
    assert "left as it was" in said[0] and "refused" in said[0]


def test_a_mount_that_does_not_go_back_is_named(tmp_path):
    root, run = box(tmp_path), runner(fail=("/var/lib/swirlgate",))

    def stuck(argv):
        r = run(argv)
        return subprocess.CompletedProcess(argv, 32, "", "busy") if "exec" in argv[2].split(",") else r
    said = mounts.upgrade(stuck, root)
    assert (root / "etc/fstab").read_text() == FSTAB
    assert "left as it was" in said[0] and said[0].endswith(f"/var/log keeps {OPTS} until the next boot")


def test_an_fstab_that_cannot_be_put_back_is_told_with_the_way_out(tmp_path, monkeypatch):
    root, real = box(tmp_path), mounts.fsio.atomic_write

    def write(path, text, **kw):
        if path.name == "fstab" and text == FSTAB:
            raise OSError(errno.ENOSPC, "No space left on device")
        real(path, text, **kw)
    monkeypatch.setattr(mounts.fsio, "atomic_write", write)
    run = runner(fail=("/var/lib/swirlgate",))
    said = mounts.upgrade(run, root)
    assert len(said) == 1 and "refused" in said[0] and "No space left" in said[0]
    assert "the next boot mounts with them" in said[0] and "sudo cp /etc/fstab.before-swirlgate /etc/fstab" in said[0]
    assert (root / mounts.BEFORE).read_text() == FSTAB                  # the way out is there
    assert not [c for c in run.calls if "exec" in c[2].split(",")]      # fstab and the live mount agree


def test_an_fstab_that_is_a_link_is_the_owners_arrangement(tmp_path):
    root, run = box(tmp_path), runner()
    (root / "etc/fstab").rename(root / "etc/fstab.real")
    (root / "etc/fstab").symlink_to("fstab.real")
    assert mounts.upgrade(run, root) == [] and run.calls == []
    assert (root / "etc/fstab").is_symlink() and (root / "etc/fstab.real").read_text() == FSTAB


def test_log_directories_in_memory_from_an_older_version_get_the_options(tmp_path):
    extra = ("tmpfs /var/log/suricata tmpfs rw,nosuid,nodev,relatime,size=524288k 0 0\n"
             "/dev/sda2 /opt/zeek/logs btrfs rw,noatime 0 0\n")          # not in memory: nothing of ours
    root, run = box(tmp_path, "", proc_mounts(OPTS, OPTS, OPTS, extra)), runner()
    assert doctor.check_mounts(root).detail == "/var/log/suricata is mounted without noexec"
    assert mounts.upgrade(run, root) == []
    assert run.calls == [["mount", "-o", f"remount,bind,{OPTS}", "/var/log/suricata"]]


def test_the_doctor_names_the_mount_and_the_option(tmp_path):
    root = box(tmp_path, proc=proc_mounts(f"rw,{OPTS}", f"rw,{OPTS}", f"rw,{OPTS}"))
    assert doctor.check_mounts(root).level == "ok"
    box(tmp_path, proc=proc_mounts(f"rw,{OPTS}", "rw,nosuid,noexec", "rw,nosuid,nodev"))
    c = doctor.check_mounts(root)
    assert c.level == "warn"
    assert c.detail == "/var/lib/swirlgate is mounted without nodev; /dev/shm is mounted without noexec"
    assert f"sudo mount -o remount,bind,{OPTS} /var/lib/swirlgate" in c.fix and "swirlgate-shm.service" in c.fix
    # a command that left noatime out would drop it: the one shown is the one an upgrade runs
    box(tmp_path)
    run, fix = runner(), doctor.check_mounts(root).fix
    mounts.upgrade(run, root)
    for argv in run.calls[:2]:
        assert "noatime" in argv[2] and "sudo " + " ".join(argv) in fix
    # the mount seen is the last one made on a directory
    box(tmp_path, proc=proc_mounts(f"rw,{OPTS}", f"rw,{OPTS}", f"rw,{OPTS}", "tmpfs /dev/shm tmpfs rw,nosuid,nodev 0 0\n"))
    assert doctor.check_mounts(root).detail == "/dev/shm is mounted without noexec"


def late_sh_lines(late: str) -> str:
    """The fstab lines installer/late.sh writes, by running that part of its loop."""
    pairs = re.search(r"for pair in (.*); do", late).group(1)
    opts = re.search(r"^ *case \$sub in @snapshots\).*esac$", late, re.M).group(0)
    echo = re.search(r'^ *echo ("\$rootid \$mp btrfs .*") >>', late, re.M).group(1)
    script = f'rootid={ID}\nfor pair in {pairs}; do sub=${{pair%%:*}}; mp=${{pair#*:}}\n{opts}\necho {echo}\ndone'
    return subprocess.run(["sh", "-ec", script], capture_output=True, text=True, check=True).stdout


def test_a_new_box_gets_the_same_lines_as_an_upgraded_one():
    head = FSTAB[:FSTAB.index(f"{ID} /.snapshots")]
    fresh = head + late_sh_lines((REPO / "installer/late.sh").read_text())
    assert mounts.rewrite(FSTAB) == (fresh, ["/var/log", "/var/lib/swirlgate"])
    assert mounts.rewrite(fresh) == (fresh, [])
    assert f"{ID} /.snapshots btrfs defaults,subvol=@snapshots 0 0\n" in fresh


def test_dev_shm_has_a_unit_of_its_own_enabled_by_the_package():
    unit = (REPO / "packaging/systemd/swirlgate-shm.service").read_text()
    assert f"ExecStart=/usr/bin/mount -o remount,bind,{OPTS} /dev/shm\n" in unit
    assert "WantedBy=sysinit.target" in unit and "DefaultDependencies=no" in unit
    postinst = (REPO / "packaging/debian/postinst").read_text()
    assert "systemctl enable swirlgate-shm.service" in postinst
    # the restarted services copy the mounts as they find them
    assert postinst.index("swirlgate.mounts upgrade") < postinst.index("try-restart swirlgate-suricata.service")
