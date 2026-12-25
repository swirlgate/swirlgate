"""Fewer disk writes (swirlgate/storage.py, modules/logs.py)."""
import json
import os
import subprocess
from pathlib import Path

from swirlgate import apply, config, storage
from swirlgate.modules import logs

GIB = 1 << 30
MIB = 1 << 20

# findmnt -rno TARGET,FSTYPE,OPTIONS,SOURCE on an installed box on NVMe, trimmed
MOUNTS_NVME = """/ btrfs rw,relatime,ssd,discard=async,space_cache=v2,subvolid=256,subvol=/@rootfs /dev/nvme0n1p3[/@rootfs]
/run tmpfs rw,nosuid,nodev,size=3253264k,mode=755 tmpfs
/boot/efi vfat rw,relatime,fmask=0077 /dev/nvme0n1p1
/var/lib/swirlgate btrfs rw,relatime,ssd,discard=async,space_cache=v2,subvolid=260,subvol=/@var_lib_swirlgate /dev/nvme0n1p3[/@var_lib_swirlgate]
/.snapshots btrfs rw,relatime,ssd,discard=async,space_cache=v2,subvolid=258,subvol=/@snapshots /dev/nvme0n1p3[/@snapshots]
"""


def cp(argv, out="", code=0):
    return subprocess.CompletedProcess(argv, code, out, "")


def runner(mounts=MOUNTS_NVME, source="/dev/nvme0n1p3", pkname="nvme0n1", tran_rm="nvme  0",
           active=()):
    def run(argv):
        run.calls.append(argv)
        if argv[:3] == ["findmnt", "-nvo", "SOURCE"]:
            return cp(argv, source + "\n")
        if argv[:3] == ["lsblk", "-ndo", "PKNAME"]:
            return cp(argv, pkname + "\n")
        if argv[:3] == ["lsblk", "-ndo", "TRAN,RM"]:
            return cp(argv, tran_rm + "\n")
        if argv[:2] == ["findmnt", "-rno"]:
            return cp(argv, mounts)
        if argv[:2] == ["systemctl", "is-active"]:
            word = active.get(argv[2], "inactive") if isinstance(active, dict) else \
                "active" if argv[2] in active else "inactive"
            return cp(argv, word + "\n", code=0 if word in ("active", "reloading") else 3)
        return cp(argv)
    run.calls = []
    return run


def test_tiers_follow_the_ram():
    assert storage.tier(4 * GIB).name == "xs"
    assert storage.tier(int(7.6 * GIB)).name == "s"          # an "8 GB" box
    assert storage.tier(int(15.4 * GIB)).name == "m"
    assert storage.tier(int(31.0 * GIB)).name == "l"         # a "32 GB" box
    assert storage.tier(64 * GIB).name == "xl" and storage.tier(256 * GIB).name == "xl"
    assert storage.tier(0).name == "xs"                      # meminfo unreadable → the smallest


def test_flash_is_sd_emmc_usb_or_removable():
    assert not storage.root_disk(runner())["flash"]                                  # NVMe
    assert storage.root_disk(runner(source="/dev/mmcblk0p2", pkname="mmcblk0", tran_rm=" 0"))["flash"]
    assert storage.root_disk(runner(source="/dev/sda2", pkname="sda", tran_rm="usb 0"))["flash"]
    assert storage.root_disk(runner(source="/dev/sdb2", pkname="sdb", tran_rm="sata 1"))["flash"]
    assert not storage.root_disk(runner(source="/dev/sda2", pkname="sda", tran_rm="sata 0"))["flash"]
    assert not storage.root_disk(runner(source="overlay"))["flash"]                  # unknown → disk


def test_auto_is_ram_on_flash_and_disk_otherwise_and_a_pin_wins():
    flash, ssd = {"name": "mmcblk0", "flash": True}, {"name": "nvme0n1", "flash": False}
    assert storage.decide({"mode": "auto"}, flash, 4 * GIB)["mode"] == "ram"
    assert storage.decide({"mode": "auto"}, ssd, 4 * GIB)["mode"] == "disk"
    assert storage.decide({"mode": "ram"}, ssd, 4 * GIB)["mode"] == "ram"
    assert storage.decide({"mode": "disk"}, flash, 4 * GIB)["mode"] == "disk"


def test_journald_on_disk_syncs_every_15_min_and_is_capped():
    text = storage.journald_conf(storage.decide({"mode": "auto"}, {"flash": False}, 31 * GIB))
    assert "[Journal]\nStorage=persistent\nSyncIntervalSec=15m\nSystemMaxUse=512M\nRuntimeMaxUse=256M\n" in text


def test_journald_in_ram_is_volatile():
    text = storage.journald_conf(storage.decide({"mode": "auto"}, {"flash": True}, 4 * GIB))
    assert "[Journal]\nStorage=volatile\nRuntimeMaxUse=64M\n" in text


def test_the_root_filesystems_mounts_get_noatime_and_commit_120():
    cmds = storage.tune_mounts(runner())
    assert cmds == [["mount", "-o", "remount,noatime,commit=120", t]
                    for t in ("/", "/var/lib/swirlgate", "/.snapshots")]       # not /boot/efi, not tmpfs
    done = MOUNTS_NVME.replace("rw,relatime,ssd", "rw,noatime,ssd").replace("space_cache=v2", "commit=120,space_cache=v2")
    assert storage.tune_mounts(runner(mounts=done)) == []                      # already tuned: nothing


def test_an_overlay_root_is_left_alone():
    assert storage.tune_mounts(runner(mounts="/ overlay rw overlay\n")) == []


def _state(mode, addons=("suricata",)):
    pol = {"mode": mode, "addons": [{"name": a, **logs.ADDON_LOGS[a]} for a in addons]}
    return storage.decide(pol, {"name": "nvme0n1", "flash": False}, 16 * GIB)


def test_ram_mode_puts_addon_logs_on_tmpfs_and_restarts_a_running_addon():
    mounts = storage._mounts(runner())
    cmds = storage.addon_mount_cmds(_state("ram"), mounts, lambda u: u == "swirlgate-suricata.service")
    assert cmds == [["systemctl", "reset-failed", "swirlgate-suricata.service"],
                    ["systemctl", "stop", "swirlgate-suricata.service"],
                    ["mkdir", "-p", "/var/log/suricata"],
                    ["mount", "-t", "tmpfs", "-o", "size=512M,mode=0755,nosuid,nodev,noexec", "tmpfs", "/var/log/suricata"],
                    ["systemctl", "start", "swirlgate-suricata.service"]]
    # zeek: two directories share the cap; a stopped add-on is not started
    cmds = storage.addon_mount_cmds(_state("ram", ("zeek",)), mounts, lambda u: False)
    assert [c for c in cmds if c[0] == "mount"] == [
        ["mount", "-t", "tmpfs", "-o", "size=256M,mode=0755,nosuid,nodev,noexec", "tmpfs", d]
        for d in ("/opt/zeek/logs", "/opt/zeek/spool")]
    assert not any(c[0] == "systemctl" for c in cmds)


def test_a_unit_that_is_still_starting_is_stopped_and_started_around_the_mount():
    """Mounted under a starting engine, the tmpfs hides the files it has just opened."""
    for name in ("suricata", "zeek"):
        unit = logs.ADDON_LOGS[name]["unit"]
        for word, around in (("activating", True), ("reloading", True), ("active", True), ("inactive", False),
                             ("deactivating", False), ("failed", False)):
            run = runner(active={unit: word})
            cmds = storage.addon_mount_cmds(_state("ram", (name,)), storage._mounts(run), storage._is_active(run))
            assert (cmds[1] == ["systemctl", "stop", unit]) is around, word
            assert (cmds[-1] == ["systemctl", "start", unit]) is around, word


def test_at_boot_the_addons_start_is_queued_not_waited_for(tmp_path, monkeypatch):
    """Suricata's preparation is ordered after swirlgate-boot-state.service: a start that unit waits for waits for it."""
    unit = logs.ADDON_LOGS["suricata"]["unit"]
    pol = tmp_path / "logs.json"
    pol.write_text(json.dumps({"mode": "ram", "addons": _state("ram")["addons"]}))
    for wait, start in ((False, ["systemctl", "start", "--no-block", unit]), (True, ["systemctl", "start", unit])):
        run = runner(active={unit: "active"})
        storage.tune(run, tmp_path, pol, tmp_path / "s.json", tmp_path / "j.conf", wait=wait)
        assert [c for c in run.calls if c[:2] == ["systemctl", "start"]] == [start]
    source = (Path(storage.__file__).parent / "apply.py").read_text()
    assert source.count("storage.tune(") == 1 and "storage.tune(run, wait=False)" in source


def test_disk_mode_takes_a_left_over_tmpfs_off_and_leaves_disk_dirs_alone():
    mounts = storage._mounts(runner(mounts=MOUNTS_NVME + "/var/log/suricata tmpfs rw,size=524288k tmpfs\n"))
    assert storage.addon_mount_cmds(_state("disk"), mounts, lambda u: False) == [["umount", "/var/log/suricata"]]
    assert storage.addon_mount_cmds(_state("disk"), storage._mounts(runner()), lambda u: True) == []
    # and in ram mode a tmpfs that is already there is not mounted twice
    assert storage.addon_mount_cmds(_state("ram"), mounts, lambda u: True) == []


def test_tune_writes_the_dropin_restarts_journald_once_and_records_the_state(tmp_path):
    (tmp_path / "proc").mkdir()
    (tmp_path / "proc/meminfo").write_text("MemTotal:       32533248 kB\n")
    pol = tmp_path / "logs.json"
    pol.write_text(json.dumps({"mode": "auto", "addons": []}))
    st, jd = tmp_path / "storage.json", tmp_path / "jd/50-swirlgate.conf"
    run = runner()
    assert storage.tune(run, tmp_path, pol, st, jd) == []
    assert "Storage=persistent" in jd.read_text()
    assert ["systemctl", "restart", "systemd-journald.service"] in run.calls
    state = json.loads(st.read_text())
    assert (state["mode"], state["tier"], state["disk"], state["flash"]) == ("disk", "l", "nvme0n1", False)
    run2 = runner()
    storage.tune(run2, tmp_path, pol, st, jd)                    # nothing changed: no restart
    assert ["systemctl", "restart", "systemd-journald.service"] not in run2.calls


def test_logs_put_back_on_disk_are_written_there_without_a_reboot(tmp_path):
    """A journald that ran with Storage=volatile keeps to /run after a restart until it is asked to flush."""
    pol = tmp_path / "logs.json"
    restart, flush = ["systemctl", "restart", "systemd-journald.service"], ["journalctl", "--flush"]
    socket = tmp_path / storage.JOURNALD_SOCKET
    socket.parent.mkdir(parents=True)
    socket.touch()
    for mode, want in (("ram", [restart]), ("disk", [restart, flush])):
        pol.write_text(json.dumps({"mode": mode, "addons": []}))
        run = runner()
        assert storage.tune(run, tmp_path, pol, tmp_path / "s.json", tmp_path / "j.conf") == []
        assert [c for c in run.calls if c in (restart, flush)] == want


def test_where_no_journald_runs_nothing_is_asked_to_flush(tmp_path):
    """In the installer's chroot there is no journald: asking it would fail, and the failure would stop the install."""
    pol = tmp_path / "logs.json"
    pol.write_text(json.dumps({"mode": "disk", "addons": []}))
    run = runner()
    assert storage.tune(run, tmp_path, pol, tmp_path / "s.json", tmp_path / "j.conf") == []
    assert ["journalctl", "--flush"] not in run.calls


def test_tune_reports_a_failed_command_and_never_raises(tmp_path):
    def run(argv):
        if argv[0] == "mount":
            return subprocess.CompletedProcess(argv, 32, "", "mount: permission denied\n")
        return runner()(argv)
    out = storage.tune(run, tmp_path, tmp_path / "none.json", tmp_path / "s.json", tmp_path / "j.conf")
    assert out and all("permission denied" in f for f in out)


def _log(p: Path, size: int, age: float, now: float):
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(b"x" * size)
    os.utime(p, (now - age, now - age))


def test_trim_deletes_the_oldest_quiet_files_until_under_the_cap(tmp_path):
    now = 1_800_000_000.0
    d = tmp_path / "zeek"
    _log(d / "2026-11-20/conn.log.gz", 60 * MIB, 5 * 86400, now)
    _log(d / "2026-11-21/conn.log.gz", 60 * MIB, 4 * 86400, now)
    _log(d / "current/conn.log", 60 * MIB, 10, now)                 # live: kept even over the cap
    st = tmp_path / "storage.json"
    st.write_text(json.dumps({"addon_mib": 128, "addons": [
        {"name": "zeek", "dirs": [str(d)], "unit": "swirlgate-zeek.service", "reopen_on_hup": False}]}))
    run = runner()
    out = storage.trim(run, st, now)["zeek"]
    assert out["deleted"] == [str(d / "2026-11-20/conn.log.gz")]
    assert out["used_mib"] == 120.0 and not out["rotated"]
    assert not any(c[:2] == ["systemctl", "kill"] for c in run.calls)


def test_trim_rotates_a_live_suricata_log_past_half_the_cap_and_sends_hup(tmp_path):
    now = 1_800_000_000.0
    d = tmp_path / "suricata"
    _log(d / "eve.json", 300 * MIB, 5, now)
    _log(d / "eve.json.1", 200 * MIB, 3600, now)                    # the previous rotation: replaced
    st = tmp_path / "storage.json"
    st.write_text(json.dumps({"addon_mib": 512, "addons": [{"name": "suricata", **logs.ADDON_LOGS["suricata"],
                                                            "dirs": [str(d)]}]}))
    run = runner()
    out = storage.trim(run, st, now)["suricata"]
    assert out["rotated"] == [str(d / "eve.json")]
    assert ["systemctl", "kill", "-s", "HUP", "swirlgate-suricata.service"] in run.calls
    assert not (d / "eve.json").exists() and (d / "eve.json.1").stat().st_size == 300 * MIB


def test_trim_without_state_does_nothing(tmp_path):
    assert "skipped" in storage.trim(runner(), tmp_path / "missing.json")


def test_disk_writes_from_sys_block_and_uptime(tmp_path):
    st = tmp_path / "run/swirlgate/storage.json"
    st.parent.mkdir(parents=True)
    st.write_text(json.dumps({"disk": "nvme0n1", "mode": "disk", "tier": "l", "flash": False}))
    (tmp_path / "sys/block/nvme0n1").mkdir(parents=True)
    # 4,741,000 sectors written after ~10 h
    (tmp_path / "sys/block/nvme0n1/stat").write_text(
        "  100 0 2000 50 200000 0 4741000 900 0 1000 2000 0 0 0 0 0 0\n")
    (tmp_path / "proc").mkdir()
    (tmp_path / "proc/uptime").write_text("36000.00 280000.00\n")
    w = storage.disk_writes(st, tmp_path)
    assert w["written_bytes"] == 4_741_000 * 512 and w["per_min_bytes"] == 4_741_000 * 512 // 600
    assert w["mode"] == "disk" and w["disk"] == "nvme0n1"
    assert storage.disk_writes(tmp_path / "nope.json", tmp_path) is None


def _cfg(extra=""):
    cfg, errors = config.loads('[system]\nhostname = "gw"\n' + extra)
    return cfg, errors


def test_the_module_renders_the_policy_with_the_addons_that_are_on():
    cfg, _ = _cfg('logs = "ram"\n\n[suricata]\nenabled = true\n\n[zeek]\nenabled = false\n')
    pol = json.loads(logs.MODULE.render(cfg)[storage.POLICY])
    assert pol["mode"] == "ram" and [a["name"] for a in pol["addons"]] == ["suricata"]
    cfg, _ = _cfg()
    assert json.loads(logs.MODULE.render(cfg)[storage.POLICY]) == {"addons": [], "mode": "auto"}
    assert logs.MODULE.reload({storage.POLICY}) == [["/usr/sbin/swirlgate-priv", "logs-tune"]]
    assert logs.MODULE.reload(set()) == []


def test_system_logs_accepts_only_auto_disk_ram():
    for ok in ("auto", "disk", "ram"):
        cfg, errors = _cfg(f'logs = "{ok}"\n')
        assert not [e for e in config.validate(cfg) if e.path == "system.logs"]
    cfg, _ = _cfg('logs = "tmpfs"\n')
    assert [e for e in config.validate(cfg) if e.path == "system.logs"]


def test_an_apply_does_not_sweep_storage_json(tmp_path):
    p = apply.Paths(root=tmp_path)
    keep = tmp_path / "run/swirlgate/storage.json"
    keep.parent.mkdir(parents=True)
    keep.write_text("{}")
    other = tmp_path / "run/swirlgate/old.conf"
    other.write_text("x")
    swept = p.managed()
    assert other in swept and keep not in swept


def test_dirty_pages_wait_as_long_as_the_commit():
    """The kernel's writeback matches commit=120 (with the kernel's defaults journald's writes reach the disk every
    30 s through the page cache); doctor's sysctl check covers the two keys."""
    from swirlgate import doctor
    want = doctor.parse_sysctl(Path("packaging/sysctl/90-swirlgate.conf").read_text())
    assert want["vm.dirty_expire_centisecs"] == "12000"          # 120 s = commit=120
    assert want["vm.dirty_writeback_centisecs"] == "6000"
    assert "commit=120" in storage.MOUNT_OPTS


# --- trim never unlinks a file a daemon holds open ----------------------------------------------

def _suricata_state(tmp_path, d, cap_mib):
    st = tmp_path / "storage.json"
    st.write_text(json.dumps({"addon_mib": cap_mib, "addons": [{"name": "suricata", **logs.ADDON_LOGS["suricata"],
                                                                "dirs": [str(d)]}]}))
    return st


def test_the_live_suricata_log_is_rotated_with_a_hup_not_deleted(tmp_path):
    """Over the cap, `suricata.log` is among the oldest files (Suricata writes it at start and at rule reloads) but
    Suricata holds it open: deleting it would leave Suricata writing into a deleted inode until its next restart, so
    trim rotates it and sends a HUP."""
    now = 1_800_000_000.0
    d = tmp_path / "suricata"
    _log(d / "suricata.log", 1 * MIB, 6 * 3600, now)               # open, oldest
    _log(d / "eve.json.1", 3 * MIB, 3600, now)                     # not open: may go
    _log(d / "eve.json", 1 * MIB, 5, now)                          # live and recent
    live = (d / "suricata.log").stat()
    held = {(live.st_dev, live.st_ino), ((d / "eve.json").stat().st_dev, (d / "eve.json").stat().st_ino)}
    run = runner()
    out = storage.trim(run, _suricata_state(tmp_path, d, 4), now, held=lambda: held)["suricata"]
    assert str(d / "suricata.log") not in out["deleted"]
    assert out["deleted"] == [str(d / "eve.json.1")]
    assert out["rotated"] == [str(d / "suricata.log")]             # the same inode, under its .1 name
    assert (d / "suricata.log.1").stat().st_ino == live.st_ino
    assert ["systemctl", "kill", "-s", "HUP", "swirlgate-suricata.service"] in run.calls


def test_an_open_file_of_an_addon_that_does_not_reopen_on_hup_is_left_alone(tmp_path):
    now = 1_800_000_000.0
    d = tmp_path / "zeek"
    _log(d / "spool/old.log", 100 * MIB, 86400, now)
    _log(d / "2026-11-20/conn.log.gz", 60 * MIB, 3600, now)
    s = (d / "spool/old.log").stat()
    st = tmp_path / "storage.json"
    st.write_text(json.dumps({"addon_mib": 128, "addons": [
        {"name": "zeek", "dirs": [str(d)], "unit": "swirlgate-zeek.service", "reopen_on_hup": False}]}))
    run = runner()
    out = storage.trim(run, st, now, held=lambda: {(s.st_dev, s.st_ino)})["zeek"]
    assert (d / "spool/old.log").exists() and out["deleted"] == [str(d / "2026-11-20/conn.log.gz")]
    assert not out["rotated"] and not any(c[:2] == ["systemctl", "kill"] for c in run.calls)


def test_an_open_dot_one_is_never_renamed_over(tmp_path):
    """A daemon that did not reopen on the last HUP still writes the `.1`: a rename onto it would unlink it."""
    now = 1_800_000_000.0
    d = tmp_path / "suricata"
    _log(d / "suricata.log.1", 1 * MIB, 7 * 3600, now)
    _log(d / "suricata.log", 4 * MIB, 6 * 3600, now)
    held = {((d / f).stat().st_dev, (d / f).stat().st_ino) for f in ("suricata.log", "suricata.log.1")}
    out = storage.trim(runner(), _suricata_state(tmp_path, d, 4), now, held=lambda: held)["suricata"]
    assert (d / "suricata.log").exists() and (d / "suricata.log.1").exists()
    assert out["deleted"] == [] and out["rotated"] == []


def test_open_inodes_reads_this_process_own_open_files(tmp_path):
    f = tmp_path / "held.log"
    with open(f, "w") as fh:
        st = f.stat()
        assert (st.st_dev, st.st_ino) in storage.open_inodes()
        fh.write("x")


def test_trim_leaves_what_is_not_a_log_however_old(tmp_path):
    # Zeek's spool is zeekctl's working directory too: each node's pid and status, its state and the installed
    # scripts are older than any log. Deleted, zeekctl calls a running cluster stopped.
    from swirlgate.modules.logs import ADDON_LOGS
    now = 1_800_000_000.0
    logs, spool = tmp_path / "logs", tmp_path / "spool"
    keep = [spool / "worker-lan-1/.pid", spool / "worker-lan-1/.status", spool / "worker-lan-1/.cmdline",
            spool / "state.db", spool / "zeekctl-config.sh", spool / "installed-scripts-do-not-touch/site/local.zeek",
            spool / "logger-1/.rotated.conn"]
    for p in keep:
        _log(p, 1024, 30 * 86400, now)
    gone = [logs / "2026-11-20/conn.10:00:00-11:00:00.log.gz", spool / "logger-1/conn.2026-11-21-10-00-00.log",
            spool / "tmp/post-terminate-worker-lan-1-2026-11-21/core"]
    for i, p in enumerate(gone):
        _log(p, 60 * MIB, (5 - i) * 86400, now)
    _log(spool / "logger-1/conn.log", 60 * MIB, 10, now)             # live
    st = tmp_path / "storage.json"
    st.write_text(json.dumps({"addon_mib": 64, "addons": [
        {**ADDON_LOGS["zeek"], "name": "zeek", "dirs": [str(logs), str(spool)]}]}))
    out = storage.trim(runner(), st, now)["zeek"]
    assert sorted(out["deleted"]) == sorted(str(p) for p in gone)
    assert all(p.exists() for p in keep)


def test_a_dot_file_is_no_log_for_any_addon(tmp_path):
    now = 1_800_000_000.0
    d = tmp_path / "suricata"
    _log(d / ".keep", 100 * MIB, 86400, now)
    _log(d / "eve.json.1", 100 * MIB, 86400, now)
    st = tmp_path / "storage.json"
    st.write_text(json.dumps({"addon_mib": 64, "addons": [
        {"name": "suricata", "dirs": [str(d)], "unit": "swirlgate-suricata.service", "reopen_on_hup": True}]}))
    out = storage.trim(runner(), st, now)["suricata"]
    assert out["deleted"] == [str(d / "eve.json.1")] and (d / ".keep").exists()
