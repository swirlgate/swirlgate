"""swirlgate doctor reads a fake root tree and a fake command runner; nothing here needs root."""
import re
import json
import subprocess
from pathlib import Path

import pytest

from swirlgate import accepted, doctor, snapshots

REPO = Path(__file__).resolve().parent.parent
SYSCTL_SRC = (REPO / "packaging/sysctl/90-swirlgate.conf").read_text()
MODPROBE_SRC = (REPO / "packaging/modprobe/swirlgate.conf").read_text()
SECURE_BOOT_ON = b"\x06\x00\x00\x00\x01"


def put(root: Path, rel: str, content: str | bytes):
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    (p.write_bytes if isinstance(content, bytes) else p.write_text)(content)


def hardened_tree(root: Path):
    put(root, doctor.SYSCTL_FILE, SYSCTL_SRC)
    for key, value in doctor.parse_sysctl(SYSCTL_SRC).items():
        put(root, "proc/sys/" + key.replace(".", "/"), value + "\n")
    put(root, doctor.MODPROBE_FILES[1], MODPROBE_SRC)
    put(root, "proc/modules", "nf_tables 372736 3 nft_ct, Live 0x0\natm 65536 0 - Live 0x0\n")
    put(root, "usr/sbin/sshd", "")
    put(root, doctor.SSHD_DROPIN, "")
    put(root, "usr/bin/unattended-upgrade", "")
    put(root, "sys/module/apparmor/parameters/enabled", "Y\n")
    put(root, doctor.SECURE_BOOT_VAR, SECURE_BOOT_ON)
    put(root, "etc/sudoers", "root ALL=(ALL:ALL) ALL\n")


SSHD_T_GOOD = "\n".join(f"{k} {v}" for k, v in doctor.SSHD_WANT.items()) + "\nport 22\n"
SS_GOOD = ('tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))\n'
           'tcp LISTEN 0 2048 0.0.0.0:8443 0.0.0.0:* users:(("python3",pid=2,fd=6))\n'
           'udp UNCONN 0 0 127.0.0.1:323 0.0.0.0:* users:(("chronyd",pid=3,fd=5))\n'
           'udp UNCONN 0 0 0.0.0.0:51820 0.0.0.0:*\n')


def runner(sshd=SSHD_T_GOOD, ss=SS_GOOD, periodic='APT::Periodic::Unattended-Upgrade "1";',
           netflow_state="active", suricata_state="active", dpkg_status="ii  adduser 3.152\n", apt_state="inactive",
           lock_rc=0, doh_log="", boot_journal="", verify="", apparmor="LoadState=loaded\nActiveState=active\n",
           idle=()):
    def run(argv):
        if argv[0] == "journalctl" and "deleted to break ordering cycle" in argv:      # the boot-order check's look at this boot
            return subprocess.CompletedProcess(argv, 0 if boot_journal else 1, boot_journal, "")
        if argv[:2] == ["systemd-analyze", "verify"]:                                  # ... and at the units as they are
            return subprocess.CompletedProcess(argv, 1 if verify else 0, "", verify)
        if argv[:2] == ["systemctl", "show"] and argv[-1] == "apparmor.service":
            return subprocess.CompletedProcess(argv, 0, apparmor, "")
        if argv[:2] == ["systemctl", "is-active"] and boot_journal:                    # the units this boot dropped
            units = argv[2:]
            return subprocess.CompletedProcess(argv, 3 if idle else 0, "".join(("inactive" if u in idle else "active") + "\n" for u in units), "")
        if argv[:2] == ["systemctl", "is-active"] and "apt-daily.service" in argv:      # updates.busy
            return subprocess.CompletedProcess(argv, 0, "\n".join([apt_state] * 3) + "\n", "")
        if argv[0] == "flock":
            return subprocess.CompletedProcess(argv, lock_rc, "", "")
        if "dpkg-query" in argv:                       # the packages check: `${db:Status-Abbrev} ${Package} ${Version}`
            return subprocess.CompletedProcess(argv, 0, dpkg_status, "")
        if argv[0] == "systemctl":                     # is-active --value <the unit it asks about>
            state = netflow_state if argv[-1] == "swirlgate-netflow.service" else suricata_state
            return subprocess.CompletedProcess(argv, 0 if state == "active" else 3, state + "\n", "")
        if argv[:2] == ["findmnt", "-n"]:              # the plain ext4 box this suite describes
            return subprocess.CompletedProcess(argv, 0, "ext4   /dev/sda2  rw,relatime\n", "")
        if argv[0] in ("snapper", "btrfs"):            # ... with neither tool installed
            return subprocess.CompletedProcess(argv, 127, "", "command not found")
        if argv[0] == "journalctl":                    # the DoH proxy's log; empty unless a test gives one
            return subprocess.CompletedProcess(argv, 0, doh_log, "")
        if argv[0] == "nft":                           # no ruleset loaded (brain_check renders one)
            return subprocess.CompletedProcess(argv, 1, "", "Error: No such file or directory")
        out = {"sshd": sshd, "ss": ss, "apt-config": periodic}[argv[0]]
        return subprocess.CompletedProcess(argv, 0 if out is not None else 255, out or "", "")
    return run


def by_name(checks):
    return {c.name: c for c in checks}


def test_shipped_sysctl_file_parses_and_never_touches_forwarding():
    keys = doctor.parse_sysctl(SYSCTL_SRC)
    assert keys["net.ipv4.conf.all.send_redirects"] == "0"
    assert keys["net.ipv4.conf.all.rp_filter"] == "2"
    assert not [k for k in keys if "forward" in k]       # networkd owns forwarding, per interface


def test_a_hardened_box_is_all_ok(tmp_path):
    hardened_tree(tmp_path)
    checks = doctor.run_all(tmp_path, runner(), is_root=True)
    assert {c.name: c.level for c in checks} == {
        "sysctl": "ok", "mounts": "skip", "modules": "ok", "ssh": "ok", "updates": "ok", "reboot": "ok", "boot-order": "ok", "watchdog": "skip", "packages": "ok", "units": "ok", "cron": "ok", "boot-config": "ok", "secure-boot": "ok", "boot-entries": "skip",
        "apparmor": "ok", "sudo": "ok", "listen": "ok", "netflow": "ok", "sandbox": "skip", "suricata-ips": "skip",
        "geoip": "ok", "ppp-hooks": "skip", "uplink-address": "skip", "dns-servers": "skip", "dns-feeds": "ok", "sources": "ok", "notify": "skip", "private-files": "ok", "user-names": "skip", "brain-model": "skip", "brain-limits": "skip", "brain-agent": "skip", "squid": "skip",
        # this fake box has no [suricata] section at all, so the sources check skips
        "suricata-drops": "skip",
        "watched-networks": "skip",
        "suricata-sources": "skip",
        "actions-sync": "skip",                                 # no rendered bridge table
        "ssh-failures": "skip",                                 # no brain configured
        "crowdsec-console": "skip", "openvpn": "skip", "ups": "skip",          # no config at all on this fake box
        "ipsec": "skip", "unbound": "skip", "zeek": "skip", "crowdsec": "skip", "metrics": "skip",                      # same reason
        "console-cert": "skip", "console-name": "skip", "ddns": "skip",         # same reason
        "canary": "skip", "backup": "skip",                     # same reason
        "upnp": "skip", "upnp-engine": "skip", "multiwan": "skip",                  # same reason
        "ssh-keys": "ok",
        # this fake box never set a zone and says so — a warning, not a failure
        "timezone": "warn",
        # an ext4 box skips the three snapshot checks
        "btrfs-root": "skip", "snapshots": "skip", "snapshot-space": "skip"}
    assert doctor.report(checks)[1] == 0


def test_a_sysctl_drifted_back_fails_and_names_it(tmp_path):
    hardened_tree(tmp_path)
    put(tmp_path, "proc/sys/net/ipv4/conf/all/send_redirects", "1\n")
    c = by_name(doctor.run_all(tmp_path, runner(), is_root=True))["sysctl"]
    assert c.level == "fail" and "send_redirects=1 (want 0)" in c.detail
    assert doctor.report([c])[1] == 1


def test_a_key_the_kernel_lacks_is_not_a_failure(tmp_path):
    hardened_tree(tmp_path)
    (tmp_path / "proc/sys/kernel/yama/ptrace_scope").unlink()
    (tmp_path / "proc/sys/kernel/unprivileged_userns_clone").unlink()
    c = by_name(doctor.run_all(tmp_path, runner(), is_root=True))["sysctl"]
    assert c.level == "ok"
    assert c.detail.endswith("not available on this kernel: kernel.unprivileged_userns_clone, kernel.yama.ptrace_scope")
    assert c.detail.startswith(f"{len(doctor.parse_sysctl(SYSCTL_SRC)) - 2} ")      # counted: only what is in effect


def test_user_namespaces_are_refused_to_users_and_kept_for_root(tmp_path):
    """The key is Debian's own: a kernel without it must not make the boot's sysctl run fail (the "-"), and root's
    namespaces, which systemd's sandboxes are made of, must stay."""
    lines = [ln.strip() for ln in SYSCTL_SRC.splitlines() if ln.strip() and not ln.startswith("#")]
    assert "-kernel.unprivileged_userns_clone = 0" in lines
    assert not [ln for ln in lines if "max_user_namespaces" in ln]
    hardened_tree(tmp_path)
    put(tmp_path, "proc/sys/kernel/unprivileged_userns_clone", "1\n")
    c = doctor.check_sysctl(tmp_path)
    # an owner may need them (rootless containers): a warning, which can be accepted
    assert c.level == "warn" and c.key == "sysctl:kernel.unprivileged_userns_clone"
    assert c.detail.startswith("kernel.unprivileged_userns_clone=1 (want 0): ") and "accept this warning" in c.fix
    assert accepted.accept(tmp_path, [c], "sysctl", c.key, "podman", "admin")["key"] == c.key
    assert accepted.mark([c], accepted.load(tmp_path))[0].accepted["reason"] == "podman"
    # any other key beside it is a failure again, which names both and cannot be accepted
    put(tmp_path, "proc/sys/net/ipv4/conf/all/send_redirects", "1\n")
    c = doctor.check_sysctl(tmp_path)
    assert c.level == "fail" and "send_redirects=1 (want 0)" in c.detail and "userns_clone=1 (want 0)" in c.detail
    with pytest.raises(accepted.AcceptError):
        accepted.accept(tmp_path, [c], "sysctl", doctor.finding(c), "", "admin")


def test_io_uring_is_off_and_an_owner_who_needs_it_has_a_warning_to_accept(tmp_path):
    assert "-kernel.io_uring_disabled = 2" in SYSCTL_SRC.splitlines()      # "-": older kernels have no such key
    hardened_tree(tmp_path)
    put(tmp_path, "proc/sys/kernel/io_uring_disabled", "0\n")
    c = doctor.check_sysctl(tmp_path)
    assert c.level == "warn" and c.key == "sysctl:kernel.io_uring_disabled"
    assert c.detail.startswith("kernel.io_uring_disabled=0 (want 2): ") and "a database" in c.fix
    assert "containers" not in c.fix
    assert accepted.accept(tmp_path, [c], "sysctl", c.key, "postgres", "admin")["key"] == c.key
    assert accepted.mark([c], accepted.load(tmp_path))[0].accepted["reason"] == "postgres"
    # the other key an owner may override, beside it: still a warning, but not the one that was accepted
    put(tmp_path, "proc/sys/kernel/unprivileged_userns_clone", "1\n")
    both = doctor.check_sysctl(tmp_path)
    assert both.level == "warn" and "a database" in both.fix and "containers" in both.fix
    assert accepted.mark([both], accepted.load(tmp_path))[0].accepted is None
    # a key that is not the owner's to choose makes it a failure
    put(tmp_path, "proc/sys/kernel/kptr_restrict", "0\n")
    c = doctor.check_sysctl(tmp_path)
    assert c.level == "fail" and "kptr_restrict=0 (want 2)" in c.detail and "io_uring_disabled=0 (want 2)" in c.detail


def test_missing_sysctl_file_fails(tmp_path):
    hardened_tree(tmp_path)
    (tmp_path / doctor.SYSCTL_FILE).unlink()
    assert by_name(doctor.run_all(tmp_path, runner(), is_root=True))["sysctl"].level == "fail"


def test_the_module_file_refuses_requests_and_spares_what_a_box_may_need():
    lines = [ln.split() for ln in MODPROBE_SRC.splitlines() if ln.strip() and not ln.startswith("#")]
    assert {(w[0], w[2]) for w in lines} == {("install", "/bin/false")}        # `blacklist` leaves requests by name
    names = [w[1] for w in lines]
    assert len(names) == len(set(names)) and {"sctp", "tipc", "can", "udf"} <= set(names)
    assert not {"usb_storage", "bluetooth", "thunderbolt", "vfat", "squashfs", "iso9660", "isofs", "atm", "ppp_generic",
                "wireguard", "cdc_mbim", "qmi_wwan", "option", "llc", "stp", "8021q"} & set(names)
    assert "packaging/modprobe/swirlgate.conf" in (REPO / "packaging/build-deb.sh").read_text()


def test_a_refused_module_that_is_loaded_is_named(tmp_path):
    hardened_tree(tmp_path)
    put(tmp_path, "proc/modules", "sctp 446464 0 - Live 0x0\nnf_tables 372736 0 - Live 0x0\nn_hdlc 20480 0 - Live 0x0\n")
    c = doctor.check_modules(tmp_path)
    assert c.level == "warn" and c.detail.endswith(": sctp, n_hdlc") and "rmmod sctp n_hdlc" in c.fix
    # an owner who needs one takes its line out of a copy in /etc, which replaces the packaged file
    put(tmp_path, doctor.MODPROBE_FILES[0], MODPROBE_SRC.replace("install sctp /bin/false\n", ""))
    assert doctor.check_modules(tmp_path).detail.endswith(": n_hdlc")
    (tmp_path / doctor.MODPROBE_FILES[0]).unlink(), (tmp_path / doctor.MODPROBE_FILES[1]).unlink()
    assert doctor.check_modules(tmp_path).level == "warn"


def lock_unit(text="LoadState=loaded\nActiveState=inactive\nResult=success\nUnitFileState=enabled\n", code=0):
    return lambda argv: subprocess.CompletedProcess(argv, code, text, "")


def test_the_module_lock_says_nothing_while_it_is_off_and_open(tmp_path):
    assert doctor.check_module_lock(tmp_path, lock_unit()) is None                      # a kernel that does not say
    put(tmp_path, "proc/sys/kernel/modules_disabled", "0\n")
    assert doctor.check_module_lock(tmp_path, lock_unit()) is None


def test_a_closed_module_lock_is_ok_and_one_switched_off_waits_for_the_reboot(tmp_path):
    put(tmp_path, "proc/sys/kernel/modules_disabled", "1\n")
    put(tmp_path, "run/swirlgate/module-lock", "nf_tables\n")
    assert doctor.check_module_lock(tmp_path, lock_unit()).level == "ok"
    (tmp_path / "run/swirlgate/module-lock").unlink()
    c = doctor.check_module_lock(tmp_path, lock_unit())
    assert c.level == "warn" and "still locked" in c.detail and "until the next reboot" in c.detail and c.fix.startswith("reboot")
    hardened_tree(tmp_path)
    assert by_name(doctor.run_all(tmp_path, runner(), is_root=True))["module-lock"] == c


@pytest.mark.parametrize("unit, state", [
    (lock_unit(), "enabled, inactive"),
    (lock_unit("LoadState=loaded\nActiveState=failed\nResult=exit-code\nUnitFileState=enabled\n"), "enabled, failed, exit-code"),
    (lock_unit("LoadState=masked\nActiveState=inactive\nResult=success\nUnitFileState=masked\n"), "masked, inactive"),
    (lock_unit("", 1), "state unknown")])
def test_a_module_lock_that_did_not_close_names_the_units_state(tmp_path, unit, state):
    put(tmp_path, "proc/sys/kernel/modules_disabled", "0\n")
    put(tmp_path, "run/swirlgate/module-lock", "nf_tables\n")
    c = doctor.check_module_lock(tmp_path, unit)
    assert c.level == "warn" and c.detail.endswith(f"(swirlgate-module-lock.service: {state})")
    assert "journalctl -u swirlgate-module-lock.service" in c.fix and c.key == "module-lock:open"


def test_a_module_lock_that_waits_for_the_boot_needs_time_only(tmp_path):
    put(tmp_path, "proc/sys/kernel/modules_disabled", "0\n")
    put(tmp_path, "run/swirlgate/module-lock", "nf_tables\n")
    c = doctor.check_module_lock(tmp_path, lock_unit("ActiveState=activating\n"))
    assert c.level == "warn" and c.fix == "wait until the unit has run"


def cron_says(state):
    return lambda argv: subprocess.CompletedProcess(argv, 0 if state == "active" else 3, state + "\n", "")


def test_a_running_cron_is_told_and_is_no_warning(tmp_path):
    put(tmp_path, "etc/cron.d/nightly-copy", "0 3 * * * root /usr/local/bin/copy\n")       # it runs: nothing to say
    c = doctor.check_cron(tmp_path, cron_says("active"))
    assert c.level == "ok" and "cron.service runs" in c.detail and "disable --now cron.service" in c.detail


@pytest.mark.parametrize("state", ["inactive", "failed", ""])
def test_a_job_that_waits_for_a_cron_that_does_not_run_is_named(tmp_path, state):
    for job in ("cron.d/e2scrub_all", "cron.daily/apt-compat", "cron.daily/dpkg", "cron.daily/logrotate",
                "cron.weekly/man-db", "cron.daily/.placeholder", "cron.daily/old.dpkg-dist"):
        put(tmp_path, f"etc/{job}", "")
    for timer in ("e2scrub_all", "apt-daily", "dpkg-db-backup", "logrotate", "man-db"):
        put(tmp_path, f"usr/lib/systemd/system/{timer}.timer", "")
    c = doctor.check_cron(tmp_path, cron_says(state))
    assert c.level == "ok" and c.detail.startswith("cron.service is not running")       # what was looked at, no more
    put(tmp_path, "etc/cron.weekly/vendor-report", "")
    put(tmp_path, "etc/cron.d/nightly-copy", "")
    c = doctor.check_cron(tmp_path, cron_says(state))
    assert c.level == "warn" and c.detail.endswith(": /etc/cron.d/nightly-copy, /etc/cron.weekly/vendor-report")
    assert c.key == "cron:/etc/cron.d/nightly-copy,/etc/cron.weekly/vendor-report"


def test_password_login_without_the_dropin_says_how_to_get_it(tmp_path):
    hardened_tree(tmp_path)
    (tmp_path / doctor.SSHD_DROPIN).unlink()
    sshd = SSHD_T_GOOD.replace("passwordauthentication no", "passwordauthentication yes")
    c = by_name(doctor.run_all(tmp_path, runner(sshd=sshd), is_root=True))["ssh"]
    assert c.level == "fail" and "not installed" in c.detail and "authorized_keys" in c.fix


def test_dropin_overridden_by_an_earlier_file(tmp_path):
    hardened_tree(tmp_path)
    sshd = SSHD_T_GOOD.replace("permitrootlogin no", "permitrootlogin without-password")
    c = by_name(doctor.run_all(tmp_path, runner(sshd=sshd), is_root=True))["ssh"]
    assert c.level == "fail" and "overridden" in c.detail and "permitrootlogin without-password" in c.detail


def test_the_banner_that_names_the_package_version_is_a_failure(tmp_path):
    hardened_tree(tmp_path)
    sshd = SSHD_T_GOOD.replace("debianbanner no", "debianbanner yes")
    c = by_name(doctor.run_all(tmp_path, runner(sshd=sshd), is_root=True))["ssh"]
    assert c.level == "fail" and "debianbanner yes" in c.detail
    assert by_name(doctor.run_all(tmp_path, runner(), is_root=True))["ssh"].level == "ok"


def test_the_shipped_sshd_snippet_turns_the_banner_suffix_off():
    """What the package installs says what the doctor wants: the two cannot drift apart."""
    from pathlib import Path
    snippet = (Path(doctor.__file__).parent.parent / "packaging/ssh/10-swirlgate.conf").read_text()
    keys = {line.split()[0].lower(): line.split()[1].lower() for line in snippet.splitlines()
            if line.strip() and not line.startswith("#")}
    assert all(keys.get(k) == v for k, v in doctor.SSHD_WANT.items())
    assert keys["debianbanner"] == "no"


def test_the_shipped_sshd_snippet_keeps_one_address_below_the_limit_everyone_shares():
    """sshd's own MaxStartups starts dropping at ten connections that have not signed in; one address gets fewer."""
    from pathlib import Path
    snippet = (Path(doctor.__file__).parent.parent / "packaging/ssh/10-swirlgate.conf").read_text()
    keys = {line.split()[0].lower(): line.split()[1] for line in snippet.splitlines()
            if line.strip() and not line.startswith("#")}
    assert 0 < int(keys["persourcemaxstartups"]) < 10


def test_without_root_the_root_checks_skip_instead_of_guessing(tmp_path):
    hardened_tree(tmp_path)
    checks = by_name(doctor.run_all(tmp_path, runner(), is_root=False))
    assert checks["ssh"].level == "skip" and checks["listen"].level == "skip"
    assert doctor.report(list(checks.values()))[1] == 0


def test_no_ssh_server_is_fine(tmp_path):
    hardened_tree(tmp_path)
    (tmp_path / "usr/sbin/sshd").unlink()
    assert by_name(doctor.run_all(tmp_path, runner(), is_root=True))["ssh"].level == "ok"


def test_updates_missing_or_turned_off(tmp_path):
    hardened_tree(tmp_path)
    off = by_name(doctor.run_all(tmp_path, runner(periodic='APT::Periodic::Unattended-Upgrade "0";'),
                                 is_root=True))["updates"]
    assert off.level == "fail" and "is 0" in off.detail
    (tmp_path / "usr/bin/unattended-upgrade").unlink()
    assert by_name(doctor.run_all(tmp_path, runner(), is_root=True))["updates"].detail == \
        "unattended-upgrades is not installed"


def test_updates_warns_while_a_package_source_failed(tmp_path):
    hardened_tree(tmp_path)
    put(tmp_path, "var/lib/swirlgate/apt-lists-failed", "Err:1 http://apt.example.org stable InRelease\n")
    c = by_name(doctor.run_all(tmp_path, runner(), is_root=True))["updates"]
    assert c.level == "warn" and "incomplete" in c.detail and "apt.example.org" in c.detail
    (tmp_path / "var/lib/swirlgate/apt-lists-failed").unlink()
    assert by_name(doctor.run_all(tmp_path, runner(), is_root=True))["updates"].level == "ok"


def test_pending_reboot_warns_with_the_packages(tmp_path):
    hardened_tree(tmp_path)
    put(tmp_path, "run/reboot-required", "")
    put(tmp_path, "run/reboot-required.pkgs", "linux-image-amd64\nlinux-image-amd64\n")
    c = by_name(doctor.run_all(tmp_path, runner(), is_root=True))["reboot"]
    assert c.level == "warn" and c.detail == "a reboot is needed (linux-image-amd64)"


def test_secure_boot_off_and_legacy_bios(tmp_path):
    hardened_tree(tmp_path)
    put(tmp_path, doctor.SECURE_BOOT_VAR, b"\x06\x00\x00\x00\x00")
    assert by_name(doctor.run_all(tmp_path, runner(), is_root=True))["secure-boot"].detail == "off"
    import shutil
    shutil.rmtree(tmp_path / "sys/firmware/efi")
    c = by_name(doctor.run_all(tmp_path, runner(), is_root=True))["secure-boot"]
    assert c.level == "warn" and "legacy BIOS" in c.detail


def test_passwordless_sudo_other_than_swirlgates_warns(tmp_path):
    hardened_tree(tmp_path)
    put(tmp_path, "etc/sudoers.d/90-demo", "demo ALL=(ALL) NOPASSWD: ALL\n")
    put(tmp_path, "etc/sudoers.d/README", "# NOPASSWD in a comment\n")
    c = by_name(doctor.run_all(tmp_path, runner(), is_root=True))["sudo"]
    assert c.level == "warn" and c.detail == "passwordless sudo: 90-demo: demo"


@pytest.mark.parametrize("rule, commands", [
    ("demo ALL=(root) NOPASSWD: /usr/bin/swirlgate doctor, /usr/bin/swirlgate uplinks",
     "/usr/bin/swirlgate doctor, /usr/bin/swirlgate uplinks"),
    ("demo ALL=(ALL : ALL) ALL, NOPASSWD: /usr/bin/id", "/usr/bin/id"),            # everything else asks for the password
    ("demo ALL=(ALL) NOPASSWD: NOEXEC: /usr/bin/id, PASSWD: ALL", "/usr/bin/id"),
    ("demo ALL = NOPASSWD: /usr/bin/id, \\\n    (root) /usr/bin/uptime", "/usr/bin/id, /usr/bin/uptime"),
    ("demo ALL=NOPASSWD: /usr/bin/x a\\,b c\\:d, sudoedit /etc/motd", "/usr/bin/x a\\,b c\\:d, sudoedit /etc/motd"),
])
def test_a_passwordless_rule_for_named_commands_does_not_say_the_key_is_root(tmp_path, rule, commands):
    put(tmp_path, "etc/sudoers.d/90-demo", rule + "\n")
    c = doctor.check_sudo(tmp_path)
    assert c.level == "warn"
    assert c.detail == f"passwordless sudo for named commands only: 90-demo: demo may run {commands}"
    assert "is root" not in c.fix and "exactly these commands as root" in c.fix
    assert c.key == f"nopasswd:90-demo: demo may run {commands}"


@pytest.mark.parametrize("rule", [
    "demo ALL=(ALL) NOPASSWD: ALL",
    "demo ALL=(ALL:ALL) NOPASSWD:ALL",
    "demo ALL=(ALL) NOPASSWD: /usr/bin/id, ALL",
    "demo ALL=(ALL) NOPASSWD: /usr/bin/id, \\\n    ALL",
    "demo ALL=(ALL) NOPASSWD: ALL, !/usr/bin/id",
    "demo ALL=(ALL) NOPASSWD: TOOLS",                                  # an alias can hold anything
    "demo ALL=(ALL) NOPASSWD: /usr/bin/*",
    "demo ALL=(ALL) NOPASSWD: /usr/bin/",
    "demo ALL=(ALL) NOPASSWD: ^/usr/bin/.*$",
    "demo one=NOPASSWD: /usr/bin/id : two=NOPASSWD: ALL",
    "demo ALL=(ALL) NOPASSWD: sudoeditor",
    "Defaults NOPASSWD",
])
def test_a_passwordless_rule_not_limited_to_named_commands_counts_as_root(tmp_path, rule):
    put(tmp_path, "etc/sudoers.d/90-demo", rule + "\n")
    c = doctor.check_sudo(tmp_path)
    who = rule.split()[0]
    assert (c.level, c.detail, c.key) == ("warn", f"passwordless sudo: 90-demo: {who}", f"nopasswd:90-demo: {who}")
    assert c.fix == "anyone with that account's SSH key is root; prefer sudo with a password"


def test_both_kinds_of_passwordless_rule_are_named(tmp_path):
    put(tmp_path, "etc/sudoers.d/90-demo", "demo ALL=(ALL) NOPASSWD: ALL\n")
    put(tmp_path, "etc/sudoers.d/91-ops", "ops ALL=(root) NOPASSWD: /usr/bin/id\n")
    c = doctor.check_sudo(tmp_path)
    assert c.detail == ("passwordless sudo: 90-demo: demo; "
                        "passwordless sudo for named commands only: 91-ops: ops may run /usr/bin/id")
    assert "is root" in c.fix and "exactly these commands" in c.fix


def test_a_sudoers_file_for_swirlgate_priv_is_a_leftover(tmp_path):
    hardened_tree(tmp_path)
    put(tmp_path, "etc/sudoers.d/swirlgate", "swirlgate ALL=(root) NOPASSWD: /usr/sbin/swirlgate-priv apply\n")
    c = by_name(doctor.run_all(tmp_path, runner(), is_root=True))["sudo"]
    assert c.level == "warn" and "left over" in c.detail and "swirlgate-priv.sock" in c.fix
    (tmp_path / "etc/sudoers.d/swirlgate").rename(tmp_path / "etc/sudoers.d/swirlgate.dpkg-bak")
    assert by_name(doctor.run_all(tmp_path, runner(), is_root=True))["sudo"].level == "ok"


def test_an_unexpected_listener_warns(tmp_path):
    hardened_tree(tmp_path)
    ss = SS_GOOD + 'tcp LISTEN 0 5 0.0.0.0:8000 0.0.0.0:* users:(("python3",pid=9,fd=3))\n' \
                 + 'tcp LISTEN 0 5 [::]:22 [::]:* users:(("sshd",pid=1,fd=4))\n'
    c = by_name(doctor.run_all(tmp_path, runner(ss=ss), is_root=True))["listen"]
    assert c.level == "warn" and c.detail == "unexpected: tcp 0.0.0.0:8000 python3"


def test_apparmor_off_fails(tmp_path):
    hardened_tree(tmp_path)
    put(tmp_path, "sys/module/apparmor/parameters/enabled", "N\n")
    assert by_name(doctor.run_all(tmp_path, runner(), is_root=True))["apparmor"].level == "fail"


def _apparmor(tmp_path, **kw):
    hardened_tree(tmp_path)
    return by_name(doctor.run_all(tmp_path, runner(**kw), is_root=True))["apparmor"]


def test_apparmor_on_with_its_unit_run_is_ok_and_counts_the_profiles_root_can_read(tmp_path):
    c = _apparmor(tmp_path)
    assert (c.level, c.detail) == ("ok", "enabled, the profiles were loaded at boot")
    put(tmp_path, "sys/kernel/security/apparmor/profiles", "unbound (enforce)\n/usr/sbin/chronyd (enforce)\n")
    c = _apparmor(tmp_path)
    assert (c.level, c.detail) == ("ok", "enabled, 2 profiles loaded")


@pytest.mark.parametrize("show, state", [("LoadState=loaded\nActiveState=inactive\n", "inactive"),
                                         ("LoadState=loaded\nActiveState=failed\n", "failed"),
                                         ("LoadState=masked\nActiveState=inactive\n", "masked")])
def test_apparmor_on_in_the_kernel_with_no_profile_loaded_in_this_boot_fails(tmp_path, show, state):
    """The kernel's switch says Y in a boot where apparmor.service never started: every program is unconfined."""
    c = _apparmor(tmp_path, apparmor=show)
    assert c.level == "fail" and f"apparmor.service is {state}" in c.detail and "unconfined" in c.detail
    assert "systemctl start apparmor.service" in c.fix and "boot-order" in c.fix and c.key == "apparmor:not-loaded"


def test_apparmor_goes_by_the_loaded_profiles_where_root_can_read_them(tmp_path):
    put(tmp_path, "sys/kernel/security/apparmor/profiles", "")
    c = _apparmor(tmp_path)                                                     # the unit ran and nothing is loaded
    assert c.level == "fail" and "no profile is loaded (apparmor.service is active)" in c.detail
    c = _apparmor(tmp_path, apparmor="LoadState=loaded\nActiveState=inactive\n")
    assert c.level == "fail" and "no profile is loaded (apparmor.service is inactive)" in c.detail and c.key == "apparmor:not-loaded"
    put(tmp_path, "sys/kernel/security/apparmor/profiles", "unbound (enforce)\n")
    c = _apparmor(tmp_path, apparmor="LoadState=loaded\nActiveState=inactive\n")      # stopped by hand: the profiles stay loaded
    assert (c.level, c.detail) == ("ok", "enabled, 1 profile loaded")


def test_apparmor_without_its_unit_on_the_box_warns(tmp_path):
    c = _apparmor(tmp_path, apparmor="LoadState=not-found\nActiveState=inactive\n")
    assert c.level == "warn" and "apt-get install apparmor" in c.fix


def test_apparmor_stays_ok_where_systemd_does_not_answer(tmp_path):
    hardened_tree(tmp_path)
    assert doctor.check_apparmor(tmp_path).detail == "enabled"

    def boom(argv):
        raise OSError("no systemctl")
    assert doctor.check_apparmor(tmp_path, boom).level == "ok"
    assert _apparmor(tmp_path, apparmor="").detail == "enabled"


# --- boot-order: systemd breaks an ordering cycle by dropping a job ----------------

CYCLE_JOURNAL = ("local-fs.target: Job var-lib-swirlagent.mount/start deleted to break ordering cycle starting with local-fs.target/start\n"
                 "basic.target: Job apparmor.service/start deleted to break ordering cycle starting with basic.target/start\n"
                 "basic.target: Job apparmor.service/start deleted to break ordering cycle starting with basic.target/start\n")
CYCLE_VERIFY = ("sysinit.target: Found ordering cycle on local-fs.target/start\n"
                "sysinit.target: Found dependency on var-lib-swirlagent.mount/start\n"
                "sysinit.target: Job local-fs.target/start deleted to break ordering cycle starting with sysinit.target/start\n")


def test_boot_order_is_ok_when_nothing_was_dropped_and_the_units_have_no_cycle():
    c = doctor.check_boot_order(runner(), True)
    assert c.level == "ok" and "dropped no job in this boot" in c.detail and "no ordering cycle" in c.detail
    # other words of systemd-analyze are not a cycle
    c = doctor.check_boot_order(runner(verify="foo.service: Command /usr/bin/foo is not executable: No such file or directory\n"), True)
    assert c.level == "ok"


def test_boot_order_names_what_this_boot_dropped_and_what_of_it_is_not_running():
    c = doctor.check_boot_order(runner(boot_journal=CYCLE_JOURNAL, verify=CYCLE_VERIFY, idle=("apparmor.service",)), True)
    assert c.level == "warn" and c.key == "boot-order:cycle"
    assert "dropped the start of 2 units to break it: var-lib-swirlagent.mount, apparmor.service" in c.detail
    assert "not running now: apparmor.service" in c.detail and "the next boot will drop one again" in c.detail
    assert c.fix.startswith("sudo systemctl start apparmor.service starts what is not running; systemd-analyze verify default.target")


def test_boot_order_after_the_units_were_mended_asks_for_the_reboot_only():
    c = doctor.check_boot_order(runner(boot_journal=CYCLE_JOURNAL), True)
    assert c.level == "warn" and c.key == "boot-order:this-boot"
    assert "the units as they are now have no cycle" in c.detail and "not running now" not in c.detail
    assert c.fix == "a reboot at a quiet moment starts everything in order"


def test_boot_order_sees_a_cycle_a_package_brought_before_any_reboot():
    c = doctor.check_boot_order(runner(verify=CYCLE_VERIFY), True)
    assert c.level == "warn" and c.key == "boot-order:cycle" and "at the next boot" in c.detail and "local-fs.target" in c.detail
    assert "DefaultDependencies=no" in c.fix


def test_boot_order_without_root_says_what_it_could_not_read():
    c = doctor.check_boot_order(runner(), False)
    assert c.level == "ok" and "needs root or the group systemd-journal" in c.detail
    assert doctor.check_boot_order(runner(verify=CYCLE_VERIFY), False).level == "warn"


def test_boot_order_where_a_command_is_missing():
    def none(argv):
        raise OSError(argv[0])
    assert doctor.check_boot_order(none, True).level == "ok"
    assert doctor.check_boot_order(none, False).level == "skip"


def test_boot_order_is_never_a_failure():
    """A `fail` opens an incident for the paired brain; a cycle is a fault in how units are written, not an attack."""
    import inspect
    assert '"boot-order", "fail"' not in inspect.getsource(doctor.check_boot_order)


def test_json_report(tmp_path):
    hardened_tree(tmp_path)
    text, code = doctor.report(doctor.run_all(tmp_path, runner(), is_root=True), as_json=True)
    rows = json.loads(text)
    # `key` and `accepted` are what an accepted warning adds (swirlgate/accepted.py); the four before them are unchanged
    assert code == 0 and rows[0] == {"name": "sysctl", "level": "ok", "detail": rows[0]["detail"], "fix": "",
                                     "key": "", "accepted": None}


def test_parse_ss_ipv6_and_no_process():
    rows = doctor.parse_ss('tcp LISTEN 0 128 [::]:22 [::]:* users:(("sshd",pid=1,fd=4))\n'
                           'udp UNCONN 0 0 0.0.0.0:51820 0.0.0.0:*\n')
    assert rows == [("tcp", "[::]", 22, "sshd"), ("udp", "0.0.0.0", 51820, None)]


MINIMAL = '''[[port]]
name = "lan2"
mac = "02:00:00:00:00:02"

[[zone]]
name = "home"

[[network]]
name = "home"
ports = ["lan2"]
proto = "static"
address = "192.168.40.1/24"
zone = "home"
'''


NETFLOW = '[netflow]\ncollector = "192.0.2.10:2055"\nnetworks = ["home"]\n'


def test_a_netflow_section_without_pmacctd_fails(tmp_path):
    hardened_tree(tmp_path)
    put(tmp_path, doctor.CONFIG_FILE, MINIMAL + NETFLOW)
    c = by_name(doctor.run_all(tmp_path, runner(), is_root=True))["netflow"]
    assert c.level == "fail" and "pmacctd is not installed" in c.detail
    assert "swirlgate-netflow.service" in c.fix


def test_a_netflow_section_with_pmacctd_and_an_active_unit_is_ok(tmp_path):
    hardened_tree(tmp_path)
    put(tmp_path, doctor.CONFIG_FILE, MINIMAL + NETFLOW)
    put(tmp_path, doctor.PMACCTD, "")
    c = by_name(doctor.run_all(tmp_path, runner(), is_root=True))["netflow"]
    assert c.level == "ok" and "exporting" in c.detail


def test_a_unit_that_is_not_running_is_a_feed_that_is_not_flowing(tmp_path):
    """`apply` cannot see this: restarting a Type=simple unit whose child then exits reports success."""
    hardened_tree(tmp_path)
    put(tmp_path, doctor.CONFIG_FILE, MINIMAL + NETFLOW)
    put(tmp_path, doctor.PMACCTD, "")
    c = by_name(doctor.run_all(tmp_path, runner(netflow_state="failed"), is_root=True))["netflow"]
    assert c.level == "fail" and "swirlgate-netflow.service is failed" in c.detail
    assert "/run/swirlgate/netflow.json" in c.fix


def test_a_set_that_is_restarting_itself_is_a_warning_not_a_failure(tmp_path):
    """The unit restarts the whole pmacctd set when one child exits (RestartSec=10), so a doctor run
    landing in that window sees `activating`. That is the feed healing itself; what it must not do is
    report a healthy box as broken."""
    hardened_tree(tmp_path)
    put(tmp_path, doctor.CONFIG_FILE, MINIMAL + NETFLOW)
    put(tmp_path, doctor.PMACCTD, "")
    c = by_name(doctor.run_all(tmp_path, runner(netflow_state="activating"), is_root=True))["netflow"]
    assert c.level == "warn" and "is restarting" in c.detail
    assert "comes back on its own" in c.fix


def test_no_section_no_config_and_a_broken_config_are_not_a_netflow_problem(tmp_path):
    hardened_tree(tmp_path)
    assert by_name(doctor.run_all(tmp_path, runner(), is_root=True))["netflow"].detail == \
        "no config on this box"
    put(tmp_path, doctor.CONFIG_FILE, MINIMAL)
    assert by_name(doctor.run_all(tmp_path, runner(), is_root=True))["netflow"].detail == \
        "no flow export configured"
    put(tmp_path, doctor.CONFIG_FILE, "networks = [")
    assert by_name(doctor.run_all(tmp_path, runner(), is_root=True))["netflow"].level == "ok"


# --- the country database ----------------------------------------------------------------------

GEOIP = '[geoip]\ncountries = ["RU"]\n'


def test_geoip_without_the_section_is_not_a_problem(tmp_path):
    hardened_tree(tmp_path)
    assert by_name(doctor.run_all(tmp_path, runner(), is_root=True))["geoip"].detail == \
        "no config on this box"
    put(tmp_path, doctor.CONFIG_FILE, MINIMAL)
    assert by_name(doctor.run_all(tmp_path, runner(), is_root=True))["geoip"].detail == \
        "no country blocking configured"


def test_geoip_configured_but_never_downloaded_warns(tmp_path):
    """Nothing else notices: a country whose ranges never arrived matches nothing, so the traffic
    the admin believes is blocked flows."""
    hardened_tree(tmp_path)
    put(tmp_path, doctor.CONFIG_FILE, MINIMAL + GEOIP)
    c = by_name(doctor.run_all(tmp_path, runner(), is_root=True))["geoip"]
    assert c.level == "warn" and "never" in c.detail and "downloaded" in c.detail
    assert "blockfeed-update" in c.fix


def test_geoip_with_a_successful_download_is_ok(tmp_path):
    import json as _json
    hardened_tree(tmp_path)
    put(tmp_path, doctor.CONFIG_FILE, MINIMAL + GEOIP)
    put(tmp_path, "var/lib/swirlgate/geoip/state.json",
        _json.dumps({"geoip": {"tried": 1, "ok": 1, "entries": 41000, "error": None,
                               "source": "https://download.db-ip.com/free/dbip-country-lite-2026-11.csv.gz"}}))
    c = by_name(doctor.run_all(tmp_path, runner(), is_root=True))["geoip"]
    assert c.level == "ok" and "41000 ranges" in c.detail


def test_geoip_a_failed_download_leaves_the_warning_up(tmp_path):
    import json as _json
    hardened_tree(tmp_path)
    put(tmp_path, doctor.CONFIG_FILE, MINIMAL + GEOIP)
    put(tmp_path, "var/lib/swirlgate/geoip/state.json",
        _json.dumps({"geoip": {"tried": 1, "error": "404"}}))
    assert by_name(doctor.run_all(tmp_path, runner(), is_root=True))["geoip"].level == "warn"


# --- the btrfs root and its snapshots ---------------------------------------------------------

FINDMNT_BTRFS = "btrfs  /dev/nvme0n1p2  rw,relatime,space_cache=v2,subvolid=256,subvol=/@\n"
FINDMNT_BTRFS_TOP = "btrfs  /dev/nvme0n1p2  rw,relatime,subvolid=5,subvol=/\n"

# snapper 0.10's answer, trimmed to what the checks read.
SNAPPER_LIST = json.dumps({"root": [
    {"number": 0, "type": "single", "date": "2026-11-22 12:00:00"},
    {"number": 3, "type": "pre", "date": "2026-11-20 07:15:02", "cleanup": "number",
     "userdata": {"important": "yes"}},
]})

USAGE_ROOMY = ("Overall:\n    Device size:\t\t 250000000000\n    Used:\t\t\t 9000000000\n"
               "    Free (estimated):\t\t 238000000000\n")
USAGE_TIGHT = ("Overall:\n    Device size:\t\t 250000000000\n    Used:\t\t\t 220000000000\n"
               "    Free (estimated):\t\t 25000000000\n")
QGROUPS = "Quota     Groupid      Group\nrfer      2/0          /@              4000000000   100000000\n"

APT_LOG = """START-Time: 2026-11-20  07:14:55
COMMAND-LINE /usr/bin/apt-get -y -q dist-upgrade
END-Time: 2026-11-20  07:16:31

START-Time: 2026-11-21  07:00:04
Start-Date: 2026-11-21  07:00:04
Commandline: apt-get upgrade
End-Date: 2026-11-21  07:00:58
"""


def btrfs_runner(snapshots_json=SNAPPER_LIST, usage=USAGE_ROOMY, qgroups=(0, QGROUPS),
                 findmnt=FINDMNT_BTRFS):
    """A runner for a box whose / is btrfs, with snapper installed and configured. It keeps what it
    was asked in .calls."""
    def run(argv):
        run.calls.append(argv)
        if argv[:2] == ["findmnt", "-n"]:
            return subprocess.CompletedProcess(argv, 0, findmnt, "")
        if argv[0] == "snapper":
            return subprocess.CompletedProcess(argv, 0, snapshots_json, "")
        if argv[:3] == ["btrfs", "filesystem", "usage"]:
            return subprocess.CompletedProcess(argv, 0, usage, "")
        if argv[:2] == ["btrfs", "qgroup"]:
            code, out = qgroups
            return subprocess.CompletedProcess(argv, code, out, "" if code == 0 else "quota not enabled")
        return runner()(argv)
    run.calls = []
    return run


def btrfs_tree(tmp_path, timeline="no", number_limit="10"):
    """The same hardened tree, on a box whose root is btrfs with snapper configured for it."""
    hardened_tree(tmp_path)
    p = tmp_path / snapshots.SNAPPER_CONFIG
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(f'NUMBER_LIMIT="{number_limit}"\nNUMBER_LIMIT_IMPORTANT="4"\n'
                 f'SPACE_LIMIT="0.1"\nFREE_LIMIT="0.2"\nTIMELINE_CREATE="{timeline}"\n')
    return tmp_path


def test_an_ext4_box_skips_the_three_snapshot_checks(tmp_path):
    """An ext4 box is fine; it just has no OS rollback to offer."""
    hardened_tree(tmp_path)
    checks = by_name(doctor.run_all(tmp_path, runner(), is_root=True))
    assert checks["btrfs-root"].level == checks["snapshots"].level == \
        checks["snapshot-space"].level == "skip"
    assert checks["btrfs-root"].detail == "root is ext4: no OS rollback"
    assert doctor.report(list(checks.values()))[1] == 0          # skips never fail the run


def test_a_btrfs_root_on_a_subvolume_is_ok(tmp_path):
    btrfs_tree(tmp_path)
    c = by_name(doctor.run_all(tmp_path, btrfs_runner(), is_root=True))["btrfs-root"]
    assert c.level == "ok" and c.detail == "btrfs on /dev/nvme0n1p2 subvolume /@"


def test_btrfs_without_a_subvolume_still_has_no_rollback_to_check(tmp_path):
    btrfs_tree(tmp_path)
    checks = by_name(doctor.run_all(tmp_path, btrfs_runner(findmnt=FINDMNT_BTRFS_TOP), is_root=True))
    assert checks["btrfs-root"].level == "skip" and "top-level subvolume" in checks["btrfs-root"].detail
    # the other two skip only when / is not btrfs at all: this box does have snapshots and space to
    # report, even though it cannot roll back
    assert checks["snapshots"].level == "ok" and checks["snapshot-space"].level == "ok"


def test_btrfs_without_a_snapper_config_warns_the_apt_hook_is_missing(tmp_path):
    hardened_tree(tmp_path)
    run = btrfs_runner()
    c = by_name(doctor.run_all(tmp_path, run, is_root=True))["snapshots"]
    assert c.level == "warn" and c.detail == "apt upgrades are not snapshotted"
    assert "snapper" in c.fix
    assert not any(a[0] == "snapper" for a in run.calls)          # no list asked of an unconfigured snapper


def test_a_snapshot_covering_the_last_apt_run_is_ok(tmp_path):
    btrfs_tree(tmp_path)
    put(tmp_path, doctor.APT_HISTORY, APT_LOG.replace("2026-11-21", "2026-11-19"))
    c = by_name(doctor.run_all(tmp_path, btrfs_runner(), is_root=True))["snapshots"]
    assert c.level == "ok" and c.detail == "1 snapshot, newest 2026-11-20 07:15:02"


def test_an_upgrade_that_ran_without_a_snapshot_warns(tmp_path):
    """The newest snapshot predates apt's newest transaction: the hook did not run, or it failed."""
    btrfs_tree(tmp_path)
    put(tmp_path, doctor.APT_HISTORY, APT_LOG)
    c = by_name(doctor.run_all(tmp_path, btrfs_runner(), is_root=True))["snapshots"]
    assert c.level == "warn" and "no snapshot after the last apt run" in c.detail
    assert "newest 2026-11-20 07:15:02" in c.detail and "snapper" in c.fix


def test_no_snapshots_yet_warns_even_with_no_apt_log(tmp_path):
    btrfs_tree(tmp_path)
    c = by_name(doctor.run_all(tmp_path, btrfs_runner(snapshots_json='{"root": []}'),
                               is_root=True))["snapshots"]
    assert c.level == "warn" and c.detail == "no snapshots yet"
    assert "TIMELINE_CREATE is off" in c.fix                     # nothing would make one on its own
    btrfs_tree(tmp_path, timeline="yes")
    c = by_name(doctor.run_all(tmp_path, btrfs_runner(snapshots_json='{"root": []}'),
                               is_root=True))["snapshots"]
    assert c.level == "warn" and "TIMELINE_CREATE" not in c.fix  # a timer would have made them


def _snapper_refuses(base):
    def run(argv):
        if argv[0] == "snapper":
            run.calls.append(argv)
            return subprocess.CompletedProcess(argv, 1, "", "No permissions.\n")
        return base(argv)
    run.calls = base.calls
    return run


def test_a_snapper_list_refused_to_a_non_root_doctor_skips_instead_of_no_snapshots(tmp_path):
    """A non-root doctor must not say "no snapshots yet" after apt took one: /.snapshots is root's, so snapper
    cannot list them and the check skips."""
    btrfs_tree(tmp_path)
    put(tmp_path, doctor.APT_HISTORY, APT_LOG)
    c = by_name(doctor.run_all(tmp_path, _snapper_refuses(btrfs_runner()), is_root=False))["snapshots"]
    assert c.level == "skip" and c.detail == "snapper list needs root"
    assert c.fix == "run: sudo swirlgate doctor"


def test_a_snapper_list_failing_for_root_warns_with_its_error(tmp_path):
    btrfs_tree(tmp_path)
    c = by_name(doctor.run_all(tmp_path, _snapper_refuses(btrfs_runner()), is_root=True))["snapshots"]
    assert c.level == "warn" and c.detail == "the snapshots could not be listed (snapper: No permissions.)"


def test_a_snapshot_date_we_cannot_read_warns_instead_of_guessing(tmp_path):
    btrfs_tree(tmp_path)
    put(tmp_path, doctor.APT_HISTORY, APT_LOG)
    run = btrfs_runner(snapshots_json=json.dumps(
        {"root": [{"number": 3, "type": "pre", "date": "sometime"}]}))
    c = by_name(doctor.run_all(tmp_path, run, is_root=True))["snapshots"]
    assert c.level == "warn" and "unreadable" in c.detail


def test_the_apt_log_is_read_for_its_newest_start_date():
    assert doctor.parse_apt_history(APT_LOG) == doctor.parse_apt_history(
        "Start-Date: 2026-11-21  07:00:04\n")
    assert doctor.parse_apt_history("") is None
    assert doctor.parse_apt_history("Start-Date: whenever\n") is None
    assert doctor.parse_apt_history("Start-Date: 2026-11-21  07:00:04\n"
                                    "Start-Date: 2026-11-19  07:00:04\n") == \
        doctor.parse_apt_history("Start-Date: 2026-11-21  07:00:04\n")


def test_roomy_btrfs_is_ok_and_names_the_share(tmp_path):
    btrfs_tree(tmp_path)
    c = by_name(doctor.run_all(tmp_path, btrfs_runner(), is_root=True))["snapshot-space"]
    assert c.level == "ok" and c.detail.startswith("95% of the device free (221.7 GiB of 232.8 GiB)")
    assert c.detail.endswith(", quotas on")


def test_a_tight_device_warns_and_says_how_to_free_room(tmp_path):
    btrfs_tree(tmp_path)
    c = by_name(doctor.run_all(tmp_path, btrfs_runner(usage=USAGE_TIGHT), is_root=True))["snapshot-space"]
    assert c.level == "warn" and "10% of the device free, under 15%" in c.detail
    assert "NUMBER_LIMIT" in c.fix


def test_quotas_off_is_said_in_the_space_line(tmp_path):
    """Without qgroups snapper's SPACE_LIMIT cannot do anything, which is worth knowing when the
    device is filling up."""
    btrfs_tree(tmp_path)
    c = by_name(doctor.run_all(tmp_path, btrfs_runner(qgroups=(1, "")), is_root=True))["snapshot-space"]
    assert c.level == "ok" and c.detail.endswith(", quotas off")
    tight = by_name(doctor.run_all(tmp_path, btrfs_runner(usage=USAGE_TIGHT, qgroups=(1, "")),
                                   is_root=True))["snapshot-space"]
    assert tight.level == "warn" and "quotas are off" in tight.fix


def test_a_btrfs_box_without_btrfs_progs_warns_about_the_missing_numbers(tmp_path):
    """status() still reports a btrfs root when the btrfs command is missing, with no numbers: the
    check must warn rather than divide by nothing."""
    st = {"root_fs": {"fstype": "btrfs", "source": "/dev/sda2", "options": "rw,subvol=/@",
                      "subvol": "/@"},
          "snapper": {"present": True, "config": {}}, "snapshots": [],
          "space": {"device_size": None, "used": None, "free": None, "quotas": False},
          "errors": ["space: btrfs did not run (btrfs-progs is not installed?)"]}
    c = doctor.check_snapshot_space(st)
    assert c.level == "warn" and c.detail == "btrfs did not report its free space"
    assert "btrfs-progs" in c.fix


def test_the_snapshot_checks_come_from_one_snapshots_status(tmp_path):
    """The three checks share one read of the box: doctor asks the four commands once, not thrice."""
    btrfs_tree(tmp_path)
    calls = []

    def run(argv):
        calls.append(" ".join(argv))
        return btrfs_runner()(argv)
    doctor.run_all(tmp_path, run, is_root=True)
    assert calls.count("findmnt -n -o FSTYPE,SOURCE,OPTIONS /") == 1
    assert calls.count("snapper --jsonout -c root list") == 1
    assert calls.count("btrfs filesystem usage -b /") == 1


def test_listen_knows_todays_services():
    """The DHCPv6 client, the reflector and the policy instances are swirlgate's own listeners."""
    assert doctor.EXPECTED_LISTEN[("udp", 546)] == {"systemd-network"}
    assert doctor.EXPECTED_LISTEN[("udp", 5353)] == {"avahi-daemon"}
    assert doctor.EXPECTED_LISTEN[("tcp", 5301)] == doctor.EXPECTED_LISTEN[("udp", 5308)] == {"dnsmasq"}
    assert ("udp", 5309) not in doctor.EXPECTED_LISTEN


# --- Zeek's own loopback listeners -------------------------------------------------------------

# What the Zeek add-on listens on: zeekctl's control and broker ports, all on loopback.
SS_ZEEK = "".join(f'tcp LISTEN 0 5 127.0.0.1:{p} 0.0.0.0:* users:(("zeek",pid={p},fd=7))\n'
                  for p in (27759, 27760, 27761, 27764, 9991, 9992, 9993, 9994)) \
    + 'tcp LISTEN 0 5 [::1]:47761 [::]:* users:(("zeek",pid=50,fd=8))\n'


def _ss(out):
    return lambda argv: subprocess.CompletedProcess(argv, 0, out, "")


def _with_zeek(tmp_path):
    put(tmp_path, doctor.ZEEKCTL, "")
    return tmp_path


def test_zeek_on_loopback_is_expected_with_the_add_on(tmp_path):
    c = doctor.check_listen(_ss(SS_ZEEK), is_root=True, root=_with_zeek(tmp_path))
    assert c.level == "ok", c.detail


def test_zeek_on_a_network_address_still_warns(tmp_path):
    ss = SS_ZEEK + 'tcp LISTEN 0 5 0.0.0.0:47760 0.0.0.0:* users:(("zeek",pid=9,fd=3))\n' \
                 + 'tcp LISTEN 0 5 192.168.40.1:47762 0.0.0.0:* users:(("zeek",pid=9,fd=4))\n'
    c = doctor.check_listen(_ss(ss), is_root=True, root=_with_zeek(tmp_path))
    assert c.level == "warn"
    assert c.detail == "unexpected: tcp 0.0.0.0:47760 zeek, tcp 192.168.40.1:47762 zeek"


def test_other_loopback_unknowns_still_warn_with_zeek(tmp_path):
    ss = SS_ZEEK + 'tcp LISTEN 0 5 127.0.0.1:27762 0.0.0.0:* users:(("python3",pid=9,fd=3))\n'
    c = doctor.check_listen(_ss(ss), is_root=True, root=_with_zeek(tmp_path))
    assert c.level == "warn" and c.detail == "unexpected: tcp 127.0.0.1:27762 python3"


def test_zeek_listeners_without_the_add_on_warn(tmp_path):
    c = doctor.check_listen(_ss(SS_ZEEK), is_root=True, root=tmp_path)
    assert c.level == "warn" and "127.0.0.1:27759 zeek" in c.detail


def test_run_all_passes_its_root_to_listen(tmp_path):
    hardened_tree(tmp_path)
    put(tmp_path, doctor.ZEEKCTL, "")
    assert by_name(doctor.run_all(tmp_path, runner(ss=SS_GOOD + SS_ZEEK), is_root=True))["listen"].level == "ok"


# --- the box's clock --------------------------------------------------------------------------

def test_a_utc_box_with_no_zone_in_the_config_warns(tmp_path):
    """The installer pins Etc/UTC: the clock runs, but a rule "after 22:00" means 22:00 UTC and
    every log line carries UTC hours. Only the owner knows the zone they mean."""
    put(tmp_path, "etc/timezone", "Etc/UTC\n")
    c = doctor.check_timezone(tmp_path)
    assert (c.name, c.level) == ("timezone", "warn")
    assert c.detail == "UTC — time rules and logs run on UTC"
    assert "System → General" in c.fix


def test_the_installed_utc_shows_through_the_localtime_link(tmp_path):
    (tmp_path / "etc").mkdir()
    (tmp_path / "etc/localtime").symlink_to("/usr/share/zoneinfo/Etc/UTC")
    assert doctor.os_timezone(tmp_path) == "Etc/UTC"
    assert doctor.check_timezone(tmp_path).level == "warn"


def test_a_zone_name_is_ok_and_says_which(tmp_path):
    put(tmp_path, "etc/timezone", "Europe/Berlin\n")
    c = doctor.check_timezone(tmp_path)
    assert (c.level, c.detail) == ("ok", "Europe/Berlin")


def test_the_config_and_the_box_agreeing_is_ok(tmp_path):
    """The config is the promise; after apply the box runs on it. The check reads the box, so it is
    ok when the two say the same name."""
    put(tmp_path, doctor.CONFIG_FILE, MINIMAL + '[system]\ntimezone = "America/New_York"\n')
    put(tmp_path, "etc/timezone", "America/New_York\n")
    c = doctor.check_timezone(tmp_path)
    assert (c.level, c.detail) == ("ok", "America/New_York")


def test_a_zone_that_changed_behind_swirlgate_is_a_warning(tmp_path):
    put(tmp_path, doctor.CONFIG_FILE, MINIMAL + '[system]\ntimezone = "Europe/Berlin"\n')
    put(tmp_path, "etc/timezone", "Etc/UTC\n")
    c = doctor.check_timezone(tmp_path)
    assert c.level == "warn" and "the config says Europe/Berlin" in c.detail and "Etc/UTC" in c.detail
    assert "apply" in c.fix


def test_a_box_that_says_nothing_about_its_zone_warns(tmp_path):
    assert doctor.os_timezone(tmp_path) is None
    assert doctor.check_timezone(tmp_path).level == "warn"


def test_the_clock_check_is_part_of_the_report(tmp_path):
    hardened_tree(tmp_path)
    put(tmp_path, "etc/timezone", "Europe/Berlin\n")
    checks = doctor.run_all(tmp_path, runner(), is_root=True)
    assert by_name(checks)["timezone"].detail == "Europe/Berlin"


# --- [suricata] mode = "ips" -----------------------------------------------------------------------

IPS = '\n[suricata]\nenabled = true\nnetworks = ["home"]\nmode = "ips"\n'


def test_ips_with_the_unit_up_is_ok(tmp_path):
    hardened_tree(tmp_path)
    put(tmp_path, doctor.CONFIG_FILE, MINIMAL + IPS)
    c = by_name(doctor.run_all(tmp_path, runner(), is_root=True))["suricata-ips"]
    assert c.level == "ok" and "queued to Suricata" in c.detail


def test_ips_with_the_unit_down_warns_that_traffic_passes_uninspected(tmp_path):
    """Not a failure: the queue carries `bypass`, so the house stays up. What has to be said out
    loud is that nothing is looking at it."""
    hardened_tree(tmp_path)
    put(tmp_path, doctor.CONFIG_FILE, MINIMAL + IPS)
    c = by_name(doctor.run_all(tmp_path, runner(suricata_state="inactive"), is_root=True))["suricata-ips"]
    assert c.level == "warn"
    assert "IPS is configured but swirlgate-suricata.service is inactive" in c.detail
    assert "traffic passes uninspected (fail-open)" in c.detail
    assert doctor.report([c])[1] == 0                      # a fail-open box is not a broken box


def test_ids_mode_and_no_section_are_skipped(tmp_path):
    hardened_tree(tmp_path)
    for extra in ("", '\n[suricata]\nenabled = true\nnetworks = ["home"]\n',
                  '\n[suricata]\nenabled = false\nnetworks = ["home"]\nmode = "ips"\n'):
        put(tmp_path, doctor.CONFIG_FILE, MINIMAL + extra)
        c = by_name(doctor.run_all(tmp_path, runner(suricata_state="failed"), is_root=True))["suricata-ips"]
        assert c.level == "skip"
    assert "mode = ids" in c.detail


# --- the rule sources and their secret codes -----------------------------------------------------

SOURCES = '\n[suricata]\nenabled = true\nnetworks = ["home"]\nsources = ["et/open", "et/pro"]\n'


def test_sources_with_their_codes_stored_are_ok_and_listed(tmp_path):
    hardened_tree(tmp_path)
    put(tmp_path, doctor.CONFIG_FILE, MINIMAL + SOURCES)
    put(tmp_path, "etc/swirlgate/sources/suricata/et_pro.secret", "a-code\n")
    c = by_name(doctor.run_all(tmp_path, runner(), is_root=True))["suricata-sources"]
    assert c.level == "ok" and c.detail == "enabled sources: et/open, et/pro"


def test_a_paid_source_with_no_code_warns_and_names_the_command(tmp_path):
    """The apply skips it, the ruleset builds, and the paid rules are simply missing: the one place
    that says so is doctor."""
    hardened_tree(tmp_path)
    put(tmp_path, doctor.CONFIG_FILE, MINIMAL + SOURCES)
    c = by_name(doctor.run_all(tmp_path, runner(), is_root=True))["suricata-sources"]
    assert c.level == "warn"
    assert "et/pro needs a secret code that is not stored" in c.detail
    assert c.fix.startswith("swirlgate suricata-source-secret et/pro")
    assert doctor.report([c])[1] == 0                       # a warn, not a broken box


def test_several_missing_codes_are_named_one_command_each(tmp_path):
    hardened_tree(tmp_path)
    put(tmp_path, doctor.CONFIG_FILE, MINIMAL
        + '\n[suricata]\nenabled = true\nnetworks = ["home"]\nsources = ["et/pro", "scwx/ti"]\n')
    c = by_name(doctor.run_all(tmp_path, runner(), is_root=True))["suricata-sources"]
    assert c.level == "warn" and "et/pro, scwx/ti" in c.detail
    assert "swirlgate suricata-source-secret et/pro" in c.fix
    assert "swirlgate suricata-source-secret scwx/ti" in c.fix


def test_no_sources_key_is_ok_and_an_off_section_is_skipped(tmp_path):
    hardened_tree(tmp_path)
    put(tmp_path, doctor.CONFIG_FILE, MINIMAL + '\n[suricata]\nenabled = true\nnetworks = ["home"]\n')
    c = by_name(doctor.run_all(tmp_path, runner(), is_root=True))["suricata-sources"]
    assert c.level == "ok" and "names no rule sources" in c.detail
    put(tmp_path, doctor.CONFIG_FILE, MINIMAL
        + '\n[suricata]\nenabled = false\nnetworks = ["home"]\nsources = ["et/pro"]\n')
    assert by_name(doctor.run_all(tmp_path, runner(), is_root=True))["suricata-sources"].level == "skip"


def test_an_off_section_without_sources_is_skipped_not_ok(tmp_path):
    hardened_tree(tmp_path)
    put(tmp_path, doctor.CONFIG_FILE, MINIMAL + '\n[suricata]\nenabled = false\nnetworks = ["home"]\n')
    assert by_name(doctor.run_all(tmp_path, runner(), is_root=True))["suricata-sources"].level == "skip"


def test_an_empty_sources_list_says_et_open(tmp_path):
    hardened_tree(tmp_path)
    put(tmp_path, doctor.CONFIG_FILE, MINIMAL + '\n[suricata]\nenabled = true\nnetworks = ["home"]\nsources = []\n')
    c = by_name(doctor.run_all(tmp_path, runner(), is_root=True))["suricata-sources"]
    assert c.level == "ok" and c.detail == "ET Open only: [suricata] sources is empty"


def test_a_free_source_never_needs_a_code(tmp_path):
    hardened_tree(tmp_path)
    put(tmp_path, doctor.CONFIG_FILE, MINIMAL
        + '\n[suricata]\nenabled = true\nnetworks = ["home"]\nsources = ["oisf/trafficid"]\n')
    c = by_name(doctor.run_all(tmp_path, runner(), is_root=True))["suricata-sources"]
    assert c.level == "ok" and c.detail == "enabled sources: oisf/trafficid"


def test_no_config_and_a_broken_config_skip_the_check(tmp_path):
    hardened_tree(tmp_path)
    assert by_name(doctor.run_all(tmp_path, runner(), is_root=True))["suricata-ips"].detail == \
        "no config on this box"
    put(tmp_path, doctor.CONFIG_FILE, "networks = [")
    assert by_name(doctor.run_all(tmp_path, runner(), is_root=True))["suricata-ips"].level == "skip"


def test_crowdsec_console_management_is_reported_never_warned(tmp_path):
    """The owner's choice — doctor says which way it is, and never warns either way."""
    hardened_tree(tmp_path)
    put(tmp_path, doctor.CONFIG_FILE, MINIMAL)
    assert by_name(doctor.run_all(tmp_path, runner(), is_root=True))["crowdsec-console"].level == "skip"
    put(tmp_path, doctor.CONFIG_FILE, MINIMAL + "\n[crowdsec]\n")
    c = by_name(doctor.run_all(tmp_path, runner(), is_root=True))["crowdsec-console"]
    assert (c.level, c.detail.split(":")[0]) == ("ok", "off")
    put(tmp_path, doctor.CONFIG_FILE, MINIMAL + "\n[crowdsec]\nconsole_management = true\n")
    c = by_name(doctor.run_all(tmp_path, runner(), is_root=True))["crowdsec-console"]
    assert c.level == "ok" and c.detail.startswith("on:") and "own networks excluded" in c.detail


def test_no_doctor_check_logs_in_to_the_central_api(tmp_path):
    """`cscli capi status` is a Central API login, and the Central API refuses an address that logs
    in too often (403). Doctor reads CrowdSec's config only: no cscli call, so a 403 can never
    make a crowdsec-* check fail."""
    hardened_tree(tmp_path)
    put(tmp_path, doctor.CONFIG_FILE, MINIMAL + '\n[crowdsec]\ncommunity = "share"\n')
    seen, inner = [], runner()

    def run(argv):
        seen.append(argv)
        return inner(argv)
    checks = doctor.run_all(tmp_path, run, is_root=True)
    assert not any(a[0] == "cscli" for a in seen)
    assert all(c.level != "fail" for c in checks if c.name.startswith("crowdsec"))


# --- boot-entries: an entry that starts GRUB past shim --------------------------
# The fixture is the variable set of a Debian install with an invented disk GUID: Boot0002 = shim (active, first),
# Boot0003 = a direct grubx64.efi entry of the kind some AMI firmware adds by itself (inactive, after), BootCurrent = 0002.

def _efi(tmp_path, current=None, grub_active=False, order=None):
    import shutil
    ev = tmp_path / doctor.EFIVARS
    ev.mkdir(parents=True)
    src = Path(__file__).parent / "fixtures/efivars-shim-and-grub"
    for f in src.iterdir():
        shutil.copy(f, ev / f.name)
    g = doctor.EFI_GLOBAL
    if current is not None:
        (ev / f"BootCurrent-{g}").write_bytes(b"\x06\x00\x00\x00" + current.to_bytes(2, "little"))
    if grub_active:
        p = ev / f"Boot0003-{g}"
        b = bytearray(p.read_bytes()); b[4] |= 1; p.write_bytes(bytes(b))
    if order is not None:
        (ev / f"BootOrder-{g}").write_bytes(b"\x07\x00\x00\x00" + b"".join(n.to_bytes(2, "little") for n in order))
    return doctor.check_boot_entries(tmp_path)


def test_boot_entries_of_a_shim_and_a_direct_grub_entry(tmp_path):
    c = _efi(tmp_path)
    assert c.level == "ok" and "Boot0003" in c.detail


def test_boot_entries_a_boot_that_went_past_shim(tmp_path):
    c = _efi(tmp_path, current=3)
    assert c.level == "warn" and "Invalid signature" in c.detail and "efibootmgr -b 0003 -B" in c.fix


def test_boot_entries_an_active_direct_entry_ahead_of_shim(tmp_path):
    c = _efi(tmp_path, grub_active=True, order=[3, 2])
    assert c.level == "warn" and "Boot0003" in c.detail


def test_boot_entries_legacy_boot_is_skipped(tmp_path):
    assert doctor.check_boot_entries(tmp_path).level == "skip"


# --- the notify check ------------------------------------------------------------------------------

TG = '[[notify]]\nname = "phone"\nkind = "telegram"\nchat = "100200300"\n'
HOOK = '[[notify]]\nname = "hook"\nkind = "webhook"\nurl = "https://example.net/h"\n'
NOW = 1_800_000_000.0


def _notify_check(root):
    return doctor.check_notify(root, now=NOW)


def _stamp(t):
    from datetime import datetime, timezone
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _notify_state(root, **chans):
    put(root, "var/lib/swirlgate/notify/state.json", json.dumps({"channels": chans}))


def test_notify_skips_with_no_channel(tmp_path):
    put(tmp_path, doctor.CONFIG_FILE, MINIMAL)
    assert _notify_check(tmp_path).level == "skip"


def test_notify_fails_for_a_telegram_channel_without_a_secret(tmp_path):
    put(tmp_path, doctor.CONFIG_FILE, MINIMAL + TG)
    c = _notify_check(tmp_path)
    assert c.level == "fail" and "phone" in c.detail and "notify-secret" in c.fix


def test_notify_a_webhook_without_a_secret_is_fine(tmp_path):
    put(tmp_path, doctor.CONFIG_FILE, MINIMAL + HOOK)
    assert _notify_check(tmp_path).level == "ok"


def test_notify_warns_on_an_old_error_with_no_success_since(tmp_path):
    put(tmp_path, doctor.CONFIG_FILE, MINIMAL + TG)
    put(tmp_path, "etc/swirlgate/notify/phone.secret", "123:fake-token\n")
    _notify_state(tmp_path, phone={"last_success": _stamp(NOW - 9000), "last_error": "URLError: down",
                                   "last_error_at": _stamp(NOW - 7200)})
    c = _notify_check(tmp_path)
    assert c.level == "warn" and "phone" in c.detail and "URLError" in c.detail


def test_notify_is_ok_when_a_success_came_after_the_error(tmp_path):
    put(tmp_path, doctor.CONFIG_FILE, MINIMAL + TG)
    put(tmp_path, "etc/swirlgate/notify/phone.secret", "123:fake-token\n")
    _notify_state(tmp_path, phone={"last_success": _stamp(NOW - 600), "last_error": "URLError: down",
                                   "last_error_at": _stamp(NOW - 7200)})
    assert _notify_check(tmp_path).level == "ok"


def test_notify_a_fresh_error_is_still_ok(tmp_path):
    put(tmp_path, doctor.CONFIG_FILE, MINIMAL + TG)
    put(tmp_path, "etc/swirlgate/notify/phone.secret", "123:fake-token\n")
    _notify_state(tmp_path, phone={"last_success": None, "last_error": "URLError: down",
                                   "last_error_at": _stamp(NOW - 600)})
    assert _notify_check(tmp_path).level == "ok"
# --- brain-model ------------------------------------------------------------------------

BRAIN = "\n[brain]\n"


def model_text(url="http://192.168.40.21:8081/v1", api="openai", extra=""):
    return f'\n[brain.model]\napi = "{api}"\nurl = "{url}"\nmodel = "m"\n{extra}'


def model_check(tmp_path, text, key=False):
    hardened_tree(tmp_path)
    put(tmp_path, doctor.CONFIG_FILE, text)
    if key:
        put(tmp_path, "etc/swirlgate/brain-model.secret", "sk-test-not-a-real-key\n")
    return doctor.check_brain_model(tmp_path)         # from the configuration alone; the running box has its own tests


def test_brain_model_skips_without_a_model(tmp_path):
    assert model_check(tmp_path, MINIMAL).level == "skip"
    c = model_check(tmp_path, MINIMAL + BRAIN)
    assert c.level == "skip" and "no [brain.model]" in c.detail


def test_a_model_on_your_network_stays_on_your_network(tmp_path):
    for url, where in (("http://192.168.40.20:8080/v1", "on your network"),):
        c = model_check(tmp_path, MINIMAL + BRAIN + model_text(url))
        assert c.level == "ok" and where in c.detail and "stays on your network" in c.detail, c


def test_a_hosted_model_is_a_warning_that_names_the_host(tmp_path):
    c = model_check(tmp_path, MINIMAL + BRAIN + model_text("https://203.0.113.9/v1", extra="allow_external = true\n"))
    assert c.level == "warn" and "203.0.113.9" in c.detail and "outside your network" in c.detail
    assert "activity data" not in c.detail                                            # no grants
    assert "Brain → Permissions" in c.fix


def test_a_hosted_model_with_activity_groups_says_activity_data_leaves(tmp_path):
    grants = '\n[brain.grants]\nmanagement = ["health"]\nmonitoring = ["health", "dns", "devices"]\ndefense = ["block"]\n'
    c = model_check(tmp_path, MINIMAL + BRAIN + grants +
                    model_text("https://203.0.113.9/v1", extra="allow_external = true\n"))
    assert c.level == "warn" and "activity data leaves with it (devices, dns granted)" in c.detail
    read_only = '\n[brain.grants]\nmanagement = ["health", "config", "alerts"]\n'
    c = model_check(tmp_path, MINIMAL + BRAIN + read_only +
                    model_text("https://203.0.113.9/v1", extra="allow_external = true\n"))
    assert c.level == "warn" and "activity data" not in c.detail


def test_a_hosted_model_that_gets_a_triggered_devices_logs_is_told(tmp_path):
    on, hosted = "\n[brain]\nincident_reads = true\n", model_text("https://203.0.113.9/v1", extra="allow_external = true\n")
    c = model_check(tmp_path, MINIMAL + on + hosted)
    assert c.level == "warn" and "while a device is triggered its logs go there too" in c.detail and "untick" in c.fix
    c = model_check(tmp_path, MINIMAL + BRAIN + hosted)
    assert "triggered" not in c.detail + c.fix
    c = model_check(tmp_path, MINIMAL + on + model_text("http://192.168.40.20:8080/v1"))
    assert c.level == "ok" and "triggered" not in c.detail


def test_anthropic_without_a_key_fails_and_with_one_follows_the_place(tmp_path):
    hosted = model_text("https://203.0.113.9/v1", api="anthropic", extra="allow_external = true\n")
    c = model_check(tmp_path, MINIMAL + BRAIN + hosted)
    assert c.level == "fail" and "no API key" in c.detail and "brain-model-key" in c.fix
    assert "sk-test" not in c.detail + c.fix
    c = model_check(tmp_path, MINIMAL + BRAIN + hosted, key=True)
    assert c.level == "warn" and "sk-test" not in c.detail + c.fix
    (tmp_path / "etc/swirlgate/brain-model.secret").unlink()
    assert model_check(tmp_path, MINIMAL + BRAIN + model_text(api="anthropic")).level == "fail"
    assert model_check(tmp_path, MINIMAL + BRAIN + model_text(api="openai")).level == "ok"       # a key is optional there

# --- DNS blocklist feeds on an address that moved upstream -------------------------------------

MOVED_FEEDS = '''[[dns.feed]]
name = "hagezi"
url = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/multi.txt"

[[dns.feed]]
name = "oisd"
url = "https://adblock.oisd.nl/basic/"
'''


def test_dns_feeds_no_config(tmp_path):
    hardened_tree(tmp_path)
    c = by_name(doctor.run_all(tmp_path, runner(), is_root=True))["dns-feeds"]
    assert c.level == "ok" and c.detail == "no config on this box"
    put(tmp_path, doctor.CONFIG_FILE, "networks = [")
    c = by_name(doctor.run_all(tmp_path, runner(), is_root=True))["dns-feeds"]
    assert c.level == "ok" and c.detail == "the config does not parse (apply refuses it)"


def test_dns_feeds_ok(tmp_path):
    hardened_tree(tmp_path)
    put(tmp_path, doctor.CONFIG_FILE, MINIMAL + '''[[dns.feed]]
name = "oisd"
url = "https://small.oisd.nl/domainswild2"
''')
    c = by_name(doctor.run_all(tmp_path, runner(), is_root=True))["dns-feeds"]
    assert c.level == "ok" and c.detail == "1 feeds, none on a moved address"


def test_dns_feeds_warns_on_moved_url(tmp_path):
    """A feed still on the address a list has moved from serves from its cache, so only doctor points at the
    preset that replaced it."""
    from swirlgate import blocklist
    hardened_tree(tmp_path)
    put(tmp_path, doctor.CONFIG_FILE, MINIMAL + MOVED_FEEDS)
    c = by_name(doctor.run_all(tmp_path, runner(), is_root=True))["dns-feeds"]
    assert c.level == "warn"
    assert c.detail == ("feed 'hagezi' uses an address that moved upstream; "
                        "feed 'oisd' uses an address that moved upstream")
    h_label, h_new = blocklist.PRESETS["hagezi-multi"]
    o_label, o_new = blocklist.PRESETS["oisd-small"]
    assert c.fix == (f"use {h_label}: {h_new} (Adblock page: delete the feed and add the preset); "
                     f"use {o_label}: {o_new} (Adblock page: delete the feed and add the preset)")


# --- actions-sync — an isolated MAC in both act_isolate sets or in neither -----------------------------

def _nft_set(family, table, macs, timeout=True):
    elem = [{"elem": {"val": m, "timeout": 600, "expires": 300}} if timeout else m for m in macs]
    return json.dumps({"nftables": [{"metainfo": {"version": "1.1.3"}},
                                    {"set": {"family": family, "name": "act_isolate", "table": table,
                                             "type": "ether_addr", "flags": ["timeout"], **({"elem": elem} if elem else {})}}]})


def sync_runner(inet, bridge):
    def run(argv):
        if argv[:4] == ["nft", "-j", "list", "set"]:
            fam = argv[4]
            macs = inet if fam == "inet" else bridge
            if macs is None:
                return subprocess.CompletedProcess(argv, 1, "", "Error: No such file or directory")
            return subprocess.CompletedProcess(argv, 0, _nft_set(fam, "swirlgate", macs), "")
        raise AssertionError(argv)
    return run


def bridged_root(root):
    put(root, "run/swirlgate/nftables.nft", "table inet swirlgate {\n}\n\ntable bridge swirlgate {\n}\n")


def test_actions_sync_skips_without_a_bridge_table(tmp_path):
    put(tmp_path, "run/swirlgate/nftables.nft", "table bridge swirlgate\ndelete table bridge swirlgate\n")
    c = doctor.check_actions_sync(tmp_path, sync_runner([], []), True)
    assert c.level == "skip" and "one table" in c.detail


def test_actions_sync_needs_root(tmp_path):
    bridged_root(tmp_path)
    assert doctor.check_actions_sync(tmp_path, sync_runner([], []), False).level == "skip"


def test_actions_sync_ok_when_both_sets_agree(tmp_path):
    bridged_root(tmp_path)
    c = doctor.check_actions_sync(tmp_path, sync_runner(["02:00:00:aa:bb:cc"], ["02:00:00:AA:BB:CC"]), True)
    assert (c.level, c.detail) == ("ok", "1 isolated device(s), in both tables")
    assert doctor.check_actions_sync(tmp_path, sync_runner([], []), True).level == "ok"


def test_actions_sync_fails_on_a_mac_in_one_set_only_and_says_the_fix(tmp_path):
    bridged_root(tmp_path)
    c = doctor.check_actions_sync(tmp_path, sync_runner(["02:00:00:aa:bb:cc"], ["02:00:00:aa:bb:dd"]), True)
    assert c.level == "fail"
    assert "02:00:00:aa:bb:cc only in table inet swirlgate" in c.detail
    assert "02:00:00:aa:bb:dd only in table bridge swirlgate" in c.detail
    assert "swirlgate action release <id> and start it again" in c.fix


def test_actions_sync_fails_when_a_set_cannot_be_listed(tmp_path):
    bridged_root(tmp_path)
    c = doctor.check_actions_sync(tmp_path, sync_runner(["02:00:00:aa:bb:cc"], None), True)
    assert c.level == "fail" and "bridge swirlgate" in c.detail


def test_actions_sync_reads_plain_elements_too(tmp_path):
    assert doctor._set_macs(lambda argv: subprocess.CompletedProcess(
        argv, 0, _nft_set("bridge", "swirlgate", ["02:00:00:aa:bb:01"], timeout=False), ""),
        "bridge swirlgate", "act_isolate") == {"02:00:00:aa:bb:01"}
    assert doctor._set_macs(lambda argv: subprocess.CompletedProcess(argv, 0, "not json", ""),
                            "bridge swirlgate", "act_isolate") is None


# --- actions-sync covers the netdev table and the egress chains ---------------------------------------

def three_runner(sets, chains):
    """`sets`: family -> MACs (None: cannot list); `chains`: the egress devices loaded (None: cannot list), each bound
    to its device, or {device: its `dev` field (None: detached)}."""
    def run(argv):
        if argv[:4] == ["nft", "-j", "list", "set"]:
            macs = sets.get(argv[4])
            if macs is None:
                return subprocess.CompletedProcess(argv, 1, "", "Error: No such file or directory")
            return subprocess.CompletedProcess(argv, 0, _nft_set(argv[4], "swirlgate", macs), "")
        if argv[0] in ("nft", "/usr/sbin/nft") and argv[1:] == ["-j", "list", "chains", "netdev"]:     # by path
            if chains is None:
                return subprocess.CompletedProcess(argv, 1, "", "Error")
            return subprocess.CompletedProcess(argv, 0, json.dumps({"nftables": [
                {"chain": {"family": "netdev", "table": "swirlgate", "name": f"egress_{d}",
                           **({} if dev is None else {"dev": dev})}}
                for d, dev in (chains.items() if isinstance(chains, dict) else ((d, d) for d in chains))]}), "")
        raise AssertionError(argv)
    return run


def netdev_root(root, devices=("lan2",), bridge=False):
    put(root, "run/swirlgate/nftables.nft", "table inet swirlgate {\n}\n"
        + ("\ntable bridge swirlgate {\n}\n" if bridge else "") + "\ntable netdev swirlgate {\n}\n")
    put(root, "run/swirlgate/nftables-egress.nft", "".join(
        f"# device {d}\nadd chain netdev swirlgate egress_{d} {{ }}\n" for d in ("lan2", "lan3")))
    for d in devices:
        (root / "sys/class/net" / d).mkdir(parents=True)


def test_actions_sync_ok_over_three_tables_with_every_chain(tmp_path):
    netdev_root(tmp_path, bridge=True)
    (tmp_path / "sys/class/net/lan2/ifindex").write_text("5\n")
    put(tmp_path, "run/swirlgate/egress-bound.json", '{"lan2": 5}')
    m = ["02:00:00:aa:bb:cc"]
    c = doctor.check_actions_sync(tmp_path, three_runner({"inet": m, "bridge": m, "netdev": m}, ["lan2"]), True)
    assert (c.level, c.detail) == ("ok", "1 isolated device(s), in all 3 tables, every egress chain loaded and bound "
                                         "to its device")


def test_actions_sync_names_the_table_a_mac_is_missing_from(tmp_path):
    netdev_root(tmp_path, bridge=True)
    m = ["02:00:00:aa:bb:cc"]
    c = doctor.check_actions_sync(tmp_path, three_runner({"inet": m, "bridge": m, "netdev": []}, ["lan2"]), True)
    assert c.level == "fail" and "02:00:00:aa:bb:cc not in table netdev swirlgate" in c.detail


def test_actions_sync_fails_on_an_existing_device_without_its_egress_chain(tmp_path):
    """lan3 is in the file but not on this box (not attached yet: fine); lan2 is there without its chain: a leak."""
    netdev_root(tmp_path)
    c = doctor.check_actions_sync(tmp_path, three_runner({"inet": [], "netdev": []}, []), True)
    assert c.level == "fail" and c.detail.startswith("no egress chain on lan2:") and "lan3" not in c.detail
    assert "swirlgate.egress attach" in c.fix
    c = doctor.check_actions_sync(tmp_path, three_runner({"inet": [], "netdev": []}, None), True)
    assert c.level == "fail" and "could not be listed" in c.detail


# --- brain-limits -------------------------------------------------------------------

def test_brain_limits_warns_when_the_ceiling_is_below_the_rules_30_minutes(tmp_path):
    from tests.conftest import EXAMPLE
    link = '\n[brain]\nmax_action_minutes = 10\n'
    grants = '\n[brain.grants]\ndefense = ["health", "isolate"]\n'
    put(tmp_path, "etc/swirlgate/swirlgate.toml", EXAMPLE.read_text() + link + grants)
    c = doctor.check_brain_limits(tmp_path)
    assert c.level == "warn" and "10 is below the 30 minutes" in c.detail and "isolate granted" in c.detail
    put(tmp_path, "etc/swirlgate/swirlgate.toml", EXAMPLE.read_text() + link.replace("10", "30") + grants)
    assert doctor.check_brain_limits(tmp_path).level == "ok"
    put(tmp_path, "etc/swirlgate/swirlgate.toml", EXAMPLE.read_text() + link)          # nothing granted that acts
    assert doctor.check_brain_limits(tmp_path).level == "ok"


def test_actions_sync_fails_on_a_chain_its_device_left(tmp_path):
    """Lan2 deleted and made again: its chain stays without a device, which is a failure."""
    netdev_root(tmp_path)
    c = doctor.check_actions_sync(tmp_path, three_runner({"inet": [], "netdev": []}, {"lan2": None}), True)
    assert c.level == "fail" and c.detail.startswith("an egress chain without its device on lan2:")
    assert c.fix.startswith("sudo python3 -m swirlgate.egress attach") and "apply" not in c.fix
    c = doctor.check_actions_sync(tmp_path, three_runner({"inet": [], "netdev": []}, {"lan2": "br9"}), True)
    assert c.level == "fail" and "bound to another device on lan2" in c.detail


def test_actions_sync_fails_on_a_chain_bound_to_an_earlier_device_of_the_name(tmp_path):
    netdev_root(tmp_path)
    (tmp_path / "sys/class/net/lan2/ifindex").write_text("12\n")
    put(tmp_path, "run/swirlgate/egress-bound.json", '{"lan2": 7}')
    c = doctor.check_actions_sync(tmp_path, three_runner({"inet": [], "netdev": []}, ["lan2"]), True)
    assert c.level == "fail" and "not proven to be on the present device" in c.detail and "lan2" in c.detail
    put(tmp_path, "run/swirlgate/egress-bound.json", '{"lan2": 12}')
    c = doctor.check_actions_sync(tmp_path, three_runner({"inet": [], "netdev": []}, ["lan2"]), True)
    assert c.level == "ok"
    (tmp_path / "run/swirlgate/egress-bound.json").unlink()          # a name alone proves nothing
    c = doctor.check_actions_sync(tmp_path, three_runner({"inet": [], "netdev": []}, ["lan2"]), True)
    assert c.level == "fail" and "lan2" in c.detail


def test_a_zone_that_cannot_be_read_says_what_works(tmp_path):
    """No /etc/localtime link and no /etc/timezone: apply does not set the zone again (drifted() is
    False when the running zone cannot be read), so the advice is timedatectl, not apply."""
    put(tmp_path, doctor.CONFIG_FILE, MINIMAL + '[system]\ntimezone = "Europe/Berlin"\n')
    put(tmp_path, "etc/localtime", "TZif2 a copied file")
    c = doctor.check_timezone(tmp_path)
    assert c.level == "warn" and "cannot be read" in c.detail and "nothing" not in c.detail
    assert "sudo timedatectl set-timezone Europe/Berlin" in c.fix and "confirm" not in c.fix


def test_packages_ok_when_dpkg_has_finished_everything(tmp_path):
    hardened_tree(tmp_path)
    c = by_name(doctor.run_all(tmp_path, runner(dpkg_status="ii  adduser 3.152\nrc  gone 1.0\n"), is_root=True))["packages"]
    assert c.level == "ok" and c.detail == "dpkg has finished every package"


def test_packages_warns_with_name_version_state_and_the_command(tmp_path):
    hardened_tree(tmp_path)
    c = by_name(doctor.run_all(tmp_path, runner(dpkg_status="ii  adduser 3.152\niF  crowdsec 1.8.3\n"),
                               is_root=True))["packages"]
    assert c.level == "warn" and "crowdsec 1.8.3 (half-configured)" in c.detail
    assert c.fix == "sudo dpkg --configure -a"
    text = doctor.report([c])[0]
    assert "WARN  packages" in text and "→ sudo dpkg --configure -a" in text


def test_packages_adds_the_reinstall_hint_for_a_half_installed_package(tmp_path):
    hardened_tree(tmp_path)
    c = by_name(doctor.run_all(tmp_path, runner(dpkg_status="iH  broken 0.9\n"), is_root=True))["packages"]
    assert c.level == "warn" and "sudo dpkg --configure -a" in c.fix and "sudo apt install --reinstall broken" in c.fix


def test_packages_is_skipped_while_apt_is_busy(tmp_path):
    hardened_tree(tmp_path)
    for kw in ({"apt_state": "activating"}, {"lock_rc": 1}):
        c = by_name(doctor.run_all(tmp_path, runner(dpkg_status="iF  crowdsec 1.8.3\n", **kw), is_root=True))["packages"]
        assert c.level == "skip" and "busy" in c.detail
    # without root the lock cannot be probed, only the units count
    c = by_name(doctor.run_all(tmp_path, runner(dpkg_status="iF  crowdsec 1.8.3\n", lock_rc=1), is_root=False))["packages"]
    assert c.level == "warn"


def test_packages_can_never_be_fail(tmp_path):
    """Keep it so. A `fail` doctor check becomes a `box.fail` signal for the paired brain (swirlagent/signals.py
    _box_fail, weight 3 = the triage score), which opens an incident and a model triage that may raise the mode. A
    package dpkg left half-configured is a maintenance state, not an attack: it is a warning, one more checkup
    finding. Whoever turns it into a fail must read that first."""
    hardened_tree(tmp_path)
    for status in ("", "iF  a 1\n", "iH  a 1\niU  b 2\niW  c 3\nit  d 4\n", "garbage\n"):
        for kw in ({}, {"apt_state": "active"}, {"lock_rc": 1}):
            for root in (True, False):
                c = by_name(doctor.run_all(tmp_path, runner(dpkg_status=status, **kw), is_root=root))["packages"]
                assert c.level in ("ok", "warn", "skip")
    assert 'Check("packages", "fail"' not in (REPO / "swirlgate/doctor.py").read_text()


def test_packages_with_a_broken_dpkg_query_is_a_skip(tmp_path):
    hardened_tree(tmp_path)
    base = runner()

    def run(argv):
        if "dpkg-query" in argv:
            return subprocess.CompletedProcess(argv, 2, "", "dpkg-query: boom")
        return base(argv)
    c = by_name(doctor.run_all(tmp_path, run, is_root=True))["packages"]
    assert c.level == "skip" and "boom" in c.detail


CROWDSEC_LOCAL = 'tcp LISTEN 0 4096 127.0.0.1:6092 0.0.0.0:* users:(("crowdsec",pid=7,fd=9))\n'


def test_crowdsecs_own_local_port_is_expected_on_loopback(tmp_path):
    c = doctor.check_listen(_ss(CROWDSEC_LOCAL + 'tcp LISTEN 0 4096 [::1]:6092 [::]:* users:(("crowdsec",pid=7,fd=10))\n'),
                            is_root=True, root=tmp_path)
    assert c.level == "ok", c.detail


def test_that_port_still_warns_on_a_network_address_or_for_another_program(tmp_path):
    ss = ('tcp LISTEN 0 4096 192.0.2.1:6092 0.0.0.0:* users:(("crowdsec",pid=7,fd=9))\n'
          'tcp LISTEN 0 4096 127.0.0.1:6092 0.0.0.0:* users:(("python3",pid=8,fd=9))\n')
    c = doctor.check_listen(_ss(ss), is_root=True, root=tmp_path)
    assert c.level == "warn" and c.detail == "unexpected: tcp 127.0.0.1:6092 python3, tcp 192.0.2.1:6092 crowdsec"


def _state(tmp_path, record):
    put(tmp_path, "var/lib/swirlgate/state.json", json.dumps({"state": "idle", "boot_fallback": record}))


def test_boot_config_is_ok_without_a_record_or_a_state_file(tmp_path):
    assert doctor.check_boot_config(tmp_path).level == "ok"
    put(tmp_path, "var/lib/swirlgate/state.json", "{broken")
    assert doctor.check_boot_config(tmp_path).level == "ok"
    put(tmp_path, "var/lib/swirlgate/state.json", json.dumps({"state": "idle"}))
    assert doctor.check_boot_config(tmp_path).level == "ok"


def test_boot_config_warns_when_the_box_runs_an_earlier_config(tmp_path):
    _state(tmp_path, {"used": "20251201-100000.toml", "why": "unknown key [system] flux", "at": 1})
    c = doctor.check_boot_config(tmp_path)
    assert c.level == "warn" and "20251201-100000.toml" in c.detail and "flux" in c.detail
    assert "install" in c.fix


def test_boot_config_fails_when_there_is_nothing_to_fall_back_to(tmp_path):
    _state(tmp_path, {"used": None, "why": "cut short", "at": 1})
    c = doctor.check_boot_config(tmp_path)
    assert c.level == "fail" and "no network configuration" in c.detail and "factory-config" in c.fix


def test_boot_config_says_the_files_could_not_be_read_when_the_certificate_was_the_cause(tmp_path):
    _state(tmp_path, {"used": "20251201-100000.toml", "at": 1,
                      "why": "config is invalid: console.cert: /srv/certs/console.pem: cannot be read"})
    c = doctor.check_boot_config(tmp_path)
    assert c.level == "warn" and "could not be read" in c.detail and "20251201-100000.toml" in c.detail
    assert "mount" in c.fix and "install the swirlgate version" not in c.fix


DNSMASQ_QUERY = 'udp UNCONN 0 0 0.0.0.0:41234 0.0.0.0:* users:(("dnsmasq",pid=5,fd=9))\n'


def test_listen_ignores_dnsmasq_query_sockets_on_ephemeral_ports(tmp_path):
    put(tmp_path, doctor.PORT_RANGE_FILE, "32768\t60999\n")
    ss = DNSMASQ_QUERY + 'udp UNCONN 0 0 [::]:50111 [::]:* users:(("dnsmasq",pid=5,fd=10))\n'
    c = doctor.check_listen(_ss(ss), is_root=True, root=tmp_path)
    assert c.level == "ok", c.detail


def test_listen_still_reports_dnsmasq_tcp_low_udp_and_other_programs(tmp_path):
    put(tmp_path, doctor.PORT_RANGE_FILE, "32768\t60999\n")
    ss = ('tcp LISTEN 0 5 0.0.0.0:41234 0.0.0.0:* users:(("dnsmasq",pid=5,fd=9))\n'
          'udp UNCONN 0 0 0.0.0.0:9999 0.0.0.0:* users:(("dnsmasq",pid=5,fd=10))\n'
          'udp UNCONN 0 0 0.0.0.0:41235 0.0.0.0:* users:(("python3",pid=6,fd=3))\n')
    c = doctor.check_listen(_ss(ss), is_root=True, root=tmp_path)
    assert c.level == "warn"
    assert c.detail == "unexpected: tcp 0.0.0.0:41234 dnsmasq, udp 0.0.0.0:41235 python3, udp 0.0.0.0:9999 dnsmasq"


def test_listen_dnsmasq_query_port_needs_the_kernels_ephemeral_range(tmp_path):
    put(tmp_path, doctor.PORT_RANGE_FILE, "49152\t65535\n")
    c = doctor.check_listen(_ss(DNSMASQ_QUERY), is_root=True, root=tmp_path)
    assert c.level == "warn"                                           # 41234 is below this box's range
    c = doctor.check_listen(_ss(DNSMASQ_QUERY), is_root=True, root=tmp_path / "none")    # unreadable: 1024
    assert c.level == "ok"


def test_listen_never_hides_the_ports_dnsmasq_serves(tmp_path):
    put(tmp_path, doctor.PORT_RANGE_FILE, "1024\t60999\n")
    ss = 'udp UNCONN 0 0 0.0.0.0:5301 0.0.0.0:* users:(("python3",pid=6,fd=3))\n' \
         'udp UNCONN 0 0 0.0.0.0:547 [::]:* users:(("dnsmasq",pid=5,fd=3))\n'
    c = doctor.check_listen(_ss(ss), is_root=True, root=tmp_path)
    assert c.detail == "unexpected: udp 0.0.0.0:5301 python3, udp 0.0.0.0:547 dnsmasq"


def _is_enabled(states):
    return lambda argv: subprocess.CompletedProcess(argv, 0 if states.get(argv[-1], "enabled") == "enabled" else 1,
                                                    states.get(argv[-1], "enabled") + "\n", "")


def test_units_ok_when_every_timer_is_enabled():
    assert doctor.check_units(_is_enabled({})).level == "ok"


def test_units_warns_naming_a_masked_or_disabled_timer():
    c = doctor.check_units(_is_enabled({"swirlgate-actions-look.timer": "masked",
                                        "swirlgate-backup.timer": "disabled"}))
    assert c.level == "warn"                                              # never a failure: a choice, not an attack
    assert "swirlgate-actions-look.timer is masked" in c.detail and "swirlgate-backup.timer is disabled" in c.detail
    assert "unmask swirlgate-actions-look.timer" in c.fix


def test_units_skips_when_systemctl_cannot_run():
    def boom(argv):
        raise OSError("no systemctl")
    assert doctor.check_units(boom).level == "skip"


def test_units_timer_list_is_the_one_postinst_enables():
    text = (Path(doctor.__file__).parent.parent / "packaging/debian/postinst").read_text()
    line = next(ln for ln in text.splitlines() if "systemctl enable swirlgate-blocklist.timer" in ln)
    assert set(re.findall(r"swirlgate-[a-z-]+\.timer", line)) == set(doctor.PACKAGE_TIMERS)


def test_listen_knows_the_upnp_engines_announcement_socket_and_nothing_else_of_it(tmp_path):
    put(tmp_path, doctor.PORT_RANGE_FILE, "32768\t60999\n")
    own = ('udp UNCONN 0 0 0.0.0.0:1900 0.0.0.0:* users:(("miniupnpd",pid=7,fd=6))\n'
           'udp UNCONN 0 0 192.0.2.1:5351 0.0.0.0:* users:(("miniupnpd",pid=7,fd=9))\n'
           'udp UNCONN 0 0 192.0.2.1:54787 0.0.0.0:* users:(("miniupnpd",pid=7,fd=7))\n'
           'tcp LISTEN 0 5 0.0.0.0:5000 0.0.0.0:* users:(("miniupnpd",pid=7,fd=5))\n')
    assert doctor.check_listen(_ss(own), is_root=True, root=tmp_path).level == "ok"
    more = own + ('tcp LISTEN 0 5 0.0.0.0:54788 0.0.0.0:* users:(("miniupnpd",pid=7,fd=8))\n'
                  'udp UNCONN 0 0 0.0.0.0:2000 0.0.0.0:* users:(("miniupnpd",pid=7,fd=4))\n')
    c = doctor.check_listen(_ss(more), is_root=True, root=tmp_path)
    assert c.detail == "unexpected: tcp 0.0.0.0:54788 miniupnpd, udp 0.0.0.0:2000 miniupnpd"


def test_suricata_ips_down_names_the_preparation_unit_when_that_failed(tmp_path):
    put(tmp_path, doctor.CONFIG_FILE, MINIMAL + IPS)

    def run(argv):
        state = "failed" if argv[-1] == "swirlgate-suricata-prep.service" else "inactive"
        return subprocess.CompletedProcess(argv, 3, state + "\n", "")
    c = doctor.check_suricata_ips(tmp_path, run)
    assert c.level == "warn" and "journalctl -u swirlgate-suricata-prep.service" in c.fix

    quiet = doctor.check_suricata_ips(tmp_path, lambda a: subprocess.CompletedProcess(a, 3, "inactive\n", ""))
    assert "prep" not in quiet.fix


# --- squid left behind ------------------------------------------------------------------------------------------

def squid_box(root, masked=True):
    (root / "usr/sbin").mkdir(parents=True)
    (root / "usr/sbin/squid").write_text("")
    (root / "etc/systemd/system").mkdir(parents=True, exist_ok=True)
    if masked:
        (root / "etc/systemd/system/squid.service").symlink_to("/dev/null")


def test_squid_with_its_service_masked_is_named_with_the_way_to_remove_it(tmp_path):
    squid_box(tmp_path)
    c = doctor.check_squid(tmp_path)
    assert c.level == "warn" and "nothing uses it now" in c.detail
    assert "apt purge squid" in c.fix and "systemctl unmask squid.service" in c.fix


def test_a_squid_of_the_administrators_own_and_a_mask_alone_are_not_mentioned(tmp_path):
    assert doctor.check_squid(tmp_path).level == "skip"
    squid_box(tmp_path, masked=False)
    assert doctor.check_squid(tmp_path).level == "skip"
    (tmp_path / "usr/sbin/squid").unlink()
    (tmp_path / "etc/systemd/system/squid.service").symlink_to("/dev/null")
    assert doctor.check_squid(tmp_path).level == "skip"
