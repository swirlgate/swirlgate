"""What the installer's last step (installer/late.sh) takes off the new system. The part from the package diet to the end
is run here with `in-target` replaced by a recorder; dpkg itself, which may refuse a removal, is not part of it."""
import os
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


SETUID = ["/usr/bin/chfn", "/usr/bin/chsh", "/usr/bin/newgrp", "/usr/bin/gpasswd", "/usr/sbin/pppd",
          "/usr/lib/openssh/ssh-keysign"]


def run_last_part(tmp_path, refuse=""):
    """Every command the last part runs inside the new system, in order; `refuse` is a word that makes one fail."""
    late = (REPO / "installer/late.sh").read_text()
    part = late[late.index("# Package diet:"):].replace("/target", f"{tmp_path}/target")
    for f in SETUID[:-1]:                                    # the last one is not on this system
        (tmp_path / "target" / f[1:]).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / "target" / f[1:]).touch()
    tools = tmp_path / "bin"
    tools.mkdir(exist_ok=True)
    fake = tools / "in-target"
    fake.write_text(f'#!/bin/sh\necho "$*" >> {tmp_path}/ran\n'
                    f'[ -z "{refuse}" ] || ! echo " $* " | grep -q -e " {refuse} "\n')
    fake.chmod(0o755)
    r = subprocess.run(["sh", "-ec", 'log() { echo "log: $*"; }\n' + part], capture_output=True, text=True,
                       env={**os.environ, "PATH": f"{tools}:{os.environ['PATH']}"})
    assert r.returncode == 0, r.stderr
    return (tmp_path / "ran").read_text().splitlines(), r.stdout


def base_depends():
    control = (REPO / "packaging/build-deb.sh").read_text().split("\nDepends:", 1)[1].split("\nSection:", 1)[0]
    return {alt.split()[0] for dep in control.replace("\n", " ").split(",") for alt in dep.split("|")}


def purged(ran):
    return {p for line in ran if line.startswith("dpkg --purge ") for p in line.split()[2:]}


def test_cron_goes_and_nothing_disables_what_is_gone(tmp_path):
    ran, _ = run_last_part(tmp_path)
    assert {"cron", "cron-daemon-common"} <= purged(ran)
    assert not [x for x in ran if "cron.service" in x]


def test_a_cron_some_package_needs_is_disabled_instead(tmp_path):
    ran, out = run_last_part(tmp_path, refuse="cron")
    assert "systemctl disable cron.service" in ran and "cron stays installed" in out


def test_an_upgrade_leaves_an_existing_cron_alone():
    for name in ("preinst", "postinst", "prerm", "postrm"):
        assert "cron" not in (REPO / "packaging/debian" / name).read_text()


def test_the_leftovers_go_and_nothing_swirlgate_names_goes_with_them(tmp_path):
    ran, _ = run_last_part(tmp_path)
    gone = purged(ran)
    assert {"os-prober", "tasksel", "tasksel-data", "task-ssh-server", "ifupdown", "dhcpcd-base"} <= gone
    assert not gone & (base_depends() | {"openssh-server", "snapper", "btrfs-progs", "sudo", "nano", "vim-tiny"})
    assert len(base_depends()) > 15
    last_purge = max(i for i, x in enumerate(ran) if x.startswith("dpkg --purge"))
    assert last_purge < next(i for i, x in enumerate(ran) if "apt-get autoremove --purge" in x)


def test_a_purge_that_dpkg_refuses_does_not_stop_the_install(tmp_path):
    _, out = run_last_part(tmp_path, refuse="ifupdown")
    assert "dpkg left some of them installed" in out and "log: done" in out


def test_setuid_bits_come_off_by_override_and_a_missing_file_is_skipped(tmp_path):
    ran, out = run_last_part(tmp_path)
    over = [x for x in ran if x.startswith("dpkg-statoverride")]
    assert sorted(x.split()[-1] for x in over) == sorted(SETUID[:-1])
    assert all(x.split()[-4:-1] == ["root", "root", "0755"] and "--update" in x for x in over)
    assert f"no {SETUID[-1]} on this system" in out
    late = (REPO / "installer/late.sh").read_text()
    kept = ("/su ", "/sudo ", "/passwd ", "/mount ", "/umount ", "dbus-daemon-launch-helper")
    assert not [k for k in kept if k in late.split("for f in /usr/bin/chfn", 1)[1].split("; do", 1)[0]]


def test_the_interfaces_file_is_written_before_ifupdown_goes():
    late = (REPO / "installer/late.sh").read_text()
    assert late.index("iface=$(awk") < late.index("iface lo inet loopback") < late.index("in-target dpkg --purge $diet")
