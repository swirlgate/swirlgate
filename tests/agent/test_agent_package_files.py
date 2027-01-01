"""The unit, the maintainer scripts and the build script of the agent's .deb."""
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent.parent
PKG = ROOT / "packaging" / "agent"
UNIT = (PKG / "swirlagent.service").read_text()


def directives():
    out = {}
    for line in UNIT.splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            k, _, v = line.partition("=")
            out.setdefault(k.strip(), []).append(v.strip())
    return out


def test_the_unit_runs_as_its_own_user_and_restarts():
    d = directives()
    assert d["User"] == ["swirlagent"] and d["Restart"] == ["always"] and d["RestartSec"] == ["5"]
    assert d["ExecStart"] == ["/usr/bin/swirlagent run"]


@pytest.mark.parametrize("line", [
    "NoNewPrivileges=yes", "ProtectSystem=strict", "ProtectHome=yes", "PrivateDevices=yes", "PrivateIPC=yes",
    "ProtectKernelTunables=yes", "ProtectKernelModules=yes", "ProtectKernelLogs=yes", "ProtectControlGroups=yes",
    "RestrictNamespaces=yes", "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX", "CapabilityBoundingSet=",
    "SystemCallFilter=@system-service", "SystemCallFilter=~@privileged @resources", "StateDirectory=swirlagent",
    "IPAddressDeny=any", "SocketBindDeny=any", "ProtectProc=invisible", "ProcSubset=pid", "RestrictSUIDSGID=yes",
    "MemoryDenyWriteExecute=yes", "LockPersonality=yes", "AmbientCapabilities=", "LimitCORE=0"])
def test_the_unit_has_the_sandbox_line(line):
    assert line in UNIT.splitlines()


@pytest.mark.skipif(not Path("/sbin/mkfs.ext4").exists() or shutil.which("fallocate") is None, reason="needs mkfs.ext4")
def test_the_state_image_takes_all_its_blocks_when_it_is_made(tmp_path):
    """One with holes would take them from the box's disk while the agent writes."""
    img = tmp_path / "swirlagent.img"
    script = (PKG / "state-image").read_text().replace("/var/lib/swirlagent.img", str(img)) \
        .replace("/var/lib/.swirlagent", str(tmp_path / ".swirlagent")).replace("id -u swirlagent", "id -u").replace("id -g swirlagent", "id -g")
    assert "/var/lib/.s" not in script
    subprocess.run(["sh", "-c", script], check=True)
    st = img.stat()
    assert st.st_size == 64 << 20 and st.st_blocks * 512 >= st.st_size
    assert [p.name for p in tmp_path.iterdir()] == [img.name]


def test_the_unit_listens_on_nothing():
    assert "ListenStream" not in UNIT and "Sockets=" not in UNIT
    assert not list(PKG.glob("*.socket")) and not list((ROOT / "packaging" / "systemd").glob("swirlagent*"))


def test_nothing_starts_before_pairing_and_nothing_is_enabled_by_the_package():
    assert "ConditionPathExists=/etc/swirlgate/brain-agent/token" in UNIT       # the file turning the brain on makes
    postinst = (PKG / "postinst").read_text()
    assert not re.search(r"systemctl\s+(enable|start)", postinst)


@pytest.mark.parametrize("name", ["postinst", "prerm", "postrm"])
def test_the_maintainer_scripts_parse(name):
    script = PKG / name
    assert script.read_text().startswith("#!/bin/sh")
    assert script.stat().st_mode & 0o111
    subprocess.run(["sh", "-n", str(script)], check=True)


def test_prerm_stops_the_agent_and_clears_the_byte_code():
    text = (PKG / "prerm").read_text()
    assert "disable --now swirlagent.service >" in text
    assert "-name __pycache__" in text and "/usr/lib/python3/dist-packages/swirlagent" in text


def test_postinst_makes_the_user_and_its_directory():
    text = (PKG / "postinst").read_text()
    assert "adduser --system --group" in text and "swirlagent" in text
    assert re.search(r"install -d -m 750 -o swirlagent -g swirlagent /var/lib/swirlagent", text)


def test_postinst_creates_the_home_directory_before_adduser_looks_at_it():
    """Debian 12's adduser warns that a missing home directory cannot be accessed, even with --no-create-home."""
    text = (PKG / "postinst").read_text()
    assert text.index("install -d -m 750 /var/lib/swirlagent") < text.index("adduser --system")


def test_the_build_script_parses_and_names_the_depends_and_the_output():
    script = ROOT / "packaging" / "build-agent-deb.sh"
    subprocess.run(["bash", "-n", str(script)], check=True)
    text = script.read_text()
    assert "Depends: python3 (>= 3.10), adduser, ca-certificates, e2fsprogs" in text
    assert "dist/swirlagent_${VERSION}_all.deb" in text
    assert "make docs" not in text


def test_make_deb_builds_both_packages():
    make = (ROOT / "Makefile").read_text()
    rule = make.split("\ndeb:")[1].split("\n\n")[0]
    assert "packaging/build-deb.sh" in rule and "packaging/build-agent-deb.sh" in rule


@pytest.mark.skipif(shutil.which("dpkg-deb") is None or shutil.which("rsync") is None, reason="needs dpkg-deb and rsync")
def test_the_agent_deb_builds_and_holds_what_it_should(tmp_path):
    subprocess.run(["bash", str(ROOT / "packaging" / "build-agent-deb.sh")], cwd=ROOT, check=True, capture_output=True)
    debs = sorted((ROOT / "dist").glob("swirlagent_*_all.deb"))
    assert debs
    deb = debs[-1]
    listing = subprocess.run(["dpkg-deb", "-c", str(deb)], check=True, capture_output=True, text=True).stdout
    for want in ("usr/bin/swirlagent", "usr/lib/systemd/system/swirlagent.service",
                 "usr/lib/python3/dist-packages/swirlagent/cli.py", "usr/lib/python3/dist-packages/swirlagent/channel.py",
                 "usr/lib/systemd/system/swirlagent-state.service", "usr/lib/systemd/system/var-lib-swirlagent.mount",
                 "usr/lib/swirlagent/state-image",
                 "usr/lib/python3/dist-packages/swirlagent/model.py", "usr/lib/python3/dist-packages/swirlagent/modelcfg.py", "usr/lib/python3/dist-packages/swirlagent/loop.py",
                 "usr/lib/python3/dist-packages/swirlagent/prompts/base.md",
                 "usr/lib/python3/dist-packages/swirlagent/prompts/checkup.md",
                 "usr/lib/python3/dist-packages/swirlagent/prompts/digest.md"):
        assert want in listing
    assert "allow" not in listing                # the agent asks for no address: the firewall writes what it may reach
    for never in ("etc/", "keyring", "-apt.", "-doctor."):               # no apt configuration, no key, no other root helper
        assert never not in listing
    assert "swirlgate/" not in listing.replace("swirlagent", "")        # none of the firewall's code
    assert ".gguf" not in listing and "docs/" not in listing
    info = subprocess.run(["dpkg-deb", "-f", str(deb)], check=True, capture_output=True, text=True).stdout
    assert "Depends: python3 (>= 3.10), adduser, ca-certificates, e2fsprogs" in info and "Architecture: all" in info


def test_purge_keeps_the_user_and_the_group():
    """The firewall's rules hold the agent by the number of its user: a number set free could go to another account."""
    text = (PKG / "postrm").read_text()
    assert "deluser" not in text and "delgroup" not in text and "rules hold the agent by the number of its user" in text


def test_the_unit_pulls_in_only_units_the_package_has():
    assert "Wants" not in directives()
    for unit in " ".join(directives()["Requires"]).split():
        assert (PKG / unit).is_file(), unit


def test_an_upgrade_takes_away_what_an_earlier_version_wrote_for_apt():
    """Apt pointed at the update proxy of an earlier version would find no update any more."""
    text = (PKG / "postinst").read_text()
    assert "rm -f /etc/apt/apt.conf.d/80swirlagent-proxy /etc/apt/apt.conf.d/52swirlagent-unattended-upgrades" in text


def _unit_lines(name):
    return [line.strip() for line in (PKG / name).read_text().splitlines() if line.strip() and not line.startswith("#")]


def test_the_state_mount_is_not_ordered_before_the_box_s_own_file_systems():
    """A mount unit is by default Before=local-fs.target; the service that makes its file starts after basic.target,
    which is after local-fs.target. That circle cost a boot one job, a different one each time: the agent's mount
    (no agent), AppArmor, the sockets."""
    mount = _unit_lines("var-lib-swirlagent.mount")
    assert "DefaultDependencies=no" in mount
    assert "After=swirlagent-state.service" in mount and "Requires=swirlagent-state.service" in mount
    assert not any(line.startswith("Before=") and "local-fs" in line for line in mount)
    # what the default gave for shutdown, by hand
    assert "Conflicts=umount.target" in mount and "Before=umount.target" in mount


def test_no_early_boot_unit_waits_for_the_state_image_service():
    """swirlagent-state.service keeps the default dependencies (after basic.target): nothing of the package may be
    ordered after it and before a target basic.target waits for."""
    early = ("local-fs", "sysinit.target", "basic.target", "sockets.target", "paths.target", "timers.target")
    state = _unit_lines("swirlagent-state.service")
    assert "DefaultDependencies=no" not in state
    for name in ("var-lib-swirlagent.mount", "swirlagent.service", "swirlagent-state.service"):
        for line in _unit_lines(name):
            if line.startswith(("Before=", "WantedBy=", "RequiredBy=")):
                assert not any(word in line for word in early), f"{name}: {line}"

