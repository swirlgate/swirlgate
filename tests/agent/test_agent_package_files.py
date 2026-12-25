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


def test_prerm_stops_both_units_and_clears_the_byte_code():
    text = (PKG / "prerm").read_text()
    assert "disable --now swirlagent.service swirlagent-apt.path" in text
    assert "-name __pycache__" in text and "/usr/lib/python3/dist-packages/swirlagent" in text


def test_postinst_makes_the_user_and_the_two_directories():
    text = (PKG / "postinst").read_text()
    assert "adduser --system --group" in text and "swirlagent" in text
    assert re.search(r"install -d -m 750 -o root -g swirlagent /etc/swirlagent", text)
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
                 "usr/lib/systemd/system/swirlagent-doctor.service", "usr/lib/systemd/system/swirlagent-doctor.timer",
                 "usr/lib/python3/dist-packages/swirlagent/doctor.py",
                 "usr/lib/python3/dist-packages/swirlagent/model.py", "usr/lib/python3/dist-packages/swirlagent/modelcfg.py", "usr/lib/python3/dist-packages/swirlagent/loop.py",
                 "usr/lib/python3/dist-packages/swirlagent/prompts/base.md",
                 "usr/lib/python3/dist-packages/swirlagent/prompts/checkup.md",
                 "usr/lib/python3/dist-packages/swirlagent/prompts/digest.md"):
        assert want in listing
    assert "allow" not in listing                # the agent asks for no address: the firewall writes what it may reach
    assert "swirlgate/" not in listing.replace("swirlagent", "")        # none of the firewall's code
    assert ".gguf" not in listing and "docs/" not in listing
    info = subprocess.run(["dpkg-deb", "-f", str(deb)], check=True, capture_output=True, text=True).stdout
    assert "Depends: python3 (>= 3.10), adduser, ca-certificates, e2fsprogs" in info and "Architecture: all" in info


def test_purge_keeps_the_user_and_the_group():
    """The firewall's rules hold the agent by the number of its user: a number set free could go to another account."""
    text = (PKG / "postrm").read_text()
    assert "deluser" not in text and "delgroup" not in text and "rules hold the agent by the number of its user" in text


def _run_postinst(tmp_path, paired: bool, request: bool) -> list[str]:
    """The real postinst, with its paths under `tmp_path` and every command a stub that records its arguments."""
    import os
    import subprocess
    root = tmp_path / "root"
    (root / "etc/swirlagent").mkdir(parents=True)
    (root / "var/lib/swirlagent").mkdir(parents=True)
    if paired:
        (root / "etc/swirlagent/pairing.json").write_text("{}")
    if request:
        (root / "var/lib/swirlagent/apt-request").write_text("3128")
    log = tmp_path / "calls"
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    for cmd in ("install", "getent", "adduser", "systemctl", "swirlagent"):
        stub = bin_ / cmd
        stub.write_text(f'#!/bin/sh\necho "{cmd} $*" >> {log}\nexit 0\n')
        stub.chmod(0o755)
    text = (PKG / "postinst").read_text().replace("/usr/bin/swirlagent", str(bin_ / "swirlagent"))
    for d in ("/etc/swirlagent", "/var/lib/swirlagent"):
        text = text.replace(d, str(root) + d)
    script = tmp_path / "postinst"
    script.write_text(text)
    subprocess.run(["sh", str(script), "configure"], check=True, env={**os.environ, "PATH": f"{bin_}:{os.environ['PATH']}"})
    return [ln for ln in log.read_text().splitlines() if ln.startswith("swirlagent ")]


@pytest.mark.parametrize("paired,kept,full", [(True, True, True), (True, False, False), (False, True, False)])
def test_a_reinstall_of_a_paired_box_applies_the_kept_apt_request(tmp_path, paired, kept, full):
    """`apt remove` deletes 80swirlagent-proxy and keeps the agent's `apt-request` word; the
    agent never writes the same word again. The postinst of a paired box with a kept request applies it."""
    calls = _run_postinst(tmp_path, paired, kept)
    assert calls[0] == "swirlagent apply-apt --origin-only"
    assert ("swirlagent apply-apt" in calls) is full


def test_remove_and_purge_still_take_the_proxy_file_away():
    text = (PKG / "postrm").read_text()
    assert "/etc/apt/apt.conf.d/80swirlagent-proxy" in text and 'remove ] || [ "$1" = purge' in text
