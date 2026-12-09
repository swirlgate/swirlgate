"""On a box from the installer /var/lib/swirlgate is its own btrfs subvolume, a mount point. `rm -rf` cannot
remove one ("Device or resource busy"); under `set -e` that would stop postrm after the network is down and the
config deleted, and dpkg would leave the package in `ic`. The purge empties a mount point (dotfiles too) and
leaves it; a directory that is not a mount point is removed. Nothing is unmounted. The real maintainer scripts
run with their paths in a temporary root; `mountpoint` is a stub that knows which directories are mounts, and
`rm` refuses to remove a mount point, as the kernel does."""
import os
import re
import subprocess
from pathlib import Path

import pytest

from tests.test_remove_keeps_network_up import REPO, Box, stub

MOUNTS = ("var/lib/swirlgate", "etc/swirlgate")


class MountBox(Box):
    def __init__(self, tmp_path: Path, mounted=MOUNTS):
        super().__init__(tmp_path)
        self.mounts = tmp_path / "mounts"
        self.mounts.write_text("".join(f"{self.root / m}\n" for m in mounted))
        stub(self.bin, "mountpoint", f'p=$(echo "$2" | sed "s:/*$::")\ngrep -qxF "$p" {self.mounts}\n')
        stub(self.bin, "umount", f'echo "umount $*" >> {self.log}\n')
        # the kernel: rmdir of a mount point fails EBUSY; rm -rf empties it first, then fails on the directory
        real = subprocess.run(["which", "rm"], capture_output=True, text=True).stdout.strip()
        stub(self.bin, "rm", f'''for a in "$@"; do
    case "$a" in -*) continue;; esac
    if grep -qxF "$(echo "$a" | sed "s:/*$::")" {self.mounts} 2>/dev/null; then
        {real} -rf "$a"/* "$a"/.[!.]* "$a"/..?* 2>/dev/null
        echo "rm: cannot remove '$a': Device or resource busy" >&2; exit 1
    fi
done
exec {real} "$@"
''')
        v, e = self.root / "var/lib/swirlgate", self.root / "etc/swirlgate"
        (v / "console").mkdir(parents=True, exist_ok=True)
        (v / "console/db.sqlite").write_text("x")
        (v / ".hidden").write_text("x")
        (v / ".hidden-dir").mkdir()
        (v / ".hidden-dir/f").write_text("x")
        (v / "..odd").write_text("x")
        (e / "history").mkdir(parents=True, exist_ok=True)
        (e / "swirlgate.toml").write_text("x")
        (e / ".dot").write_text("x")


def purge(b: MountBox) -> list[str]:
    return b.run("prerm", "remove") + b.run("postrm", "remove") + b.run("postrm", "purge")


def test_purge_of_mount_points(tmp_path):
    b = MountBox(tmp_path)
    b.record_units()
    calls = purge(b)
    for m in MOUNTS:
        d = b.root / m
        assert d.is_dir() and list(d.iterdir()) == [], m          # contents and dotfiles gone, the directory stays
    assert not [c for c in calls if c.startswith("umount")]
    assert (b.root / "run/swirlgate").exists() is False


def test_purge_runs_to_its_end_on_a_mount_point(tmp_path):
    """The steps after the removal still run: the units' enablement, the divert."""
    b = MountBox(tmp_path)
    b.record_units()
    calls = purge(b)
    assert any(c.startswith("dpkg-divert --package swirlgate --remove") for c in calls)
    assert any(c.startswith("systemctl unmask pmacctd") for c in calls)
    assert "systemctl disable swirlgate-brain-proxy.service" in calls
    assert any("daemon-reload" in c for c in calls)


def test_purge_twice_and_after_a_kill_is_the_same(tmp_path):
    b = MountBox(tmp_path)
    b.record_units()
    purge(b)
    b.run("postrm", "purge")                 # `apt purge` again after an interrupted run: every step can repeat
    assert list((b.root / "var/lib/swirlgate").iterdir()) == []


def test_purge_removes_a_directory_that_is_not_a_mount_point(tmp_path):
    b = MountBox(tmp_path, mounted=())
    b.record_units()
    purge(b)
    assert not (b.root / "var/lib/swirlgate").exists() and not (b.root / "etc/swirlgate").exists()


def test_only_the_mounted_one_stays(tmp_path):
    b = MountBox(tmp_path, mounted=("var/lib/swirlgate",))
    b.record_units()
    purge(b)
    assert (b.root / "var/lib/swirlgate").is_dir() and not list((b.root / "var/lib/swirlgate").iterdir())
    assert not (b.root / "etc/swirlgate").exists()


def test_remove_keeps_everything_on_a_mount_point(tmp_path):
    b = MountBox(tmp_path)
    b.record_units()
    b.run("prerm", "remove")
    b.run("postrm", "remove")
    assert (b.root / "etc/swirlgate/swirlgate.toml").exists() and (b.root / "var/lib/swirlgate/console/db.sqlite").exists()


def test_postrm_has_no_other_rm_rf_of_the_two_directories():
    text = (REPO / "packaging/debian/postrm").read_text()
    assert not re.search(r"rm -rf[^\n]*/(var/lib|etc)/swirlgate\b", text)
    agent = (REPO / "packaging/agent/postrm").read_text()
    assert not re.search(r"rm -rf[^\n]*/(var/lib|etc)/swirlagent\b", agent)


def test_agent_purge_empties_a_mount_point(tmp_path):
    b = MountBox(tmp_path, mounted=("var/lib/swirlagent", "etc/swirlagent"))
    for m in ("var/lib/swirlagent", "etc/swirlagent"):
        d = b.root / m
        (d / "sub").mkdir(parents=True)
        (d / ".hidden").write_text("x")
        (d / "f").write_text("x")
    (b.root / "etc/systemd/system/swirlagent.service.d").mkdir()
    text = (REPO / "packaging/agent/postrm").read_text()
    text = re.sub(r"(?<![\w.$])/(run|var|etc|proc)/", lambda m: f"{b.root}/{m.group(1)}/", text)
    out = tmp_path / "agent-postrm.sh"
    out.write_text(text)
    env = {**os.environ, "PATH": f"{b.bin}:/usr/bin:/bin"}
    for _ in range(2):
        r = subprocess.run(["sh", str(out), "purge"], env=env, capture_output=True, text=True, timeout=30)
        assert r.returncode == 0, r.stderr
    for m in ("var/lib/swirlagent", "etc/swirlagent"):
        assert (b.root / m).is_dir() and list((b.root / m).iterdir()) == []
    assert not (b.root / "etc/systemd/system/swirlagent.service.d").exists()
