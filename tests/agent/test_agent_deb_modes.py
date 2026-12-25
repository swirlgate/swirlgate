"""The packages' file modes come from the build scripts, not from the checkout or the caller's umask: a tree
checked out under umask 002 (0664 files, 0775 directories) still packages 0644 files in 0755 directories, and
what must run stays 0755."""
import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
pytestmark = pytest.mark.skipif(not (shutil.which("dpkg-deb") and shutil.which("rsync")),
                                reason="needs dpkg-deb and rsync")
EXEC = {"./usr/bin/swirlagent", "./usr/lib/swirlagent/state-image", "./postinst", "./prerm", "./postrm"}           # the control tar has no DEBIAN/


def test_the_agent_package_modes_do_not_follow_the_checkout(tmp_path):
    for part in ("pyproject.toml", "packaging", "swirlagent"):
        src = ROOT / part
        (shutil.copytree if src.is_dir() else shutil.copy)(src, tmp_path / part)
    for p in (tmp_path / "swirlagent").rglob("*"):                  # what a checkout under umask 002 looks like
        os.chmod(p, 0o775 if p.is_dir() else 0o664)
    shutil.rmtree(tmp_path / "swirlagent" / "__pycache__", ignore_errors=True)
    subprocess.run(["bash", "-c", "umask 002 && bash packaging/build-agent-deb.sh"], cwd=tmp_path, check=True,
                   capture_output=True)
    [deb] = (tmp_path / "dist").glob("swirlagent_*_all.deb")
    rows = subprocess.run(["dpkg-deb", "-c", str(deb)], check=True, capture_output=True, text=True).stdout.splitlines()
    modes = {r.split()[5]: r.split()[0] for r in rows}
    ctl = subprocess.run(["dpkg-deb", "--ctrl-tarfile", str(deb)], check=True, capture_output=True).stdout
    ctl_modes = {r.split()[5]: r.split()[0] for r in
                 subprocess.run(["tar", "-tvf", "-"], input=ctl, check=True, capture_output=True).stdout.decode().splitlines()}
    assert any(n.endswith("/swirlagent/cli.py") for n in modes)
    for name, mode in {**modes, **ctl_modes}.items():
        if name == "./" or mode.startswith("l"):
            continue
        if name.endswith("/"):
            assert mode == "drwxr-xr-x", (name, mode)
        elif name in EXEC:
            assert mode == "-rwxr-xr-x", (name, mode)
        else:
            assert mode == "-rw-r--r--", (name, mode)
