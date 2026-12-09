"""The apt archive key travels in both packages and is put in place by their postinst, so a rotated or extended key
reaches a box by upgrading. Each package owns the copy in its own directory (dpkg refuses one file owned by two
packages); the postinst installs it atomically to /usr/share/keyrings/swirlgate.gpg when that file is missing or
different, never fails the install, and writes no apt source."""
import os
import re
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
POSTINST = {"swirlgate": ROOT / "packaging/debian/postinst", "swirlagent": ROOT / "packaging/agent/postinst"}
KEY = ROOT / "packaging/apt/swirlgate.gpg"


def block(path: Path) -> str:
    text = path.read_text()
    return text[text.index("# archive-key:begin"):text.index("# archive-key:end")]


def install_key(tmp_path: Path, src: Path, dest: Path, which="swirlgate"):
    """The postinst's own function, run by sh on the given paths."""
    script = tmp_path / f"fn-{which}.sh"
    script.write_text("set -e\n" + block(POSTINST[which]) + '\ninstall_archive_key "$1" "$2"\n')
    return subprocess.run(["sh", str(script), str(src), str(dest)], capture_output=True, text=True)


def test_both_postinsts_carry_the_same_step():
    assert block(POSTINST["swirlgate"]) == block(POSTINST["swirlagent"])
    for which, own in (("swirlgate", "/usr/share/swirlgate/keyring"), ("swirlagent", "/usr/share/swirlagent/keyring")):
        text = POSTINST[which].read_text()
        assert f"install_archive_key {own}/swirlgate.gpg /usr/share/keyrings/swirlgate.gpg" in text
        # inside the configure branch, so a remove or an abort-upgrade does not run it
        assert text.index("install_archive_key " + own) > text.index('if [ "$1" = configure ]')
        subprocess.run(["sh", "-n", str(POSTINST[which])], check=True)


def test_the_step_writes_no_apt_source_and_uses_no_network():
    for which in POSTINST:
        code = re.sub(r"(?m)^\s*#.*$", "", block(POSTINST[which]))
        assert "sources.list" not in code and "sources" not in code
        assert not re.search(r"(?<![\w./-])(curl|wget|apt-get|apt-key|gpg)(?![\w./-])", code)
    for path in (ROOT / "packaging/debian/postinst", ROOT / "packaging/agent/postinst"):
        assert "swirlgate.sources" not in path.read_text()


def test_a_missing_key_is_installed_with_mode_644(tmp_path):
    src, dest = tmp_path / "pkg/swirlgate.gpg", tmp_path / "root/usr/share/keyrings/swirlgate.gpg"
    src.parent.mkdir()
    src.write_bytes(b"\x99key one")
    r = install_key(tmp_path, src, dest)
    assert r.returncode == 0 and r.stderr == ""
    assert dest.read_bytes() == b"\x99key one" and stat.S_IMODE(dest.stat().st_mode) == 0o644
    assert [p.name for p in dest.parent.iterdir()] == ["swirlgate.gpg"]          # no temporary file left


def test_the_same_key_is_left_alone(tmp_path):
    src, dest = tmp_path / "swirlgate.gpg", tmp_path / "dest/swirlgate.gpg"
    src.write_bytes(b"key")
    install_key(tmp_path, src, dest)
    before = dest.stat()
    os.utime(dest, (1, 1))
    assert install_key(tmp_path, src, dest).returncode == 0
    after = dest.stat()
    assert (after.st_ino, int(after.st_mtime)) == (before.st_ino, 1)             # not rewritten


def test_a_different_key_is_replaced_atomically_by_a_rename(tmp_path):
    src, dest = tmp_path / "swirlgate.gpg", tmp_path / "dest/swirlgate.gpg"
    dest.parent.mkdir()
    dest.write_bytes(b"old key")
    os.chmod(dest, 0o600)
    src.write_bytes(b"old key + new key")
    ino = dest.stat().st_ino
    assert install_key(tmp_path, src, dest).returncode == 0
    assert dest.read_bytes() == b"old key + new key" and stat.S_IMODE(dest.stat().st_mode) == 0o644
    assert dest.stat().st_ino != ino                                             # a new file renamed in
    assert [p.name for p in dest.parent.iterdir()] == ["swirlgate.gpg"]


@pytest.mark.parametrize("which", ["swirlgate", "swirlagent"])
def test_running_it_twice_and_from_the_other_package_changes_nothing(tmp_path, which):
    src, dest = tmp_path / "swirlgate.gpg", tmp_path / "keyrings/swirlgate.gpg"
    src.write_bytes(b"key")
    other = "swirlagent" if which == "swirlgate" else "swirlgate"
    for w in (which, which, other, other):
        assert install_key(tmp_path, src, dest, w).returncode == 0
    assert dest.read_bytes() == b"key"
    assert [p.name for p in dest.parent.iterdir()] == ["swirlgate.gpg"]


def test_a_key_the_package_does_not_carry_changes_nothing(tmp_path):
    dest = tmp_path / "dest/swirlgate.gpg"
    dest.parent.mkdir()
    dest.write_bytes(b"what the installer wrote")
    for src in (tmp_path / "absent.gpg", tmp_path / "empty.gpg"):
        if src.name == "empty.gpg":
            src.write_bytes(b"")
        r = install_key(tmp_path, src, dest)
        assert r.returncode == 0 and dest.read_bytes() == b"what the installer wrote"


def test_an_unreadable_key_or_an_unwritable_place_never_fails_the_install(tmp_path):
    src, dest = tmp_path / "swirlgate.gpg", tmp_path / "dest/swirlgate.gpg"
    dest.parent.mkdir()
    dest.write_bytes(b"kept")
    src.write_bytes(b"new")
    src.chmod(0)
    if os.access(src, os.R_OK):                    # running as root: a directory is as unreadable as a file can be
        src.unlink()
        src.mkdir()
    r = install_key(tmp_path, src, dest)
    assert r.returncode == 0 and "could not install the archive key" in r.stderr
    assert dest.read_bytes() == b"kept" and [p.name for p in dest.parent.iterdir()] == ["swirlgate.gpg"]
    src2 = tmp_path / "ok.gpg"
    src2.write_bytes(b"new")
    dest.parent.chmod(0o500)
    try:
        r = install_key(tmp_path, src2, dest)
        if not os.access(dest.parent, os.W_OK):    # not root: the directory really is read-only
            assert r.returncode == 0 and "could not install the archive key" in r.stderr
            assert dest.read_bytes() == b"kept"
    finally:
        dest.parent.chmod(0o755)
        src.chmod(0o644) if src.is_file() else None


def test_a_missing_keyrings_directory_is_made(tmp_path):
    src, dest = tmp_path / "swirlgate.gpg", tmp_path / "a/b/c/swirlgate.gpg"
    src.write_bytes(b"key")
    assert install_key(tmp_path, src, dest).returncode == 0 and dest.read_bytes() == b"key"


# ------------------------------------------------------------------------------------------- the packages

def test_the_committed_key_is_a_binary_public_key():
    data = KEY.read_bytes()
    assert data and not data.startswith(b"-----BEGIN") and b"PRIVATE" not in data
    if shutil.which("gpg"):
        out = subprocess.run(["gpg", "--show-keys", "--with-colons", str(KEY)], capture_output=True, text=True).stdout
        assert out.count("\npub:") + out.startswith("pub:") == 1 and "\nsec:" not in out and not out.startswith("sec:")


def test_the_swirlgate_build_ships_the_key_under_its_own_directory_and_says_when_it_cannot():
    build = (ROOT / "packaging/build-deb.sh").read_text()
    assert 'install -m 644 packaging/apt/swirlgate.gpg "$ROOT/usr/share/swirlgate/keyring/swirlgate.gpg"' in build
    assert "this package carries no archive key" in build and "/usr/share/keyrings" not in build.replace(
        "/usr/share/keyrings/swirlgate.gpg (swirlagent", "")


@pytest.mark.skipif(not shutil.which("dpkg-deb"), reason="needs dpkg-deb")
@pytest.mark.parametrize("with_key", [True, False])
def test_the_agent_package_carries_the_key_in_its_own_directory(tmp_path, with_key):
    work = tmp_path / "tree"
    work.mkdir()
    for item in ("packaging", "swirlagent"):
        shutil.copytree(ROOT / item, work / item, ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copy(ROOT / "pyproject.toml", work / "pyproject.toml")
    if not with_key:
        (work / "packaging/apt/swirlgate.gpg").unlink()
    r = subprocess.run(["bash", str(work / "packaging/build-agent-deb.sh")], cwd=work, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    deb = next((work / "dist").glob("swirlagent_*_all.deb"))
    listing = subprocess.run(["dpkg-deb", "-c", str(deb)], capture_output=True, text=True, check=True).stdout
    entries = [line.split()[-1] for line in listing.splitlines()]
    assert "/usr/share/keyrings/swirlgate.gpg" not in " ".join(entries).replace("./", "/")    # postinst's, not owned
    if with_key:
        assert "./usr/share/swirlagent/keyring/swirlgate.gpg" in entries
        out = tmp_path / "x"
        subprocess.run(["dpkg-deb", "-x", str(deb), str(out)], check=True)
        assert (out / "usr/share/swirlagent/keyring/swirlgate.gpg").read_bytes() == KEY.read_bytes()
        assert stat.S_IMODE((out / "usr/share/swirlagent/keyring/swirlgate.gpg").stat().st_mode) == 0o644
        assert "carries no archive key" not in r.stderr
    else:
        assert not [e for e in entries if "keyring" in e]
        assert "carries no archive key" in r.stderr


def test_the_two_packages_own_different_paths_and_neither_removes_the_installed_key():
    assert "usr/share/swirlgate/keyring" in (ROOT / "packaging/build-deb.sh").read_text()
    assert "usr/share/swirlagent/keyring" in (ROOT / "packaging/build-agent-deb.sh").read_text()
    for path in (ROOT / "packaging/debian/postrm", ROOT / "packaging/agent/postrm",
                 ROOT / "packaging/debian/prerm", ROOT / "packaging/agent/prerm"):
        assert "keyrings" not in path.read_text(), path      # the file outlives remove and purge of either package


def test_the_agent_postinst_puts_the_key_in_place_with_everything_else_stubbed(tmp_path):
    """The real postinst of the agent on `configure`, its paths under tmp_path and its commands stubs."""
    root = tmp_path / "root"
    (root / "etc/swirlagent").mkdir(parents=True)
    (root / "var/lib/swirlagent").mkdir(parents=True)
    pkg_key = root / "usr/share/swirlagent/keyring/swirlgate.gpg"
    pkg_key.parent.mkdir(parents=True)
    pkg_key.write_bytes(b"key v2")
    dest = root / "usr/share/keyrings/swirlgate.gpg"
    dest.parent.mkdir(parents=True)
    dest.write_bytes(b"key v1")
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    for cmd in ("install", "getent", "adduser", "systemctl", "swirlagent"):
        stub = bin_ / cmd
        stub.write_text("#!/bin/sh\nexit 0\n")
        stub.chmod(0o755)
    text = POSTINST["swirlagent"].read_text().replace("/usr/bin/swirlagent", str(bin_ / "swirlagent"))
    for d in ("/etc/swirlagent", "/var/lib/swirlagent", "/usr/share/swirlagent", "/usr/share/keyrings"):
        text = text.replace(d, str(root) + d)
    script = tmp_path / "postinst"
    script.write_text(text)
    env = {**os.environ, "PATH": f"{bin_}:{os.environ['PATH']}"}
    for _ in range(2):                                     # twice: the second run changes nothing
        subprocess.run(["sh", str(script), "configure"], check=True, env=env)
        assert dest.read_bytes() == b"key v2"
    subprocess.run(["sh", str(script), "abort-upgrade"], check=True, env=env)
    dest.write_bytes(b"key v1")
    subprocess.run(["sh", str(script), "remove"], check=True, env=env)
    assert dest.read_bytes() == b"key v1"                  # only `configure` installs the key


def test_both_packages_are_built_from_the_one_keyring_file():
    """A rotation ships the same keyring in both packages of a release (dev/APT-REPOSITORY.md)."""
    for script in ("build-deb.sh", "build-agent-deb.sh"):
        text = (ROOT / "packaging" / script).read_text()
        assert text.count("packaging/apt/swirlgate.gpg") >= 2 and "keyring/swirlgate.gpg" in text


def test_the_same_content_with_the_wrong_mode_gets_mode_644_and_keeps_its_inode(tmp_path):
    """A 0600 key cannot be read by apt's unprivileged user: every refresh would fail."""
    src, dest = tmp_path / "swirlgate.gpg", tmp_path / "dest/swirlgate.gpg"
    dest.parent.mkdir()
    src.write_bytes(b"key")
    dest.write_bytes(b"key")
    dest.chmod(0o600)
    ino = dest.stat().st_ino
    r = install_key(tmp_path, src, dest)
    assert r.returncode == 0 and stat.S_IMODE(dest.stat().st_mode) == 0o644 and dest.stat().st_ino == ino
    assert dest.read_bytes() == b"key" and [p.name for p in dest.parent.iterdir()] == ["swirlgate.gpg"]
    for which in ("swirlagent",):                      # the other package's copy does the same
        dest.chmod(0o600)
        install_key(tmp_path, src, dest, which)
        assert stat.S_IMODE(dest.stat().st_mode) == 0o644 and dest.stat().st_ino == ino


def test_a_symlinked_key_with_the_same_content_is_left_alone(tmp_path):
    """The administrator's own arrangement: neither the link nor its target is touched."""
    src, real, link = tmp_path / "swirlgate.gpg", tmp_path / "elsewhere.gpg", tmp_path / "dest/swirlgate.gpg"
    link.parent.mkdir()
    src.write_bytes(b"key")
    real.write_bytes(b"key")
    real.chmod(0o600)
    link.symlink_to(real)
    assert install_key(tmp_path, src, link).returncode == 0
    assert link.is_symlink() and stat.S_IMODE(real.stat().st_mode) == 0o600
    # a different key replaces the link itself (a rename), and never writes through it
    real.write_bytes(b"other")
    src.write_bytes(b"new key")
    assert install_key(tmp_path, src, link).returncode == 0
    assert not link.is_symlink() and link.read_bytes() == b"new key" and real.read_bytes() == b"other"
