"""The apt archive key travels in the swirlgate package and is put in place by its postinst, so a rotated or extended
key reaches a box by upgrading. The postinst installs it atomically to /usr/share/keyrings/swirlgate.gpg when that
file is missing or different, never fails the install, and writes no apt source."""
import os
import re
import shutil
import stat
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
POSTINST = ROOT / "packaging/debian/postinst"
KEY = ROOT / "packaging/apt/swirlgate.gpg"


def block(path: Path) -> str:
    text = path.read_text()
    return text[text.index("# archive-key:begin"):text.index("# archive-key:end")]


def install_key(tmp_path: Path, src: Path, dest: Path):
    """The postinst's own function, run by sh on the given paths."""
    script = tmp_path / "fn.sh"
    script.write_text("set -e\n" + block(POSTINST) + '\ninstall_archive_key "$1" "$2"\n')
    return subprocess.run(["sh", str(script), str(src), str(dest)], capture_output=True, text=True)


def test_the_postinst_installs_the_key_when_it_configures_and_never_removes_it():
    text = POSTINST.read_text()
    step = "install_archive_key /usr/share/swirlgate/keyring/swirlgate.gpg /usr/share/keyrings/swirlgate.gpg"
    assert text.index(step) > text.index('if [ "$1" = configure ]')
    # An apt source may still name the file. The only keys a purge removes are the add-ons' own (swirlgate-<name>.gpg),
    # each with the source that named it (tests/test_purge_addon_leftovers.py).
    for script in ("postrm", "prerm"):
        text = (ROOT / "packaging/debian" / script).read_text()
        assert "keyrings/swirlgate.gpg" not in text
        assert set(re.findall(r"/usr/share/keyrings/[^\s\"']*", text)) <= {"/usr/share/keyrings/swirlgate-$n.gpg"}


def test_the_agents_package_leaves_the_key_to_swirlgate():
    """It is installed beside swirlgate and from the same source, so one package carrying the key is enough."""
    for path in (ROOT / "packaging/build-agent-deb.sh", *(ROOT / "packaging/agent").iterdir()):
        assert "keyring" not in path.read_text(), path


def test_the_step_writes_no_apt_source_and_uses_no_network():
    code = re.sub(r"(?m)^\s*#.*$", "", block(POSTINST))
    assert "sources.list" not in code and "sources" not in code
    assert not re.search(r"(?<![\w./-])(curl|wget|apt-get|apt-key|gpg)(?![\w./-])", code)
    assert "swirlgate.sources" not in POSTINST.read_text()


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
    assert "this package carries no archive key" in build and "/usr/share/keyrings/swirlgate.gpg\"" not in build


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
