"""The ISO carries the apt repository's key only once packaging/apt/swirlgate.gpg exists, and late.sh then
writes the source and the keyring into the target; without the key file the medium and the install are what they
were. build-iso.sh runs in a copy of the repo with fake curl/gpg/xorriso first on PATH (no download, no ISO), which
record what would go on the medium."""
import hashlib
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
pytestmark = pytest.mark.skipif(not all(shutil.which(t) for t in ("cpio", "gzip", "dash")),
                                reason="needs cpio, gzip, dash")
ISO = "debian-13.8.0-amd64-netinst.iso"

FAKE_CURL = """#!/bin/sh
out=""; url=""
while [ $# -gt 0 ]; do case $1 in -o) out=$2; shift 2 ;; -*) shift ;; *) url=$1; shift ;; esac; done
[ "$out" = /dev/null ] && exit 0
case $url in
  */SHA512SUMS) printf 'fake iso\\n' | sha512sum | sed "s/-\\$/%s/" > "$out" ;;
  */SHA512SUMS.sign) echo sig > "$out" ;;
  *.iso) printf 'fake iso\\n' > "$out" ;;
esac
""".replace("%s", ISO)
FAKE_GPG = """#!/bin/sh
case " $* " in *" --verify "*) echo "[GNUPG:] VALIDSIG DF9B9C49EAA9298432589D76DA87E80D6294BE9B x" ;; esac
exit 0
"""
FAKE_XORRISO = """#!/bin/sh
# -extract SRC DST: a small file; -map SRC DST: what goes on the medium, copied into $XLOG
while [ $# -gt 0 ]; do
  case $1 in
    -extract) case $3 in *.gz) printf 'x\\n' | gzip > "$3" ;; *) printf '0  ./x\\n' > "$3" ;; esac; shift 3 ;;
    -map) mkdir -p "$XLOG$(dirname "$3")"; cp -r "$2" "$XLOG$3"; shift 3 ;;
    -outdev) : > "$2"; shift 2 ;;
    *) shift ;;
  esac
done
"""


def build(tmp_path, with_key):
    repo = tmp_path / "repo"
    shutil.copytree(ROOT / "installer", repo / "installer", ignore=shutil.ignore_patterns("cache"))
    (repo / "packaging" / "apt").mkdir(parents=True)
    if with_key:
        (repo / "packaging/apt/swirlgate.gpg").write_bytes(b"\x99binary key")
    (repo / "dist").mkdir()
    deb = repo / "dist" / "swirlgate_9.9.9_all.deb"
    build_dir = tmp_path / "debroot"
    (build_dir / "DEBIAN").mkdir(parents=True)
    (build_dir / "DEBIAN/control").write_text("Package: swirlgate\nVersion: 9.9.9\nArchitecture: all\n"
                                              "Maintainer: t <t@example.org>\nDescription: t\n")
    subprocess.run(["dpkg-deb", "--root-owner-group", "-b", str(build_dir), str(deb)], check=True, capture_output=True)
    bindir = tmp_path / "bin"
    bindir.mkdir()
    for name, text in (("curl", FAKE_CURL), ("gpg", FAKE_GPG), ("xorriso", FAKE_XORRISO)):
        (bindir / name).write_text(text)
        (bindir / name).chmod(0o755)
    xlog = tmp_path / "medium"
    r = subprocess.run(["sh", str(repo / "installer/build-iso.sh")], capture_output=True, text=True,
                       env={"PATH": f"{bindir}:/usr/bin:/bin", "XLOG": str(xlog), "HOME": str(tmp_path),
                            "TMPDIR": str(tmp_path)})
    assert r.returncode == 0, r.stdout + r.stderr
    return xlog


@pytest.mark.skipif(not shutil.which("dpkg-deb"), reason="needs dpkg-deb")
def test_the_medium_carries_the_key_only_when_the_repo_has_it(tmp_path):
    without = build(tmp_path / "a", with_key=False)
    assert sorted(p.name for p in (without / "swirlgate").iterdir()) == ["swirlgate_9.9.9_all.deb"]
    assert "swirlgate.gpg" not in (without / "md5sum.txt").read_text()
    with_ = build(tmp_path / "b", with_key=True)
    assert sorted(p.name for p in (with_ / "swirlgate").iterdir()) == ["swirlgate.gpg", "swirlgate_9.9.9_all.deb"]
    md5 = hashlib.md5(b"\x99binary key").hexdigest()
    assert f"{md5}  ./swirlgate/swirlgate.gpg" in (with_ / "md5sum.txt").read_text()
    # the rest of the medium is the same either way
    same = lambda root: sorted(str(p.relative_to(root)) for p in root.rglob("*") if p.name != "swirlgate.gpg")
    assert same(without) == same(with_)


def test_late_writes_the_source_only_with_a_key_on_the_medium(tmp_path):
    script = ROOT / "installer" / "apt-source.sh"
    medium, target = tmp_path / "cdrom", tmp_path / "target"
    medium.mkdir()
    target.mkdir()
    r = subprocess.run(["dash", str(script), str(medium), str(target)], capture_output=True, text=True)
    assert r.returncode == 0 and "no swirlgate apt source" in r.stdout
    assert [p for p in target.rglob("*")] == []
    (medium / "swirlgate.gpg").write_bytes(b"\x99binary key")
    r = subprocess.run(["dash", str(script), str(medium), str(target)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    key = target / "usr/share/keyrings/swirlgate.gpg"
    src = target / "etc/apt/sources.list.d/swirlgate.sources"
    assert key.read_bytes() == b"\x99binary key" and oct(key.stat().st_mode & 0o777) == "0o644"
    assert oct(src.stat().st_mode & 0o777) == "0o644"
    stanza = [l for l in src.read_text().splitlines() if l and not l.startswith("#")]
    assert stanza == ["Types: deb", "URIs: http://apt.swirlgate.org", "Suites: stable", "Components: main",
                      "Signed-By: /usr/share/keyrings/swirlgate.gpg"]


def test_late_calls_it_after_the_package_and_build_iso_ships_it():
    late = (ROOT / "installer/late.sh").read_text()
    assert late.index("apt-get install -y -q /tmp/swirlgate.deb") < late.index("sh /swirlgate/apt-source.sh /cdrom/swirlgate /target")
    assert '"$HERE/apt-source.sh"' in (ROOT / "installer/build-iso.sh").read_text()
