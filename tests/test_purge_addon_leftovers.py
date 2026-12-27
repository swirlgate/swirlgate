"""What an add-on put outside its own package goes with a purge of swirlgate, unless the add-on's packages are still
installed: its apt source, the pin and the key, and Zeek's user. The real postrm runs in a temporary root with its
commands stubbed (tests/test_remove_keeps_network_up.py)."""
import os
import subprocess

from swirlgate import addons
from tests.test_remove_keeps_network_up import REPO, Box, stub

FILES = ("etc/apt/sources.list.d/swirlgate-{}.sources", "etc/apt/preferences.d/swirlgate-{}",
         "usr/share/keyrings/swirlgate-{}.gpg")


def box(tmp_path, installed=(), users=()):
    b = Box(tmp_path)
    for name in ("zeek", "crowdsec"):
        for f in FILES:
            path = b.root / f.format(name)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("x")
    known = "".join(f'*" {p} "*) echo installed;;\n' for p in installed)
    stub(b.bin, "dpkg-query", 'case " $* " in\n' + known + "esac\n")
    there = "".join(f"{u}) echo {u}:x:110:110::/x:/x; exit 0;;\n" for u in users)
    stub(b.bin, "getent", 'case "$2" in\n' + there + "esac\nexit 2\n")
    return b


def purge(b):
    text = (REPO / "packaging/debian/postrm").read_text()
    script = b.script("postrm", text.replace("/usr/share/keyrings/", f"{b.root}/usr/share/keyrings/"))
    r = subprocess.run(["sh", str(script), "purge"], env={**os.environ, "PATH": f"{b.bin}:/usr/bin:/bin"},
                       capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    return r.stdout, b.calls()


def left(b, name):
    return [f.format(name) for f in FILES if (b.root / f.format(name)).exists()]


def test_a_purge_takes_the_sources_and_the_user_of_add_ons_that_are_gone(tmp_path):
    b = box(tmp_path, users=("swirlgate-zeek",))
    archive_key = b.root / "usr/share/keyrings/swirlgate.gpg"       # the project's own: an apt source may still name it
    archive_key.write_text("x")
    said, calls = purge(b)
    assert left(b, "zeek") == [] and left(b, "crowdsec") == [] and archive_key.exists()
    assert "deluser --system swirlgate-zeek" in calls
    assert "stays" not in said


def test_a_source_stays_with_packages_that_are_still_installed_and_the_purge_says_so(tmp_path):
    b = box(tmp_path, installed=("crowdsec", "zeekctl-lts"), users=("swirlgate-zeek",))
    said, calls = purge(b)
    assert len(left(b, "crowdsec")) == 3 and len(left(b, "zeek")) == 3
    assert "swirlgate-crowdsec.sources stays, because its packages are still installed" in said
    assert "the user swirlgate-zeek stays" in said
    assert "deluser --system swirlgate-zeek" not in calls


def test_the_purge_knows_every_add_on_that_brings_a_package_source():
    text = (REPO / "packaging/debian/postrm").read_text()
    for a in addons.REGISTRY.values():
        if a.source:
            assert f"addon_source {a.source.name} {' '.join(a.packages)}\n" in text, a.name
