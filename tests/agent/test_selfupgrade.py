"""Swirlagent's own upgrade origin for unattended-upgrades, read on the box from recorded `apt-cache policy`
outputs (the shape apt 3 prints with LC_ALL=C; hosts are documentation names)."""
import json

import pytest
from agent_fakes import FakeSystemctl, FakeTerminal

from swirlagent import cli, paths, selfupgrade

ALL = """Package files:
 100 /var/lib/dpkg/status
     release a=now
 500 https://reg.example.org/api/packages/owner/debian trixie/main all Packages
     release o=reg,a=trixie,n=trixie,l=reg,c=main,b=all
     origin reg.example.org
 400 https://mirror.example.net/swirlgate trixie/main all Packages
     release o=Swirlgate Mirror,a=stable,n=trixie,l=Swirlgate,c=main,b=all
     origin mirror.example.net
 500 http://deb.debian.org/debian trixie/main amd64 Packages
     release v=13.2,o=Debian,a=stable,n=trixie,l=Debian,c=main,b=amd64
     origin deb.debian.org
 500 http://deb.debian.org/debian-security trixie-security/main amd64 Packages
     release v=13,o=Debian,a=stable-security,n=trixie-security,l=Debian-Security,c=main,b=amd64
     origin deb.debian.org
 500 https://apt.example.com/flat ./ Packages
     release o=Example,a=stable,l=Example
     origin apt.example.com
Pinned packages:
"""

REGISTRY = """swirlagent:
  Installed: 1.9
  Candidate: 2.0
  Version table:
     2.0 500
        500 https://reg.example.org/api/packages/owner/debian trixie/main all Packages
 *** 1.9 100
        100 /var/lib/dpkg/status
"""

HAND = """swirlagent:
  Installed: 1.9
  Candidate: 1.9
  Version table:
 *** 1.9 100
        100 /var/lib/dpkg/status
"""

TWO = """swirlagent:
  Installed: 1.9
  Candidate: 2.1
  Version table:
     2.1 500
        500 https://mirror.example.net/swirlgate trixie/main all Packages
     2.0 500
        500 https://reg.example.org/api/packages/owner/debian trixie/main all Packages
 *** 1.9 100
        100 /var/lib/dpkg/status
"""

# the same two, the mirror pinned lower: apt takes the registry's 2.0, whatever the mirror's version
TWO_PINNED = TWO.replace("Candidate: 2.1", "Candidate: 2.0").replace("2.1 500\n        500 https://mirror",
                                                                         "2.1 400\n        400 https://mirror")

# installed from a file that is newer than what the registry offers
AHEAD = """swirlagent:
  Installed: 2.0~rc2
  Candidate: 2.0~rc2
  Version table:
 *** 2.0~rc2 100
        100 /var/lib/dpkg/status
     1.9 500
        500 https://reg.example.org/api/packages/owner/debian trixie/main all Packages
     1.8 500
        500 https://reg.example.org/api/packages/owner/debian trixie/main all Packages
"""

DEBIAN = """swirlagent:
  Installed: 1.9
  Candidate: 2.0
  Version table:
     2.0 500
        500 http://deb.debian.org/debian trixie/main amd64 Packages
 *** 1.9 100
        100 /var/lib/dpkg/status
"""

FLAT = """swirlagent:
  Installed: (none)
  Candidate: 2.0
  Version table:
     2.0 500
        500 https://apt.example.com/flat ./ Packages
"""


def test_a_registry_source():
    assert selfupgrade.pattern(REGISTRY, ALL) == "origin=reg,codename=trixie,site=reg.example.org"


def test_installed_from_a_file_with_no_source_has_no_origin():
    assert selfupgrade.offers(HAND) == [] and selfupgrade.chosen(HAND) is None
    assert selfupgrade.pattern(HAND, ALL) is None


def test_installed_from_a_file_newer_than_the_registry_still_gets_the_registry():
    """A pre-release installed from a file, the registry offers 1.9 and 1.8: that registry is where the next version
    comes from, so its origin is written (not "no package source offers swirlagent")."""
    assert selfupgrade.chosen(AHEAD) == ("https://reg.example.org/api/packages/owner/debian trixie/main all Packages",
                                         "1.9")
    assert selfupgrade.pattern(AHEAD, ALL) == "origin=reg,codename=trixie,site=reg.example.org"
    assert selfupgrade.installed(AHEAD) == selfupgrade.candidate(AHEAD) == "2.0~rc2"


def test_two_sources_at_one_priority_the_higher_version_wins():
    """apt's own rule: the highest pin priority, then the highest version: the mirror's 2.1."""
    assert selfupgrade.pattern(TWO, ALL) == "origin=Swirlgate Mirror,codename=trixie,site=mirror.example.net"


def test_two_sources_the_higher_priority_wins_over_a_higher_version():
    assert selfupgrade.chosen(TWO_PINNED)[1] == "2.0"
    assert selfupgrade.pattern(TWO_PINNED, ALL) == "origin=reg,codename=trixie,site=reg.example.org"


def test_a_debian_style_source_from_the_distribution_itself_gets_no_entry():
    """o=Debian: an entry would turn on every update of trixie, not just security; the distribution's policy stays."""
    assert selfupgrade.chosen(DEBIAN)[0] == "http://deb.debian.org/debian trixie/main amd64 Packages"
    assert selfupgrade.pattern(DEBIAN, ALL) is None


def test_a_flat_source_with_an_archive_but_no_codename():
    assert selfupgrade.pattern(FLAT, ALL) == "origin=Example,archive=stable,site=apt.example.com"


@pytest.mark.parametrize("release", ['o=re"g,a=trixie,n=trixie', "o=reg\\x,a=trixie,n=trixie",
                                     "o=reg,a=trixie,n=trix\x01ie", "o=reg;rm,a=trixie,n=trixie"])
def test_a_value_that_is_not_plain_text_gets_no_entry(release):
    assert selfupgrade.pattern(REGISTRY, ALL.replace("o=reg,a=trixie,n=trixie", release)) is None


def test_a_source_without_a_site_gets_no_entry():
    assert selfupgrade.pattern(REGISTRY, ALL.replace("     origin reg.example.org\n", "")) is None


def test_a_failing_apt_cache_leaves_the_file_alone(box, monkeypatch):
    run_origin(monkeypatch, REGISTRY)
    before = paths.apt_origin_file().read_text()
    monkeypatch.setattr(selfupgrade, "_policy", lambda *a: None)
    term = FakeTerminal()
    assert cli.main(["apply-apt", "--origin-only"], term=term, ctl=FakeSystemctl(), euid=0) == 1
    assert paths.apt_origin_file().read_text() == before and "unchanged" in term.said()


def test_a_source_missing_from_the_package_files_gets_no_entry():
    assert selfupgrade.pattern(REGISTRY, "Package files:\n 100 /var/lib/dpkg/status\n     release a=now\n") is None


def test_the_file_is_one_origins_pattern_never_a_package_whitelist():
    text = selfupgrade.render("origin=reg,codename=trixie,site=reg.example.org")
    assert 'Unattended-Upgrade::Origins-Pattern {\n        "origin=reg,codename=trixie,site=reg.example.org";\n};\n' in text
    assert "Package-Whitelist" not in text and "Allowed-Origins" not in text


# --- written by apply-apt -------------------------------------------------------------------------------------

@pytest.fixture
def box(tmp_path, monkeypatch):
    for var, name in (("SWIRLAGENT_ETC", "etc"), ("SWIRLAGENT_STATE", "state"), ("SWIRLAGENT_UNIT_DROPIN", "dropin"),
                      ("SWIRLAGENT_APT_CONF", "apt")):
        (tmp_path / name).mkdir()
        monkeypatch.setenv(var, str(tmp_path / name))
    paths.pairing_file().write_text(json.dumps({"url": "https://198.51.100.1:8443", "key_pin": "ab" * 32, "name": "b"}))
    return tmp_path


def recorded(pkg):
    return lambda *args: pkg if args == ("swirlagent",) else ALL


def run_origin(monkeypatch, pkg):
    monkeypatch.setattr(selfupgrade, "_policy", recorded(pkg))
    term = FakeTerminal()
    return cli.main(["apply-apt", "--origin-only"], term=term, ctl=FakeSystemctl(), euid=0), term


def test_apply_apt_writes_and_removes_the_origin_file(box, monkeypatch):
    rc, term = run_origin(monkeypatch, REGISTRY)
    f = paths.apt_origin_file()
    assert rc == 0 and '"origin=reg,codename=trixie,site=reg.example.org";' in f.read_text()
    assert "from reg.example.org" in term.said()
    assert selfupgrade.site_of_file() == "reg.example.org"
    rc, term = run_origin(monkeypatch, AHEAD)                # a newer hot-fix from a file: the entry stays
    assert rc == 0 and selfupgrade.site_of_file() == "reg.example.org"
    rc, term = run_origin(monkeypatch, HAND)                 # no source offers it at all: the entry goes
    assert rc == 0 and not f.exists() and "hand install" in term.said()
    assert not paths.apt_proxy_file().exists()               # --origin-only touches nothing else


def test_postinst_derives_it_and_never_fails_the_install():
    from pathlib import Path
    postinst = (Path(__file__).resolve().parents[2] / "packaging/agent/postinst").read_text()
    assert "/usr/bin/swirlagent apply-apt --origin-only >/dev/null 2>&1 || true" in postinst


def test_every_apt_update_derives_it_again():
    """The registry catching up is only known after an update; the hook never fails apt. Every update, not only a
    successful one: one expired source makes apt exit 100 while it fetched the others."""
    from pathlib import Path
    pkg = Path(__file__).resolve().parents[2] / "packaging"
    hook = (pkg / "agent/51swirlagent-origin").read_text()
    lines = [line for line in hook.splitlines() if line.strip() and not line.lstrip().startswith("//")]
    assert lines == ['APT::Update::Post-Invoke {',
                     '        "if [ -x /usr/bin/swirlagent ]; then /usr/bin/swirlagent apply-apt --origin-only '
                     '>/dev/null 2>&1 || true; fi";',
                     '};']
    build = (pkg / "build-agent-deb.sh").read_text()
    assert "packaging/agent/51swirlagent-origin" in build and "etc/apt/apt.conf.d" in build
    assert "51swirlagent-origin" in (pkg / "agent/postrm").read_text()


def test_the_sources_scheme_is_noted_beside_the_entry(box, monkeypatch):
    """An https:// source needs [brain] update_https_hosts on the firewall; the doctor says so."""
    assert selfupgrade.source_scheme(REGISTRY) == "https" and selfupgrade.source_scheme(DEBIAN) == "http"
    assert selfupgrade.source_scheme(HAND) is None
    run_origin(monkeypatch, REGISTRY)
    assert "// scheme: https\n" in paths.apt_origin_file().read_text()
    assert selfupgrade.scheme_of_file() == "https"
    plain = REGISTRY.replace("https://reg.example.org", "http://reg.example.org")
    run_origin(monkeypatch, plain.replace("500 https", "500 http"))
    assert selfupgrade.scheme_of_file() in (None, "http")
