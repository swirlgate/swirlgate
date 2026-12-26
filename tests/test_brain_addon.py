"""The brain's add-on: its package is one of swirlgate's own, so it comes from the source that offers swirlgate here, at
the version that source has, and it needs the AI add-on."""
import subprocess

import pytest

from swirlgate.addons import REGISTRY, install, marker
from swirlgate.addons.install import AddonError

SITE = "http://apt.example.org stable/main amd64 Packages"
OTHER = "http://packages.example.net trixie/main amd64 Packages"


class Box:
    """apt and dpkg of a box: what is installed, and which source offers what (`apt-cache madison`)."""

    def __init__(self, firewall="1.2.0", agent=None, offers=None):
        self.installed = {"swirlgate": firewall, "swirlagent": agent}
        self.offers = {"swirlgate": [("1.2.0", SITE)], "swirlagent": [("1.2.0", SITE), ("1.1.0", SITE)]} if offers is None else offers
        self.calls, self.fail = [], {}

    def __call__(self, argv):
        self.calls.append(argv)
        joined = " ".join(argv)
        for part, text in self.fail.items():
            if part in joined:
                return subprocess.CompletedProcess(argv, 1, "", text)
        if argv[0] == "dpkg-query":
            version = self.installed.get(argv[-1])
            return subprocess.CompletedProcess(argv, 0 if version else 1, f"installed {version}" if version else "", "")
        if "madison" in argv:
            rows = "".join(f" {argv[-1]} | {v} | {src}\n" for v, src in self.offers.get(argv[-1], []))
            return subprocess.CompletedProcess(argv, 0, rows, "")
        if "install" in argv and "apt-get" in argv:
            for name in set(argv) & set(self.installed):          # apt's candidate: the first `apt-cache madison` lists
                self.installed[name] = self.offers[name][0][0]
        if ("remove" in argv or "purge" in argv) and "apt-get" in argv:
            self.installed[argv[-1]] = None
        return subprocess.CompletedProcess(argv, 0, "", "")

    def changed(self):
        return [c for c in self.calls if "apt-get" in c and ("install" in c or "remove" in c or "purge" in c)]


@pytest.fixture
def root(tmp_path):
    m = marker("ai", tmp_path)
    m.parent.mkdir(parents=True)
    m.write_text("on\n")
    return tmp_path


def package(box, root):
    return install._install_own(REGISTRY["brain"], box)


def test_the_manifest_names_the_package_and_no_source_of_its_own():
    a = REGISTRY["brain"]
    assert a.packages == ("swirlagent",) and a.own and a.source is None and a.needs == ("ai",)


def test_the_package_is_asked_for_by_its_name_alone(root):
    box = Box()
    package(box, root)
    assert box.changed()[0][-1] == "swirlagent" and "--allow-downgrades" not in box.changed()[0]
    assert box.calls.index(box.changed()[0]) > next(i for i, c in enumerate(box.calls) if c[-1] == "update")


@pytest.mark.parametrize("offered", ["1.1.0", "1.3.0"])
def test_the_version_the_source_offers_is_taken_whatever_the_firewalls_is(root, offered):
    box = Box(offers={"swirlgate": [("1.3.0", SITE)], "swirlagent": [(offered, SITE)]})
    package(box, root)
    assert box.installed == {"swirlgate": "1.2.0", "swirlagent": offered}


def test_a_box_with_no_source_says_where_the_package_comes_from(root):
    box = Box(offers={})
    with pytest.raises(AddonError, match="takes swirlgate from no package source.*apt.swirlgate.org"):
        package(box, root)
    assert not box.changed()


def test_a_package_of_the_same_name_from_a_foreign_source_is_not_taken(root):
    only_foreign = Box(offers={"swirlgate": [("1.2.0", SITE)], "swirlagent": [("1.2.0", OTHER)]})
    with pytest.raises(AddonError, match="no package source that offers swirlagent"):
        package(only_foreign, root)
    both = Box(offers={"swirlgate": [("1.2.0", SITE)], "swirlagent": [("1.2.0", SITE), ("1.2.0", OTHER)]})
    with pytest.raises(AddonError, match="packages.example.net"):
        package(both, root)
    another_version = Box(offers={"swirlgate": [("1.2.0", SITE)], "swirlagent": [("1.2.0", SITE), ("9.0", OTHER)]})
    with pytest.raises(AddonError, match="packages.example.net"):          # apt would take the higher one
        package(another_version, root)
    assert not any(b.changed() for b in (only_foreign, both, another_version))


def test_a_source_that_does_not_answer_installs_nothing(root):
    box = Box()
    box.fail["apt-get -q -y -o DPkg::Lock::Timeout=120 update"] = "E: no network"
    with pytest.raises(AddonError, match="apt-get update failed"):
        package(box, root)
    assert not box.changed()


def test_without_the_ai_add_on_it_is_refused_with_both_named(tmp_path):
    box = Box()
    with pytest.raises(AddonError, match="the Brain add-on needs the AI add-on"):
        install.install("brain", box, tmp_path)
    assert not box.changed()


def test_the_ai_add_on_stays_while_the_brain_is_installed(root):
    with pytest.raises(AddonError, match="the AI add-on is needed by the Brain add-on: remove Brain first"):
        install.remove("ai", Box(agent="1.2.0"), root)
    assert marker("ai", root).is_file()
    install.remove("ai", Box(), root)
    assert not marker("ai", root).is_file()


def test_its_data_may_go_while_the_section_is_configured(root, tmp_path):
    running = tmp_path / "running.toml"
    running.write_text("[brain]\ndefense_minutes = 30\n")
    assert install.data_blocked("brain", running, tmp_path / "none.toml") is None
