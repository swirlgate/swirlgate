"""A downgrade to a version without an add-on's units disables them (prerm). The upgrade after it enables them again while
the add-on's packages are installed, or its services would be gone after the next reboot."""
import re
import subprocess
from pathlib import Path

import pytest

from swirlgate.addons import REGISTRY

DEBIAN = Path(__file__).resolve().parent.parent / "packaging/debian"
BLOCK = re.search(r"addon-units:begin\n(.*?) *# addon-units:end", (DEBIAN / "postinst").read_text(), re.S)[1]


def enabled(tmp_path, *installed: str, masked: str = "nothing") -> set[str]:
    """What postinst's step enables on a box with these packages; enabling `masked` fails."""
    (tmp_path / "bin").mkdir()
    for name, text in {
        "dpkg-query": f'case " {" ".join(installed)} " in *" $4 "*) printf installed; exit 0;; esac; exit 1\n',
        "systemctl": f'echo "$*" >> {tmp_path}/log\ncase "$*" in *{masked}*) exit 1;; esac\n',
    }.items():
        (tmp_path / "bin" / name).write_text("#!/bin/sh\n" + text)
        (tmp_path / "bin" / name).chmod(0o755)
    (tmp_path / "log").write_text("")
    subprocess.run(["sh", "-e", "-c", f"{BLOCK}\necho end >> {tmp_path}/log"], check=True,
                   env={"PATH": f"{tmp_path}/bin:/usr/bin:/bin"})
    *lines, end = (tmp_path / "log").read_text().splitlines()
    assert end == "end" and all(x.startswith("enable ") for x in lines)
    return {u for x in lines for u in x.split()[1:]}


def disabled_by_a_downgrade() -> set[str]:
    text = (DEBIAN / "prerm").read_text().split('if [ "$1" = upgrade ]', 1)[1]
    return {u for x in re.findall(r"systemctl disable --now ([^>]*)", text) for u in x.split()}


@pytest.mark.parametrize("name", ["ups", "unbound", "metrics"])
def test_the_units_of_an_installed_add_on_are_enabled_again(tmp_path, name):
    a = REGISTRY[name]
    assert enabled(tmp_path, *a.packages) == {*a.units, *a.timers}


def test_without_the_packages_nothing_is_enabled(tmp_path):
    assert enabled(tmp_path) == set()


def test_a_masked_unit_does_not_stop_the_package(tmp_path):
    assert "swirlgate-unbound.service" in enabled(tmp_path, "nut-server", "unbound", masked="swirlgate-upsmon.service")


def test_every_unit_a_downgrade_disables_is_enabled_by_the_way_back():
    enables = " ".join(re.findall(r"systemctl enable (.*)", (DEBIAN / "postinst").read_text())) + BLOCK
    assert "swirlgate-upsmon.service" in disabled_by_a_downgrade()
    assert not [u for u in disabled_by_a_downgrade() if u not in enables.split()]
