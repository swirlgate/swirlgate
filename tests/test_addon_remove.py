"""Removing an add-on puts the box back as it was before the install, except for what the owner may want:
settings, keys and data stay and are named; Debian's units that the install masked are unmasked; a unit of the
package that would stay failed is cleared. And the registry names only units and modules that exist."""
import re
from pathlib import Path

import pytest

from swirlgate.addons import BRAIN_PROXY, REGISTRY, install
from tests.test_addons import Runner

REPO = Path(__file__).resolve().parent.parent
SYSTEMD = REPO / "packaging/systemd"


def removed(name, tmp_path, **kw):
    run = Runner(installed=False, **kw)
    return install.remove(name, run, root=tmp_path), run


@pytest.mark.parametrize("name", ["suricata", "openvpn"])
def test_the_unit_masked_for_the_install_is_unmasked_after_the_packages_are_gone(name, tmp_path):
    out, run = removed(name, tmp_path)
    unit = REGISTRY[name].mask[0]
    assert ["systemctl", "unmask", unit] in run.calls
    assert run.index(f"systemctl unmask {unit}") > run.index("apt-get -q -y -o DPkg::Lock::Timeout=120 remove")
    assert out["installed"] is False


def test_an_add_on_that_masked_nothing_unmasks_nothing(tmp_path):
    _, run = removed("ipsec", tmp_path)
    assert not [c for c in run.calls if c[:2] == ["systemctl", "unmask"]]


def test_removing_crowdsec_clears_its_hub_update_timer(tmp_path):
    _, run = removed("crowdsec", tmp_path)
    assert ["systemctl", "disable", "--now", "crowdsec-hubupdate.timer"] in run.calls
    reset = next(c for c in run.calls if c[:2] == ["systemctl", "reset-failed"])
    assert "crowdsec-hubupdate.timer" in reset and "crowdsec.service" in reset
    assert run.index("systemctl reset-failed") > run.index("apt-get -q -y -o DPkg::Lock::Timeout=120 remove")


def test_it_is_a_remove_never_a_purge_and_never_an_autoremove(tmp_path):
    for name in ("suricata", "zeek", "crowdsec", "openvpn", "ipsec", "unbound"):
        _, run = removed(name, tmp_path)
        words = {w for c in run.calls for w in c}
        assert "remove" in words and not words & {"purge", "autoremove", "--purge"}, name


def test_what_stays_is_named_when_it_exists(tmp_path):
    (tmp_path / "etc/crowdsec").mkdir(parents=True)
    (tmp_path / "var/lib/crowdsec").mkdir(parents=True)
    out, _ = removed("crowdsec", tmp_path)
    assert out["kept"] == ["/etc/crowdsec", "/var/lib/crowdsec"]
    assert (tmp_path / "etc/crowdsec").is_dir()                         # and it is still there


def test_nothing_named_that_is_not_on_the_box(tmp_path):
    out, _ = removed("openvpn", tmp_path)
    assert out["kept"] == []


def test_the_keys_and_the_ca_stay_with_the_vpn_add_ons(tmp_path):
    (tmp_path / "etc/swirlgate/openvpn").mkdir(parents=True)
    (tmp_path / "etc/swirlgate/openvpn/ca.crt").write_text("x")
    (tmp_path / "etc/swirlgate/ipsec").mkdir(parents=True)
    assert removed("openvpn", tmp_path)[0]["kept"] == ["/etc/swirlgate/openvpn"]
    assert removed("ipsec", tmp_path)[0]["kept"] == ["/etc/swirlgate/ipsec"]
    assert (tmp_path / "etc/swirlgate/openvpn/ca.crt").read_text() == "x"


def test_a_failed_unmask_is_a_warning_and_the_removal_stands(tmp_path):
    out, _ = removed("suricata", tmp_path, fail={"systemctl unmask": "no such unit"})
    assert out["installed"] is False and "unmasking suricata.service failed" in out["warning"]


def test_a_failed_package_removal_still_raises_and_touches_no_mask(tmp_path):
    run = Runner(fail={"remove": "E: oops"})
    with pytest.raises(install.AddonError, match="apt-get remove failed"):
        install.remove("suricata", run, root=tmp_path)
    assert not [c for c in run.calls if c[:2] == ["systemctl", "unmask"]]


def test_every_manifest_with_packages_says_where_its_data_lives():
    for name, a in REGISTRY.items():
        assert a.builtin or a.keeps, name


# --- the registry names only things that exist

def addon_units():
    for name, a in [*REGISTRY.items(), ("brain-proxy", BRAIN_PROXY)]:
        for unit in (*a.units, *a.timers):
            yield name, unit


def test_every_swirlgate_unit_the_registry_names_is_shipped():
    for name, unit in addon_units():
        if unit.startswith("swirlgate-"):
            assert (SYSTEMD / unit).is_file(), f"{name}: {unit} is not in packaging/systemd"


def test_a_unit_that_is_not_swirlgates_is_not_shipped_as_a_file():
    """strongswan.service, crowdsec.service and the others belong to their packages; a file of that name here
    would be a second copy that wins over the package's."""
    for name, unit in addon_units():
        if not unit.startswith("swirlgate-"):
            assert not (SYSTEMD / unit).exists(), f"{name}: {unit}"


def test_the_masked_and_package_units_are_not_swirlgates():
    for a in [*REGISTRY.values(), BRAIN_PROXY]:
        for unit in (*a.mask, *a.package_units):
            assert not unit.startswith("swirlgate-"), unit
            assert re.fullmatch(r"[a-z0-9@._-]+\.(service|timer|socket|path|target)", unit), unit


def test_every_add_on_with_packages_has_a_module_of_its_own():
    from swirlgate.modules import all_modules
    names = {m.name for m in all_modules()}
    for name, a in REGISTRY.items():
        if not a.builtin and a.section:
            assert name in names, f"{name}: no module in modules/__init__.py all_modules()"


def test_the_brain_proxy_has_its_module_too():
    from swirlgate.modules import all_modules
    assert "brain_proxy" in {m.name for m in all_modules()}
