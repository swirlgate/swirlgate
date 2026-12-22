"""doctor's two [upnp] checks: the exposure, and the engine with the uplink's address."""
import subprocess

from swirlgate import doctor, upnp_mappings
from swirlgate.modules import upnp
from tests.test_mdns import BASE

ON = '[upnp]\nnetworks = ["x", "y"]\n'
FUTURE = 4_000_000_000


def box(tmp_path, extra=ON, leases=""):
    cfg = tmp_path / doctor.CONFIG_FILE
    cfg.parent.mkdir(parents=True)
    cfg.write_text(BASE + extra)
    if leases:
        lf = tmp_path / upnp.LEASES.relative_to("/")
        lf.parent.mkdir(parents=True)
        lf.write_text(leases)
    return tmp_path


def runner(active="active", address="203.0.113.9/32"):
    def run(argv):
        if argv[:2] == ["systemctl", "is-active"]:
            return subprocess.CompletedProcess(argv, 0 if active == "active" else 3, active + "\n", "")
        if argv[:3] == ["ip", "-4", "-o"]:
            text = f"4: up    inet {address} scope global up\\       valid_lft forever\n" if address else ""
            return subprocess.CompletedProcess(argv, 0, text, "")
        return subprocess.CompletedProcess(argv, 1, "", "")
    return run


def test_no_section_is_nothing_to_look_at(tmp_path):
    root = box(tmp_path, "")
    assert doctor.check_upnp(root).level == "skip"
    assert doctor.check_upnp_engine(root, runner()).level == "skip"


def test_no_config_and_a_config_that_does_not_parse_are_skipped(tmp_path):
    assert doctor.check_upnp(tmp_path).level == "skip"
    cfg = tmp_path / doctor.CONFIG_FILE
    cfg.parent.mkdir(parents=True)
    cfg.write_text("this = is not [valid")
    assert doctor.check_upnp(tmp_path).level == "skip"


def test_while_it_is_on_it_warns_naming_the_networks_and_counting_the_mappings(tmp_path):
    root = box(tmp_path, leases=f"tcp:27015:192.168.10.5:27015:{FUTURE}:a\nudp:27015:192.168.10.5:27015:{FUTURE}:b\n")
    c = doctor.check_upnp(root)
    assert c.level == "warn" and "x, y" in c.detail and "2 mapping(s) open now" in c.detail
    assert c.key == "networks:x,y"
    assert "UPnP" in c.fix


def test_with_no_mapping_it_still_warns(tmp_path):
    c = doctor.check_upnp(box(tmp_path))
    assert c.level == "warn" and "0 mapping(s)" in c.detail


def test_a_doctor_that_cannot_enter_the_lease_directory_says_so_instead_of_counting_none(tmp_path, monkeypatch):
    root = box(tmp_path, leases=f"tcp:27015:192.168.10.5:27015:{FUTURE}:a\n")
    real = type(root).read_text

    def refuse(self, *a, **k):
        if self.name == "miniupnpd.leases":
            raise PermissionError(13, "denied")
        return real(self, *a, **k)
    monkeypatch.setattr(type(root), "read_text", refuse)
    c = doctor.check_upnp(root)
    assert c.level == "warn" and "0 mapping" not in c.detail and "as root" in c.detail


def test_the_count_ignores_lines_that_are_not_mappings(tmp_path):
    root = box(tmp_path, leases=f"junk\ntcp:27015:192.168.10.5:27015:{FUTURE}:a\n")
    assert "1 mapping(s)" in doctor.check_upnp(root).detail


def test_the_count_comes_from_the_same_parser_as_the_page(tmp_path):
    text = f"tcp:27015:192.168.10.5:27015:{FUTURE}:a\n"
    assert len(upnp_mappings.parse(text)) == 1


def test_a_stopped_engine_is_a_warning_of_its_own(tmp_path):
    c = doctor.check_upnp_engine(box(tmp_path), runner(active="inactive"))
    assert c.level == "warn" and "swirlgate-upnp.service is inactive" in c.detail
    assert "miniupnpd-nftables" in c.fix


def test_a_private_uplink_address_is_a_warning(tmp_path):
    for address in ("192.168.1.2/24", "10.1.2.3/8", "172.20.0.5/12", "100.72.0.9/10", "169.254.1.1/16"):
        c = doctor.check_upnp_engine(box(tmp_path / address.split("/")[0]), runner(address=address))
        assert c.level == "warn" and "not a public one" in c.detail, address


def test_a_public_address_is_fine_documentation_ranges_included(tmp_path):
    for address in ("203.0.113.9/32", "198.51.100.7/24", "192.0.2.4/30"):
        c = doctor.check_upnp_engine(box(tmp_path / address.split("/")[0]), runner(address=address))
        assert c.level == "ok" and address.split("/")[0] in c.detail, address


def test_an_uplink_with_no_address_is_a_warning(tmp_path):
    c = doctor.check_upnp_engine(box(tmp_path), runner(address=None))
    assert c.level == "warn" and "no IPv4 address" in c.detail


def test_the_checks_are_in_the_list_doctor_runs():
    import inspect
    src = inspect.getsource(doctor.run_all)
    assert "check_upnp(root)" in src and "check_upnp_engine(root, run)" in src


def test_the_engines_ports_are_expected_listeners():
    for key in (("udp", 1900), ("tcp", 5000), ("udp", 5351)):
        assert doctor.EXPECTED_LISTEN[key] == {"miniupnpd"}
