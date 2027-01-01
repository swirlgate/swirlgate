"""The watched-networks check: an inside network that Suricata or Zeek does not watch."""
from swirlgate import doctor
from tests.test_doctor import MINIMAL, hardened_tree, put

SECOND = '\n[[port]]\nname = "lan3"\nmac = "02:00:5e:00:53:03"\n\n[[network]]\nname = "iot"\nports = ["lan3"]\n' \
         'address = "192.168.30.1/24"\nzone = "home"\n'


def check(tmp_path, text):
    hardened_tree(tmp_path)
    put(tmp_path, doctor.CONFIG_FILE, text)
    return doctor.check_watched_networks(tmp_path)


def test_no_add_on_is_skipped(tmp_path):
    c = check(tmp_path, MINIMAL)
    assert (c.name, c.level) == ("watched-networks", "skip") and "off" in c.detail


def test_no_config_is_skipped(tmp_path):
    assert doctor.check_watched_networks(tmp_path).level == "skip"


def test_every_inside_network_watched_is_ok(tmp_path):
    c = check(tmp_path, MINIMAL + '\n[suricata]\nenabled = true\nnetworks = ["home"]\n')
    assert c.level == "ok", c.detail


def test_an_inside_network_left_out_is_a_warning_that_names_it_per_add_on(tmp_path):
    c = check(tmp_path, MINIMAL + SECOND + '\n[suricata]\nenabled = true\nnetworks = ["home"]\n'
                                           '\n[zeek]\nenabled = true\nnetworks = ["home", "iot"]\n')
    assert c.level == "warn" and "[suricata] does not watch iot" in c.detail and "[zeek]" not in c.detail
    assert c.key == "suricata:iot"


def test_an_add_on_that_is_off_is_not_judged(tmp_path):
    c = check(tmp_path, MINIMAL + SECOND + '\n[suricata]\nenabled = false\nnetworks = ["home"]\n'
                                           '\n[zeek]\nenabled = true\nnetworks = ["home", "iot"]\n')
    assert c.level == "ok", c.detail
