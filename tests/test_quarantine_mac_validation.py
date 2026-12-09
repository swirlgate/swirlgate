"""Every MAC the config takes as a device's must be a device's own: `[[quarantine]]`, `[[host]]`,
`[actions] protected` and `testers` refuse ff:ff:ff:ff:ff:ff, 00:00:00:00:00:00 and multicast MACs, as
`action isolate` does (a quarantined broadcast MAC would drop ARP between the box's bridged ports). Validation
also refuses a reversed port range."""
import pytest

from swirlgate import blockfeed, config
from tests.conftest import EXAMPLE

NOT_DEVICES = ["ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00", "01:00:5e:00:00:fb", "33:33:00:00:00:01",
               "03:00:00:00:00:01"]


def errors(extra="", replace=None):
    """The errors of a NEW config: validate's and the MAC rules, which are asked where a
    new config is accepted only (`config.new_mac_errors`, with the other new-config checks), never at boot."""
    text = EXAMPLE.read_text()
    if replace:
        text = text.replace(*replace)
    cfg, errs = config.loads(text + extra)
    return errs + config.new_mac_errors(cfg)


def paths(errs):
    return {e.path for e in errs}


@pytest.mark.parametrize("mac", NOT_DEVICES)
def test_a_quarantine_of_a_mac_that_is_no_device_is_refused(mac):
    errs = errors(f'\n[[quarantine]]\nname = "q1"\nmac = "{mac}"\n')
    assert "quarantine[0].mac" in paths(errs)
    assert any("not multicast or broadcast" in e.message for e in errs)


def test_an_ordinary_mac_is_still_taken():
    assert errors('\n[[quarantine]]\nname = "q1"\nmac = "02:00:00:00:49:01"\n') == []


@pytest.mark.parametrize("mac", NOT_DEVICES)
def test_a_static_host_protected_and_tester_mac_must_be_a_device(mac):
    assert "host[0].mac" in paths(errors(replace=('mac = "02:00:00:00:10:06"', f'mac = "{mac}"')))
    assert "actions.protected" in paths(errors(f'\n[actions]\nprotected = ["{mac}"]\n'))
    assert "actions.testers" in paths(errors(f'\n[actions]\ntesters = ["{mac}"]\n'))


def test_a_ports_mac_with_the_group_bit_is_refused_and_zero_is_left_to_the_hardware():
    text = EXAMPLE.read_text()
    first = text.split('mac = "', 1)[1].split('"', 1)[0]
    cfg, errs = config.loads(text.replace(f'mac = "{first}"', 'mac = "01:00:5e:00:00:01"', 1))
    assert "port[0].mac" in paths(errs + config.new_mac_errors(cfg))


def test_a_mac_block_feed_never_lists_a_mac_that_is_no_device():
    got = blockfeed.parse_mac("\n".join(NOT_DEVICES + ["02:00:00:00:49:02"]))
    assert got == {"02:00:00:00:49:02"}


def test_the_brain_wake_request_takes_a_device_mac_only():
    assert not config.unicast_mac("00:00:00:00:00:00") and not config.unicast_mac("ff:ff:ff:ff:ff:ff")
    assert config.unicast_mac("02:00:00:00:49:03")


def test_validate_refuses_a_reversed_port_range_itself():
    """`dest_port = "90-80"` is refused by validate, not left to apply's `nft -c`."""
    errs = errors(replace=('dest_port = "80,443"', 'dest_port = "443,90-80"'))
    assert any(e.path.endswith(".dest_port") and "goes up" in e.message for e in errs)
    assert errors(replace=('dest_port = "80,443"', 'dest_port = "80-90"')) == []
    redirect = ('\n[[redirect]]\nname = "r1"\nsrc = "wan"\nproto = "tcp"\nsrc_dport = "{a}"\n'
                'dest_ip = "192.168.50.6"\ndest_port = "{b}"\n')
    assert errors(redirect.format(a="8080", b="80")) == []
    for a, b in (("9000-8000", "80"), ("8080", "90-80")):
        assert any("goes up" in e.message for e in errors(redirect.format(a=a, b=b)))
