"""An address from outside never carries text into an nft script, a rendered file or a command: the IPv6 zone id
(`2001:db8::1%anything`) is accepted by Python's ipaddress and kept by str(), so every place that reads an address
from the brain, a feed, a CSV, a database row or an uplink goes through swirlgate/netparse.py."""
import ipaddress
import json
import subprocess

import pytest

from swirlgate import actions, blockfeed, config, db, geoip, netparse, uplink_dns
from swirlgate.addons import crowdsec_status
from swirlgate.modules import crowdsec
from tests.conftest import EXAMPLE

INJECT = "2001:db8::1%x }\nflush ruleset\n#"
BAD = [INJECT, "2001:db8::1%eth0", "2001:db8::1%", "2001:db8::1%x}", "2001:db8::/64%x", "192.0.2.1 ", "192.0.2.1\n",
       "1.2.3.4;", "{1.2.3.4}", "", " ", "a" * 70, "2001:db8::1/64 }", "1.2.3.4,5.6.7.8", "ff02::1%lo0", "١.٢.٣.٤", None, 5]


@pytest.mark.parametrize("text", [b for b in BAD if isinstance(b, str) and b.strip() == b and b])
def test_the_plain_check_refuses_anything_outside_digits_colons_dots_and_a_slash(text):
    assert not netparse.is_plain(text)


@pytest.mark.parametrize("text", BAD)
def test_parse_net_and_parse_addr_refuse_zone_ids_and_junk(text):
    if isinstance(text, str) and text.strip() in ("192.0.2.1", "1.2.3.4"):
        return                                   # whitespace around a plain address is stripped, that is all
    with pytest.raises(ValueError):
        netparse.parse_net(text)
    with pytest.raises(ValueError):
        netparse.parse_addr(text)


def test_the_text_is_rebuilt_from_the_numbers_and_ipv4_mapped_is_unwrapped_on_request():
    assert str(netparse.parse_net("2001:0DB8:0:0:0:0:0:1/128")) == "2001:db8::1/128"
    assert str(netparse.parse_net("203.0.113.9/24")) == "203.0.113.0/24"
    assert str(netparse.parse_net("::ffff:192.0.2.1", unmap=True)) == "192.0.2.1/32"
    assert str(netparse.parse_net("::ffff:c000:200/120", unmap=True)) == "192.0.2.0/24"
    assert str(netparse.parse_net("::ffff:192.0.2.1")) == "::ffff:192.0.2.1/128"          # not unwrapped unless asked
    assert str(netparse.parse_addr("::ffff:192.0.2.1", unmap=True)) == "192.0.2.1"
    assert netparse.net_text(netparse.parse_net("2001:db8::1")) == "2001:db8::1"
    assert netparse.element("2001:db8::/32") == "2001:db8::/32"
    for bad in ("2001:DB8::1", "1.2.3.4 }", "1.2.3.4%x", "", "a" * 50, "1.2.3.4/"):
        with pytest.raises(ValueError):
            netparse.element(bad)


@pytest.mark.parametrize("text", [INJECT, "2001:db8::1%eth0", "2001:db8::1%x}", "192.0.2.1\nflush ruleset"])
def test_actions_refuse_a_zone_id_and_never_build_nft_text_from_it(text):
    with pytest.raises(actions.ActionError):
        actions.normalise("block_ip", text)
    with pytest.raises(actions.ActionError):
        actions._element("block_ip", text)
    msg = str(pytest.raises(actions.ActionError, actions.normalise, "block_ip", text).value)
    assert "\n" not in msg and len(msg) < 200                # what a refusal repeats is one short printable line


def test_a_mapped_address_is_the_ipv4_address(tmp_path):
    assert actions.normalise("block_ip", "::ffff:203.0.113.7") == "203.0.113.7"


def test_a_ledger_row_with_a_zone_id_or_a_newline_never_reaches_the_nft_script(tmp_path):
    conn = db.connect(tmp_path)
    now = 1_800_000_000
    rows = [("block_ip", "203.0.113.7"), ("block_ip", INJECT), ("block_ip", "2001:db8::1%x}"),
            ("block_ip", "198.51.100.1\nflush ruleset"), ("isolate_device", "02:00:00:aa:bb:01\nflush ruleset"),
            ("isolate_device", "02:00:00:aa:bb:02"), ("block_ip", "2001:db8::5")]
    for kind, target in rows:
        conn.execute("INSERT INTO actions (kind, target, created_at, expires_at, actor, reason) VALUES (?, ?, ?, ?, 'x', 'x')",
                     (kind, target, now - 10, now + 600))
    script, count = actions.load_script(conn, now)
    assert count == 3 and "flush ruleset\n" not in script.replace("flush set inet swirlgate act_", "")
    assert "%" not in script and "}\n" not in script.replace(" }\n", "")
    body = [ln for ln in script.splitlines() if ln.startswith("add element")]
    assert body == ["add element inet swirlgate act_block_v4 { 203.0.113.7 timeout 600s }",
                    "add element inet swirlgate act_isolate { 02:00:00:aa:bb:02 timeout 600s }",
                    "add element inet swirlgate act_block_v6 { 2001:db8::5 timeout 600s }"]


def test_a_skipped_ledger_row_is_logged(tmp_path, capsys):
    conn = db.connect(tmp_path)
    conn.execute("INSERT INTO actions (kind, target, created_at, expires_at, actor, reason) VALUES "
                 "('block_ip', '2001:db8::1%x', 1799999990, 1800000600, 'x', 'x')")
    actions.load_script(conn, 1_800_000_000)
    assert "ledger row 1 is not an address" in capsys.readouterr().err


def test_a_feed_line_with_a_zone_id_is_dropped_the_rest_is_kept():
    text = "\n".join(["2001:db8::1%x}", "2001:db8::2%eth0", "198.51.100.0/24", "203.0.113.7 ; note", "2001:db8:1::/48",
                      "2001:db8::3%x }flush ruleset", "{1.2.3.4}"])
    v4, v6 = blockfeed.parse_ip(text, [])
    assert v4 == {"198.51.100.0/24", "203.0.113.7/32"} and v6 == {"2001:db8:1::/48"}
    assert "%" not in "".join(v4 | v6)


def test_geoip_rows_with_a_zone_id_or_mixed_families_are_skipped_without_a_crash():
    csv = "\n".join(["2001:db8::%x,2001:db8::ffff,TR", "198.51.100.0,198.51.100.255,TR", "198.51.100.0,2001:db8::1,TR",
                     "2001:db8::1,198.51.100.5,TR", "203.0.113.0,203.0.113.255,US"])
    v4, v6 = geoip.wanted(csv, {"TR"}, [])
    assert v4 == {"198.51.100.0/24"} and v6 == set()


def test_an_uplinks_dns_server_comes_out_plain():
    assert uplink_dns._address("2001:db8::53%eth0") == "2001:db8::53"
    assert uplink_dns._address("[2001:db8::53%2]:53#name") == "2001:db8::53"
    assert uplink_dns._address("fe80::1%eth0") is None
    assert uplink_dns._address("2001:db8::53%x}") == "2001:db8::53"
    assert uplink_dns._address("192.0.2.53 }") is None
    assert uplink_dns._address("192.0.2.53\nserver=x") is None


def test_crowdsec_unban_and_allow_entries_refuse_a_zone_id():
    with pytest.raises(crowdsec_status.BadAddress):
        crowdsec_status.unban("2001:db8::1%x", lambda argv: subprocess.CompletedProcess(argv, 0, "", ""))
    assert crowdsec._prefix("2001:db8::1%x") is None and str(crowdsec._prefix("2001:db8::/32")) == "2001:db8::/32"


def test_config_refuses_a_zone_id_wherever_it_reads_an_address():
    for fn in (config._ip, config._net):
        assert fn("2001:db8::1%x", config.BOTH) is None and fn("2001:db8::1%x }\n", config.BOTH) is None
    assert config._ip("2001:db8::1", config.BOTH) is not None and config._net("2001:db8::/32", config.BOTH) is not None
    for bad in ('["2001:db8::1%x"]', '["198.51.100.0/24 ", "2001:db8::1%x}"]'):
        cfg, errors = config.loads(EXAMPLE.read_text() + f"\n[actions]\nprotected = {bad}\n")
        assert any(e.path == "actions.protected" for e in errors), bad


def test_every_address_text_the_actions_module_writes_matches_the_element_pattern():
    for t in ("203.0.113.7", "203.0.113.0/24", "2001:db8::1", "2001:db8::/32", "::1"):
        assert netparse.ELEMENT.fullmatch(netparse.net_text(ipaddress.ip_network(t))) or t == "::1"
