from pathlib import Path

from swirlgate import config
from swirlgate.modules import dhcp
from tests.golden_util import assert_same, golden

CONF = Path("/run/swirlgate/dnsmasq.conf")


def test_home_layout_matches_golden(home):
    assert_same(dhcp.MODULE.render(home), golden("home", "/run/swirlgate/dnsmasq"))


BASE = '''
[[port]]
name = "eth1"
mac = "02:00:00:00:00:02"
[[zone]]
name = "lan"
[[network]]
name = "lan"
ports = ["eth1"]
address = "172.16.5.1/23"
zone = "lan"
'''


def _render(extra: str) -> dict[Path, str]:
    cfg, errors = config.loads(BASE + extra)
    assert errors == []
    return dhcp.MODULE.render(cfg)


def test_no_dhcp_means_no_file():
    # Without an interface= line dnsmasq would answer on every interface, the upstream one too.
    assert _render("") == {}


def test_range_mask_and_lease_follow_the_network():
    text = _render('[dhcp.lan]\nstart = 10\nlimit = 20\nlease = "1d"\n')[CONF]
    assert "dhcp-range=set:lan,172.16.4.10,172.16.4.29,255.255.254.0,1d\n" in text
    assert "dhcp-option=tag:lan,option:router,172.16.5.1\n" in text


def test_optional_parts_are_left_out():
    text = _render('[dhcp.lan]\n')[CONF]
    assert "server=" not in text
    assert "rebind-domain-ok" not in text
    assert "# static leases" not in text
    assert "dhcp-host=" not in text


def test_several_upstreams_and_domains():
    text = _render('[dhcp.lan]\n[dns]\nupstream = ["100.64.0.1", "100.64.0.2"]\nrebind_domains = ["a.org", "b.net"]\n')[CONF]
    assert "rebind-domain-ok=/a.org/\nrebind-domain-ok=/b.net/\nserver=100.64.0.1\nserver=100.64.0.2\n" in text


def _doh(fallback: str | None = None, upstream: str = '["100.64.0.1"]') -> str:
    return ('[dhcp.lan]\n[dns]\nupstream = ' + upstream + "\n"
            + (f'doh_fallback = "{fallback}"\n' if fallback else "")
            + '[[dns.doh]]\nname = "cf"\nurl = "https://cloudflare-dns.com/dns-query"\nip = "1.1.1.1"\n')


def test_doh_replaces_the_plain_upstream():
    # dnscrypt-proxy on 5053 is the only forwarder; dns.upstream stays in the config, unrendered.
    text = _render(_doh())[CONF]
    assert "server=127.0.0.1#5053\n" in text
    assert "server=100.64.0.1\n" not in text
    assert "strict-order" not in text


def test_doh_plain_fallback_puts_the_upstream_after_the_proxy():
    # strict-order means the plain servers are used only when 5053 does not answer at all, so the
    # DoH line has to come first.
    lines = _render(_doh("plain"))[CONF].splitlines()
    assert lines.index("server=127.0.0.1#5053") < lines.index("strict-order") < lines.index("server=100.64.0.1")


def test_canary_names_come_with_doh_and_only_with_it():
    text = _render(_doh())[CONF]
    for name in ("use-application-dns.net", "mask.icloud.com", "mask-h2.icloud.com"):
        assert f"local=/{name}/\n" in text
    plain = _render('[dhcp.lan]\n[dns]\nupstream = ["100.64.0.1"]\n')[CONF]
    assert "use-application-dns" not in plain and "mask.icloud.com" not in plain


def test_no_doh_keeps_the_plain_upstream():
    text = _render('[dhcp.lan]\n[dns]\nupstream = ["100.64.0.1"]\n')[CONF]
    assert "server=100.64.0.1\n" in text and "#5053" not in text


def test_reload():
    m = dhcp.MODULE
    assert m.reload({CONF}) == [["systemctl", "restart", "swirlgate-dnsmasq.service"]]
    assert m.reload({Path("/run/systemd/network/40-swirlgate-lan.network")}) == []
    assert m.name == "dhcp"


# --- the brain's model host name -------------------------------------------------------------

BRAIN_TOML = Path(__file__).resolve().parent / "golden" / "brain-external" / "swirlgate.toml"


def test_the_model_host_name_fills_the_firewalls_set_and_the_brain_may_ask_dns():
    cfg, errors = config.load(BRAIN_TOML)
    assert errors == [], errors
    text = dhcp.MODULE.render(cfg)[CONF]
    assert "nftset=/api.example.net/4#inet#swirlgate#brain_model_v4\n" in text
    assert text.count("nftset=") == 1 and "brain_model_v6" not in text
    block = text.split("# the brain's model endpoint\n")[1].splitlines()[:3]
    assert block == ["interface=lan6", "no-dhcp-interface=lan6", "nftset=/api.example.net/4#inet#swirlgate#brain_model_v4"]


def test_no_nftset_line_for_a_literal_a_private_or_local_model_or_a_lan_link():
    for url in ("https://203.0.113.9/v1", "http://192.168.40.20:8080/v1", "http://127.0.0.1:8081/v1"):
        cfg, errors = config.loads(BRAIN_TOML.read_text().replace("https://api.example.net/v1", url))
        assert errors == [], errors
        assert "nftset" not in dhcp.MODULE.render(cfg)[CONF] and "interface=lan6" not in dhcp.MODULE.render(cfg)[CONF]


def test_a_host_name_model_on_a_direct_link_needs_this_boxs_dns():
    import re
    no_dhcp = re.sub(r'\[dhcp\.\w+\]\nstart = 100\nlimit = 150\nlease = "12h"\n', "", BRAIN_TOML.read_text())
    assert "[dhcp." not in no_dhcp
    cfg, errors = config.loads(no_dhcp)
    assert any("brain.model.url" in str(e) and "DNS" in str(e) for e in errors), errors


def _dns_conf(dns_lines: str = "") -> list[str]:
    return _render('[dhcp.lan]\n[dns]\nupstream = ["192.0.2.53"]\n' + dns_lines)[CONF].splitlines()


def test_rebind_localhost_is_let_through_by_default():
    assert "rebind-localhost-ok" in _dns_conf()
    assert "rebind-localhost-ok" in _dns_conf("rebind_localhost_ok = true\n")


def test_rebind_localhost_off_drops_only_that_option():
    on, off = _dns_conf(), _dns_conf("rebind_localhost_ok = false\n")
    assert "rebind-localhost-ok" not in off and "stop-dns-rebind" in off
    assert [x for x in on if x != "rebind-localhost-ok"] == off


def test_rebind_localhost_off_reaches_a_policy_instance():
    pol = _render('[dhcp.lan]\n[dns]\nupstream = ["192.0.2.53"]\nrebind_localhost_ok = false\n'
                  '[[dns.policy]]\nname = "strict"\nnetworks = ["lan"]\n')[dhcp.policy_path("strict")]
    assert "stop-dns-rebind" in pol and "rebind-localhost-ok" not in pol


def test_rebind_localhost_key_is_checked_and_round_trips():
    assert any("dns.rebind_localhost_ok" in str(e) for e in config.loads('[dns]\nrebind_localhost_ok = "no"\n')[1])
    cfg, _ = config.loads(BASE + '[dhcp.lan]\n[dns]\nupstream = ["192.0.2.53"]\n')
    assert "rebind_localhost_ok" not in config.dumps(cfg)          # the default stays out of the file
    cfg.dns.rebind_localhost_ok = False
    again, errors = config.loads(config.dumps(cfg))
    assert errors == [] and again.dns.rebind_localhost_ok is False


def test_no_dhcp_client_is_given_a_name_others_would_follow():
    # dnsmasq answers a lease's host name to every device; these stay out of a client's reach, with and without a
    # domain behind them (dnsmasq compares before it cuts the domain off).
    text = _render('[dhcp.lan]\nstart = 10\nlimit = 20\n')[CONF]
    for name in ("wpad", "localhost"):
        assert f"dhcp-name-match=set:reserved-name,{name}\n" in text
        assert f"dhcp-name-match=set:reserved-name,{name}.*\n" in text
    assert text.count("dhcp-ignore-names=tag:reserved-name\n") == 1
    assert text.index("dhcp-ignore-names") < text.index("interface=")


def test_the_boxes_own_name_is_kept_from_dhcp_clients_too():
    text = _render('[system]\nhostname = "gate"\n[dhcp.lan]\nstart = 10\nlimit = 20\n')[CONF]
    assert "dhcp-name-match=set:reserved-name,gate\n" in text
    assert "dhcp-name-match=set:reserved-name,gate.*\n" in text
    # named once when the box is called what the list already holds
    text = _render('[system]\nhostname = "wpad"\n[dhcp.lan]\nstart = 10\nlimit = 20\n')[CONF]
    assert text.count("dhcp-name-match=set:reserved-name,wpad\n") == 1


def test_a_dns_only_instance_has_no_dhcp_names():
    out = _render('[dhcp.lan]\nstart = 10\nlimit = 20\n[[dns.policy]]\nname = "kids"\nnetworks = ["lan"]\n')
    other = [t for p, t in out.items() if p != CONF]
    assert other and all("dhcp-name-match" not in t for t in other)


OWN = '[system]\nhostname = "gate"\n[dhcp.lan]\nstart = 10\nlimit = 20\n'


def test_the_box_answers_its_own_name_with_its_address_on_each_network_with_dhcp():
    text = _render(OWN)[CONF]
    assert "host-record=gate,172.16.5.1\n" in text
    second = ('[[port]]\nname = "eth2"\nmac = "02:00:00:00:00:03"\n[[network]]\nname = "guest"\nports = ["eth2"]\n'
              'address = "198.51.100.1/24"\nzone = "lan"\n')
    # a network without DHCP has no clients that ask this resolver by lease
    assert _render(OWN + second)[CONF].count("host-record=gate,") == 1
    text = _render(OWN + second + '[dhcp.guest]\nstart = 10\nlimit = 20\n')[CONF]
    assert "host-record=gate,172.16.5.1\n" in text and "host-record=gate,198.51.100.1\n" in text


def test_no_own_name_without_a_host_name_in_the_config():
    assert "host-record=" not in _render('[dhcp.lan]\nstart = 10\nlimit = 20\n')[CONF]


def test_the_administrators_entry_for_the_boxes_name_stands_alone():
    rec = _render(OWN + '[[dns_record]]\nname = "gate"\nip = "192.0.2.7"\n')[CONF]
    assert rec.count("host-record=gate,") == 1 and "host-record=gate,192.0.2.7\n" in rec
    host = _render(OWN + '[[host]]\nname = "gate"\nmac = "02:00:00:00:00:44"\nip = "172.16.5.9"\n')[CONF]
    assert "host-record=gate," not in host
    gone = _render(OWN + '[dns]\nnxdomain = ["gate"]\n')[CONF]
    assert "host-record=gate," not in gone and "local=/gate/\n" in gone


def test_a_dns_only_instance_answers_the_boxes_name_too():
    out = _render(OWN + '[[dns.policy]]\nname = "kids"\nnetworks = ["lan"]\n')
    assert all("host-record=gate,172.16.5.1\n" in t for t in out.values()) and len(out) == 2
