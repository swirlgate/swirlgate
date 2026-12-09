"""IPv6 in the firewall (dev/V6.md "Firewall") and anti-spoofing."""
import re

from swirlgate import config
from swirlgate.modules import firewall
from tests.golden_util import chain_body
from tests.test_render_firewall import BASE, NFT


def render(extra: str = "", base: str | None = None) -> str:
    cfg, errors = config.loads(base if base is not None else BASE + extra)
    assert errors == [], errors
    return firewall.MODULE.render(cfg)[NFT]


def with_v6(text: str, uplink: bool = True, inside: bool = True) -> str:
    """BASE with a dhcpv6 uplink on wan and a delegated network x (dev/V6.md)."""
    if uplink:
        text = text.replace('name = "wan"\nports = ["up"]\n', 'name = "wan"\nipv6 = "dhcpv6"\nports = ["up"]\n')
    if inside:
        text = text.replace('name = "x"\nports', 'name = "x"\nipv6 = "delegated"\nsubnet_id = 1\nports')
    if inside and not uplink:      # "delegated" needs a dhcpv6 uplink or a ULA to delegate from
        text = '[ipv6]\nula_prefix = "fd12:3456:789a::/48"\n' + text
    return text


def render_v6(extra: str = "", **kw) -> str:
    cfg, errors = config.loads(with_v6(BASE, **kw) + extra)
    assert errors == [], errors
    return firewall.MODULE.render(cfg)[NFT]


# --- rules, masquerade and icmp per family -------------------------------------------------

def test_family_is_decided_with_ipaddress_not_a_colon():
    assert firewall._family("2001:db8::/32") == 6
    assert firewall._family("fe80::1") == 6
    assert firewall._family("10.0.0.0/8") == 4
    assert firewall._family("192.168.10.5") == 4


def test_ipv6_rule_addresses_use_ip6():
    text = render('[[rule]]\nname = "v6"\nsrc = "lan"\ndest = "wan"\nsrc_ip = "fd12:3456:789a:1::5"\n'
                  'dest_ip = "2001:db8::/32"\ntarget = "accept"\n')
    assert ('oifname "up" ip6 saddr fd12:3456:789a:1::5 ip6 daddr 2001:db8::/32 accept comment "v6"'
            in chain_body(text, "forward_lan"))


def test_icmp_rule_follows_the_family_of_the_addresses_it_names():
    text = render('[[rule]]\nname = "v6ping"\nsrc = "lan"\ndest = "wan"\nproto = "icmp"\n'
                  'dest_ip = "2001:db8::1"\ntarget = "accept"\n'
                  '[[rule]]\nname = "v4ping"\nsrc = "lan"\ndest = "wan"\nproto = "icmp"\n'
                  'dest_ip = "192.168.50.6"\ntarget = "accept"\n'
                  '[[rule]]\nname = "anyping"\nsrc = "lan"\ndest = "wan"\nproto = "icmp"\ntarget = "accept"\n')
    fwd = chain_body(text, "forward_lan")
    assert 'oifname "up" ip6 daddr 2001:db8::1 meta l4proto ipv6-icmp accept comment "v6ping"' in fwd
    assert 'oifname "up" ip daddr 192.168.50.6 meta l4proto icmp accept comment "v4ping"' in fwd
    assert 'oifname "up" meta l4proto { icmp, ipv6-icmp } accept comment "anyping"' in fwd


def test_rule_families_cannot_be_mixed():
    """config.py decides this, not the firewall: the renderer never sees a half-v4 half-v6 rule."""
    cfg, errors = config.loads(BASE + '[[rule]]\nname = "mix"\nsrc = "lan"\ndest = "wan"\n'
                                      'src_ip = "192.168.10.5"\ndest_ip = "2001:db8::1"\ntarget = "accept"\n')
    assert any("different families" in str(e) for e in errors)


def test_dns_force_line_carries_no_family_qualifier():
    """The inet `redirect to :53` catches both families: adding IPv6 must not change it."""
    cfg, errors = config.loads(with_v6(BASE.replace('[[zone]]\nname = "lan"',
                                                    '[[zone]]\nname = "lan"\nforce_dns = true'))
                               + '[dhcp.x]\n[dhcp.y]\n')
    assert errors == [], errors
    text = firewall.MODULE.render(cfg)[NFT]
    line = next(l for l in chain_body(text, "dstnat").splitlines() if "force_dns lan" in l)
    assert "redirect to :53" in line
    assert not re.search(r"\bip6?\b", line), f"family qualifier on {line!r}"
    # the input-side accept and the DNS-over-TLS reject are family-neutral in inet too
    assert 'meta l4proto { tcp, udp } th dport 53 accept comment "force_dns"' in chain_body(text, "input_lan")
    assert 'tcp dport 853 jump reject_any comment "force_dns: no DNS-over-TLS"' in chain_body(text, "forward_lan")


# --- what IPv6 needs to work at all --------------------------------------------------------

def test_all_off_leaves_the_ruleset_unchanged():
    # ipv6 = "off" everywhere: exactly the ruleset without any ipv6 key
    off = BASE
    for old, new in (('name = "wan"\nports = ["up"]\n', 'name = "wan"\nipv6 = "off"\nports = ["up"]\n'),
                     ('name = "x"\nports', 'name = "x"\nipv6 = "off"\nports'),
                     ('name = "y"\nports', 'name = "y"\nipv6 = "off"\nports')):
        off = off.replace(old, new)          # the ipv6 line must stay inside its [[network]] table
    assert render(base=off) == render()


def test_ipv6_basics_appear_only_when_a_network_has_ipv6():
    assert "ipv6 nd" not in render() and "ipv6 errors" not in render()
    text = render_v6()
    inp = chain_body(text, "input")
    assert ('icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, nd-router-advert } '
            'ip6 hoplimit 255 accept comment "ipv6 nd"') in inp
    assert ('icmpv6 type { mld-listener-query, mld-listener-report, mld-listener-done, mld2-listener-report } '
            'ip6 saddr fe80::/10 accept comment "ipv6 mld"') in inp
    assert ('icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } '
            'accept comment "ipv6 errors"') in inp
    # ND/MLD/errors after ct state invalid drop (an ND packet is never invalid in conntrack),
    # before the zone dispatch: the zone's input policy can never cut them.
    assert inp.index("ct state invalid drop") < inp.index('comment "ipv6 nd"') < inp.index("jump input_")
    assert inp.index('comment "ipv6 mld"') < inp.index("jump input_")
    fwd = chain_body(text, "forward")
    assert ('icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } '
            'accept comment "ipv6 errors"') in fwd      # RFC 4890: packet-too-big must never be dropped
    assert fwd.index("ct state invalid drop") < fwd.index('comment "ipv6 errors"') < fwd.index("jump forward_")
    # echo requests stay under the zone policy and the rules
    assert "echo" not in text


def test_v6_uplink_is_not_in_the_device_counters():
    """The dhcpv6 uplink carries swirlgate's own traffic, so its uploads are not a LAN's devices'."""
    text = render_v6()
    line = next(l for l in chain_body(text, "forward").splitlines() if "update @device_bytes" in l)
    assert '"up"' not in line and '"a1"' in line and '"a2"' in line
    assert 'counter name "net_wan_out"' in chain_body(text, "forward")


def test_dhcpv6_client_line_only_on_a_dhcpv6_uplink():
    text = render_v6(uplink=False)          # delegated with a ULA, no dhcpv6 uplink
    assert "dhcpv6 client" not in chain_body(text, "input")
    assert 'comment "ipv6 nd"' in chain_body(text, "input")
    line = next(l for l in chain_body(render_v6(), "input").splitlines() if "dhcpv6 client" in l)
    assert line == ('\t\tiifname "up" ip6 saddr fe80::/10 udp sport 547 udp dport 546 '
                    'accept comment "dhcpv6 client"')


# --- anti-spoofing ---------------------------------------------------------------------

def test_antispoof_chain_is_the_default():
    """antispoof defaults to true, so BASE gets the chain (and the home golden too)."""
    assert chain_body(render(), "antispoof") == (
        '\t\ttype filter hook prerouting priority mangle; policy accept;\n'
        '\t\tip saddr 0.0.0.0 udp sport 68 udp dport 67 accept comment "dhcp discover"\n'
        '\t\tudp sport 67 udp dport 68 accept comment "dhcp server reply"\n'
        '\t\tudp sport 547 udp dport 546 accept comment "dhcpv6 server reply"\n'
        '\t\tip6 saddr :: icmpv6 type { nd-neighbor-solicit, mld2-listener-report } accept comment "ipv6 dad"\n'
        '\t\tiifname { "up", "a1", "a2" } fib saddr . iif oif missing drop comment "antispoof"\n')
    # where the other optional chains go: after output/reject_any, before dstnat
    for name in ("input", "forward", "output", "reject_any"):
        assert f"chain {name} {{" in render()
        assert render().index(f"chain {name} {{") < render().index("chain antispoof {")
    forced = render('[[redirect]]\nname = "web"\nsrc = "wan"\nproto = "tcp"\nsrc_dport = "8443"\n'
                    'dest_ip = "192.168.10.5"\ndest_port = "443"\n')
    assert forced.index("chain antispoof {") < forced.index("chain dstnat {")


def test_antispoof_false_is_out_of_the_set_wireguard_is_in():
    text = render(base=BASE.replace('name = "y"\nports', 'name = "y"\nantispoof = false\nports')
                  + '[[wireguard]]\nname = "wg0"\naddress = "10.13.14.1/24"\nzone = "lan"\n')
    assert '\tiifname { "up", "a1", "wg0" } fib saddr . iif oif missing drop comment "antispoof"' in text


def test_antispoof_pppoe_contributes_its_ppp_device():
    ppp = BASE.replace('name = "wan"\nports = ["up"]\naddress = "100.64.0.2/30"',
                       'name = "wan"\nports = ["up"]\nproto = "pppoe"\nusername = "user@isp.example"')
    cfg, errors = config.loads(ppp)
    assert errors == [], errors
    assert 'iifname { "ppp-wan", "a1", "a2" } fib saddr . iif oif missing drop' in firewall.MODULE.render(cfg)[NFT]


def test_no_antispoof_networks_no_chain():
    off = BASE
    for old, new in (('name = "wan"\nports = ["up"]\n', 'name = "wan"\nantispoof = false\nports = ["up"]\n'),
                     ('name = "x"\nports', 'name = "x"\nantispoof = false\nports'),
                     ('name = "y"\nports', 'name = "y"\nantispoof = false\nports')):
        off = off.replace(old, new)
    assert "antispoof" not in render(base=off)


def test_antispoof_exceptions_come_before_the_drop():
    body = chain_body(render(), "antispoof").splitlines()
    drop = next(i for i, l in enumerate(body) if "missing drop" in l)
    assert next(i for i, l in enumerate(body) if "dhcp discover" in l) < drop
    assert next(i for i, l in enumerate(body) if "ipv6 dad" in l) < drop
    # an uplink DHCP client has no route to its server before the first lease: its offer must pass
    assert next(i for i, l in enumerate(body) if "dhcp server reply" in l) < drop
    assert next(i for i, l in enumerate(body) if "dhcpv6 server reply" in l) < drop


def test_quarantined_device_still_reaches_dhcp(home):
    """A quarantined host's DHCP discover (from 0.0.0.0) passes antispoof and hits the
    quarantine DHCP-only accept in input; its other traffic dies at the antispoof drop."""
    cfg, errors = config.loads(config.dumps(home) + '[[quarantine]]\nmac = "02:00:00:00:10:06"\nname = "web"\n')
    assert errors == [], errors
    text = firewall.MODULE.render(cfg)[NFT]
    body = chain_body(text, "antispoof")
    assert 'ip saddr 0.0.0.0 udp sport 68 udp dport 67 accept comment "dhcp discover"' in body
    assert 'iifname { "lan1", "lan2", "lan3", "br-srv" } fib saddr . iif oif missing drop' in body
    inp = chain_body(text, "input")
    assert inp.index("udp dport 67 accept") < inp.index("@quarantine drop")
