"""Port forwarding ([[redirect]]) in the firewall module."""
from swirlgate import config
from swirlgate.modules import firewall
from tests.golden_util import chain_body
from tests.test_render_firewall import BASE, NFT


def render(extra):
    cfg, errors = config.loads(BASE + extra)
    assert errors == [], errors
    return firewall.MODULE.render(cfg)[NFT]


WEB = '[[redirect]]\nname = "web"\nsrc = "wan"\nproto = "tcp"\nsrc_dport = "8443"\ndest_ip = "192.168.10.5"\ndest_port = "443"\n'
GAME = '[[redirect]]\nname = "game"\nsrc = "wan"\nproto = "udp"\nsrc_dport = "27000-27010"\ndest_ip = "192.168.11.9"\n'


def test_dnat_in_dstnat_chain():
    text = render(WEB + GAME)
    chain = chain_body(text, "dstnat")
    assert '\t\ttype nat hook prerouting priority dstnat; policy accept;\n' in chain
    assert '\t\tiifname "up" tcp dport 8443 dnat ip to 192.168.10.5:443 comment "web"\n' in chain
    assert '\t\tiifname "up" udp dport 27000-27010 dnat ip to 192.168.11.9 comment "game"\n' in chain
    assert chain.index('"web"') < chain.index('"game"')          # config order


def test_forwarded_connections_are_let_through_from_the_src_zone_only():
    text = render(WEB)
    fwd_wan = chain_body(text, "forward_wan")
    assert '\t\tct status dnat accept comment "redirects"\n' in fwd_wan
    assert fwd_wan.index("ct status dnat") < fwd_wan.index("\t\tdrop\n")      # before the zone policy
    assert "ct status dnat" not in chain_body(text, "forward_lan")


def test_force_dns_lines_come_first():
    cfg, errors = config.loads(BASE.replace('[[zone]]\nname = "lan"', '[[zone]]\nname = "lan"\nforce_dns = true')
                               + '[dhcp.x]\n[dhcp.y]\n' + WEB)
    assert errors == []
    chain = chain_body(firewall.MODULE.render(cfg)[NFT], "dstnat")
    assert chain.index("force_dns lan") < chain.index('comment "web"')


def test_no_redirects_no_dstnat_chain():
    assert "dstnat" not in render("")


def test_redirect_lines_are_ipv4_only():
    """`dnat ip` (not plain `dnat`): an IPv6 packet never matches it — no NAT66 in swirlgate (dev/V6.md)."""
    chain = chain_body(render(WEB + GAME), "dstnat")
    for name in ('comment "web"', 'comment "game"'):
        line = next(l for l in chain.splitlines() if name in l)
        assert "dnat ip to " in line
    assert "dnat ip6" not in chain and "dnat to" not in chain   # no family-free dnat either
