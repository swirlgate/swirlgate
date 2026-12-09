"""[[ipsec]] in the firewall — IKE/ESP on the uplink, and the XFRM interfaces in the
antispoof chain. The tunnel itself needs nothing else: it is an interface in a zone."""
import shutil
import subprocess
from pathlib import Path

import pytest

from swirlgate import config
from swirlgate.modules import firewall
from tests.golden_util import chain_body

NFT = Path("/run/swirlgate/nftables.nft")

BASE = ('[[port]]\nname = "up"\nmac = "02:00:00:00:00:01"\n'
        '[[port]]\nname = "a1"\nmac = "02:00:00:00:00:02"\n'
        '[[zone]]\nname = "wan"\ninput = "drop"\nforward = "drop"\n[[zone]]\nname = "lan"\n'
        '[[zone]]\nname = "vpn"\n'
        '[[network]]\nname = "wan"\nports = ["up"]\naddress = "198.51.100.2/30"\ngateway = "198.51.100.1"\nzone = "wan"\n'
        '[[network]]\nname = "x"\nports = ["a1"]\naddress = "192.168.10.1/24"\nzone = "lan"\n')
TUNNEL = ('[[ipsec]]\nname = "office"\nzone = "vpn"\nremote = "203.0.113.9"\n'
          'local_subnets = ["192.168.10.0/24"]\nremote_subnets = ["10.20.0.0/24"]\n')


def render(extra: str = "") -> str:
    cfg, errors = config.loads(BASE + extra)
    assert errors == [], errors
    return firewall.MODULE.render(cfg)[NFT]


def test_no_ipsec_no_ipsec_rules():
    text = render()
    assert "ipsec" not in text
    assert "meta l4proto esp" not in text


def test_ike_and_esp_from_the_peer_on_the_uplink():
    text = render(TUNNEL)
    assert ('iifname "up" ip saddr 203.0.113.9 udp dport { 500, 4500 } accept comment "ipsec ike"' in text)
    assert 'iifname "up" ip saddr 203.0.113.9 meta l4proto esp accept comment "ipsec esp"' in text
    body = chain_body(text, "input")
    # before the zone chains: the peer's IKE must not wait for the wan zone's input policy
    assert body.index("ipsec ike") < body.index('iifname "up" jump input_wan')


def test_a_named_peer_cannot_be_narrowed_so_the_rule_is_open():
    text = render(TUNNEL.replace("203.0.113.9", "vpn.example.net"))
    assert 'iifname "up" udp dport { 500, 4500 } accept comment "ipsec ike"' in text
    assert 'iifname "up" meta l4proto esp accept comment "ipsec esp"' in text
    lines = [ln for ln in text.splitlines() if '"ipsec ' in ln]
    assert len(lines) == 2 and all("ip saddr" not in ln for ln in lines)


def test_two_tunnels_get_their_own_pairs_of_rules():
    second = TUNNEL.replace('name = "office"', 'name = "shop"').replace("203.0.113.9", "198.51.100.77")
    text = render(TUNNEL + second)
    assert text.count('comment "ipsec ike"') == 2 and text.count('comment "ipsec esp"') == 2
    assert 'ip saddr 198.51.100.77' in text


def test_a_dhcp_uplink_is_covered_too():
    """A dynamic uplink has no gateway in the config; it is still where IKE arrives."""
    cfg, errors = config.loads(BASE.replace('address = "198.51.100.2/30"\ngateway = "198.51.100.1"',
                                            'proto = "dhcp"') + TUNNEL)
    assert errors == [], errors
    text = firewall.MODULE.render(cfg)[NFT]
    assert 'iifname "up" ip saddr 203.0.113.9 udp dport { 500, 4500 } accept comment "ipsec ike"' in text


def test_the_xfrm_interfaces_join_the_antispoof_chain():
    text = render(TUNNEL)
    assert 'iifname { "up", "a1", "xfrm-office" } fib saddr . iif oif missing drop comment "antispoof"' in text


def test_the_tunnel_is_an_interface_in_its_zone():
    """The zone chains dispatch to it, so the forwardings and DNS forcing work with no ipsec rule."""
    text = render(TUNNEL)
    assert 'iifname "xfrm-office" jump forward_vpn' in text
    assert 'iifname "xfrm-office" jump input_vpn' in text
    # and masquerading out of a zone that has the tunnel
    cfg, _ = config.loads(BASE.replace('[[zone]]\nname = "vpn"\n', '[[zone]]\nname = "vpn"\nmasquerade = true\n')
                          + TUNNEL)
    assert 'meta nfproto ipv4 oifname "xfrm-office" masquerade' in firewall.MODULE.render(cfg)[NFT]


@pytest.mark.skipif(not shutil.which("nft"), reason="nft not installed")
def test_nft_accepts_the_ipsec_ruleset(tmp_path):
    """`nft -c` parses without touching the kernel's ruleset; it needs root, so it is skipped otherwise."""
    f = tmp_path / "r.nft"
    f.write_text(render(TUNNEL))
    r = subprocess.run(["sudo", "-n", "nft", "-c", "-f", str(f)], capture_output=True, text=True)
    if r.returncode != 0 and "nft" not in r.stderr.split(":", 1)[0] and "Error:" not in r.stderr:
        pytest.skip(f"cannot run nft as root here: {r.stderr.strip()[:80]}")
    assert r.returncode == 0, r.stderr
