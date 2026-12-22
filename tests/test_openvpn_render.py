"""Server.conf, the reload, the firewall and dnsmasq for [openvpn]."""
import shutil
import subprocess
from pathlib import Path

import pytest

from swirlgate import apply, config
from swirlgate.modules import dhcp, firewall, openvpn
from tests.conftest import EXAMPLE
from tests.golden_util import chain_body

BASE = '\n[openvpn]\nzone = "lab"\nnetwork = "10.9.0.0/24"\nclients = ["laptop"]\n'

COMMON = """\
dev ovpn0
dev-type tun
topology subnet
server 10.9.0.0 255.255.255.0
ca /etc/swirlgate/openvpn/ca.crt
cert /etc/swirlgate/openvpn/server.crt
key /etc/swirlgate/openvpn/server.key
tls-crypt /etc/swirlgate/openvpn/tls-crypt.key
crl-verify /etc/swirlgate/openvpn/crl.pem
client-config-dir /run/swirlgate/openvpn/ccd
ccd-exclusive
dh none
ecdh-curve prime256v1
tls-version-min 1.2
data-ciphers AES-256-GCM:CHACHA20-POLY1305
remote-cert-tls client
verify-client-cert require
keepalive 10 60
persist-key
persist-tun
user nobody
group nogroup
status /run/swirlgate-openvpn/status 30
status-version 2
verb 3
"""


def cfg_with(extra: str = ""):
    cfg, errors = config.loads(EXAMPLE.read_text() + BASE + extra)
    assert errors == [], errors
    assert openvpn.MODULE.validate(cfg) == []
    return cfg


def test_udp_exact_text():
    text = openvpn.MODULE.render(cfg_with())[openvpn.CONF]
    assert text == openvpn.HEADER + "\nport 1194\nproto udp\n" + COMMON + \
        "explicit-exit-notify 1\nmultihome\n" + 'push "dhcp-option DNS 10.9.0.1"\n'


def test_a_udp_server_answers_from_the_address_it_was_dialled_on_and_a_tcp_one_needs_no_such_line():
    """Without it a client that dials an uplink which is not the best one gets its answer from another address."""
    assert "\nmultihome\n" in openvpn.MODULE.render(cfg_with())[openvpn.CONF]
    assert "multihome" not in openvpn.MODULE.render(cfg_with('proto = "tcp"\nport = 443\n'))[openvpn.CONF]


def test_tcp_full_tunnel_routes_no_dns():
    text = openvpn.MODULE.render(cfg_with(
        'proto = "tcp"\nport = 443\nfull_tunnel = true\ndns = false\n'
        'routes = ["192.168.40.0/24", "192.168.50.0/24"]\n'))[openvpn.CONF]
    assert text == openvpn.HEADER + "\nport 443\nproto tcp\n" + COMMON + \
        'push "route 192.168.40.0 255.255.255.0"\n' + 'push "route 192.168.50.0 255.255.255.0"\n' + \
        'push "redirect-gateway def1"\n'


def test_the_allow_list_is_one_file_per_client():
    # ccd-exclusive refuses a certificate whose name has no file here, whatever the CRL says
    files = openvpn.MODULE.render(cfg_with())
    assert set(files) == {openvpn.CONF, openvpn.CCD_README, openvpn.CCD / "laptop"}
    assert files[openvpn.CCD / "laptop"].startswith(openvpn.HEADER)
    assert not openvpn.CLIENT_RE.match(openvpn.CCD_README.name)        # never a client's own file
    none = config.loads(EXAMPLE.read_text() + BASE.replace('["laptop"]', "[]"))[0]
    assert set(openvpn.MODULE.render(none)) == {openvpn.CONF, openvpn.CCD_README}   # the directory exists


def test_no_secret_and_no_weak_option():
    text = openvpn.MODULE.render(cfg_with())[openvpn.CONF]
    for word in ("BEGIN", "<key>", "<ca>", "comp-lzo", "compress", "client-to-client", "cipher BF",
                 "tls-auth", "dh /"):
        assert word not in text


def test_reload_restarts_or_stops():
    assert openvpn.MODULE.reload(set()) == []
    (cmd,) = openvpn.MODULE.reload({openvpn.CONF})
    assert cmd[:2] == ["sh", "-c"]
    assert f"if [ -f {openvpn.CONF} ]; then systemctl restart swirlgate-openvpn.service; " \
           "else systemctl stop swirlgate-openvpn.service; fi" == cmd[2]


def test_firewall_opens_the_port_on_the_uplink_only():
    nft = firewall.MODULE.render(cfg_with())[firewall.PATH]
    inp = chain_body(nft, "input")
    wan = config.loads(EXAMPLE.read_text())[0].network("wan").device
    assert f'iifname "{wan}" udp dport 1194 accept comment "openvpn"' in inp
    assert inp.index("ct state established") < inp.index('"openvpn"') < inp.index("jump input_")
    nft_tcp = firewall.MODULE.render(cfg_with('proto = "tcp"\nport = 443\n'))[firewall.PATH]
    assert f'iifname "{wan}" tcp dport 443 accept comment "openvpn"' in chain_body(nft_tcp, "input")


def test_ovpn0_is_in_its_zone_and_antispoofed():
    nft = firewall.MODULE.render(cfg_with())[firewall.PATH]
    assert '"ovpn0"' in chain_body(nft, "antispoof")
    assert 'iifname "ovpn0" jump input_lab' in chain_body(nft, "input")
    assert 'iifname "ovpn0" jump forward_lab' in chain_body(nft, "forward")


def test_nothing_openvpn_without_the_section():
    cfg = config.loads(EXAMPLE.read_text())[0]
    nft = firewall.MODULE.render(cfg)[firewall.PATH]
    assert "openvpn" not in nft and "ovpn0" not in nft
    assert "ovpn0" not in dhcp.MODULE.render(cfg)[dhcp.PATH]


def test_dnsmasq_answers_on_ovpn0_with_dns_only():
    conf = dhcp.MODULE.render(cfg_with())[dhcp.PATH]
    assert "interface=ovpn0\nno-dhcp-interface=ovpn0\n" in conf
    assert "ovpn0" not in dhcp.MODULE.render(cfg_with("dns = false\n"))[dhcp.PATH]


@pytest.mark.skipif(shutil.which("nft") is None, reason="nft is not installed")
def test_nft_accepts_the_ruleset(tmp_path):
    f = tmp_path / "r.nft"
    f.write_text(firewall.MODULE.render(cfg_with())[firewall.PATH])
    r = subprocess.run(["nft", "-c", "-f", str(f)], capture_output=True, text=True)
    if r.returncode != 0 and "Operation not permitted" in r.stderr:
        pytest.skip("nft -c needs root here")
    assert r.returncode == 0, r.stderr


def test_apply_refuses_without_the_addon():
    files = {openvpn.CONF: "x\n"}

    def run(argv):
        if argv[0] == "openvpn":
            raise FileNotFoundError(argv[0])
        return subprocess.CompletedProcess(argv, 0, "", "")
    with pytest.raises(apply.ApplyError, match="install the OpenVPN add-on first"):
        apply.check(files, run)


def test_apply_makes_the_pki(tmp_path, monkeypatch):
    from swirlgate.modules import openvpn_pki
    seen = []

    def ensure(st, root, run):
        seen.append((st.clients, Path(root)))
        return [], True
    monkeypatch.setattr(openvpn_pki, "ensure", ensure)
    paths = apply.Paths(root=tmp_path)
    apply._make_openvpn_pki(cfg_with(), paths, None)
    apply._make_openvpn_pki(config.loads(EXAMPLE.read_text())[0], paths, None)
    assert seen == [(("laptop",), tmp_path)]


def test_apply_turns_a_pki_failure_into_a_refusal(tmp_path, monkeypatch):
    from swirlgate.modules import openvpn_pki

    def ensure(st, root, run):
        raise openvpn_pki.PkiError("openssl is not installed")
    monkeypatch.setattr(openvpn_pki, "ensure", ensure)
    with pytest.raises(apply.ApplyError, match="openvpn: openssl is not installed"):
        apply._make_openvpn_pki(cfg_with(), apply.Paths(root=tmp_path), None)
