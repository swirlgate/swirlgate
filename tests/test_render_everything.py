"""One config with several features that write into the same chains at once (a direct-link brain with updates,
NTP serve and a private model, a multi-port bridged LAN and single-port LANs with a quarantine entry and a
MAC feed, OpenVPN), read for the order of each feature's lines against the others'."""
import shutil
import subprocess
from pathlib import Path

import pytest

from swirlgate import config, doctor
from swirlgate.modules import firewall
from tests.golden_util import chain_body

NFT = firewall.PATH
G = Path(__file__).resolve().parent / "golden"

EXTRA = """
[ntp]
serve = ["brain"]

[[quarantine]]
mac = "02:00:00:00:66:01"
name = "old-camera"

[[block_feed]]
name = "sensor"
url = "https://lists.example.net/macs.txt"
kind = "mac"
every = "1h"

[openvpn]
zone = "lab"
network = "10.8.0.0/24"
clients = ["laptop"]
"""
LINK = "198.51.100.1"
SETS = ("quarantine", "quarantine_feed", "act_isolate")


@pytest.fixture
def everything():
    cfg, errors = config.loads((G / "brain-private" / "swirlgate.toml").read_text() + EXTRA)
    assert errors == [], errors
    assert len(next(n for n in cfg.networks if n.name == "srv").ports) > 1          # a bridge of the box's ports
    return cfg, firewall.MODULE.render(cfg)


def lines(text: str, chain: str) -> list[str]:
    return [line.strip() for line in chain_body(text, chain).splitlines()]


def test_input_the_link_address_drop_follows_the_links_drop_and_precedes_every_dispatch(everything):
    _, out = everything
    ins = lines(out[NFT], "input")
    link_drop = ins.index('iifname "lan6" drop comment "brain link"')
    assert ins[link_drop + 1] == f'ip daddr {LINK} drop comment "brain link address"'
    first_jump = next(i for i, line in enumerate(ins) if " jump input_" in f" {line}")
    assert link_drop + 1 < first_jump
    # the isolate/quarantine DHCP-only accepts stay before the brain block: udp 67 only
    dhcp = [i for i, line in enumerate(ins) if "DHCP only" in line]
    assert len(dhcp) == 3 and max(dhcp) < link_drop
    assert all(ins[i].endswith('udp dport 67 accept comment "' + ins[i].split('comment "')[1]) for i in dhcp)
    # nothing accepts towards the link address before its drop, on any device
    assert not any(f"ip daddr {LINK}" in line and line.endswith("accept") for line in ins[:link_drop + 1]
                   if not line.startswith('iifname "lan6" '))
    # OpenVPN's accept is a zone's business, after the link-address drop
    assert ins.index('iifname "lan1" udp dport 1194 accept comment "openvpn"') > link_drop + 1


def test_the_doctor_reads_this_input_chain_as_closed(everything):
    """The live-chain check against the actual DHCP-only lines, as `nft list chain` prints them."""
    cfg, out = everything
    listing = "table inet swirlgate {\n\tchain input {\n" + chain_body(out[NFT], "input") + "\t}\n}\n"
    run = lambda argv: subprocess.CompletedProcess(argv, 0, listing, "")
    assert doctor._link_address_open(run, cfg.network("brain")) is None


def test_output_the_proxys_rejects_come_first_before_lo(everything):
    _, out = everything
    o = [line for line in lines(out[NFT], "output") if 'comment "brain agent' not in line]     # those are ahead of all
    assert o[1].startswith("meta skuid 13 fib daddr type local tcp dport { 80, 443 } reject")
    assert o[2].startswith("meta skuid 13 ip daddr {") and o[2].endswith('comment "brain updates inside"')
    assert o[3] == 'oif "lo" accept'
    assert not any("ether" in line for line in o)       # the device-side drops live in the bridge/netdev tables


def test_the_bridge_and_netdev_tables_carry_every_mac_set(everything):
    cfg, out = everything
    text = out[NFT]
    bridge = text.split("table bridge swirlgate {")[1].split("\ntable netdev swirlgate {")[0]
    bout = [line.strip() for line in bridge.split("\tchain output {\n")[1].split("\n\t}")[0].splitlines()]
    assert bout[0] == "type filter hook output priority filter; policy accept;"
    for s in SETS:
        why = "action" if s == "act_isolate" else "quarantine"
        i = bout.index(f'ether daddr @{s} ip saddr 192.168.50.1 udp sport 67 udp dport 68 accept comment "{why}: DHCP only"')
        assert bout[i + 1] == f'ether daddr @{s} ether type arp accept comment "{why}: ARP"'
        assert bout[i + 2] == f'ether daddr @{s} drop comment "{why}"'
    netdev = text.split("table netdev swirlgate {")[1]
    assert "chain" not in netdev and all(f"set {s} {{" in netdev for s in SETS)
    blocks = dict(firewall.egress_blocks(cfg, True))
    # single-port inside networks, the brain's link included; not the uplink, not the bridge, not the tun
    assert sorted(blocks) == ["lan2", "lan3", "lan6"]
    every = out[firewall.EGRESS] + bridge + netdev
    assert "ovpn0" not in every and "br-srv" not in every and "lan1" not in out[firewall.EGRESS]
    assert f"ip saddr {LINK} udp sport 67" in "\n".join(blocks["lan6"])
    assert "ip saddr 192.168.30.1 udp sport 67" in "\n".join(blocks["lan2"])


def test_reload_attaches_egress_right_after_the_ruleset(everything):
    assert firewall.MODULE.reload({NFT}) == [["python3", "-m", "swirlgate.egress", "reload"]]        # one transaction (swirlgate/egress.py)


@pytest.mark.skipif(not shutil.which("nft"), reason="nft not installed")
def test_nft_accepts_everything_with_its_egress_blocks(tmp_path, everything):
    from swirlgate import egress
    _, out = everything
    (tmp_path / "e.nft").write_text(out[firewall.EGRESS])
    f = tmp_path / "r.nft"
    f.write_text(out[NFT] + "".join(egress.blocks(tmp_path / "e.nft").values()))
    r = subprocess.run(["sudo", "-n", "nft", "-c", "-f", str(f)], capture_output=True, text=True)
    if r.returncode != 0 and "nft" not in r.stderr.split(":", 1)[0] and "Error:" not in r.stderr:
        pytest.skip(f"cannot run nft as root here: {r.stderr.strip()[:80]}")
    assert r.returncode == 0, r.stderr
