"""A zone's block_doh: the big public DoH/DoT resolvers refused by name and by address
(swirlgate/doh_block.py)."""
import ipaddress
import shutil
import subprocess
from pathlib import Path

import pytest

from swirlgate import config, doh_block
from swirlgate.modules import dhcp, firewall
from tests.conftest import EXAMPLE
from tests.golden_util import chain_body

NFT = Path("/run/swirlgate/nftables.nft")
HOME = '[[zone]]\nname = "home"\ninput = "reject"\n'


def load(on: bool = True) -> config.Config:
    text = EXAMPLE.read_text()
    if on:
        text = text.replace(HOME, HOME + "block_doh = true\n")
    cfg, errors = config.loads(text)
    assert errors == []
    return cfg


def test_the_lists_are_addresses_and_names():
    for a in doh_block.V4:
        assert ipaddress.ip_address(a).version == 4
    for a in doh_block.V6:
        assert ipaddress.ip_address(a).version == 6
    assert len(set(doh_block.V4)) == len(doh_block.V4) and len(set(doh_block.NAMES)) == len(doh_block.NAMES)


def test_off_by_default_and_out_of_the_written_config():
    cfg = load(on=False)
    assert all(z.block_doh is False for z in cfg.zones)
    assert "block_doh" not in config.dumps(cfg)
    nft = firewall.MODULE.render(cfg)[NFT]
    assert "doh4" not in nft and "block_doh" not in nft
    assert "dns.google" not in dhcp.MODULE.render(cfg)[dhcp.PATH]


def test_on_for_a_zone_rejects_its_forwarded_doh_and_dot_only():
    cfg = load()
    assert cfg.zone("home").block_doh is True and "block_doh = true" in config.dumps(cfg)
    nft = firewall.MODULE.render(cfg)[NFT]
    assert "set doh4" in nft and "8.8.8.8" in nft and "2606:4700:4700::1111" in nft
    home, iot = chain_body(nft, "forward_home"), chain_body(nft, "forward_iot")
    assert "ip daddr @doh4" in home and "ip6 daddr @doh6" in home and "th dport 853" in home
    assert "@doh4" not in iot                                    # per zone
    assert "@doh4" not in chain_body(nft, "output")              # the box's own DoH upstream is untouched


def test_on_answers_the_doh_names_nxdomain_in_every_dnsmasq():
    conf = dhcp.MODULE.render(load())[dhcp.PATH]
    for n in ("dns.google", "cloudflare-dns.com", "use-application-dns.net"):
        assert f"local=/{n}/" in conf
    assert conf.count("local=/use-application-dns.net/") == 1   # not twice when DoH upstream is on too


def test_validate_wants_a_bool():
    cfg = load()
    cfg.zone("home").block_doh = "yes"
    assert any(e.path.endswith("block_doh") for e in config.validate(cfg))


@pytest.mark.skipif(not shutil.which("nft"), reason="nft not installed")
def test_nft_accepts_the_ruleset(tmp_path):
    f = tmp_path / "nftables.nft"
    f.write_text(firewall.MODULE.render(load())[NFT])
    r = subprocess.run(["sudo", "-n", "nft", "-c", "-f", str(f)], capture_output=True, text=True)
    if r.returncode != 0 and "Error:" not in r.stderr:
        pytest.skip(f"cannot run nft as root here: {r.stderr.strip()[:80]}")
    assert r.returncode == 0, r.stderr
