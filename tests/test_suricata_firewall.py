"""The firewall's `ips` chain — how the box hands Suricata the packets it must judge.
Only the forward path is queued, only for the networks [suricata]
lists, and only when its mode is ips."""
import shutil
import subprocess
from pathlib import Path

import pytest

from swirlgate import config
from swirlgate.modules import firewall, suricata
from tests.golden_util import chain_body, golden, assert_same

NFT = Path("/run/swirlgate/nftables.nft")
IPS = '\n[suricata]\nenabled = true\nnetworks = ["x", "y"]\nmode = "ips"\n'


def nft(extra: str, cores: int = 8) -> str:
    cfg, errors = config.loads(BASE + extra)
    assert errors == [], errors
    suricata.cpu_count = lambda: cores
    try:
        return firewall.MODULE.render(cfg)[NFT]
    finally:
        suricata.cpu_count = orig_cores


BASE = '''
[[port]]
name = "up"
mac = "02:00:00:00:00:01"
[[port]]
name = "a1"
mac = "02:00:00:00:00:02"
[[port]]
name = "a2"
mac = "02:00:00:00:00:03"
[[port]]
name = "a4"
mac = "02:00:00:00:00:05"
[[zone]]
name = "wan"
input = "drop"
forward = "drop"
[[zone]]
name = "lan"
[[zone]]
name = "iot"
[[network]]
name = "wan"
ports = ["up"]
address = "100.64.0.2/30"
zone = "wan"
[[network]]
name = "x"
ports = ["a1"]
address = "192.168.10.1/24"
zone = "lan"
[[network]]
name = "y"
ports = ["a2"]
address = "192.168.11.1/24"
zone = "iot"
[[network]]
name = "z"
ports = ["a4"]
address = "192.168.12.1/24"
zone = "iot"
'''

orig_cores = suricata.cpu_count


def test_two_networks_queue_both_directions_of_their_own_devices():
    body = chain_body(nft(IPS), "ips")
    assert body.splitlines()[1:] == [
        '\t\tiifname { "a1", "a2" } queue flags bypass,fanout to 0-3',
        '\t\tiifname { "a1", "a2" } queue flags bypass,fanout to 0-3'.replace("iifname", "oifname")]
    assert "wan" not in body and "a4" not in body           # only the listed networks


def test_the_chain_sits_after_the_forward_chain_and_accepts_by_default():
    text = nft(IPS)
    hook = chain_body(text, "ips").splitlines()[0]
    assert hook == "\t\ttype filter hook forward priority filter + 10; policy accept;"
    assert text.index("chain forward {") < text.index("chain ips {")     # the order nft reads them in
    assert "policy accept" in hook                        # a packet the firewall allowed is not dropped here


def test_bypass_is_in_both_rules_and_that_is_the_fail_open():
    """bypass is what makes the queue safe: with no Suricata listening, packets pass."""
    body = chain_body(nft(IPS), "ips")
    assert "queue flags bypass" in body and "bypass,fanout" in body


def test_one_core_one_queue_no_fanout():
    body = chain_body(nft(IPS, cores=1), "ips")
    assert body.splitlines()[1:] == ['\t\tiifname { "a1", "a2" } queue flags bypass to 0',
                                     '\t\tiifname { "a1", "a2" } queue flags bypass to 0'.replace("iifname", "oifname")]
    assert "fanout" not in body


def test_the_queue_range_matches_the_queues_the_unit_opens():
    """Both sides count the same way: the `to` range in the chain, one -q per queue in $CAPTURE."""
    for cores in (1, 2, 8):
        to = chain_body(nft(IPS, cores=cores), "ips").splitlines()[1].split(" to ")[1]
        first, dash, last = to.partition("-")
        queued = list(range(int(first), int(last) + 1)) if dash else [int(first)]
        cfg, errors = config.loads(BASE + IPS)
        assert errors == []
        suricata.cpu_count = lambda: cores
        try:
            cap = suricata.MODULE.render(cfg)[suricata.ENV].splitlines()[-1]
        finally:
            suricata.cpu_count = orig_cores
        assert queued == [int(t) for t in cap.split() if t.isdigit()]


def test_no_section_ids_and_disabled_render_no_ips_chain(home):
    for extra in ("", '\n[suricata]\nenabled = true\nnetworks = ["x"]\n',
                  '\n[suricata]\nenabled = true\nnetworks = ["x"]\nmode = "ids"\n',
                  '\n[suricata]\nenabled = false\nnetworks = ["x"]\nmode = "ips"\n'):
        assert "chain ips" not in nft(extra)
    # the home fixture's whole ruleset still matches its golden file byte for byte
    assert_same(firewall.MODULE.render(home), golden("home", "/run/swirlgate/nftables"))


@pytest.mark.skipif(not shutil.which("nft"), reason="nft not installed")
def test_nft_accepts_the_ruleset_with_the_queue_chain(tmp_path):
    """Same check as the other firewall tests: `nft -c` parses without touching the kernel's ruleset."""
    f = tmp_path / "r.nft"
    f.write_text(nft(IPS))
    r = subprocess.run(["sudo", "-n", "nft", "-c", "-f", str(f)], capture_output=True, text=True)
    if r.returncode != 0 and "nft" not in r.stderr.split(":", 1)[0] and "Error:" not in r.stderr:
        pytest.skip(f"cannot run nft as root here: {r.stderr.strip()[:80]}")
    assert r.returncode == 0, r.stderr
