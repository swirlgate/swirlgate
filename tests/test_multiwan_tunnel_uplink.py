"""`uplink` on a WireGuard peer the box dials: the config, the rule it becomes, and what the service does with the tunnel."""
import pytest

from swirlgate import config, multiwan
from swirlgate.modules import dhcp
from swirlgate.modules import multiwan as mw_module
from tests.test_multiwan_config import TWO, load
from tests.test_multiwan_rules import BANK, with_rules
from tests.test_multiwan_runtime import build, state, tick

WG = '[[wireguard]]\nname = "wg0"\naddress = "10.8.0.1/24"\nzone = "lan"\n'
KEYS = ["A" * 43 + "=", "A" * 42 + "E="]


def peer(extra: str = "", endpoint: str | None = "203.0.113.9:51820", name: str = "office", key: int = 0) -> str:
    return (f'[[wireguard_peer]]\ninterface = "wg0"\nname = "{name}"\npublic_key = "{KEYS[key]}"\n'
            f'allowed_ips = ["10.8.{key}.2/32"]\n' + (f'endpoint = "{endpoint}"\n' if endpoint else "") + extra)


def box(peers: str, rules: str = "") -> str:
    return with_rules(rules, WG + peers)


def said(text: str) -> list[str]:
    return [str(e) for e in load(text)[1]]


# ---- config -----------------------------------------------------------------------------------------------------------

def test_a_peer_with_an_endpoint_names_its_uplink_and_the_file_keeps_it():
    cfg, errs = load(box(peer('uplink = "wan2"\n')))
    assert errs == [] and cfg.wireguard_peers[0].uplink == "wan2"
    again, errs2 = load(config.dumps(cfg))
    assert errs2 == [] and again == cfg


def test_a_list_is_the_first_uplink_that_is_up():
    cfg, errs = load(box(peer('uplink = ["wan2", "wan1"]\n')))
    assert errs == []
    assert mw_module.settings(cfg)["rules"][0]["uplinks"] == ["wan2", "wan1"]


@pytest.mark.parametrize("text,needle", [
    (box(peer('uplink = "wan2"\n', endpoint=None)), "needs endpoint"),
    (box(peer('uplink = "lan"\n')), "the name of an uplink, or a list of them"),
    (box(peer('uplink = ["wan1", "wan1"]\n')), "an uplink is listed twice"),
    (box(peer('uplink = 7\n')), "uplink"),
    (TWO.replace("[multiwan]\n", "") + WG + peer('uplink = "wan2"\n'), "only with a [multiwan] section"),
])
def test_what_cannot_hold_is_refused(text, needle):
    assert any("wireguard_peer[0].uplink" in e and needle in e for e in said(text)), said(text)


def test_a_rule_that_sends_the_endpoint_elsewhere_is_refused_with_both_named():
    errs = said(box(peer('uplink = "wan2"\n'), BANK))
    assert len(errs) == 1 and "wireguard_peer[0].uplink" in errs[0]
    assert "multiwan.rule[0] ('bank')" in errs[0] and "'wan1'" in errs[0] and "'wan2'" in errs[0]


def test_a_rule_for_the_same_uplink_another_port_or_a_device_does_not_contradict():
    same = BANK
    assert said(box(peer('uplink = "wan1"\n'), same)) == []
    web = BANK.replace('uplink = "wan1"', 'proto = "tcp"\ndest_port = "443"\nuplink = "wan1"')
    assert said(box(peer('uplink = "wan2"\n'), web)) == []
    other_port = BANK.replace('uplink = "wan1"', 'proto = "udp"\ndest_port = "500,4500"\nuplink = "wan1"')
    assert said(box(peer('uplink = "wan2"\n'), other_port)) == []
    device = BANK.replace('uplink = "wan1"', 'host = "gaming"\nuplink = "wan1"')
    assert said(box(peer('uplink = "wan2"\n'), device)) == []


def test_a_rule_by_name_that_covers_the_endpoints_name_is_refused():
    rule = '[[multiwan.rule]]\nname = "corp"\ndomains = ["example.org"]\nuplink = "wan1"\n'
    errs = said(box(peer('uplink = "wan2"\n', endpoint="vpn.example.org:51820"), rule))
    assert len(errs) == 1 and "multiwan.rule[0] ('corp')" in errs[0]


def test_two_peers_at_one_endpoint_leave_by_one_uplink():
    errs = said(box(peer('uplink = "wan1"\n') + peer('uplink = "wan2"\n', name="spare", key=1)))
    assert len(errs) == 1 and "wireguard_peer[1].uplink" in errs[0] and "wireguard_peer[0]" in errs[0]


def test_an_endpoint_by_name_needs_the_boxs_resolver():
    text = TWO.replace("[multiwan]", WG + peer('uplink = "wan2"\n', endpoint="vpn.example.org:51820") + "[multiwan]")
    assert any("the endpoint is a name" in e for e in said(text))
    assert said(text.replace("vpn.example.org", "203.0.113.9")) == []


# ---- what it renders --------------------------------------------------------------------------------------------------

def test_the_rule_is_first_is_the_boxs_own_and_blocks_while_its_uplink_is_down():
    cfg, _ = load(box(peer('uplink = "wan2"\n'), BANK.replace("203.0.113.0/24", "198.51.100.0/24")))
    rules = mw_module.settings(cfg)["rules"]
    assert [r["name"] for r in rules] == ["WG0", "bank"]
    assert rules[0] == {"name": "WG0", "label": "tunnel wg0/office", "own": True, "uplinks": ["wan2"], "fallback": "block",
                        "dest": "203.0.113.9", "proto": "udp", "dest_port": "51820"}
    assert "own" not in rules[1]


def test_a_peer_without_the_key_makes_no_rule():
    cfg, _ = load(box(peer()))
    assert "rules" not in mw_module.settings(cfg)


def test_the_table_matches_only_what_the_box_sends():
    cfg, _ = load(box(peer('uplink = "wan2"\n')))
    s = multiwan._settings(mw_module.settings(cfg))
    text = multiwan.ruleset(s, {"wan1", "wan2"})
    pre, out = text.split("chain output")
    assert "rule WG0" not in pre.split("chain prerouting")[1]
    line = next(ln for ln in out.splitlines() if "rule WG0" in ln)
    assert "ip daddr 203.0.113.9 udp dport 51820" in line and "jump pick_wan2" in line and "oifname" in line
    down = multiwan.ruleset(s, {"wan1"})
    line = next(ln for ln in down.split("chain output")[1].splitlines() if "rule WG0" in ln)
    assert f"{s.block_mark:#x}" in line and "pick_" not in line


def test_an_endpoint_by_name_fills_a_set_from_the_resolver():
    cfg, _ = load(box(peer('uplink = "wan2"\n', endpoint="VPN.example.org:51820")))
    assert mw_module.settings(cfg)["rules"][0]["domains"] == ["vpn.example.org"]
    assert "nftset=/vpn.example.org/4#ip#swirlgate_multiwan#dom_WG0" in dhcp._dns_lines(cfg)
    text = multiwan.ruleset(multiwan._settings(mw_module.settings(cfg)), {"wan1", "wan2"})
    assert "set dom_WG0 {" in text and "ip daddr @dom_WG0 udp dport 51820" in text


def test_a_rule_name_can_never_be_a_tunnels():
    assert not config.MULTIWAN_RULE_NAME_RE.match(config.tunnel_rule_name(0))


# ---- the service ------------------------------------------------------------------------------------------------------

def deleted(k):
    return [c for c in k.calls if c[:2] == ["conntrack", "-D"] and "--orig-dst" in c]


def test_the_tunnels_entries_on_other_uplinks_end_when_the_table_is_written():
    svc, k, _, clock, _ = build(box(peer('uplink = "wan2"\n')))
    tick(svc, clock)
    marks = [c[c.index("--mark") + 1] for c in deleted(k)]
    assert sorted(marks) == ["0x0/0xff0000", "0x10000/0xff0000"]              # no uplink yet, and wan1: never wan2's own
    assert all(c[2:8] == ["-p", "udp", "--orig-dst", "203.0.113.9", "--dport", "51820"] for c in deleted(k))
    before = len(deleted(k))
    tick(svc, clock, 3)
    assert len(deleted(k)) == before                                           # nothing changed: nothing is ended again


def test_with_its_uplink_down_the_tunnel_is_refused_and_said_so_by_its_own_name():
    lines = []
    svc, k, answers, clock, _ = build(box(peer('uplink = "wan2"\n')))
    svc.log = lines.append
    tick(svc, clock)
    answers["up2"] = False
    tick(svc, clock, 3)
    row = state(svc)["rules"][0]
    assert row["name"] == "tunnel wg0/office" and row["state"] == "blocking" and row["own"] is True
    assert any("rule tunnel wg0/office: active -> blocking" in ln and "refused at once" in ln for ln in lines)
