import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from swirlgate import brain_egress, config
from swirlgate.modules import firewall
from tests.golden_util import assert_same, chain_body, golden

NFT = Path("/run/swirlgate/nftables.nft")


def test_home_layout_matches_golden(home):
    assert_same(firewall.MODULE.render(home), golden("home", "/run/swirlgate/nftables"))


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
[[zone]]
name = "wan"
input = "drop"
forward = "drop"
[[zone]]
name = "lan"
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
zone = "lan"
'''


def render(extra: str = "") -> str:
    cfg, errors = config.loads(BASE + extra)
    assert errors == [], errors
    return firewall.MODULE.render(cfg)[NFT]


def test_replaces_only_its_own_table_atomically():
    text = render()
    assert ("table inet swirlgate\ndelete table inet swirlgate\n"
            "table bridge swirlgate\ndelete table bridge swirlgate\n"
            "table netdev swirlgate\ndelete table netdev swirlgate\n\ntable inet swirlgate {\n") in text
    assert "flush ruleset" not in text


def test_base_policies_fail_closed():
    text = render()
    assert "type filter hook input priority filter; policy drop;" in text
    assert "type filter hook forward priority filter; policy drop;" in text


def test_a_zone_with_two_networks_dispatches_both():
    text = render()
    assert 'iifname "a1" jump forward_lan\n' in text
    assert 'iifname "a2" jump forward_lan\n' in text


def test_forwarding_to_a_multi_network_zone_uses_a_set():
    text = render('[[forwarding]]\nsrc = "wan"\ndest = "lan"\n')
    assert 'oifname { "a1", "a2" } accept comment "forwarding wan -> lan"' in text


def test_rule_targets_and_matches():
    text = render('''
[[rule]]
name = "ping"
src = "lan"
proto = "icmp"
target = "accept"
[[rule]]
name = "no-smb"
src = "lan"
dest = "wan"
proto = "tcp"
dest_port = "139,445,8000-8100"
target = "reject"
[[rule]]
name = "quiet"
src = "wan"
src_ip = "203.0.113.0/24"
proto = "udp"
target = "drop"
''')
    assert 'meta l4proto { icmp, ipv6-icmp } accept comment "ping"' in text
    assert 'oifname "up" tcp dport { 139, 445, 8000-8100 } jump reject_any comment "no-smb"' in text
    assert 'ip saddr 203.0.113.0/24 meta l4proto udp drop comment "quiet"' in text


@pytest.mark.parametrize("written, rendered", [
    ("192.0.0.0/024", "ip saddr 192.0.0.0/24"),
    ("192.0.2.0/255.255.255.0", "ip saddr 192.0.2.0/24"),
    ("2001:db8::/032", "ip6 saddr 2001:db8::/32"),
    ("192.0.2.7/32", "ip saddr 192.0.2.7"),
    ("192.0.2.7", "ip saddr 192.0.2.7"),
])
def test_a_rules_addresses_are_rendered_as_validation_read_them(written, rendered):
    """nft reads the prefix length /024 as octal and would open a /20; it does not take a netmask."""
    text = render(f'[[rule]]\nname = "s"\nsrc = "wan"\nsrc_ip = "{written}"\ntarget = "accept"\n'
                  f'[[rule]]\nname = "d"\nsrc = "lan"\ndest = "wan"\ndest_ip = "{written}"\ntarget = "accept"\n')
    assert f'\t{rendered} accept comment "s"' in text
    assert f'oifname "up" {rendered.replace("saddr", "daddr")} accept comment "d"' in text


def test_rule_to_a_zone_without_networks_is_left_out():
    text = render('[[zone]]\nname = "empty"\n[[rule]]\nname = "r"\nsrc = "lan"\ndest = "empty"\ntarget = "accept"\n')
    assert 'comment "r"' not in text
    assert "chain forward_empty {" in text


def test_masquerade_only_when_asked():
    assert "srcnat" not in render()
    cfg, _ = config.loads(BASE.replace('input = "drop"', 'input = "drop"\nmasquerade = true'))
    masq = firewall.MODULE.render(cfg)[NFT]
    # meta nfproto ipv4: masquerade must never touch IPv6 (that would be NAT66).
    assert ('chain srcnat {\n\t\ttype nat hook postrouting priority srcnat; policy accept;\n'
            '\t\tmeta nfproto ipv4 oifname "up" masquerade\n\t}') in masq


def test_no_zones_renders_nothing():
    cfg, errors = config.loads('[[port]]\nname = "a"\nmac = "02:00:00:00:00:01"\n')
    assert errors == []
    assert firewall.MODULE.render(cfg) == {}


def test_no_zones_renders_no_timed_action_set():
    cfg, errors = config.loads('[[port]]\nname = "a"\nmac = "02:00:00:00:00:01"\n')
    assert errors == []
    assert not any("act_" in text for text in firewall.MODULE.render(cfg).values())


def test_timed_action_sets_are_always_there_with_zones():
    text = render()
    for decl in ("set act_block_v4 {\n\t\ttype ipv4_addr\n\t\tflags interval, timeout\n\t}",
                 "set act_block_v6 {\n\t\ttype ipv6_addr\n\t\tflags interval, timeout\n\t}",
                 "set act_isolate {\n\t\ttype ether_addr\n\t\tflags timeout\n\t}"):
        assert decl in text
    assert "elements" not in text.split("set act_block_v4")[1].split("chain input")[0]


def test_timed_actions_sit_before_established_in_input_and_forward():
    text = render()
    inp, fwd = chain_body(text, "input"), chain_body(text, "forward")
    for body in (inp, fwd):
        assert body.index("@act_block_v4") < body.index("ct state established")
        assert body.index("@act_isolate") < body.index("ct state established")
    assert 'ether saddr @act_isolate udp dport 67 accept comment "action: DHCP only"' in inp
    assert inp.index("action: DHCP only") < inp.index('ether saddr @act_isolate drop')
    assert 'ip6 saddr @act_block_v6 drop comment "action"' in inp
    for rule in ('ip saddr @act_block_v4 drop', 'ip daddr @act_block_v4 drop',
                 'ip6 saddr @act_block_v6 drop', 'ip6 daddr @act_block_v6 drop', 'ether saddr @act_isolate drop'):
        assert rule in fwd, rule


def test_reload():
    assert firewall.MODULE.reload({NFT}) == [["python3", "-m", "swirlgate.egress", "reload"]]
    assert firewall.MODULE.reload({firewall.EGRESS}) == firewall.MODULE.reload({NFT})
    assert firewall.MODULE.reload(set()) == []


@pytest.mark.skipif(not shutil.which("nft"), reason="nft not installed")
def test_nft_accepts_the_golden_ruleset(tmp_path, home):
    """`nft -c` parses without touching the kernel's ruleset; it needs root, so it is skipped otherwise."""
    f = tmp_path / "r.nft"
    f.write_text(firewall.MODULE.render(home)[NFT])
    r = subprocess.run(["sudo", "-n", "nft", "-c", "-f", str(f)], capture_output=True, text=True)
    if r.returncode != 0 and "nft" not in r.stderr.split(":", 1)[0] and "Error:" not in r.stderr:
        pytest.skip(f"cannot run nft as root here: {r.stderr.strip()[:80]}")
    assert r.returncode == 0, r.stderr


# --- traffic counters -------------------------------------------------------------------------

def verdict_lines(text: str, chain: str) -> list[str]:
    """The lines of one chain that carry a verdict (accept/drop/reject/jump), counters left out."""
    body = chain_body(text, chain)
    keep = ("accept", "drop", "reject", "jump ")
    return [line for line in body.splitlines() if any(v in line for v in keep)]


def counters_removed(text: str) -> str:
    """The ruleset with every counting line (named counters, the device set, the counting rules) taken
    out: counting changes no verdict, so the verdict lines must be exactly those of this text."""
    out, skip = [], False
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("counter net_") or " counter name " in s or s.startswith("iifname") and "update @device_bytes" in s:
            continue
        if s == "set device_bytes {":
            skip = True
            continue
        if skip:
            if s == "}":
                skip = False
            continue
        out.append(line)
    return "\n".join(out)


def test_every_network_gets_two_named_counters():
    text = render()
    assert '\tcounter net_x_in {}\n\tcounter net_x_out {}\n' in text
    assert '\tcounter net_y_in {}\n\tcounter net_y_out {}\n' in text
    assert '\tcounter net_wan_in {}\n\tcounter net_wan_out {}\n' in text


def test_counters_come_first_in_forward_and_change_no_verdict():
    text = render()
    fwd = chain_body(text, "forward")
    # before ct state established, or established traffic is never counted
    assert fwd.index('counter name "net_x_out"') < fwd.index("ct state established")
    assert fwd.index('counter name "net_wan_in"') < fwd.index("ct state established")
    assert verdict_lines(text, "forward") == verdict_lines(counters_removed(text), "forward")
    for chain in ("input", "output", "forward_lan", "forward_wan", "reject_any", "antispoof"):
        assert verdict_lines(text, chain) == verdict_lines(counters_removed(text), chain)


def test_direction_is_seen_from_the_networks_side():
    """in = into the network (its devices' downloads), out = leaving it."""
    text = chain_body(render(), "forward")
    assert '\t\tiifname "a1" counter name "net_x_out"' in text     # came out of x
    assert '\t\tiifname "up" counter name "net_wan_out"' in text   # came out of wan
    assert '\t\toifname "a1" counter name "net_x_in"' in text      # went into x


def test_device_set_counts_uploads_per_mac():
    text = render()
    assert ('\tset device_bytes {\n\t\ttype ether_addr\n\t\tsize 4096\n'
            '\t\tflags dynamic, timeout\n\t\ttimeout 1d\n\t\tcounter\n\t}\n') in text
    # every network but the IPv4 default-route one and the v6 uplink
    assert 'iifname { "up", "a1", "a2" } update @device_bytes { ether saddr }' in chain_body(text, "forward")
    assert 'update @device_bytes' not in chain_body(text, "input")


def render_base(base: str) -> str:
    cfg, errors = config.loads(base)
    assert errors == [], errors
    return firewall.MODULE.render(cfg)[NFT]


def device_line(text: str) -> str:
    return next(l for l in chain_body(text, "forward").splitlines() if "update @device_bytes" in l)


def test_the_uplink_is_never_in_the_device_set():
    """A dhcp network, or a static one with a gateway, carries swirlgate's own traffic: counting "its
    devices" would count the box, not a network behind it."""
    text = render_base(BASE.replace('address = "100.64.0.2/30"\n',
                                    'address = "100.64.0.2/30"\ngateway = "100.64.0.1"\n'))
    assert '"up"' not in device_line(text) and '"a1"' in device_line(text)
    text = render_base(BASE.replace('address = "100.64.0.2/30"\n', 'proto = "dhcp"\n'))
    assert '"up"' not in device_line(text) and '"a1"' in device_line(text)


def test_no_inside_network_no_device_set():
    base = BASE.replace('address = "100.64.0.2/30"\n', 'address = "100.64.0.2/30"\ngateway = "100.64.0.1"\n')
    # every network is a v4 default-route one (dhcp): nothing is "inside", so no device set
    base = base.replace('ports = ["a1"]\naddress = "192.168.10.1/24"\n', 'ports = ["a1"]\nproto = "dhcp"\n')
    base = base.replace('ports = ["a2"]\naddress = "192.168.11.1/24"\n', 'ports = ["a2"]\nproto = "dhcp"\n')
    text = render_base(base)
    assert "device_bytes" not in text
    assert 'counter name "net_x_out"' in text          # the per-network counters stay


def test_counters_exist_whenever_zones_do():
    """Even a bare zone gets the counters: counting is always on when the firewall is managed."""
    cfg, errors = config.loads('[[port]]\nname = "a"\nmac = "02:00:00:00:00:01"\n'
                               '[[zone]]\nname = "z"\n'
                               '[[network]]\nname = "a"\nports = ["a"]\naddress = "100.64.0.1/24"\nzone = "z"\n')
    assert errors == []
    text = firewall.MODULE.render(cfg)[NFT]
    assert '\tcounter net_a_in {}\n\tcounter net_a_out {}\n' in text
    assert 'iifname "a" counter name "net_a_out"' in chain_body(text, "forward")
    # a static network without a gateway is not a default-route network, so its devices are counted too
    assert 'iifname "a" update @device_bytes { ether saddr }' in chain_body(text, "forward")


def test_quarantine_set_and_early_drops():
    text = render('[[quarantine]]\nmac = "02:00:00:00:00:AA"\nname = "cam"\n[[quarantine]]\nmac = "02:00:00:00:00:bb"\nname = "tv"\n')
    assert ('\tset quarantine {\n\t\ttype ether_addr\n\t\telements = {\n'
            '\t\t\t02:00:00:00:00:aa comment "cam",\n\t\t\t02:00:00:00:00:bb comment "tv"\n\t\t}\n\t}\n') in text
    fwd = chain_body(text, "forward")
    assert fwd.index("@quarantine drop") < fwd.index("ct state established")      # cuts live flows too
    assert fwd.index("@quarantine drop") < fwd.index('counter name "net_x_out"')  # a quarantined device
    inp = chain_body(text, "input")                                               # adds nothing to the counters
    assert inp.index("udp dport 67 accept") < inp.index("@quarantine drop") < inp.index("ct state established")


def test_no_quarantine_no_set():
    assert "quarantine" not in render()


DHCP_ON_LAN = '[dhcp.x]\n[dhcp.y]\n'


def test_force_dns():
    cfg, errors = config.loads(BASE.replace('[[zone]]\nname = "lan"', '[[zone]]\nname = "lan"\nforce_dns = true') + DHCP_ON_LAN)
    assert errors == [], errors
    text = firewall.MODULE.render(cfg)[NFT]
    assert ('chain dstnat {\n\t\ttype nat hook prerouting priority dstnat; policy accept;\n'
            '\t\tiifname { "a1", "a2" } meta l4proto { tcp, udp } th dport 53 redirect to :53 comment "force_dns lan"\n\t}') in text
    assert 'chain input_lan {\n\t\tmeta l4proto { tcp, udp } th dport 53 accept comment "force_dns"' in text
    assert 'chain forward_lan {\n\t\ttcp dport 853 jump reject_any comment "force_dns: no DNS-over-TLS"' in text
    assert "dstnat" not in render()


def test_force_dns_needs_dnsmasq_on_every_network():
    cfg, errors = config.loads(BASE.replace('[[zone]]\nname = "lan"', '[[zone]]\nname = "lan"\nforce_dns = true') + '[dhcp.x]\n')
    assert any(str(e).startswith("zone[1].force_dns: network 'y' has no DHCP/DNS") for e in errors)


def test_wireguard_interfaces_join_their_zone():
    text = render('[[wireguard]]\nname = "wg0"\naddress = "10.20.0.1/24"\nzone = "lan"\n')
    assert 'iifname "wg0" jump input_lan' in text and 'iifname "wg0" jump forward_lan' in text


@pytest.mark.skipif(not shutil.which("nft"), reason="nft not installed")
def test_nft_accepts_force_dns_and_quarantine(tmp_path):
    cfg, errors = config.loads(BASE.replace('[[zone]]\nname = "lan"', '[[zone]]\nname = "lan"\nforce_dns = true') + DHCP_ON_LAN
                               + '[[quarantine]]\nmac = "02:00:00:00:00:aa"\nname = "cam"\n')
    assert errors == []
    f = tmp_path / "r.nft"
    f.write_text(firewall.MODULE.render(cfg)[NFT])
    r = subprocess.run(["sudo", "-n", "nft", "-c", "-f", str(f)], capture_output=True, text=True)
    if r.returncode != 0 and "nft" not in r.stderr.split(":", 1)[0] and "Error:" not in r.stderr:
        pytest.skip("cannot run nft as root here")
    assert r.returncode == 0, r.stderr


# --- [brain] ------------------------------------------------------------------------

BRAIN_CONFIG = Path(__file__).resolve().parent / "golden" / "brain" / "swirlgate.toml"
MODELS = ("", 'url = "http://192.168.40.20:8080/v1"', 'url = "https://api.example.net/v1"\nallow_external = true',
          'url = "https://203.0.113.9/v1"\nallow_external = true')


def test_a_config_that_still_names_a_direct_link_renders_its_port_as_any_other_network():
    """The golden config is one an earlier release accepted: a port, a /30, a zone and `[brain]` with the retired keys."""
    cfg, errors = config.load(BRAIN_CONFIG)
    assert errors == [] and cfg.retired["brain.link"] == "direct"
    out = firewall.MODULE.render(cfg)
    assert_same(out, golden("brain", "/run/swirlgate/nftables"))
    without, _ = config.loads(BRAIN_CONFIG.read_text().split("[brain]\n")[0])
    assert without.brain is None and firewall.MODULE.render(without) == out


@pytest.fixture
def no_agent_user(monkeypatch):
    """The rules on the agent's own user (test_brain_egress.py) follow the model; these tests are about every other rule."""
    monkeypatch.setattr(brain_egress, "agent_uid", lambda: None)


@pytest.mark.parametrize("model", MODELS)
def test_brain_and_its_model_add_no_rule_but_the_agents_and_no_dns_line(home, model, no_agent_user):
    from swirlgate.modules import dhcp
    text = config.dumps(home) + "\n[brain]\n"
    if model:
        text += f'\n[brain.model]\napi = "openai"\nmodel = "m"\n{model}\n'
    cfg, errors = config.loads(text)
    assert errors == [] and cfg.brain is not None
    base, out = firewall.MODULE.render(home), firewall.MODULE.render(cfg)
    sets = "".join(line + "\n" for line in brain_egress.set_lines(cfg))      # a name's sets, for the agent's user
    assert {**out, NFT: out[NFT].replace(sets, "")} == base
    assert dhcp.MODULE.render(cfg) == dhcp.MODULE.render(home)


def test_ntp_served_to_the_network_of_an_old_link_is_the_zones_own_rule():
    cfg, errors = config.loads(BRAIN_CONFIG.read_text() + '\n[ntp]\nserve = ["brain"]\n')
    assert errors == []
    text = firewall.MODULE.render(cfg)[NFT]
    assert 'iifname { "lan6" } udp dport 123 accept comment "ntp"' in chain_body(text, "input_brain") \
        or 'iifname "lan6" udp dport 123 accept comment "ntp"' in chain_body(text, "input_brain")


def test_the_goldens_hold_no_rule_for_a_brain():
    for f in (Path(__file__).parent / "golden").rglob("*.nft"):
        text = f.read_text()
        assert not any(w in text for w in ("brain link", "brain model", "brain updates", '"brain"')), f


# --- isolate and quarantine between the box's own bridged ports ---------------------------------------

BRIDGE_CONFIG = Path(__file__).resolve().parent / "golden" / "bridge" / "swirlgate.toml"


def bridge_cfg():
    cfg, errors = config.load(BRIDGE_CONFIG)
    assert errors == [], errors
    return cfg


def bridge_body(text: str) -> str:
    """The text of `table bridge swirlgate { ... }` (it is the last thing in the file)."""
    start = text.index("table bridge swirlgate {")
    return text[start:]


def test_a_multi_port_bridge_matches_golden():
    assert_same({p: t for p, t in firewall.MODULE.render(bridge_cfg()).items() if p in (NFT, firewall.EGRESS)},
                golden("bridge", "/run/swirlgate/nftables"))


def test_the_bridge_table_drops_every_mac_set_both_ways_in_its_forward_hook():
    body = bridge_body(firewall.MODULE.render(bridge_cfg())[NFT])
    assert "\tchain forward {\n\t\ttype filter hook forward priority filter; policy accept;\n" in body
    for name in ("quarantine", "quarantine_feed", "act_isolate"):
        assert f"\tset {name} {{\n\t\ttype ether_addr\n" in body
        assert f"ether saddr @{name} drop" in body and f"ether daddr @{name} drop" in body
    assert "02:00:00:00:66:01 comment \"old-camera\"" in body               # static quarantine: same elements
    assert "set act_isolate {\n\t\ttype ether_addr\n\t\tflags timeout\n\t}" in body
    assert "udp dport 67" not in body                    # no DHCP exception: the box's own DHCP is input, not bridged


def test_no_multi_port_bridge_no_bridge_table_but_the_delete_pair_stays():
    """A config that loses its last multi-port bridge must lose the table too: the delete pair is always written."""
    text = render()
    assert "table bridge swirlgate {" not in text
    assert "table bridge swirlgate\ndelete table bridge swirlgate\n" in text
    assert not firewall.bridged(config.loads(BASE)[0])


def test_the_bridge_table_carries_only_the_sets_the_config_has(home):
    body = bridge_body(firewall.MODULE.render(home)[NFT])                  # srv = lan4 + lan5
    assert "set act_isolate" in body
    assert "set quarantine" not in body and "@quarantine" not in body


def test_a_two_port_network_is_a_bridge_for_the_firewall():
    two = BASE.replace('ports = ["a2"]', 'ports = ["a2", "a3"]') + '[[port]]\nname = "a3"\nmac = "02:00:00:00:00:04"\n'
    cfg, errors = config.loads(two)
    assert errors == [], errors
    assert firewall.bridged(cfg) and "table bridge swirlgate {" in firewall.MODULE.render(cfg)[NFT]


@pytest.mark.skipif(not shutil.which("nft"), reason="nft not installed")
def test_nft_accepts_the_bridge_golden_ruleset(tmp_path):
    """`nft -c` parses both tables without touching the kernel's ruleset; needs root, skipped otherwise."""
    f = tmp_path / "r.nft"
    f.write_text(firewall.MODULE.render(bridge_cfg())[NFT])
    r = subprocess.run(["sudo", "-n", "nft", "-c", "-f", str(f)], capture_output=True, text=True)
    if r.returncode != 0 and "nft" not in r.stderr.split(":", 1)[0] and "Error:" not in r.stderr:
        pytest.skip(f"cannot run nft as root here: {r.stderr.strip()[:80]}")
    assert r.returncode == 0, r.stderr


# --- the drop towards an isolated or quarantined MAC --------------------------------

def test_the_inet_table_cannot_drop_towards_a_mac_so_it_does_not_pretend_to():
    """In forward and output the destination MAC is not known yet: no `ether daddr` in the inet table."""
    inet = render().split("table netdev swirlgate {")[0]
    assert "ether daddr" not in inet


def test_the_bridge_table_drops_what_the_box_sends_towards_a_mac_except_its_dhcp_and_arp():
    body = bridge_body(firewall.MODULE.render(bridge_cfg())[NFT])
    out = chain_body(body, "output")
    assert out.startswith("\t\ttype filter hook output priority filter; policy accept;\n")
    for name, why in (("quarantine", "quarantine"), ("quarantine_feed", "quarantine"), ("act_isolate", "action")):
        lines = [f'ether daddr @{name} ip saddr 192.168.60.1 udp sport 67 udp dport 68 accept comment "{why}: DHCP only"',
                 f'ether daddr @{name} ether type arp accept comment "{why}: ARP"',
                 f'ether daddr @{name} drop comment "{why}"']
        assert "\t\t" + "\n\t\t".join(lines) + "\n" in out          # in this order: the exceptions first


def test_the_bridge_input_arp_drop_has_a_counter():
    """Whether the ARP drop bites can only be read from its counter; without one nft cannot say."""
    body = bridge_body(firewall.MODULE.render(bridge_cfg())[NFT])
    inp = [line.strip() for line in chain_body(body, "input").splitlines()][1:]
    assert inp and all(" ether type arp counter drop " in line for line in inp)
    assert 'ether saddr @act_isolate ether type arp counter drop comment "action: ARP"' in inp


def test_a_single_port_network_gets_the_netdev_table_and_an_egress_block_per_device():
    cfg, errors = config.loads(BASE)
    assert errors == []
    out = firewall.MODULE.render(cfg)
    text = out[NFT]
    assert text.endswith("table netdev swirlgate {\n\tset act_isolate {\n\t\ttype ether_addr\n\t\tflags timeout\n\t}\n}\n")
    assert "chain" not in text.split("table netdev swirlgate {")[1]       # no chain names a device in the ruleset
    assert [n.name for n in firewall.egress_networks(cfg)] == ["wan", "x", "y"]   # BASE's wan has no gateway: inside
    from swirlgate import egress
    f = Path("/run/swirlgate/nftables-egress.nft")
    assert set(out) >= {NFT, f}
    blocks = dict(firewall.egress_blocks(cfg, False))
    assert list(blocks) == ["up", "a1", "a2"]
    assert blocks["a1"] == [
        'add chain netdev swirlgate egress_a1 { type filter hook egress device "a1" priority filter; policy accept; }',
        "flush chain netdev swirlgate egress_a1",
        'add rule netdev swirlgate egress_a1 ether daddr @act_isolate ip saddr 192.168.10.1 udp sport 67 udp dport 68 '
        'accept comment "action: DHCP only"',
        'add rule netdev swirlgate egress_a1 ether daddr @act_isolate ether type arp accept comment "action: ARP"',
        'add rule netdev swirlgate egress_a1 ether daddr @act_isolate drop comment "action"']
    assert "192.168.11.1" in "\n".join(blocks["a2"]) and "192.168.10.1" not in "\n".join(blocks["a2"])
    assert egress.blocks.__doc__                                              # the file's reader is the egress module


def test_quarantine_and_the_mac_feed_are_in_the_netdev_table_and_its_chains():
    extra = ('[[quarantine]]\nmac = "02:00:00:00:66:01"\nname = "cam"\n'
             '[[block_feed]]\nname = "sensor"\nurl = "https://lists.example.net/m.txt"\nkind = "mac"\nevery = "1h"\n')
    cfg, errors = config.loads(BASE + extra)
    assert errors == [], errors
    text = firewall.MODULE.render(cfg)[NFT]
    netdev = text.split("table netdev swirlgate {")[1]
    assert '02:00:00:00:66:01 comment "cam"' in netdev and "set quarantine_feed {" in netdev
    rules = "\n".join(dict(firewall.egress_blocks(cfg, True))["a1"])
    for name in ("quarantine", "quarantine_feed", "act_isolate"):
        assert f"ether daddr @{name} drop" in rules and f"ether daddr @{name} ip saddr 192.168.10.1 udp sport 67" in rules
    assert json.loads(firewall.MODULE.render(cfg)[firewall.FEEDS])["netdev"] is True


def test_no_egress_for_uplinks_pppoe_or_bridges():
    two = BASE.replace('ports = ["a2"]', 'ports = ["a2", "a3"]') + '[[port]]\nname = "a3"\nmac = "02:00:00:00:00:04"\n'
    cfg, errors = config.loads(two)
    assert errors == []
    assert [n.name for n in firewall.egress_networks(cfg)] == ["wan", "x"]   # y is br-y: the bridge table's
    up = BASE.replace('address = "100.64.0.2/30"\n', 'address = "100.64.0.2/30"\ngateway = "100.64.0.1"\n', 1)
    cfg, errors = config.loads(up)
    assert errors == [], errors
    assert [n.name for n in firewall.egress_networks(cfg)] == ["x", "y"]                 # an uplink has none


def test_a_network_without_an_ipv4_address_has_no_dhcp_exception():
    assert firewall._towards([("act_isolate", "action")], []) == [
        'ether daddr @act_isolate ether type arp accept comment "action: ARP"',
        'ether daddr @act_isolate drop comment "action"']


@pytest.mark.skipif(not shutil.which("nft"), reason="nft not installed")
def test_nft_accepts_the_ruleset_with_its_egress_blocks(tmp_path, home):
    """`nft -c`: the ruleset (inet, bridge, netdev) and every egress block after it, as attach loads them."""
    from swirlgate import egress
    out = firewall.MODULE.render(home)
    (tmp_path / "e.nft").write_text(out[firewall.EGRESS])
    f = tmp_path / "r.nft"
    f.write_text(out[NFT] + "".join(egress.blocks(tmp_path / "e.nft").values()))
    # An egress chain names its device, and some kernels refuse one that is not there even for a check: the check runs
    # in a network namespace of its own that has a device of each name.
    devices = sorted(set(re.findall(r'hook egress device "([^"]+)"', f.read_text())))
    script = 'for d in "$@"; do ip link add "$d" type dummy || exit 97; done; exec nft -c -f "$0"'
    r = subprocess.run(["sudo", "-n", "unshare", "-n", "sh", "-c", script, str(f), *devices], capture_output=True, text=True)
    if r.returncode != 0 and "nft" not in r.stderr.split(":", 1)[0] and "Error:" not in r.stderr:
        pytest.skip(f"cannot run nft as root here: {r.stderr.strip()[:80]}")
    assert r.returncode == 0, r.stderr


# --- the console's connections per address ----------------------------------------------------

def test_one_address_cannot_hold_every_connection_of_the_console(home):
    text = firewall.MODULE.render(home)[NFT]
    inp = chain_body(text, "input").splitlines()
    cap = [l.strip() for l in inp if "console: connections per address" in l]
    assert cap == [
        f"tcp dport {config.CONSOLE_PORT} ct state new add @console_conn_v4 "
        f"{{ ip saddr ct count over {config.CONSOLE_CONNECTIONS_PER_ADDRESS} }} reject with tcp reset "
        'comment "console: connections per address"',
        f"tcp dport {config.CONSOLE_PORT} ct state new add @console_conn_v6 "
        f"{{ ip6 saddr ct count over {config.CONSOLE_CONNECTIONS_PER_ADDRESS} }} reject with tcp reset "
        'comment "console: connections per address"']
    # before anything in input that accepts a new connection: a zone, a rule or the brain's link
    first_cap = next(i for i, l in enumerate(inp) if "console: connections per address" in l)
    later = [l for l in inp[:first_cap] if " accept" in l or " jump " in l]
    assert all("ct state established" in l or 'iif "lo"' in l or "DHCP only" in l for l in later), later
    for v, kind in ((4, "ipv4_addr"), (6, "ipv6_addr")):
        assert f"\tset console_conn_v{v} {{\n\t\ttype {kind}\n\t\tsize 65535\n\t\tflags dynamic\n\t}}" in text


def test_one_address_cannot_hold_every_tcp_connection_of_the_resolver(home):
    text = firewall.MODULE.render(home)[NFT]
    inp = chain_body(text, "input").splitlines()
    cap = [l.strip() for l in inp if "dns: tcp connections per address" in l]
    assert cap == [
        f"tcp dport 53 ct state new add @dns_conn_v{v} "
        f"{{ {fam} saddr ct count over {config.DNS_TCP_CONNECTIONS_PER_ADDRESS} }} reject with tcp reset "
        'comment "dns: tcp connections per address"' for v, fam in ((4, "ip"), (6, "ip6"))]
    first_cap = next(i for i, l in enumerate(inp) if "dns: tcp connections per address" in l)
    later = [l for l in inp[:first_cap] if " accept" in l or " jump " in l]
    assert all("ct state established" in l or 'iif "lo"' in l or "DHCP only" in l for l in later), later
    for v, kind in ((4, "ipv4_addr"), (6, "ipv6_addr")):
        assert f"\tset dns_conn_v{v} {{\n\t\ttype {kind}\n\t\tsize 65535\n\t\tflags dynamic\n\t}}" in text
    # several addresses are needed to take every process dnsmasq has for TCP, and dnsmasq is told that figure
    assert config.DNS_TCP_CONNECTIONS >= 8 * config.DNS_TCP_CONNECTIONS_PER_ADDRESS
    from swirlgate.modules import dhcp
    assert f"max-tcp-connections={config.DNS_TCP_CONNECTIONS}" in dhcp.DNS_BLOCK


def test_one_address_cannot_use_up_the_room_the_resolver_has_for_questions_it_passed_on(home):
    text = firewall.MODULE.render(home)[NFT]
    inp = [l.strip() for l in chain_body(text, "input").splitlines()]
    rate, burst = config.DNS_QUERIES_PER_ADDRESS, config.DNS_QUERIES_BURST
    assert [l for l in inp if "dns: questions per address" in l] == [
        f"udp dport 53 add @dns_rate_v{v} {{ {key} limit rate over {rate}/second burst {burst} packets }} counter drop "
        'comment "dns: questions per address"'
        for v, key in ((4, "ip saddr"), (6, "ip6 saddr & ffff:ffff:ffff:ffff::"))]   # a device has all of its /64
    # before the accept of established flows: a resolver's flow is established with its first answer; the box's own
    # questions over the loopback are not counted
    first = next(i for i, l in enumerate(inp) if "dns: questions per address" in l)
    assert first < inp.index("ct state established,related accept") and inp.index('iif "lo" accept') < first
    for v in (4, 6):
        assert (f"\tset dns_rate_v{v} {{\n\t\ttype ipv{v}_addr\n\t\tsize 65535\n\t\tflags dynamic, timeout\n"
                "\t\ttimeout 1m\n\t}") in text
    # what one address can hold of dnsmasq's records leaves room for every other device, as much again as dnsmasq
    # has for all of them out of the box, and dnsmasq is told that figure
    held = rate * config.DNS_FORWARD_HELD + burst
    assert config.DNS_FORWARD_MAX >= held + 150
    from swirlgate.modules import dhcp
    assert f"dns-forward-max={config.DNS_FORWARD_MAX}" in dhcp.DNS_BLOCK


def test_the_question_limit_covers_the_port_of_every_dns_policy_instance(home):
    import dataclasses
    from swirlgate.modules import dhcp
    cfg = dataclasses.replace(home, dns=dataclasses.replace(home.dns, policy=[config.DnsPolicy(name="strict", networks=["iot"])]))
    inp = chain_body(firewall.MODULE.render(cfg)[NFT], "input")
    assert f"udp dport {{ 53, {dhcp.policy_port(0)} }} add @dns_rate_v4" in inp


def test_a_dns_policy_instance_is_under_the_same_cap(home):
    import dataclasses
    from swirlgate.modules.dhcp import policy_port
    pol = type("P", (), {"name": "kids", "networks": []})()
    cfg = dataclasses.replace(home, dns=dataclasses.replace(home.dns, policy=[pol]))
    inp = chain_body(firewall.MODULE.render(cfg)[NFT], "input")
    assert f"tcp dport {{ 53, {policy_port(0)} }} ct state new add @dns_conn_v4 " in inp


def test_the_console_may_open_more_files_than_one_address_can_hold_connections():
    unit = (Path(__file__).resolve().parent.parent / "packaging/systemd/swirlgate-web.service").read_text()
    limit = next(int(l.split("=")[1]) for l in unit.splitlines() if l.startswith("LimitNOFILE="))
    assert limit >= 100 * config.CONSOLE_CONNECTIONS_PER_ADDRESS


def test_a_console_that_outgrows_its_memory_is_ended_alone_and_started_again():
    unit = (Path(__file__).resolve().parent.parent / "packaging/systemd/swirlgate-web.service").read_text().splitlines()
    assert "MemoryMax=512M" in unit
    assert "Restart=on-failure" in unit     # a unit the kernel ended for memory counts as failed
