"""Canary: the section's checks, the rules it renders, the reader and the doctor's look."""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from swirlgate import canary, config, doctor
from swirlgate.modules import firewall
from tests.golden_util import chain_body

NFT = firewall.PATH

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
name = "a3"
mac = "02:00:00:00:00:04"
[[zone]]
name = "wan"
input = "drop"
forward = "drop"
[[zone]]
name = "lan"
[[zone]]
name = "iot"
input = "drop"
[[network]]
name = "wan"
ports = ["up"]
address = "100.64.0.2/30"
gateway = "100.64.0.1"
zone = "wan"
[[network]]
name = "x"
ports = ["a1"]
address = "192.0.2.1/24"
zone = "lan"
[[network]]
name = "y"
ports = ["a2", "a3"]
address = "198.51.100.1/24"
zone = "iot"
[dhcp.x]
start = 100
limit = 50
'''
ADDRESS = '[canary]\naddress = "192.0.2.250"\n'
PORTS = '[canary]\ntcp_ports = "23,5000-5010"\nudp_ports = "1900"\nnetworks = ["x", "y"]\n'
BOTH = '[canary]\naddress = "192.0.2.250"\ntcp_ports = "23"\nnetworks = ["x"]\n'


def load(extra: str = ""):
    return config.loads(BASE + extra)


def render(extra: str = "") -> dict:
    cfg, errors = load(extra)
    assert errors == [], errors
    return firewall.MODULE.render(cfg)


def refused(extra: str) -> str:
    cfg, errors = load(extra)
    return "; ".join(f"{e.path}: {e.message}" for e in errors)


# --- the section --------------------------------------------------------------------------------------

def test_a_decoy_address_and_decoy_ports_are_accepted():
    for extra in (ADDRESS, PORTS, BOTH):
        assert load(extra)[1] == []


def test_the_section_round_trips_through_the_file():
    cfg, _ = load(BOTH)
    again, errors = config.loads(config.dumps(cfg))
    assert errors == [] and again.canary == cfg.canary
    assert "networks" not in config.dumps(load(ADDRESS)[0]).split("[canary]")[1]


def test_an_empty_section_is_refused():
    assert "needs an address, ports, or both" in refused("[canary]\n")


@pytest.mark.parametrize("extra, text", [
    ('[canary]\naddress = "192.0.2.256"\n', "an IPv4 address"),
    ('[canary]\naddress = "203.0.113.9"\n', "is not inside any network"),
    ('[canary]\naddress = "100.64.0.9"\n', "is not inside any network"),      # an uplink's network
    ('[canary]\naddress = "192.0.2.0"\n', "network or broadcast address"),
    ('[canary]\naddress = "192.0.2.255"\n', "network or broadcast address"),
    ('[canary]\naddress = "192.0.2.1"\n', "the box's own address on network 'x'"),
    ('[canary]\naddress = "192.0.2.120"\n', "DHCP pool of network 'x'"),
    ('[[host]]\nname = "printer"\nmac = "02:00:5e:00:53:10"\nip = "192.0.2.20"\n[canary]\naddress = "192.0.2.20"\n',
     "static lease of 'printer'"),
    ('[[redirect]]\nname = "web"\nproto = "tcp"\nsrc_dport = "80"\ndest_ip = "192.0.2.30"\n'
     '[canary]\naddress = "192.0.2.30"\n', "target of the port forwarding 'web'"),
    ('[[dns_record]]\nname = "nas.example.org"\nip = "192.0.2.40"\n[canary]\naddress = "192.0.2.40"\n',
     "address of the DNS record 'nas.example.org'"),
])
def test_a_decoy_address_that_is_in_use_or_not_an_inside_address_is_refused(extra, text):
    assert text in refused(extra)


def test_the_brain_address_cannot_be_the_decoy():
    brain = ('[brain]\nname = "b"\nlink = "lan"\naddress = "192.0.2.77"\nnetwork = "x"\n'
             '[canary]\naddress = "192.0.2.77"\n')
    assert "is the brain's address" in refused(brain)


@pytest.mark.parametrize("extra, text", [
    ('[canary]\ntcp_ports = "23"\n', "needed with ports"),
    ('[canary]\naddress = "192.0.2.250"\nnetworks = ["x"]\n', "is for the decoy ports"),
    ('[canary]\ntcp_ports = "23"\nnetworks = ["nope"]\n', "no network named 'nope'"),
    ('[canary]\ntcp_ports = "23"\nnetworks = ["wan"]\n', "is an uplink"),
    ('[canary]\ntcp_ports = "23"\nnetworks = ["x", "x"]\n', "listed twice"),
    ('[canary]\ntcp_ports = "0"\nnetworks = ["x"]\n', "ports 1-65535"),
    ('[canary]\ntcp_ports = "23,x"\nnetworks = ["x"]\n', "ports 1-65535"),
    ('[canary]\ntcp_ports = "90-80"\nnetworks = ["x"]\n', "a range goes up"),
    ('[canary]\nudp_ports = "70000"\nnetworks = ["x"]\n', "ports 1-65535"),
    ('[canary]\ntcp_ports = "0023"\nnetworks = ["x"]\n', "without a leading zero"),
])
def test_decoy_ports_that_are_malformed_or_on_the_wrong_network_are_refused(extra, text):
    assert text in refused(extra)


@pytest.mark.parametrize("port, what", [
    ("tcp_ports = \"8443\"", "the console"), ("tcp_ports = \"20-30\"", "SSH"), ("udp_ports = \"53\"", "DNS"),
    ("udp_ports = \"60-70\"", "DHCP"), ("udp_ports = \"123\"", "NTP"), ("udp_ports = \"5353\"", "mDNS"),
    ("tcp_ports = \"3128\"", "update proxy"), ("tcp_ports = \"8080\"", "CrowdSec"),
])
def test_a_port_the_box_really_serves_cannot_be_a_decoy(port, what):
    msg = refused(f'[canary]\n{port}\nnetworks = ["x"]\n')
    assert what in msg and "on network 'x'" in msg


def test_a_port_a_rule_or_a_forwarding_opens_on_that_zone_cannot_be_a_decoy():
    rule = '[[rule]]\nname = "mail"\nsrc = "lan"\ntarget = "accept"\nproto = "tcp"\ndest_port = "2000-2100"\n'
    assert "the rule mail" in refused(rule + '[canary]\ntcp_ports = "2050"\nnetworks = ["x"]\n')
    # the same rule is another zone's: it says nothing about the network of the iot zone
    assert refused(rule + '[canary]\ntcp_ports = "2050"\nnetworks = ["y"]\n') == ""
    fwd = '[[redirect]]\nname = "ssh2"\nproto = "udp"\nsrc_dport = "4000-4010"\ndest_ip = "192.0.2.30"\nsrc = "lan"\n'
    assert "the port forwarding ssh2" in refused(fwd + '[canary]\nudp_ports = "4005"\nnetworks = ["x"]\n')


def test_a_vpn_listener_cannot_be_a_decoy():
    wg = ('[[wireguard]]\nname = "wg0"\naddress = "10.8.0.1/24"\nzone = "lan"\nlisten_port = 51820\n')
    assert "WireGuard wg0" in refused(wg + '[canary]\nudp_ports = "51820"\nnetworks = ["x"]\n')


def test_a_wrong_type_is_named():
    assert "text" in refused('[canary]\naddress = 5\n')
    assert "unknown key" in refused('[canary]\naddres = "192.0.2.250"\n')


# --- the rules ---------------------------------------------------------------------------------------

def test_without_a_section_the_ruleset_has_no_canary_in_it():
    out = render()
    text = out[NFT]
    assert "canary" not in text and canary.FILE not in out


def test_a_section_with_only_ports_writes_no_arp_file():
    out = render(PORTS)
    assert canary.FILE not in out and canary.SET in out[NFT]


def test_the_decoy_address_is_logged_in_forward_before_established_and_changes_no_verdict():
    out = render(ADDRESS)
    fwd = [line.strip() for line in chain_body(out[NFT], "forward").splitlines()]
    rule = next(line for line in fwd if "canary" in line)
    assert rule.startswith("ip daddr 192.0.2.250 ct state new add @canary_src { ip saddr limit rate 6/minute "
                           "burst 10 packets } limit rate 20/second burst 50 packets log prefix "
                           '"swirlgate-canary-address " level info flags ether')
    assert fwd.index(rule) < fwd.index("ct state established,related accept")
    # no verdict of its own: the policy that answered before still answers
    assert not any(w in rule.split("log ")[0] for w in ("drop", "reject", "accept"))
    assert "set canary_src {" in out[NFT] and "flags dynamic, timeout" in out[NFT]


def test_the_arp_table_asks_for_the_decoy_on_its_own_network_only():
    arp = render(ADDRESS)[canary.FILE]
    assert arp.count("table arp swirlgate") == 3          # declared, deleted, defined
    assert 'iifname "a1" arp operation request arp daddr ip 192.0.2.250 arp saddr ip != 192.0.2.250 ' \
           "add @canary_src { ether saddr limit rate 6/minute burst 10 packets } " \
           'limit rate 20/second burst 50 packets log prefix "swirlgate-canary-arp " level info' in arp
    assert "type ether_addr" in arp and "policy accept" in arp


def test_a_bridge_of_several_ports_is_asked_on_the_bridge():
    cfg, errors = load('[canary]\naddress = "198.51.100.250"\n')
    assert errors == []
    assert 'iifname "br-y"' in firewall.MODULE.render(cfg)[canary.FILE]


def test_the_decoy_ports_are_logged_first_in_their_zones_input_chain():
    out = render(PORTS)
    lan = [line.strip() for line in chain_body(out[NFT], "input_lan").splitlines()]
    assert lan[0] == ('iifname "a1" ct state new tcp dport { 23, 5000-5010 } add @canary_src { ip saddr limit '
                      'rate 6/minute burst 10 packets } limit rate 20/second burst 50 packets log prefix '
                      '"swirlgate-canary-port " level info flags ether comment "canary"')
    assert lan[1].startswith('iifname "a1" ct state new udp dport 1900 ')
    iot = [line.strip() for line in chain_body(out[NFT], "input_iot").splitlines()]
    assert iot[0].startswith('iifname "br-y" ct state new tcp dport {')
    # the zone's own verdict is still the last line
    assert lan[-1] == "jump reject_any" and iot[-1] == "drop"


def test_a_single_port_and_a_range_render_without_braces_when_alone():
    out = render('[canary]\ntcp_ports = "2323"\nnetworks = ["x"]\n')
    assert "tcp dport 2323 add @" in out[NFT]


def test_every_log_rule_is_rate_limited_per_source_and_overall():
    both = render(BOTH)
    rules = [line for text in (both[NFT], both[canary.FILE]) for line in text.splitlines() if "swirlgate-canary-" in line]
    assert len(rules) == 3
    for line in rules:
        assert "limit rate 6/minute burst 10 packets" in line and "limit rate 20/second burst 50 packets" in line


def test_the_reload_loads_the_arp_file_when_it_changes_or_goes():
    assert firewall.MODULE.reload({canary.FILE}) == [["python3", "-m", "swirlgate.canary", "load"]]
    assert firewall.MODULE.reload({NFT}) == [["python3", "-m", "swirlgate.egress", "reload"]]
    assert firewall.MODULE.reload(set()) == []


@pytest.mark.skipif(not shutil.which("nft"), reason="nft not installed")
def test_nft_accepts_the_rules(tmp_path):
    """`nft -c` parses without touching the kernel's ruleset; it needs root, so it is skipped otherwise."""
    out = render('[canary]\naddress = "192.0.2.250"\ntcp_ports = "23,5000-5010"\nudp_ports = "1900"\n'
                 'networks = ["x", "y"]\n')
    for name, text in (("r.nft", out[NFT]), ("a.nft", out[canary.FILE])):
        f = tmp_path / name
        f.write_text(text)
        r = subprocess.run(["sudo", "-n", "nft", "-c", "-f", str(f)], capture_output=True, text=True)
        if r.returncode != 0 and "nft" not in r.stderr.split(":", 1)[0] and "Error:" not in r.stderr:
            pytest.skip(f"cannot run nft as root here: {r.stderr.strip()[:80]}")
        assert r.returncode == 0, r.stderr


def test_load_puts_the_file_in_or_removes_the_table(tmp_path):
    calls = []

    def run(argv):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, "", "")
    f = tmp_path / "canary.nft"
    assert canary.load(run, f) == 0 and calls[-1] == ["/usr/sbin/nft", "destroy", "table", "arp", "swirlgate"]
    f.write_text("table arp swirlgate\n")
    assert canary.load(run, f) == 0 and calls[-1] == ["/usr/sbin/nft", "-f", str(f)]
    assert canary.load(lambda argv: subprocess.CompletedProcess(argv, 1, "", "no"), f) == 1


# --- the log lines -----------------------------------------------------------------------------------

SRC_MAC = "02:00:5e:00:53:21"
DST_MAC = "02:00:5e:00:53:01"
T0 = 1_700_000_000


def inet(prefix: str, ts: float, src: str, dst: str, proto: str, dpt: int, mac: str = SRC_MAC) -> str:
    return (f"{ts:.6f} gw kernel: {prefix}IN=a1 OUT= MAC={DST_MAC}:{mac}:08:00 SRC={src} DST={dst} LEN=60 "
            f"TOS=0x00 PREC=0x00 TTL=64 ID=1 DF PROTO={proto} SPT=51514 DPT={dpt} WINDOW=64240 RES=0x00 SYN URGP=0")


def arp(ts: float, src: str, dst: str, mac: str = SRC_MAC) -> str:
    return (f"{ts:.6f} gw kernel: {canary.PREFIX_ARP}IN=br-y OUT= ARP HTYPE=1 PTYPE=0x0800 OPCODE=1 "
            f"MACSRC={mac} IPSRC={src} MACDST=00:00:00:00:00:00 IPDST={dst}")


def test_a_port_touch_is_read_with_the_sender_mac():
    t = canary.parse_line(inet(canary.PREFIX_PORT, T0, "192.0.2.50", "192.0.2.1", "TCP", 23))
    assert (t.kind, t.source, t.mac, t.what) == ("port", "192.0.2.50", SRC_MAC, "tcp/23")


def test_a_routed_touch_of_the_decoy_address_is_read():
    t = canary.parse_line(inet(canary.PREFIX_ADDRESS, T0, "198.51.100.9", "192.0.2.250", "ICMP", 0).replace(
        "PROTO=ICMP SPT=51514 DPT=0", "PROTO=ICMP TYPE=8 CODE=0"))
    assert (t.kind, t.source, t.what) == ("address", "198.51.100.9", "decoy address 192.0.2.250")


def test_an_arp_request_for_the_decoy_is_read_with_its_mac_and_a_probe_has_no_address():
    t = canary.parse_line(arp(T0, "192.0.2.50", "192.0.2.250"))
    assert (t.kind, t.source, t.mac, t.what) == ("arp", "192.0.2.50", SRC_MAC, "decoy address 192.0.2.250")
    probe = canary.parse_line(arp(T0, "0.0.0.0", "192.0.2.250"))
    assert probe.source is None and probe.mac == SRC_MAC


@pytest.mark.parametrize("line", [
    "garbage",
    f"{T0}.1 gw kernel: some other line SRC=192.0.2.50",
    f"{T0}.1 gw sshd: {canary.PREFIX_PORT}SRC=192.0.2.50 DST=192.0.2.1 PROTO=TCP DPT=23",     # not the kernel's
    inet(canary.PREFIX_PORT, T0, "not-an-address", "192.0.2.1", "TCP", 23),
    inet(canary.PREFIX_PORT, T0, "192.0.2.50", "192.0.2.1", "TCP", 99999),
    inet(canary.PREFIX_PORT, T0, "192.0.2.50", "192.0.2.1", "ICMP", 0),
    inet(canary.PREFIX_PORT, T0, "2001:db8::1", "192.0.2.1", "TCP", 23),
    arp(T0, "192.0.2.50", "nonsense"),
    arp(T0, "192.0.2.50", "192.0.2.250").replace("OPCODE=1", "OPCODE=2"),
])
def test_a_line_that_is_not_a_canary_touch_is_dropped(line):
    assert canary.parse_line(line) is None


def test_a_mac_that_is_not_a_unicast_address_is_not_taken():
    t = canary.parse_line(inet(canary.PREFIX_PORT, T0, "192.0.2.50", "192.0.2.1", "UDP", 1900, mac="ff:ff:ff:ff:ff:ff"))
    assert t.mac is None and t.what == "udp/1900"


# --- one hit per source per window ----------------------------------------------------------------------

def touch(at, src="192.0.2.50", what="tcp/23", mac=SRC_MAC):
    return canary.Touch(at, "port", src, mac, what)


def test_a_sweep_of_many_touches_is_one_hit_naming_what_it_touched():
    hits, seen = canary.fold([touch(T0 + i, what=f"tcp/{22 + i}") for i in range(8)], {})
    assert len(hits) == 1 and hits[0].touches == 8 and hits[0].what == ["tcp/22", "tcp/23", "tcp/24", "tcp/25",
                                                                        "tcp/26"]
    assert seen == {"192.0.2.50": T0}


def test_the_same_source_is_silent_inside_the_window_and_reported_after_it():
    _, seen = canary.fold([touch(T0)], {})
    hits, seen = canary.fold([touch(T0 + 60)], seen)
    assert hits == []
    hits, seen = canary.fold([touch(T0 + canary.WINDOW + 1)], seen)
    assert len(hits) == 1


def test_two_sources_are_two_hits_and_a_probe_is_known_by_its_mac():
    hits, _ = canary.fold([touch(T0), touch(T0 + 1, src="192.0.2.51", mac="02:00:5e:00:53:22"),
                           canary.Touch(T0 + 2, "arp", None, "02:00:5e:00:53:23", "decoy address 192.0.2.250")], {})
    assert [h.source for h in hits] == ["192.0.2.50", "192.0.2.51", None] and hits[2].mac == "02:00:5e:00:53:23"


def test_at_most_fifty_sources_are_reported_in_one_read():
    hits, _ = canary.fold([touch(T0 + i, src=f"192.0.2.{i + 1}") for i in range(canary.MAX_SOURCES + 20)], {})
    assert len(hits) == canary.MAX_SOURCES


# --- the look: audit row and one notice -----------------------------------------------------------------------

class Journal:
    def __init__(self, lines):
        self.lines, self.calls = lines, []

    def __call__(self, argv):
        self.calls.append(argv)
        return subprocess.CompletedProcess(argv, 0 if self.lines else 1, "\n".join(self.lines) + "\n" if self.lines else "", "")


class Sink:
    def __init__(self):
        self.audit, self.notices = [], []

    def a(self, action, detail, actor):
        self.audit.append((action, detail, actor))
        return True

    def e(self, event, severity, title, text, **kw):
        self.notices.append((event, severity, title, text, kw))
        return True


def cfg_with(extra=BOTH):
    cfg, errors = load(extra)
    assert errors == []
    return cfg


def test_a_sweep_gives_one_audit_row_and_one_notice(tmp_path):
    lines = [arp(T0 + 1, "192.0.2.50", "192.0.2.250"),
             inet(canary.PREFIX_PORT, T0 + 2, "192.0.2.50", "192.0.2.1", "TCP", 23),
             inet(canary.PREFIX_PORT, T0 + 3, "192.0.2.50", "192.0.2.1", "TCP", 23)]
    sink, state = Sink(), tmp_path / "canary.json"
    n = canary.look(cfg_with(), root=tmp_path, run=Journal(lines), now=T0 + 10, state_path=state,
                    audit=sink.a, emit=sink.e)
    assert n == 1
    assert sink.audit == [("canary.hit", f"192.0.2.50 ({SRC_MAC}) touched decoy address 192.0.2.250, tcp/23 ×3",
                           "canary")]
    (event, severity, title, text, kw), = sink.notices
    assert (event, severity, kw["source"]) == ("system", "warn", "swirlgate-canary")
    assert title == "Canary: 192.0.2.50 touched a decoy" and "10 minutes" in text


def test_the_next_look_does_not_report_the_same_sweep_again(tmp_path):
    lines = [inet(canary.PREFIX_PORT, T0 + 2, "192.0.2.50", "192.0.2.1", "TCP", 23)]
    sink, state = Sink(), tmp_path / "canary.json"
    kw = dict(root=tmp_path, state_path=state, audit=sink.a, emit=sink.e)
    canary.look(cfg_with(), run=Journal(lines), now=T0 + 10, **kw)
    # the journal answers the same line again (a read from the saved time still includes it by the clock)
    again = lines + [inet(canary.PREFIX_PORT, T0 + 70, "192.0.2.50", "192.0.2.1", "TCP", 3389)]
    j = Journal(again)
    assert canary.look(cfg_with(), run=j, now=T0 + 80, **kw) == 0
    assert len(sink.notices) == 1 and len(sink.audit) == 1
    assert f"@{T0 + 9}" in j.calls[0]                   # it read on from where the last look stopped
    state_now = json.loads(state.read_text())
    assert state_now["seen"] == {"192.0.2.50": T0 + 2}


def test_the_same_source_after_the_window_is_a_second_notice(tmp_path):
    sink, state = Sink(), tmp_path / "canary.json"
    kw = dict(root=tmp_path, state_path=state, audit=sink.a, emit=sink.e)
    canary.look(cfg_with(), run=Journal([arp(T0 + 2, "192.0.2.50", "192.0.2.250")]), now=T0 + 10, **kw)
    later = T0 + canary.WINDOW + 100
    canary.look(cfg_with(), run=Journal([arp(later - 5, "192.0.2.50", "192.0.2.250")]), now=later, **kw)
    assert len(sink.notices) == 2


def test_the_device_is_named_when_a_lease_knows_its_address(tmp_path):
    lease = tmp_path / "var/lib/swirlgate/dnsmasq.leases"
    lease.parent.mkdir(parents=True)
    lease.write_text(f"{T0 + 9999} {SRC_MAC} 192.0.2.50 old-laptop 01:{SRC_MAC}\n")
    sink = Sink()
    canary.look(cfg_with(), root=tmp_path, run=Journal([arp(T0 + 2, "192.0.2.50", "192.0.2.250")]), now=T0 + 10,
                state_path=tmp_path / "s.json", audit=sink.a, emit=sink.e)
    assert sink.audit[0][1].startswith(f"old-laptop, 192.0.2.50 ({SRC_MAC}) touched")


def test_a_host_name_with_control_characters_is_cut_to_printable_text(tmp_path):
    lease = tmp_path / "var/lib/swirlgate/dnsmasq.leases"
    lease.parent.mkdir(parents=True)
    lease.write_text(f"{T0 + 9999} {SRC_MAC} 192.0.2.50 evil\x1b[2Jname *\n".replace("\x1b[2Jname", "\x1bname"))
    assert "\x1b" not in (canary.device_name(cfg_with(), tmp_path, "192.0.2.50", None) or "")


def test_nothing_happens_without_a_section_and_a_journal_that_fails_changes_nothing(tmp_path):
    sink = Sink()
    j = Journal([arp(T0 + 2, "192.0.2.50", "192.0.2.250")])
    assert canary.look(None, run=j, state_path=tmp_path / "s.json", audit=sink.a, emit=sink.e) == 0
    assert canary.look(load()[0], run=j, state_path=tmp_path / "s.json", audit=sink.a, emit=sink.e) == 0
    assert j.calls == [] and not (tmp_path / "s.json").exists()

    def broken(argv):
        return subprocess.CompletedProcess(argv, 2, "", "boom")
    assert canary.look(cfg_with(), run=broken, now=T0, state_path=tmp_path / "s.json", audit=sink.a, emit=sink.e) == 0
    assert not (tmp_path / "s.json").exists() and sink.notices == []


def test_the_first_look_reads_back_ten_minutes(tmp_path):
    j = Journal([])
    canary.look(cfg_with(), run=j, now=T0, state_path=tmp_path / "s.json", audit=Sink().a, emit=Sink().e)
    assert f"@{T0 - canary.LOOKBACK}" in j.calls[0] and "-k" in j.calls[0]


def test_an_unreadable_state_starts_again(tmp_path):
    f = tmp_path / "s.json"
    for text in ("", "[]", '{"until": "x", "seen": {}}', "not json"):
        f.write_text(text)
        assert canary.load_state(f) == {"until": 0.0, "seen": {}}


# --- the doctor --------------------------------------------------------------------------------------------

def put(root: Path, extra: str):
    f = root / doctor.CONFIG_FILE
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(BASE + extra)


def runner(neigh="[]", ss=""):
    def run(argv):
        if argv[:3] == ["ip", "-j", "neigh"]:
            return subprocess.CompletedProcess(argv, 0, neigh, "")
        if argv[0] == "ss":
            return subprocess.CompletedProcess(argv, 0, ss, "")
        return subprocess.CompletedProcess(argv, 1, "", "")
    return run


def test_the_doctor_is_quiet_when_there_is_no_canary(tmp_path):
    assert doctor.check_canary(tmp_path, runner()).level == "skip"
    put(tmp_path, "")
    c = doctor.check_canary(tmp_path, runner())
    assert (c.level, c.detail) == ("skip", "no [canary] configured")


def test_the_doctor_is_ok_while_the_decoys_are_unused(tmp_path):
    put(tmp_path, BOTH)
    ss = "tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:*\ntcp LISTEN 0 4096 192.0.2.1:8443 0.0.0.0:*\n"
    c = doctor.check_canary(tmp_path, runner(ss=ss))
    assert (c.level, c.detail) == ("ok", "decoy address 192.0.2.250 and decoy ports unused")


def test_the_doctor_warns_when_the_decoy_address_has_a_neighbour_entry_or_a_lease(tmp_path):
    put(tmp_path, ADDRESS)
    neigh = json.dumps([{"dst": "192.0.2.250", "dev": "a1", "lladdr": SRC_MAC, "state": ["REACHABLE"]}])
    c = doctor.check_canary(tmp_path, runner(neigh=neigh))
    assert c.level == "warn" and "decoy address 192.0.2.250 is in use" in c.detail and "neighbour entry" in c.detail
    lease = tmp_path / "var/lib/swirlgate/dnsmasq.leases"
    lease.parent.mkdir(parents=True)
    lease.write_text(f"{T0} {SRC_MAC} 192.0.2.250 camera *\n")
    c = doctor.check_canary(tmp_path, runner())
    assert c.level == "warn" and "a DHCP lease of camera" in c.detail and "another unused address" in c.fix


def test_the_doctor_warns_when_a_decoy_port_has_a_listener(tmp_path):
    put(tmp_path, PORTS)
    ss = ("tcp LISTEN 0 128 0.0.0.0:5004 0.0.0.0:*\nudp UNCONN 0 0 *:1900 *:*\n"
          "tcp LISTEN 0 128 127.0.0.1:23 0.0.0.0:*\ntcp LISTEN 0 128 203.0.113.5:23 0.0.0.0:*\n")
    c = doctor.check_canary(tmp_path, runner(ss=ss))
    assert c.level == "warn" and "tcp/5004" in c.detail and "udp/1900" in c.detail
    assert "tcp/23" not in c.detail                      # loopback and another address do not answer a decoy


def test_the_check_is_part_of_the_doctors_run_and_the_package_enables_the_timer():
    from swirlgate.services_status import UNITS
    assert "swirlgate-canary.timer" in doctor.PACKAGE_TIMERS and "swirlgate-canary.service" in UNITS
    repo = Path(__file__).resolve().parent.parent
    post = (repo / "packaging/debian/postinst").read_text()
    assert post.count("swirlgate-canary.timer") == 2
    service = (repo / "packaging/systemd/swirlgate-canary.service").read_text()
    assert "ExecStart=/usr/bin/python3 -m swirlgate.canary look" in service
    assert "OnUnitActiveSec=60" in (repo / "packaging/systemd/swirlgate-canary.timer").read_text()
    assert "swirlgate.canary load" in (repo / "packaging/systemd/swirlgate-firewall.service").read_text()
