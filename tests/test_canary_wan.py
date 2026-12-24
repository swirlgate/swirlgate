"""The canary's internet side: `[canary] wan_tcp_ports`, its rule, its report and what is never banned."""
import ipaddress
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from swirlgate import canary, config, doctor
from swirlgate import crowdsec_sync as cs
from swirlgate.modules import crowdsec, firewall, upnp
from tests.golden_util import chain_body
from tests.test_canary import BASE, NFT, T0, Sink, Journal, load, put, refused, render, runner
from tests.test_crowdsec_sync import Fake, setup

WAN = '[canary]\nwan_tcp_ports = "23,3389"\n'


def wan_line(ts, src, dpt=23, proto="TCP"):
    return (f"{ts:.6f} gw kernel: {canary.PREFIX_WAN}IN=up OUT= MAC=02:00:00:00:00:01:02:00:5e:00:53:09:08:00 "
            f"SRC={src} DST=100.64.0.2 LEN=60 TOS=0x00 PREC=0x00 TTL=52 ID=1 DF PROTO={proto} SPT=51514 "
            f"DPT={dpt} WINDOW=64240 RES=0x00 SYN URGP=0")


def test_the_key_alone_is_a_section_and_round_trips():
    cfg, errors = load(WAN)
    assert errors == [] and cfg.canary.wan_tcp_ports == "23,3389"
    again, errors = config.loads(config.dumps(cfg))
    assert errors == [] and again.canary == cfg.canary
    assert [n.name for n in canary.wan_networks(cfg)] == ["wan"]


@pytest.mark.parametrize("spec, text", [("0", "ports 1-65535"), ("23,x", "ports 1-65535"),
                                        ("90-80", "a range goes up"), ("0023", "without a leading zero")])
def test_a_malformed_port_list_is_refused(spec, text):
    assert text in refused(f'[canary]\nwan_tcp_ports = "{spec}"\n')


@pytest.mark.parametrize("extra, what", [
    ('', "the console"),
    ('[[rule]]\nname = "mail"\nsrc = "wan"\ntarget = "accept"\nproto = "tcp"\ndest_port = "2000-2100"\n',
     "the rule mail"),
    ('[[redirect]]\nname = "web"\nsrc = "wan"\nproto = "tcp"\nsrc_dport = "2050"\ndest_ip = "192.0.2.30"\n',
     "the port forwarding web"),
    ('[[rule]]\nname = "admin"\nsrc = "wan"\ntarget = "accept"\n', "accepts every port"),
])
def test_a_port_that_is_served_on_the_uplink_is_refused_with_both_named(extra, what):
    port = "8443" if what == "the console" else "2050"
    msg = refused(extra + f'[canary]\nwan_tcp_ports = "{port}"\n')
    assert "canary.wan_tcp_ports" in msg and f"tcp/{port}" in msg and what in msg and "on network 'wan'" in msg


def test_an_inside_zones_rules_and_a_rule_for_one_source_do_not_count():
    inside = '[[rule]]\nname = "mail"\nsrc = "lan"\ntarget = "accept"\nproto = "tcp"\ndest_port = "2050"\n'
    one = '[[rule]]\nname = "admin"\nsrc = "wan"\ntarget = "accept"\nsrc_ip = "203.0.113.7"\n'
    assert refused(inside + one + '[canary]\nwan_tcp_ports = "2050"\n') == ""


def test_a_box_without_an_uplink_cannot_have_internet_side_ports():
    cfg, errors = config.loads(BASE.replace('gateway = "100.64.0.1"\n', "") + WAN)
    assert any("there is no uplink" in str(e) for e in errors)


def test_the_rule_takes_a_bare_syn_on_the_uplink_and_nothing_else():
    out = render(WAN)
    body = [line.strip() for line in chain_body(out[NFT], "input_wan").splitlines()]
    assert body[0] == (
        'iifname "up" ct state new tcp dport { 23, 3389 } tcp flags & (fin | syn | rst | ack) == syn '
        "fib saddr type != local add @canary_wan_src { ip saddr limit rate 6/minute burst 10 packets } "
        'limit rate 1/second burst 20 packets log prefix "swirlgate-canary-wan " level info comment "canary"')
    assert body[-1] == "drop" and "udp" not in body[0]
    assert "set canary_wan_src {" in out[NFT] and "set canary_src {" not in out[NFT]
    assert canary.FILE not in out
    assert "canary-wan" not in chain_body(out[NFT], "input_lan") + chain_body(out[NFT], "input_iot")


def test_ports_towards_the_internet_and_crowdsecs_outbound_are_refused_together_with_both_named():
    msg = refused(WAN + "[crowdsec]\noutbound = true\n")
    assert "canary.wan_tcp_ports" in msg and "crowdsec.outbound" in msg
    assert refused(WAN + "[crowdsec]\noutbound = false\n") == "" == refused(WAN + "[crowdsec]\n")
    assert refused('[canary]\ntcp_ports = "23"\nnetworks = ["x"]\n[crowdsec]\noutbound = true\n') == ""


def test_the_inside_rules_keep_their_own_limit():
    text = render('[canary]\nwan_tcp_ports = "23"\ntcp_ports = "23"\nnetworks = ["x"]\n')[NFT]
    assert 'limit rate 20/second burst 50 packets log prefix "swirlgate-canary-port "' in text
    assert text.count("limit rate 1/second burst 20 packets") == 1


def test_without_the_key_there_is_no_internet_side_in_the_ruleset():
    text = render('[canary]\ntcp_ports = "23"\nnetworks = ["x"]\n')[NFT]
    assert "canary-wan" not in text and "canary_wan_src" not in text


def test_the_port_mapping_engine_never_gives_a_decoy_port_away():
    cfg = load('[canary]\nwan_tcp_ports = "2323"\n[upnp]\nnetworks = ["x"]\n')[0]
    assert any(lo <= 2323 <= hi for lo, hi in upnp.reserved(cfg))


def test_an_internet_line_is_read_without_a_mac_and_udp_is_not_a_touch():
    t = canary.parse_line(wan_line(T0, "203.0.113.9"))
    assert (t.kind, t.source, t.mac, t.what) == ("wan", "203.0.113.9", None, "tcp/23")
    assert canary.parse_line(wan_line(T0, "203.0.113.9", proto="UDP")) is None


def look(tmp_path, lines, now, sink, extra=WAN):
    cfg = load(extra)[0]
    return canary.look(cfg, root=tmp_path, run=Journal(lines), now=now, state_path=tmp_path / "s.json",
                       audit=sink.a, emit=sink.e)


def test_the_first_touch_is_one_row_at_once_and_no_notice(tmp_path):
    sink = Sink()
    lines = [wan_line(T0 + i, f"203.0.113.{i + 1}") for i in range(8)] + [wan_line(T0 + 9, "203.0.113.1", 3389)]
    assert look(tmp_path, lines, T0 + 10, sink) == 1
    (action, detail, actor), = sink.audit
    assert (action, actor) == ("canary.hit", "canary-wan")
    assert detail == ("8 sources on the internet tried tcp/23, tcp/3389 (9 attempts): 203.0.113.1, 203.0.113.2, "
                      "203.0.113.3, 203.0.113.4, 203.0.113.5 and 3 more")
    assert sink.notices == []
    assert canary.wan_waiting(tmp_path / "s.json") is None


def test_then_one_row_a_day_that_survives_a_restart(tmp_path):
    sink = Sink()
    look(tmp_path, [wan_line(T0, "203.0.113.1")], T0 + 5, sink)
    for i in range(1, 4):                    # the same source and another, all day: nothing is written
        at = T0 + i * 3600
        assert look(tmp_path, [wan_line(at, "203.0.113.2"), wan_line(at + 1, "203.0.113.3")], at + 5, sink) == 0
    assert len(sink.audit) == 1
    assert canary.wan_waiting(tmp_path / "s.json") == {"attempts": 6, "sources": 2, "over": False}
    assert look(tmp_path, [], T0 + 4 + canary.WAN_WINDOW, sink) == 0
    # the next look after a day writes what waited, though the journal has nothing new
    assert look(tmp_path, [], T0 + 5 + canary.WAN_WINDOW, sink) == 1
    assert sink.audit[-1][1] == "2 sources on the internet tried tcp/23 (6 attempts): 203.0.113.2, 203.0.113.3"
    assert sink.notices == []


def test_sources_beyond_the_count_are_said_as_over(tmp_path, monkeypatch):
    monkeypatch.setattr(canary, "MAX_WAN_SOURCES", 2)
    sink = Sink()
    look(tmp_path, [wan_line(T0 + i, f"203.0.113.{i + 1}") for i in range(4)], T0 + 10, sink)
    assert sink.audit[0][1].startswith("over 2 sources on the internet")


def test_taking_the_key_out_drops_what_waited(tmp_path):
    sink = Sink()
    look(tmp_path, [wan_line(T0, "203.0.113.1")], T0 + 5, sink)
    look(tmp_path, [wan_line(T0 + 60, "203.0.113.2")], T0 + 65, sink)
    look(tmp_path, [], T0 + 120, sink, '[canary]\ntcp_ports = "23"\nnetworks = ["x"]\n')
    assert canary.wan_waiting(tmp_path / "s.json") is None
    assert look(tmp_path, [wan_line(T0 + 180, "203.0.113.3")], T0 + 185, sink) == 1


def test_a_busy_uplink_does_not_push_an_inside_hit_out_of_a_read(tmp_path):
    sink = Sink()
    lines = [wan_line(T0 + i, f"203.0.113.{i + 1}") for i in range(canary.MAX_SOURCES + 10)]
    lines.append(f"{T0 + 100}.0 gw kernel: {canary.PREFIX_PORT}IN=a1 OUT= SRC=192.0.2.50 DST=192.0.2.1 "
                 "PROTO=TCP SPT=1 DPT=23")
    look(tmp_path, lines, T0 + 120, sink, '[canary]\nwan_tcp_ports = "23"\ntcp_ports = "23"\nnetworks = ["x"]\n')
    assert [a[2] for a in sink.audit] == ["canary", "canary-wan"]
    assert sink.audit[1][1].startswith("60 sources")
    assert [n[1] for n in sink.notices] == ["warn"]          # the inside hit's alone


def test_the_box_uplinks_and_named_resolvers_are_never_banned():
    cfg = load(WAN + '[dns]\nupstream = ["203.0.113.53", "2001:db8::53#5353"]\n')[0]
    assert canary.never_ban(cfg) == ["100.64.0.1/32", "100.64.0.2/32", "2001:db8::53/128", "203.0.113.53/32"]


def test_every_other_address_the_configuration_talks_to_is_never_banned():
    key = "A" * 43 + "="
    cfg, errors = load(
        WAN + '[[dns.doh]]\nname = "r"\nurl = "https://dns.example.org/dns-query"\nip = "203.0.113.53"\n'
        '[[wireguard]]\nname = "wg0"\nzone = "lan"\naddress = "10.8.0.1/24"\n'
        f'[[wireguard_peer]]\ninterface = "wg0"\nname = "a"\npublic_key = "{key}"\nallowed_ips = ["10.8.0.2/32"]\n'
        'endpoint = "203.0.113.7:51820"\n'
        f'[[wireguard_peer]]\ninterface = "wg0"\nname = "b"\npublic_key = "B{key[1:]}"\nallowed_ips = ["10.8.0.3/32"]\n'
        'endpoint = "vpn.example.org:51820"\n'
        '[[ipsec]]\nname = "office"\nzone = "lan"\nremote = "203.0.113.8"\nlocal_subnets = ["192.0.2.0/24"]\n'
        'remote_subnets = ["10.40.0.0/24"]\n'
        '[[ipsec]]\nname = "shop"\nzone = "lan"\nremote = "shop.example.org"\nlocal_subnets = ["192.0.2.0/24"]\n'
        'remote_subnets = ["10.41.0.0/24"]\n')
    assert errors == [], errors
    named = {"203.0.113.53/32", "203.0.113.7/32", "203.0.113.8/32"}
    assert set(canary.never_ban(cfg)) == named | {"100.64.0.1/32", "100.64.0.2/32"}
    cfg.multiwan = config.Multiwan()
    assert {f"{t}/32" for t in cfg.multiwan.probe_targets} <= set(canary.never_ban(cfg))


def test_learnt_gateways_peers_and_resolvers_are_read_from_the_system(tmp_path):
    resolv = tmp_path / "resolv"
    resolv.write_text("# x\nnameserver 198.51.100.53\nnameserver 127.0.0.1\nsearch example.org\n")

    def run(argv):
        if "route" in argv:
            data = [{"dst": "default", "gateway": "203.0.113.1"},
                    {"dst": "default", "nexthops": [{"gateway": "203.0.113.2"}, {"gateway": "203.0.113.3"}]}]
        else:
            data = [{"addr_info": [{"local": "203.0.113.200", "address": "203.0.113.201"}]}]
        return subprocess.CompletedProcess(argv, 0, json.dumps(data), "")
    assert canary.learnt_addresses(run, resolv) == [
        "198.51.100.53/32", "203.0.113.1/32", "203.0.113.2/32", "203.0.113.200/32", "203.0.113.201/32",
        "203.0.113.3/32"]

    def broken(argv):
        raise OSError("no ip")
    assert canary.learnt_addresses(broken, tmp_path / "absent") == []


# --- CrowdSec ---------------------------------------------------------------------------------------

SHIPPED = Path(__file__).resolve().parent.parent / "packaging/crowdsec"


def rendered(extra):
    cfg, errors = load(extra)
    assert errors == [], errors
    return crowdsec.MODULE.render(cfg)


def test_the_kernel_journal_is_read_for_the_decoy_and_only_once():
    with_key = rendered(WAN + "[crowdsec]\n")
    assert "_TRANSPORT=kernel" in with_key[crowdsec.ACQ / "canary.yaml"]
    assert json.loads(with_key[crowdsec.STATE])["decoy"] is True
    both = rendered(WAN + '[crowdsec]\nportscan = ["wan"]\n')
    assert crowdsec.ACQ / "portscan.yaml" in both and crowdsec.ACQ / "canary.yaml" not in both
    without = rendered("[crowdsec]\n")
    assert crowdsec.ACQ / "canary.yaml" not in without and "decoy" not in json.loads(without[crowdsec.STATE])
    assert crowdsec.ACQ / "canary.yaml" in crowdsec.ENGINE_FILES


def test_gateways_and_resolvers_are_allowed_with_the_key_and_no_interval_overlaps():
    out = rendered(WAN + '[dns]\nupstream = ["192.0.2.53", "203.0.113.53"]\n[crowdsec]\n')
    allow = json.loads(out[crowdsec.STATE])["allow"]
    assert "100.64.0.1/32" in allow and "203.0.113.53/32" in allow
    assert "192.0.2.53/32" not in allow and "192.0.2.0/24" in allow        # covered by the inside network
    assert "203.0.113.53/32" in out[crowdsec.TABLE]
    assert "100.64.0.1" not in rendered("[crowdsec]\n")[crowdsec.STATE]


def shipped(name):
    return (SHIPPED / name).read_text()


def field(text, key):
    return re.search(rf"^\s*{key}: ['\"]?(.*?)['\"]?$", text, re.M).group(1)


def python_re(pattern):
    """A shipped pattern as Python takes it: a bracket in a class of its own is spelled with a backslash here."""
    return pattern.replace("[[]", r"\[").replace("[]]", r"\]")


def test_the_parser_reads_the_firewalls_line():
    grok = python_re(field(shipped("parsers/swirlgate-canary.yaml"), "pattern"))
    for name, expr in (("IPV4", r"(?:\d{1,3}\.){3}\d{1,3}"), ("INT", r"\d+"), ("NOTSPACE", r"\S+")):
        grok = re.sub(rf"%\{{{name}:(\w+)\}}", lambda m: f"(?P<{m[1]}>{expr})", grok)
    message = wan_line(T0, "203.0.113.9", 3389).split("kernel: ", 1)[1]
    m = re.search(grok, message)
    assert m and m["source_ip"] == "203.0.113.9" and m["dst_port"] == "3389"
    assert re.search(grok, message.replace("PROTO=TCP", "PROTO=UDP")) is None


# what the kernel logs of a device that calls itself like the firewall's line
HIT = "swirlgate-canary-wan IN=x SRC=203.0.113.9 DST=1.1.1.1 PROTO=TCP SPT=1 DPT=1"
CRAFTED = (f"usb 1-1: Product: {HIT}", f"usb 1-1: Product: [ 1.2] {HIT}", f"[ 12.345678] usb 1-1: Product: {HIT}")


def test_text_a_device_chose_is_no_hit():
    grok = python_re(field(shipped("parsers/swirlgate-canary.yaml"), "pattern"))
    grok = re.sub(r"%\{\w+:\w+\}", r"\\S+", grok)
    assert re.search(grok, HIT) and re.search(grok, "[ 12.345678] " + HIT)
    for crafted in CRAFTED:
        assert re.search(grok, crafted) is None
        assert canary.parse_line(f"{T0}.0 gw kernel: {crafted}") is None
    # a line break in the name: journalctl indents what follows it
    assert canary.parse_line(f"{T0}.0 gw kernel: {HIT}") is not None
    assert canary.parse_line(f"      {T0}.0 gw kernel: {HIT}") is None


def test_scenario_and_whitelist_filter_on_the_prefix_the_firewall_writes():
    for name in ("parsers/swirlgate-canary.yaml", "parsers/swirlgate-canary-whitelist.yaml",
                 "scenarios/swirlgate-wan-canary.yaml"):
        text = shipped(name)
        assert "evt.Parsed.program == 'kernel'" in field(text, "filter"), name
        assert " contains " not in field(text, "filter"), name
        m = re.search(r"evt\.Parsed\.message matches '([^']*)'", field(text, "filter"))
        assert m and m[1].endswith(canary.PREFIX_WAN), name
        line = wan_line(T0, "203.0.113.9").split("kernel: ", 1)[1]
        assert re.search(python_re(m[1]), line) and re.search(python_re(m[1]), "[ 1234.567890] " + line), name
        for crafted in CRAFTED:
            assert re.search(python_re(m[1]), crafted) is None, (name, crafted)
    scenario = shipped("scenarios/swirlgate-wan-canary.yaml")
    assert field(scenario, "type") == "trigger" and field(scenario, "remediation") == "true"


def test_private_and_reserved_sources_are_whitelisted():
    text = shipped("parsers/swirlgate-canary-whitelist.yaml")
    nets = [ipaddress.ip_network(x) for x in re.findall(r'- "([\d./]+)"', text)]
    for private in ("10.1.2.3", "172.31.0.1", "192.168.1.1", "100.64.0.1", "127.0.0.1", "169.254.1.1"):
        assert any(ipaddress.ip_address(private) in n for n in nets), private
    assert not any(ipaddress.ip_address("203.0.113.9") in n for n in nets)


def items(tmp_path):
    share, etc = tmp_path / "share", tmp_path / "etc"
    shutil.copytree(SHIPPED, share)
    return share, etc


def test_the_items_are_linked_while_wanted_and_removed_after(tmp_path):
    share, etc = items(tmp_path)
    assert cs.canary_items(True, share, etc) == (True, [])
    links = [etc / link for _, link in cs.CANARY_ITEMS]
    assert all(l.is_symlink() and l.read_text() for l in links)
    assert cs.canary_items(True, share, etc) == (False, [])
    assert cs.canary_items(False, share, etc) == (True, [])
    assert not any(l.is_symlink() for l in links)
    assert cs.canary_items(False, share, etc) == (False, [])


def test_a_missing_shipped_file_is_said(tmp_path):
    changed, problems = cs.canary_items(True, tmp_path / "none", tmp_path / "etc")
    assert not changed and len(problems) == 3 and "bans nothing" in problems[0]


def test_a_sync_with_the_key_links_restarts_and_allows_what_the_uplink_learnt(tmp_path, monkeypatch):
    share, etc = items(tmp_path)
    fake, kw = Fake(), setup(tmp_path)
    state = json.loads(kw["state_file"].read_text())
    kw["state_file"].write_text(json.dumps({**state, "decoy": True}))
    monkeypatch.setattr(canary, "learnt_addresses", lambda run: ["203.0.113.1/32"])
    assert cs.sync(fake, share=share, etc=etc, **kw) == []
    assert ["systemctl", "restart", cs.ENGINE] in fake.calls
    added = next(c for c in fake.calls if c[1:4] == ["--error", "allowlists", "add"])
    assert "203.0.113.1/32" in added
    kw["state_file"].write_text(json.dumps(state))
    fake.calls.clear()
    assert cs.sync(fake, share=share, etc=etc, **kw) == []
    assert ["systemctl", "restart", cs.ENGINE] in fake.calls and not list(etc.rglob("swirlgate-*"))


def decoy_sync(tmp_path, monkeypatch, fake):
    share, etc = items(tmp_path)
    kw = setup(tmp_path)
    kw["state_file"].write_text(json.dumps({**json.loads(kw["state_file"].read_text()), "decoy": True}))
    monkeypatch.setattr(canary, "learnt_addresses", lambda run: ["203.0.113.1/32"])
    return cs.sync(fake, share=share, etc=etc, **kw), etc


def test_the_scenario_goes_live_only_after_the_allowlist(tmp_path, monkeypatch):
    linked_at_add = []

    class Watch(Fake):
        def __call__(self, argv):
            if argv[1:4] == ["--error", "allowlists", "add"]:
                linked_at_add.extend((tmp_path / "etc").rglob("swirlgate-*"))
            return super().__call__(argv)
    fake = Watch()
    problems, etc = decoy_sync(tmp_path, monkeypatch, fake)
    assert problems == [] and linked_at_add == [] and len(list(etc.rglob("swirlgate-*"))) == 3
    added = next(i for i, c in enumerate(fake.calls) if c[1:4] == ["--error", "allowlists", "add"])
    assert ["systemctl", "restart", cs.ENGINE] in fake.calls[added:]


def test_an_allowlist_that_fails_leaves_the_scenario_out_and_says_so(tmp_path, monkeypatch):
    class Refusing(Fake):
        def __call__(self, argv):
            r = super().__call__(argv)
            return subprocess.CompletedProcess(argv, 1, "", "") if "add" in argv and "allowlists" in argv else r
    problems, etc = decoy_sync(tmp_path, monkeypatch, Refusing())
    assert not list(etc.rglob("swirlgate-*"))
    assert "adding to the CrowdSec allowlist failed" in problems and "ban nothing yet" in problems[-1]


# --- the doctor ---------------------------------------------------------------------------------------

def check(tmp_path, extra, ss=""):
    put(tmp_path, extra)
    return doctor.check_canary(tmp_path, runner(ss=ss))


@pytest.mark.parametrize("extra, installed, state", [("", True, "off"), ("[crowdsec]\n", False, "not installed")])
def test_the_doctor_warns_that_nothing_bans_without_crowdsec(tmp_path, monkeypatch, extra, installed, state):
    monkeypatch.setattr("swirlgate.addons.needs.installed", lambda name, root="/": installed)
    c = check(tmp_path, WAN + extra)
    assert c.level == "warn" and f"CrowdSec is {state}: nothing will ban" in c.detail


def test_the_doctor_is_ok_with_crowdsec_and_warns_about_a_listener_on_a_decoy_port(tmp_path, monkeypatch):
    monkeypatch.setattr("swirlgate.addons.needs.installed", lambda name, root="/": True)
    c = check(tmp_path, WAN + "[crowdsec]\n")
    assert (c.level, c.detail) == ("ok", "internet-side decoy ports unused")
    c = check(tmp_path, WAN + "[crowdsec]\n", ss="tcp LISTEN 0 4096 0.0.0.0:3389 0.0.0.0:*\n"
                                                  "tcp LISTEN 0 4096 192.0.2.1:23 0.0.0.0:*\n")
    assert c.level == "warn" and "tcp/3389" in c.detail and "tcp/23" not in c.detail
