"""The Unbound add-on: [unbound] → its config, dnsmasq's one upstream, what is refused next to it, its state for the
console and the doctor, and the pieces of its units that a mistake would break without a word."""
import ipaddress
import json
import re
import shlex
import struct
import subprocess
from pathlib import Path

import pytest

from swirlgate import apply, config, doctor, priv
from swirlgate.addons import REGISTRY, install, unbound_status
from swirlgate.apply import ApplyError, Paths
from swirlgate.modules import all_modules, dhcp, unbound
from tests.golden_util import assert_same, golden
from tests.test_addons import Runner

SYSTEMD = Path(__file__).resolve().parent.parent / "packaging/systemd"
BASE = """
[[port]]
name = "lan1"
mac = "02:00:00:00:00:01"
[[port]]
name = "lan2"
mac = "02:00:00:00:00:02"
[[network]]
name = "wan"
ports = ["lan1"]
proto = "dhcp"
zone = "wan"
[[network]]
name = "lab"
ports = ["lan2"]
proto = "static"
address = "192.168.40.1/24"
zone = "lab"
[[zone]]
name = "wan"
[[zone]]
name = "lab"
input = "accept"
[dhcp.lab]
"""
ON = "[unbound]\nenabled = true\n"
DOH = '[[dns.doh]]\nname = "q"\nurl = "https://dns.example/dns-query"\nip = "192.0.2.53"\n'


def load(extra="", base=BASE):
    cfg, errors = config.loads(base + extra)
    assert errors == []
    return cfg


def problems(extra):
    return [str(e) for e in unbound.MODULE.validate(load(extra))]


# --- config ----------------------------------------------------------------------------------------------------------

def test_on_off_and_absent_are_all_valid():
    for extra in ("", ON, "[unbound]\n", "[unbound]\nenabled = false\n"):
        assert problems(extra) == []


@pytest.mark.parametrize("extra, said", [
    ("[unbound]\nenabled = 1\n", "unbound.enabled: true or false"),
    ("[unbound]\nport = 53\n", "unbound.port: unknown key"),
])
def test_each_mistake_on_its_path(extra, said):
    assert problems(extra) == [said]


def test_a_forwarder_next_to_it_is_refused_with_both_named():
    (doh,) = problems(ON + DOH)
    assert doh.startswith("unbound.enabled: ") and "[[dns.doh]]" in doh and "switch Unbound off" in doh
    (plain,) = problems(ON + '[dns]\nupstream = ["192.0.2.53"]\n')
    assert plain.startswith("unbound.enabled: ") and "[dns] upstream" in plain and "switch Unbound off" in plain
    assert len(problems(ON + '[dns]\nupstream = ["192.0.2.53"]\n' + DOH)) == 2


@pytest.mark.parametrize("other, named", [
    ('[[wireguard]]\nname = "wg0"\naddress = "198.51.100.1/24"\nzone = "lab"\nlisten_port = 5335\n', "[[wireguard]] 'wg0'"),
    ('[openvpn]\nzone = "lab"\nnetwork = "198.51.100.0/24"\nport = 5335\n', "[openvpn]"),
    ('[openvpn]\nzone = "lab"\nnetwork = "198.51.100.0/24"\nport = 5335\nproto = "tcp"\n', "[openvpn]"),
])
def test_a_vpn_server_on_its_port_is_refused_with_both_named(other, named):
    (said,) = problems(ON + other)
    assert said.startswith("unbound.enabled: Unbound listens on port 5335") and named in said
    assert problems(other) == [] and problems(ON + other.replace("5335", "5336")) == []


def test_switched_off_it_stands_next_to_either():
    assert problems("[unbound]\nenabled = false\n[dns]\nupstream = [\"192.0.2.53\"]\n" + DOH) == []


def test_the_section_survives_a_round_trip():
    cfg, errors = config.loads(config.dumps(load(ON)))
    assert errors == [] and unbound.on(cfg)


# --- render ----------------------------------------------------------------------------------------------------------

def test_golden():
    assert_same(unbound.MODULE.render(load(ON)), golden("unbound", "/run/swirlgate/unbound/"))


def test_nothing_without_the_section_or_with_it_off():
    assert unbound.MODULE.render(load()) == {}
    assert unbound.MODULE.render(load("[unbound]\nenabled = false\n")) == {}


def conf(extra="", base=BASE):
    return unbound.MODULE.render(load(ON + extra, base))[unbound.CONF]


def test_it_listens_on_the_loopback_only_and_has_no_control_channel():
    text = conf()
    assert re.findall(r"^\s+interface: (.+)$", text, re.M) == ["127.0.0.1"]
    assert re.findall(r"^\s+access-control: (.+)$", text, re.M) == ["127.0.0.0/8 allow"]
    assert "control-enable: no" in text and "forward-" not in text


def test_ipv6_is_used_only_with_an_ipv6_uplink():
    assert "do-ip6: no\n" in conf()
    assert "do-ip6: yes\n" in conf(base=BASE.replace('proto = "dhcp"', 'proto = "dhcp"\nipv6 = "dhcpv6"'))


def test_the_time_servers_names_resolve_whatever_the_clock_says():
    names = re.compile(r'domain-insecure: "(.+)"')
    assert names.findall(conf()) == ["pool.ntp.org"]
    ntp = '[ntp]\nservers = ["time.example.net", "192.0.2.123", "0.example.pool.ntp.org"]\n'
    assert names.findall(conf(ntp)) == ["pool.ntp.org", "time.example.net"]


def test_no_inside_address_is_asked_for_a_name_of_the_internet():
    """The owner of a domain writes its name servers' addresses: with one of these the box would send queries to a device
    behind it, or to itself, where dnsmasq hands them back to Unbound."""
    nets = [ipaddress.ip_network(n) for n in re.findall(r"^\s+do-not-query-address: (.+)$", conf(), re.M)]
    for inside in ("192.168.40.1", "192.168.10.5", "10.1.2.3", "172.31.0.1", "100.64.0.1", "169.254.1.1", "0.0.0.0", "fe80::1",
                   "fd00::53", "::ffff:192.168.10.5"):
        assert any(ipaddress.ip_address(inside) in n for n in nets), inside
    for outside in ("198.41.0.4", "9.9.9.9", "172.32.0.1", "100.128.0.1", "2001:503:ba3e::2:30"):
        assert not any(ipaddress.ip_address(outside) in n for n in nets), outside
    assert "do-not-query-localhost" not in conf()                           # yes is Unbound's default


def test_the_boxs_own_public_addresses_are_not_asked_and_its_neighbours_are():
    base = BASE.replace('address = "192.168.40.1/24"',
                        'address = "203.0.113.1/24"\nipv6 = "static"\naddress6 = "2001:db8:1::1/64"')
    text = conf('[[wireguard]]\nname = "wg0"\naddress = "198.51.100.1/24"\nzone = "lab"\n', base)
    own = re.findall(r"^\s+do-not-query-address: (.+)$", text, re.M)[len(unbound.NOT_ASKED):]
    assert own == ["203.0.113.1", "2001:db8:1::1", "198.51.100.1"]          # an owner's own name server may be beside it


def test_a_time_server_that_is_a_whole_top_level_domain_is_refused():
    """domain-insecure covers everything below the name: "org" would end validation for half the internet."""
    (said,) = problems(ON + '[ntp]\nservers = ["time.example.org", "org"]\n')
    assert said.startswith("unbound.enabled: [ntp] servers names 'org'")
    assert problems('[ntp]\nservers = ["org"]\n') == []
    assert problems(ON + '[ntp]\nservers = ["example.org", "192.0.2.123"]\n') == []


# --- dnsmasq ---------------------------------------------------------------------------------------------------------

POLICY = '[[dns.policy]]\nname = "kids"\nnetworks = ["lab"]\nblock = ["ads.example"]\n'


def test_it_is_dnsmasqs_only_upstream_and_a_policys_too():
    out = dhcp.MODULE.render(load(ON + POLICY))
    assert len(out) == 2
    for text in out.values():
        assert re.findall(r"^server=(.+)$", text, re.M) == ["127.0.0.1#5335"]
        assert "no-resolv\n" in text and "resolv-file=" not in text and "servers-file=" not in text


def test_the_rest_of_dnsmasqs_config_is_the_same_with_and_without_it():
    more = ('[dns]\nnxdomain = ["resolver.arpa"]\nrebind_domains = ["example.org"]\n[[dns.feed]]\nname = "ads"\n'
            'url = "https://lists.example/ads.txt"\n[[dns_record]]\nname = "nas.lan"\nip = "192.168.40.9"\n')

    def lines(extra):
        text = dhcp.MODULE.render(load(extra + more))[dhcp.PATH]
        return [ln for ln in text.splitlines() if not ln.startswith(("server=", "no-resolv", "resolv-file="))]
    assert lines(ON) == lines("")


def test_switching_it_off_gives_the_uplinks_servers_back():
    off = dhcp.MODULE.render(load("[unbound]\nenabled = false\n"))
    assert off == dhcp.MODULE.render(load())
    assert f"resolv-file={dhcp.UPLINK_RESOLV}" in off[dhcp.PATH]


# --- apply -----------------------------------------------------------------------------------------------------------

def test_it_is_registered_and_started_before_dnsmasq():
    names = [m.name for m in all_modules()]
    assert names.index("unbound") < names.index("dhcp")
    order = apply.FALLBACK_FIRST                    # a boot fallback brings DNS back with the network
    assert order.index("unbound") < order.index("dhcp")


def test_reload_restarts_or_stops_and_leaves_others_alone():
    (cmd,) = unbound.MODULE.reload({unbound.CONF})
    assert cmd[:2] == ["sh", "-c"] and f"[ -f {unbound.CONF} ]" in cmd[2]
    assert f"restart {unbound.UNIT}" in cmd[2] and f"stop {unbound.UNIT}" in cmd[2]
    assert unbound.MODULE.reload({dhcp.PATH}) == []


def check(run):
    apply.check(unbound.MODULE.render(load(ON)), run)


def test_apply_asks_unbound_whether_it_takes_the_file():
    seen = []

    def run(argv):
        seen.append((argv[0], Path(argv[1]).read_text()))
        return subprocess.CompletedProcess(argv, 0, "", "")
    check(run)
    ((program, text),) = seen
    # the root key's own copy is made at the unit's start: the check is given the file that is there before
    assert program == "unbound-checkconf" and unbound.PACKAGED_ANCHOR in text and unbound.ANCHOR not in text


def test_apply_refuses_a_file_unbound_refuses_and_a_box_without_it():
    with pytest.raises(ApplyError, match="unbound refused its config:\nsyntax error"):
        check(lambda argv: subprocess.CompletedProcess(argv, 1, "", "syntax error"))

    def absent(argv):
        raise FileNotFoundError(argv[0])
    with pytest.raises(ApplyError, match="install the Unbound add-on first"):
        check(absent)


# --- the add-on ------------------------------------------------------------------------------------------------------

def test_the_install_masks_debians_units_first_and_takes_the_root_key_with_it():
    run = Runner()
    install.install("unbound", run)
    apt = run.index("install --no-install-recommends unbound dns-root-data")
    for unit in ("unbound.service", "unbound-resolvconf.service"):
        assert run.calls.index(["systemctl", "mask", unit]) < apt
    assert ["systemctl", "enable", "swirlgate-unbound.service"] in run.calls
    assert ["systemctl", "enable", "--now", "swirlgate-unbound-clock.timer"] in run.calls
    assert REGISTRY["unbound"].page == "/dns"


def ask(paths, *argv, capsys):
    run = Runner(installed=False)
    code = priv.main(list(argv), paths, run, staged=paths.root / "staged.toml")
    return code, json.loads(capsys.readouterr().out.strip().splitlines()[-1]), run


@pytest.mark.parametrize("where", ["running", "on trial"])
def test_it_is_not_removed_while_the_box_resolves_with_it(tmp_path, capsys, where):
    paths = Paths(tmp_path)
    target = paths.running if where == "running" else paths.pending
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(BASE + ON)
    code, out, run = ask(paths, "addon-remove", "unbound", capsys=capsys)
    assert code == 2 and where in out["error"] and "[unbound] enabled" in out["error"]
    assert run.calls == []                                                  # nothing was stopped on the way


@pytest.mark.parametrize("text", [None, BASE, BASE + "[unbound]\nenabled = false\n", "[broken\n"])
def test_it_is_removed_when_nothing_uses_it(tmp_path, capsys, text):
    paths = Paths(tmp_path)
    paths.running.parent.mkdir(parents=True)
    if text is not None:
        paths.running.write_text(text)
    code, out, run = ask(paths, "addon-remove", "unbound", capsys=capsys)
    assert code == 0 and out["installed"] is False
    assert ["systemctl", "unmask", "unbound.service"] in run.calls


def test_the_other_add_ons_are_removed_as_before(tmp_path):
    running = tmp_path / "swirlgate.toml"
    running.write_text("[suricata]\nenabled = true\n[openvpn]\n")
    assert install.removal_blocked("suricata", running) is None and install.removal_blocked("openvpn", running) is None


# --- the units -------------------------------------------------------------------------------------------------------

def unit(name):
    return (SYSTEMD / name).read_text()


def test_the_unit_shows_unbound_the_rendered_file_where_its_apparmor_profile_lets_it_read():
    text = unit("swirlgate-unbound.service")
    assert f"BindReadOnlyPaths={unbound.DIR}:/etc/unbound\n" in text
    assert f"-c /etc/unbound/{unbound.CONF.name}\n" in text
    assert f"ConditionPathExists={unbound.CONF}\n" in text
    assert unbound.ANCHOR == "/var/lib/unbound/root.key" and "StateDirectory=unbound\n" in text


def seed(tmp_path, own=None, shipped="shipped", shipped_newer=False):
    """The unit's step that puts the root key in place, run on a tree of its own. Returns the key afterwards."""
    line = next(x for x in unit("swirlgate-unbound.service").splitlines() if "root.key" in x and x.startswith("ExecStartPre="))
    argv = shlex.split(line.split("=", 1)[1].replace("$$", "$"))
    key, packaged = tmp_path / "root.key", tmp_path / "packaged.key"
    packaged.write_text(shipped)
    if own is not None:
        key.write_text(own)
        import os
        os.utime(key, (1000, 1000))
        os.utime(packaged, (2000, 2000) if shipped_newer else (500, 500))
    argv[-1] = argv[-1].replace(unbound.ANCHOR, str(key)).replace(unbound.PACKAGED_ANCHOR, str(packaged))
    # in the place of Unbound's own check: it is given the unit's config and refuses a key file it cannot read
    check = tmp_path / "checkconf"
    check.write_text(f'#!/bin/sh\n[ "$*" = /etc/unbound/unbound.conf ] && ! grep -q damaged {key}\n')
    check.chmod(0o755)
    argv[-1] = argv[-1].replace("/usr/sbin/unbound-checkconf", str(check))
    subprocess.run(argv, check=True, timeout=10)
    assert sorted(p.name for p in tmp_path.iterdir()) == ["checkconf", "packaged.key", "root.key"]
    return key.read_text()


def test_the_root_key_is_seeded_kept_and_renewed(tmp_path):
    cases = {"first": ({}, "shipped"), "own": ({"own": "tracked"}, "tracked"),
             "empty": ({"own": ""}, "shipped"),                             # a power cut left nothing in it
             "damaged": ({"own": "damaged"}, "shipped"),                    # Unbound would never start on it
             "stale": ({"own": "tracked", "shipped_newer": True}, "shipped")}
    for name, (kw, want) in cases.items():
        (tmp_path / name).mkdir()
        assert seed(tmp_path / name, **kw) == want, name


def test_its_memory_is_limited_well_above_its_caches():
    text = conf()
    caches = sum(int(re.search(rf"{key}: (\d+)m\n", text)[1]) for key in ("msg-cache-size", "rrset-cache-size"))
    limit = int(re.search(r"^MemoryMax=(\d+)M$", unit("swirlgate-unbound.service"), re.M)[1])
    assert caches == 48 and limit == 256 and "Restart=on-failure\n" in unit("swirlgate-unbound.service")


def test_what_a_device_can_make_it_write_to_the_journal_is_limited():
    text = unit("swirlgate-unbound.service").split("[Service]", 1)[1]
    assert "\nLogRateLimitIntervalSec=30s\n" in text and "\nLogRateLimitBurst=200\n" in text


def test_a_jump_of_the_clock_restarts_unbound_only_where_it_runs():
    assert "OnClockChange=yes\n" in unit("swirlgate-unbound-clock.timer")
    assert "Unit=swirlgate-unbound-clock.service\n" in unit("swirlgate-unbound-clock.timer")
    assert "systemctl try-restart swirlgate-unbound.service\n" in unit("swirlgate-unbound-clock.service")


# --- its state -------------------------------------------------------------------------------------------------------

def reply(qid=7, flags=0x81A0, answers=1):
    return struct.pack(">HHHHHH", qid, flags, 1, answers, 0, 0)


@pytest.mark.parametrize("data, answered, validated, said", [
    (reply(), True, True, None),
    (reply(flags=0x8180), True, False, "without having validated"),
    (reply(flags=0x8182, answers=0), False, False, "could not validate"),
    (reply(flags=0x81A3, answers=0), False, False, "no address"),
    (reply(answers=0), False, False, "no address"),
    (reply(qid=8), False, False, "not an answer"),
    (reply(flags=0x0120), False, False, "not an answer"),
    (b"short", False, False, "not an answer"),
])
def test_an_answer_is_read_for_what_it_proves(data, answered, validated, said):
    a, v, error = unbound_status.verdict(data, 7)
    assert (a, v) == (answered, validated) and (error is None if said is None else said in error)


class Sock:
    def __init__(self, data=b"", error=None):
        self.data, self.error, self.sent, self.peer, self.closed = data, error, b"", None, False

    def __call__(self, *_):
        return self

    def settimeout(self, _):
        pass

    def connect(self, peer):
        self.peer = peer

    def send(self, data):
        self.sent = data

    def recvfrom(self, _):
        if self.error:
            raise self.error
        return self.data, self.peer

    def close(self):
        self.closed = True


def test_the_probe_asks_unbound_itself_whether_it_validated():
    s = Sock(reply())
    out = unbound_status.probe(sock=s, qid=7)
    assert out["answered"] and out["validating"] and out["error"] is None and s.closed
    assert s.peer == ("127.0.0.1", 5335) and struct.unpack(">H", s.sent[2:4])[0] == 0x0120


def test_a_probe_without_an_answer_says_why():
    s = Sock(error=TimeoutError("timed out"))
    out = unbound_status.probe(sock=s)
    assert out == {"answered": False, "validating": False, "ms": None, "error": "timed out"} and s.closed


LOG = """\
[1] unbound[9:0] info: start of service (unbound 1.26.3).
[2] unbound[9:0] info: validation failure <old.example. A IN>: signature expired
[3] unbound[9:0] info: server stats for thread 0: 900 queries, 800 answers from cache, 100 recursions, 0 prefetch, 0 rejected by ip ratelimiting
[4] unbound[9:0] info: start of service (unbound 1.26.3).
[5] unbound[9:0] info: validation failure <bad.example. A IN>: no keys have a DS with algorithm ECDSAP256SHA256 from 192.0.2.1
[6] unbound[9:0] error: SERVFAIL <gone.example. AAAA IN>: all servers for this domain failed, at zone gone.example.
[7] unbound[9:0] info: server stats for thread 0: 5 queries, 1 answers from cache, 4 recursions, 0 prefetch, 0 rejected by ip ratelimiting
[8] unbound[9:0] info: server stats for thread 0: requestlist max 7 avg 2 exceeded 0 jostled 0
[9] unbound[9:0] error: SERVFAIL <bad.example. A IN>: exceeded the maximum nameserver nxdomains
"""


def log_run(text, code=0):
    return lambda argv: subprocess.CompletedProcess(argv, code, text, "")


def test_the_log_since_the_last_start_gives_the_totals_and_the_last_failures():
    out = unbound_status.from_log(log_run(LOG))
    assert (out["queries"], out["cached"]) == (5, 1)
    assert [(f["name"], f["type"]) for f in out["failures"]] == [("bad.example", "A"), ("gone.example", "AAAA")]
    assert out["failures"][0]["reason"].startswith("exceeded")             # the newest reason of a name that failed twice


def test_the_failures_are_few_and_printable():
    text = "".join(f"[1] unbound[9:0] error: SERVFAIL <n{i}.example. A IN>: why\x1b[31m {'x' * 900}\n" for i in range(9))
    rows = unbound_status.from_log(log_run(text))["failures"]
    assert [r["name"] for r in rows] == [f"n{i}.example" for i in (8, 7, 6, 5, 4)]
    assert all("\x1b" not in r["reason"] and len(r["reason"]) <= 200 for r in rows)


def test_a_log_that_cannot_be_read_says_nothing():
    nothing = {"queries": None, "cached": None, "failures": []}
    assert unbound_status.from_log(log_run("", 1)) == nothing

    def absent(argv):
        raise FileNotFoundError(argv[0])
    assert unbound_status.from_log(absent) == nothing and unbound_status.active(absent) is False


def test_a_stopped_unit_is_not_asked():
    out = unbound_status.status(log_run("", 3), probe=lambda: pytest.fail("no query to a unit that is down"))
    assert out["active"] is False and "not running" in out["error"] and out["failures"] == []


# --- the doctor ------------------------------------------------------------------------------------------------------

GOOD = {"answered": True, "validating": True, "ms": 12, "error": None}


def doc(tmp_path, extra=ON, active=True, probe=GOOD):
    f = tmp_path / "etc/swirlgate/swirlgate.toml"
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(BASE + extra)
    return doctor.check_unbound(tmp_path, log_run("", 0 if active else 3), lambda: probe)


def test_doctor_is_quiet_while_it_is_off(tmp_path):
    assert doctor.check_unbound(tmp_path, log_run("")).level == "skip"
    assert doc(tmp_path, "").level == "skip" and doc(tmp_path, "[unbound]\nenabled = false\n").level == "skip"


def test_doctor_says_that_it_answers_and_validates(tmp_path):
    c = doc(tmp_path)
    assert c.level == "ok" and "validated in 12 ms" in c.detail


@pytest.mark.parametrize("kw, said, fix", [
    ({"active": False}, "not running", "journalctl"),
    ({"probe": GOOD | {"answered": False, "validating": False, "error": "timed out"}}, "timed out", "clock"),
    ({"probe": GOOD | {"answered": False, "validating": False, "error": "x"}}, "no valid answer",
     "rm /var/lib/unbound/root.key; systemctl restart swirlgate-unbound"),
    ({"probe": GOOD | {"validating": False, "error": "x"}}, "DNSSEC is not checked", "restart"),
])
def test_doctor_warns_with_the_way_out(tmp_path, kw, said, fix):
    c = doc(tmp_path, **kw)
    assert c.level == "warn" and said in c.detail and fix in c.fix


def test_doctor_does_not_miss_a_forwarder_and_knows_the_port(tmp_path):
    doc(tmp_path)
    c = doctor.check_dns_servers(tmp_path)
    assert c.level == "ok" and "Unbound" in c.detail

    def listen(address):
        out = f'udp UNCONN 0 0 {address}:5335 0.0.0.0:* users:(("unbound",pid=1,fd=3))\n'
        return doctor.check_listen(log_run(out), True, tmp_path)
    assert listen("127.0.0.1").level == "ok"
    assert listen("0.0.0.0").level == "warn"


def test_doctor_names_a_restricted_uplink_that_would_not_carry_the_queries(tmp_path):
    from tests.test_multiwan_restricted import site
    f = tmp_path / "etc/swirlgate/swirlgate.toml"
    f.parent.mkdir(parents=True)

    def verdict(rules):
        f.write_text(site() + rules + ON)
        assert config.load(f)[1] == []
        return doctor.check_unbound(tmp_path, log_run(""), lambda: GOOD)
    c = verdict("")
    assert c.level == "warn" and "wan2" in c.detail and "dest_port" in c.fix
    rule = '[[multiwan.rule]]\nname = "dns"\nproto = "udp"\ndest_port = "53"\nuplink = ["wan1", "wan2"]\n'
    assert verdict(rule).level == "ok"
    assert verdict(rule.replace("proto", 'dest = "203.0.113.0/24"\nproto')).level == "warn"     # some servers only
