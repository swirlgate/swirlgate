"""DNS from the uplink — with no [dns] upstream and no DoH, dnsmasq asks the servers the uplink
learnt (networkd's DHCP client, pppd's usepeerdns) instead of nobody."""
import subprocess
import types
from pathlib import Path

import pytest

from swirlgate import config, doctor, uplink_dns
from swirlgate.modules import dhcp, pppoe
from tests.test_doctor import MINIMAL, by_name, hardened_tree, put, runner

REPO = Path(__file__).resolve().parent.parent
CONF = Path("/run/swirlgate/dnsmasq.conf")

LAN = '''
[[port]]
name = "eth1"
mac = "02:00:00:00:00:02"
[[zone]]
name = "lan"
[[network]]
name = "lan"
ports = ["eth1"]
address = "172.16.5.1/23"
zone = "lan"
[dhcp.lan]
'''


def _dnsmasq(extra: str = "") -> list[str]:
    cfg, errors = config.loads(LAN + extra)
    assert errors == []
    return dhcp.MODULE.render(cfg)[CONF].splitlines()


# --- dnsmasq -----------------------------------------------------------------------------------------

def test_no_upstream_reads_the_uplink_file_instead_of_nothing():
    lines = _dnsmasq()
    assert "no-resolv" not in lines
    assert f"resolv-file={uplink_dns.OUT}" in lines
    assert dhcp.UPLINK_RESOLV == uplink_dns.OUT
    assert not any(x.startswith("server=") for x in lines)


def test_upstream_or_doh_keeps_no_resolv():
    for extra in ('[dns]\nupstream = ["100.64.0.1"]\n',
                  '[dns]\n[[dns.doh]]\nname = "q"\nurl = "https://dns.example/dns-query"\nip = "100.64.0.9"\n'):
        lines = _dnsmasq(extra)
        assert "no-resolv" in lines and not any(x.startswith("resolv-file=") for x in lines), extra


def test_the_policy_instances_follow_the_same_rule():
    from tests.test_dns_policy import load
    cfg = load()
    cfg.dns.upstream, cfg.dns.doh = [], []
    lines = dhcp.MODULE.render(cfg)[dhcp.policy_path("strict")].splitlines()
    assert f"resolv-file={uplink_dns.OUT}" in lines and "port=5301" in lines and "no-resolv" not in lines
    cfg.dns.upstream = ["100.64.0.1"]
    assert "no-resolv" in dhcp.MODULE.render(cfg)[dhcp.policy_path("strict")].splitlines()


def test_pppoe_asks_for_the_isps_servers():
    cfg, errors = config.loads('''
[[port]]
name = "lan1"
mac = "02:00:00:00:00:01"
[[zone]]
name = "wan"
[[network]]
name = "wan"
ports = ["lan1"]
proto = "pppoe"
username = "u@isp.example"
zone = "wan"
''')
    assert errors == []
    assert "usepeerdns" in pppoe.MODULE.render(cfg)[pppoe.PATH].splitlines()


# --- the writer --------------------------------------------------------------------------------------

def _tree(tmp_path: Path, links: dict[str, str] = {}, ppp: dict[str, str] = {}) -> Path:
    for name, text in links.items():
        put(tmp_path, f"run/systemd/netif/links/{name}", text)
    put(tmp_path, "run/swirlgate/pppoe.options", "ifname ppp-wan\n")
    for name, text in ppp.items():
        put(tmp_path, f"run/swirlgate/uplink-dns/{name}", text)
    return tmp_path


OURS = "NETWORK_FILE=/run/systemd/network/40-swirlgate-wan.network\n"
DHCP_LINK = "# This is private data. Do not parse.\nADMIN_STATE=configured\nOPER_STATE=routable\n" \
            + OURS + "DNS=100.64.0.53 100.64.0.54\nNTP=\n"


def test_servers_from_networkd_and_ppp(tmp_path):
    _tree(tmp_path, links={"2": "ADMIN_STATE=configured\n", "3": DHCP_LINK},
          ppp={"ppp-wan": "nameserver 198.51.100.1\nnameserver 198.51.100.2\n"})
    assert uplink_dns.servers(tmp_path) == ["198.51.100.1", "198.51.100.2", "100.64.0.53", "100.64.0.54"]


def test_odd_forms_are_cleaned_or_skipped(tmp_path):
    _tree(tmp_path, links={"4": OURS + "DNS=100.64.0.1:5353#dns.example [2001:db8::53]:53 fe80::1%4 127.0.0.1 ::1 "
                                "nonsense 100.64.0.1 2001:db8::54\n"})
    assert uplink_dns.servers(tmp_path) == ["100.64.0.1", "2001:db8::53", "2001:db8::54"]


def test_ifindex_order_not_string_order(tmp_path):
    _tree(tmp_path, links={"10": OURS + "DNS=100.64.0.10\n", "9": OURS + "DNS=100.64.0.9\n"})
    assert uplink_dns.servers(tmp_path) == ["100.64.0.9", "100.64.0.10"]


def test_nothing_learnt_still_writes_a_file(tmp_path):
    assert uplink_dns.servers(tmp_path) == []
    assert uplink_dns.update(tmp_path) is True
    out = tmp_path / "run/swirlgate/uplink-resolv.conf"
    assert out.read_text() == uplink_dns.HEADER + "\n"
    assert oct(out.stat().st_mode & 0o777) == "0o644"


def test_rewritten_only_when_the_list_changes(tmp_path):
    _tree(tmp_path, links={"3": DHCP_LINK})
    assert uplink_dns.update(tmp_path) is True
    out = tmp_path / "run/swirlgate/uplink-resolv.conf"
    assert "nameserver 100.64.0.53\nnameserver 100.64.0.54\n" in out.read_text()
    ino = out.stat().st_ino
    assert uplink_dns.update(tmp_path) is False and out.stat().st_ino == ino     # dnsmasq sees no change
    put(tmp_path, "run/systemd/netif/links/3", OURS + "DNS=100.64.0.99\n")               # a new lease
    assert uplink_dns.update(tmp_path) is True
    assert out.read_text().splitlines()[1:] == ["nameserver 100.64.0.99"]
    assert not list(out.parent.glob("*.tmp"))


# --- the pppd hooks ----------------------------------------------------------------------------------

def _hook(name: str, tmp_path: Path, env: dict[str, str]) -> None:
    """Run the hook with /run/swirlgate pointed at tmp_path (the scripts name the path literally)."""
    script = (REPO / "packaging/ppp" / name).read_text().replace("/run/swirlgate", str(tmp_path / "run/swirlgate"))
    subprocess.run(["sh", "-c", script], env={"PATH": "/usr/bin:/bin", **env}, check=True)


def test_ppp_hooks_write_and_remove_the_servers(tmp_path):
    _tree(tmp_path)
    _hook("swirlgate-uplink-dns-up", tmp_path, {"PPP_IFACE": "ppp-wan", "DNS1": "198.51.100.1", "DNS2": "198.51.100.2"})
    f = tmp_path / "run/swirlgate/uplink-dns/ppp-wan"
    assert f.read_text() == "nameserver 198.51.100.1\nnameserver 198.51.100.2\n"
    assert uplink_dns.servers(tmp_path) == ["198.51.100.1", "198.51.100.2"]
    _hook("swirlgate-uplink-dns-down", tmp_path, {"PPP_IFACE": "ppp-wan"})
    assert not f.exists() and uplink_dns.servers(tmp_path) == []


def test_ppp_hooks_leave_other_ppp_links_alone(tmp_path):
    _hook("swirlgate-uplink-dns-up", tmp_path, {"PPP_IFACE": "ppp0", "DNS1": "198.51.100.1"})
    assert not (tmp_path / "run/swirlgate/uplink-dns").exists()


def test_ppp_up_without_servers_writes_an_empty_file(tmp_path):
    _hook("swirlgate-uplink-dns-up", tmp_path, {"PPP_IFACE": "ppp-wan"})
    assert (tmp_path / "run/swirlgate/uplink-dns/ppp-wan").read_text() == ""


# --- doctor ------------------------------------------------------------------------------------------

def _doctor(tmp_path: Path, extra: str, doh_log: str = ""):
    hardened_tree(tmp_path)
    put(tmp_path, doctor.CONFIG_FILE, MINIMAL + extra)
    return by_name(doctor.run_all(tmp_path, runner(doh_log=doh_log), is_root=True))["dns-servers"]


def test_doctor_no_dhcp_no_forwarder(tmp_path):
    assert _doctor(tmp_path, "").level == "skip"


def test_doctor_warns_when_nothing_was_learnt(tmp_path):
    c = _doctor(tmp_path, "[dhcp.home]\n")
    assert c.level == "warn" and "upstream" in c.fix


def test_doctor_ok_with_learnt_servers(tmp_path):
    put(tmp_path, "run/swirlgate/uplink-resolv.conf", uplink_dns.render(["100.64.0.53"]))
    c = _doctor(tmp_path, "[dhcp.home]\n")
    assert c.level == "ok" and "100.64.0.53" in c.detail


def test_doctor_ok_with_upstream(tmp_path):
    c = _doctor(tmp_path, '[dhcp.home]\n[dns]\nupstream = ["100.64.0.1"]\n')
    assert c.level == "ok" and "100.64.0.1" in c.detail


# --- doctor, DoH ---------------------------------------------------------------------------------------

DOH = '[dhcp.home]\n[dns]\ndoh_fallback = "%s"\nupstream = ["198.51.100.53"]\n' \
      '[[dns.doh]]\nname = "a"\nurl = "https://doh-a.example/dns-query"\nip = "192.0.2.1"\n' \
      '[[dns.doh]]\nname = "b"\nurl = "https://doh-b.example/dns-query"\nip = "192.0.2.2"\n'
START = "Starting swirlgate-doh.service - DoH proxy...\n"
WAIT = "[NOTICE] dnscrypt-proxy is waiting for at least one server to be reachable\n"


def test_doctor_warns_when_the_doh_proxy_reaches_no_server_and_says_what_it_means(tmp_path):
    c = _doctor(tmp_path, DOH % "none", START + WAIT)
    assert c.level == "warn" and "none of its 2" in c.detail
    assert "no name resolves" in c.fix and "block DoH" in c.fix and "another server" in c.fix


def test_doctor_names_the_path_in_use_when_doh_is_down_and_a_fallback_is_set(tmp_path):
    c = _doctor(tmp_path, DOH % "plain", START + WAIT)
    assert c.level == "warn" and "unencrypted" in c.fix and "no name resolves" not in c.fix


def test_doctor_stays_ok_and_counts_when_some_doh_servers_are_reachable(tmp_path):
    c = _doctor(tmp_path, DOH % "none", START + WAIT + "[NOTICE] dnscrypt-proxy is ready - live servers: 1\n")
    assert c.level == "ok" and "1 of 2" in c.detail


def test_a_proxy_that_waited_for_the_uplink_counts_the_servers_it_reached_afterwards(tmp_path):
    """Started before the uplink was up: the proxy says it waits, then names each server it reaches and never
    writes its "ready" line."""
    late = (START + "[2026-01-01 00:00:00] [ERROR] Get \"https://doh-a.example/dns-query\": dial tcp 192.0.2.1:443: connect\n"
            + WAIT + "[2026-01-01 00:00:10] [NOTICE] [a] OK (DoH) - rtt: 4ms\n")
    c = _doctor(tmp_path, DOH % "none", late)
    assert c.level == "ok" and "1 of 2" in c.detail
    c = _doctor(tmp_path, DOH % "none", late + "[2026-01-01 00:00:10] [NOTICE] [b] OK (DoH) - rtt: 37ms\n"
                + "[2026-01-01 00:00:10] [NOTICE] Server with the lowest initial latency: a (rtt: 4ms)\n")
    assert c.level == "ok" and "2 of 2" in c.detail
    # the same server reached twice is one server, and waiting again forgets what was reached before
    again = late + "[2026-01-01 01:00:10] [NOTICE] [a] OK (DoH) - rtt: 5ms\n"
    assert "1 of 2" in _doctor(tmp_path, DOH % "none", again).detail
    assert _doctor(tmp_path, DOH % "none", again + WAIT).level == "warn"


def test_doctor_stays_ok_when_all_doh_servers_are_reachable(tmp_path):
    c = _doctor(tmp_path, DOH % "none", START + "[NOTICE] dnscrypt-proxy is ready - live servers: 2\n")
    assert c.level == "ok" and "2 of 2" in c.detail


def test_a_restart_of_the_doh_unit_forgets_the_earlier_failure(tmp_path):
    c = _doctor(tmp_path, DOH % "none", START + WAIT + "Stopped swirlgate-doh.service\n" + START)
    assert c.level == "ok" and c.detail == "DoH: 2 server(s)"        # nothing said yet: the old answer


def test_doctor_with_an_unreadable_doh_log_keeps_the_old_answer(tmp_path):
    c = _doctor(tmp_path, DOH % "none", "")
    assert c.level == "ok" and c.detail == "DoH: 2 server(s)"


def test_doctor_does_not_look_at_the_doh_log_when_doh_is_off(tmp_path):
    c = _doctor(tmp_path, '[dhcp.home]\n[dns]\nupstream = ["100.64.0.1"]\n', START + WAIT)
    assert c.level == "ok" and "100.64.0.1" in c.detail


# --- edge cases ----------------------------------------------------------------------------------------

def test_only_the_hooks_own_files_count(tmp_path):
    _tree(tmp_path, ppp={"ppp-wan": "nameserver 198.51.100.1\n", ".ppp-wan.tmp": "nameserver 198.51.100.66\n",
                         "other": "nameserver 198.51.100.77\n"})
    assert uplink_dns.servers(tmp_path) == ["198.51.100.1"]


def test_a_rewrite_in_the_same_second_still_moves_the_mtime(tmp_path):
    import os
    _tree(tmp_path, links={"3": OURS + "DNS=100.64.0.1\n"})
    uplink_dns.update(tmp_path)
    out = tmp_path / "run/swirlgate/uplink-resolv.conf"
    first = int(out.stat().st_mtime)
    os.utime(out, (first + 100, first + 100))          # as if the first write were "later" than now
    put(tmp_path, "run/systemd/netif/links/3", OURS + "DNS=100.64.0.2\n")
    assert uplink_dns.update(tmp_path) is True
    assert int(out.stat().st_mtime) == first + 101


def test_switching_between_upstream_and_uplink_restarts_dnsmasq():
    cfg, _ = config.loads(LAN)
    a = dhcp.MODULE.render(cfg)[CONF]
    cfg2, _ = config.loads(LAN + '[dns]\nupstream = ["100.64.0.1"]\n')
    assert a != dhcp.MODULE.render(cfg2)[CONF]
    assert any("swirlgate-dnsmasq" in " ".join(c) for c in dhcp.MODULE.reload({CONF}))


def test_units_and_packaging():
    unit = (REPO / "packaging/systemd/swirlgate-uplink-dns.service").read_text()
    path = (REPO / "packaging/systemd/swirlgate-uplink-dns.path").read_text()
    dnsmasq = (REPO / "packaging/systemd/swirlgate-dnsmasq.service").read_text()
    deb = (REPO / "packaging/build-deb.sh").read_text()
    assert "StartLimitIntervalSec=0" in unit
    assert "PathChanged=/run/systemd/netif/links" in path and "PathChanged=/run/swirlgate/uplink-dns" in path
    assert "Unit=swirlgate-uplink-dns.service" in path and "Before=swirlgate-dnsmasq.service" in path
    assert "Wants=swirlgate-uplink-dns.path" in dnsmasq and "swirlgate.uplink_dns" in dnsmasq
    for f in ("/etc/ppp/ip-up.d/swirlgate-uplink-dns", "/etc/ppp/ip-down.d/swirlgate-uplink-dns"):
        assert f'"$ROOT{f}"' in deb and f + "\\n" in deb


def test_links_swirlgate_does_not_run_are_ignored(tmp_path):
    """A link another network manager configured (netplan, say) is ignored even when it carries DNS servers."""
    _tree(tmp_path, links={"2": "NETWORK_FILE=/run/systemd/network/10-netplan-eth0.network\nDNS=192.0.2.1\n",
                           "3": "DNS=192.0.2.2\n",
                           "4": "NETWORK_FILE=/etc/systemd/network/40-swirlgate-wan.network.d/x\nDNS=192.0.2.3\n",
                           "5": DHCP_LINK})
    assert uplink_dns.servers(tmp_path) == ["100.64.0.53", "100.64.0.54"]


# --- road warriors ask the box for names --------------------------------------

WG = LAN + '''
[[zone]]
name = "wg_rw"
[[zone]]
name = "wg_exit"
[[wireguard]]
name = "wg0"
address = "10.9.0.1/24"
zone = "wg_rw"
listen_port = 51820
[[wireguard]]
name = "wg1"
address = "10.8.0.7/24"
zone = "wg_exit"
[[rule]]
name = "rw-dns"
src = "wg_rw"
proto = "udp"
dest_port = "53"
target = "accept"
'''


def test_dnsmasq_answers_on_a_wireguard_zone_the_firewall_lets_dns_in_from():
    cfg, errors = config.loads(WG)
    assert errors == [], errors
    lines = dhcp.MODULE.render(cfg)[CONF].splitlines()
    assert "interface=wg0" in lines and "no-dhcp-interface=wg0" in lines
    assert "interface=wg1" not in lines                    # no DNS rule from wg_exit: not answered there


def test_port_specs():
    assert dhcp._port_in("53", 53) and dhcp._port_in("53,67", 53) and dhcp._port_in("50-60", 53)
    assert not dhcp._port_in("80,443", 53) and dhcp._port_in(None, 53)


def test_an_apply_keeps_the_uplinks_dns_files(tmp_path):
    """An apply removes what it did not render from /run/swirlgate, but not the uplink's DNS servers or pppd's
    hook files: without them a DHCP uplink with no DoH would have no DNS."""
    from swirlgate import apply
    put(tmp_path, "run/swirlgate/uplink-resolv.conf", uplink_dns.render(["100.64.0.53"]))
    put(tmp_path, "run/swirlgate/uplink-dns/ppp-wan", "nameserver 198.51.100.1\n")
    put(tmp_path, "run/swirlgate/stale.conf", "x\n")                      # a rendered file no longer wanted
    paths = apply.Paths(tmp_path)
    apply.install({}, paths)
    assert (tmp_path / "run/swirlgate/uplink-resolv.conf").exists()
    assert (tmp_path / "run/swirlgate/uplink-dns/ppp-wan").exists()
    assert not (tmp_path / "run/swirlgate/stale.conf").exists()


class _Systemctl:
    """Stands in for subprocess.run: answers `systemctl show` with a state and records every call."""
    def __init__(self, state: str):
        self.state, self.calls = state, []

    def __call__(self, argv, **kw):
        self.calls.append(argv)
        return types.SimpleNamespace(stdout=self.state if argv[1] == "show" else "", returncode=0)


def test_a_running_dnsmasq_gets_the_signal_on_its_main_process_only():
    run = _Systemctl("active\nrunning\n")
    assert uplink_dns.tell_dnsmasq(run) is True
    assert run.calls[-1] == ["systemctl", "kill", "--kill-whom=main", "--signal=HUP", "swirlgate-dnsmasq.service"]


@pytest.mark.parametrize("state", ["activating\nstart-pre\n", "activating\nstart-post\n", "inactive\ndead\n",
                                   "activating\nauto-restart\n", "failed\nfailed\n", ""])
def test_a_dnsmasq_that_is_not_up_yet_is_left_alone(state):
    """A SIGHUP during the unit's start ends a start step, and the start fails; the new dnsmasq reads the file itself."""
    run = _Systemctl(state)
    assert uplink_dns.tell_dnsmasq(run) is False
    assert not any(c[1] == "kill" for c in run.calls)

