"""What a box with [multiwan] renders: networkd units, pppd options, the reverse-path rule, the settings file, the nft
table the service loads (checked with `nft -c`), and the routing policy."""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from swirlgate import config, multiwan
from swirlgate.modules import firewall, multiwan as mw_module, network, pppoe
from tests.test_multiwan_config import BASE, DHCP, PPPOE, TWO, net

D = Path("/run/systemd/network")
STATIC = ('[[network]]\nname = "wan2"\nports = ["up2"]\naddress = "203.0.113.2/30"\n'
          'gateway = "203.0.113.1"\nzone = "wan"\n')
PPPOE2 = PPPOE.replace("wan1", "wan2").replace("up1", "up2")
EXTRA = '''
[[forwarding]]
src = "lan"
dest = "wan"
'''


def cfg_of(text):
    cfg, errs = config.loads(text)
    assert errs == [], errs
    return cfg


def render(module, text):
    return module.MODULE.render(cfg_of(text))


@pytest.fixture(autouse=True)
def _no_drivers(monkeypatch):
    monkeypatch.setattr(network, "DRIVERS_FILE", Path("/nonexistent/drivers.json"))
    monkeypatch.setattr(network, "SYS_NET", Path("/nonexistent/net"))


# ---- networkd ------------------------------------------------------------------------------------------------------

def test_a_dhcp_uplink_gets_its_own_table_for_the_lease_routes():
    unit = render(network, TWO)[D / "40-swirlgate-wan2.network"]
    assert "[DHCPv4]\nRouteTable=102\n" in unit


def test_a_static_uplink_puts_its_gateway_in_its_table_on_link():
    text = BASE + PPPOE + STATIC + "[multiwan]\n"
    unit = render(network, text)[D / "40-swirlgate-wan2.network"]
    assert "Gateway=203.0.113.1\n\n" not in unit.split("[Route]")[0]            # not in [Network]
    assert "[Route]\nDestination=0.0.0.0/0\nGateway=203.0.113.1\nTable=102\nGatewayOnLink=yes\n" in unit


def test_a_pppoe_uplink_has_no_routes_in_networkd():
    unit = render(network, TWO)[D / "40-swirlgate-wan1.network"]
    assert "Route" not in unit and "Table" not in unit


def test_without_the_section_the_gateway_stays_in_network():
    unit = render(network, BASE + STATIC)[D / "40-swirlgate-wan2.network"]
    assert "Gateway=203.0.113.1" in unit and "Table=" not in unit


# ---- pppd ------------------------------------------------------------------------------------------------------------

def test_pppd_adds_no_default_route_with_several_uplinks():
    opts = render(pppoe, TWO)[pppoe.PATH]
    assert "defaultroute" not in opts and "usepeerdns" in opts
    assert "defaultroute" in render(pppoe, BASE + PPPOE)[pppoe.PATH].splitlines()


def test_two_pppoe_sessions_are_two_options_files_and_two_unit_instances():
    cfg = cfg_of(BASE + PPPOE + PPPOE2 + "[multiwan]\n")
    files = pppoe.MODULE.render(cfg)
    assert sorted(p.name for p in files) == ["pppoe-wan1.options", "pppoe-wan2.options"]
    assert "ifname ppp-wan1" in files[Path("/run/swirlgate/pppoe-wan1.options")]
    assert "ifname ppp-wan2" in files[Path("/run/swirlgate/pppoe-wan2.options")]
    assert "nic-up2" in files[Path("/run/swirlgate/pppoe-wan2.options")]
    cmds = pppoe.MODULE.reload({Path("/run/swirlgate/pppoe-wan2.options"), pppoe.PATH})
    assert cmds[0] == ["systemctl", "restart", "swirlgate-pppoe.service"]
    assert "swirlgate-pppoe@wan2.service" in cmds[1][2]
    assert "stop swirlgate-pppoe@wan2.service" in cmds[1][2]


def test_one_pppoe_session_with_a_dhcp_uplink_keeps_the_one_file():
    assert list(render(pppoe, TWO)) == [pppoe.PATH]


# ---- the firewall ---------------------------------------------------------------------------------------------------

def fw(text):
    return firewall.MODULE.render(cfg_of(text))[Path("/run/swirlgate/nftables.nft")]


def test_the_reverse_path_check_looks_routes_up_with_the_connections_mark():
    both = fw(TWO)
    assert "fib saddr . mark . iif oif missing drop" in both
    assert "fib saddr . iif oif missing" not in both
    one = fw(BASE + PPPOE)
    assert "fib saddr . iif oif missing drop" in one and "mark" not in one.split("antispoof")[1].split("\n")[0]


def test_masquerade_clamping_and_forwards_cover_every_uplink():
    text = fw(TWO.replace("[multiwan]", '[[redirect]]\nname = "web"\nproto = "tcp"\nsrc_dport = "8080"\n'
                                         'dest_ip = "192.168.10.20"\ndest_port = "80"\nsrc = "wan"\n[multiwan]'))
    assert 'oifname { "ppp-wan1", "up2" } masquerade' in text
    assert 'iifname { "ppp-wan1", "up2" } tcp dport 8080 dnat ip to 192.168.10.20:80' in text
    two = fw(BASE + PPPOE + PPPOE2 + "[multiwan]\n")
    assert 'oifname { "ppp-wan1", "ppp-wan2" } tcp flags & (syn | rst) == syn tcp option maxseg size set rt mtu' in two


def test_the_table_with_own_subnets_pins_and_every_weight_shape_is_accepted_by_nft(tmp_path):
    nets = {"wan1": "10.0.0.0/24", "wan2": "192.0.2.0/24"}
    for text in (net(TWO, "wan1", "weight = 2"), TWO + "sticky = true\n", net(TWO, "wan2", "weight = 0"),
                 net(net(TWO, "iot", 'uplink = "wan2"\nfallback = "block"'), "wan1", "weight = 3")):
        s = settings_of(text)
        for up in ({"wan1", "wan2"}, {"wan1"}, {"wan2"}):
            check(multiwan.ruleset(s, up, nets), tmp_path)


def test_the_whole_firewall_with_two_uplinks_is_accepted_by_nft(tmp_path):
    check(fw(TWO), tmp_path)
    check(fw(BASE + PPPOE + PPPOE2 + "[multiwan]\n"), tmp_path)


# ---- the settings file ------------------------------------------------------------------------------------------------

def test_settings_name_every_uplink_with_its_table_mark_and_rank():
    text = net(net(net(BASE + PPPOE + DHCP, "wan1", "weight = 3"), "wan2", "priority = 1"), "iot", 'uplink = "wan2"')
    out = render(mw_module, text + "[multiwan]\nsticky = true\n")
    doc = json.loads(out[mw_module.PATH])
    assert doc["mode"] == "balance" and doc["sticky"] is True
    assert [(u["name"], u["device"], u["kind"], u["table"], u["mark"], u["weight"], u["priority"]) for u in doc["uplinks"]] == [
        ("wan1", "ppp-wan1", "pppoe", 101, 0x10000, 3, 1), ("wan2", "up2", "dhcp", 102, 0x20000, 1, 0)]
    assert doc["pins"] == [{"network": "iot", "device": "in2", "uplink": "wan2", "fallback": "any"}]
    s = multiwan.parse_settings(out[mw_module.PATH])
    assert [u.name for u in s.uplinks] == ["wan1", "wan2"] and s.pins[0].uplink == "wan2"


def test_no_section_no_settings_and_a_change_restarts_the_unit():
    assert render(mw_module, BASE + PPPOE + DHCP) == {}
    assert mw_module.MODULE.reload({mw_module.PATH}) == [["systemctl", "restart", "swirlgate-multiwan.service"], ["python3", "-m", "swirlgate.uplink_dns"]]
    assert mw_module.MODULE.reload(set()) == []


# ---- the nft table the service loads ------------------------------------------------------------------------------------

def settings_of(text):
    return multiwan.parse_settings(render(mw_module, text)[mw_module.PATH])


NFT_UNAVAILABLE = ("THE NFT SYNTAX CHECK DID NOT RUN on this machine (no nft, or `sudo -n nft -c` is refused): "
                   "the rule sets of the multi-uplink table are NOT checked here")


def nft_check(path):
    """(ran, stderr, returncode): `nft -c` parses and loads nothing."""
    if not shutil.which("nft"):
        return False, "nft is not installed", 1
    r = subprocess.run(["sudo", "-n", "nft", "-c", "-f", str(path)], capture_output=True, text=True)
    if r.returncode != 0 and "Error:" not in r.stderr:
        return False, r.stderr.strip()[:120], r.returncode
    return True, r.stderr, r.returncode


def check(text, tmp_path):
    """`nft -c` on the table. Where it cannot run the test is skipped *and says so loudly* (a warning in the summary
    and the reason in -rs); SWIRLGATE_REQUIRE_NFT=1 turns the skip into a failure."""
    f = tmp_path / "t.nft"
    f.write_text(text)
    ran, err, code = nft_check(f)
    if not ran:
        import os
        import warnings
        warnings.warn(NFT_UNAVAILABLE + f": {err}", stacklevel=2)
        if os.environ.get("SWIRLGATE_REQUIRE_NFT"):
            pytest.fail(NFT_UNAVAILABLE + f": {err}")
        pytest.skip(NFT_UNAVAILABLE + f": {err}")
    assert code == 0, err


def test_the_syntax_check_runs_here(tmp_path):
    """Fails (not skips) where SWIRLGATE_REQUIRE_NFT is set and nft cannot check; says so loudly otherwise."""
    f = tmp_path / "ok.nft"
    f.write_text("table ip t { }\n")
    ran, err, _ = nft_check(f)
    if not ran:
        import os
        import warnings
        warnings.warn(NFT_UNAVAILABLE + f": {err}")
        assert not os.environ.get("SWIRLGATE_REQUIRE_NFT"), NFT_UNAVAILABLE


def test_balance_by_weight_cycles_through_the_shares(tmp_path):
    s = settings_of(net(TWO, "wan1", "weight = 2"))
    text = multiwan.ruleset(s, {"wan1", "wan2"})
    assert "numgen inc mod 3 vmap { 0-1 : jump pick_wan1, 2 : jump pick_wan2 }" in text
    check(text, tmp_path)


def test_equal_weights_reduce_to_one_share_each(tmp_path):
    s = settings_of(net(net(TWO, "wan1", "weight = 50"), "wan2", "weight = 50"))
    assert "numgen inc mod 2 vmap { 0 : jump pick_wan1, 1 : jump pick_wan2 }" in multiwan.ruleset(s, {"wan1", "wan2"})


def test_lookups_are_shared_by_a_counter_of_their_own(tmp_path):
    """A client that looks a name up before every connection, at a server outside, takes two turns each time: from one
    counter all its connections would get the same line."""
    text = multiwan.ruleset(settings_of(TWO), {"wan1", "wan2"})
    lookups, rest = [ln for ln in text.splitlines() if "numgen" in ln]
    assert "meta l4proto { tcp, udp } th dport 53 numgen inc mod 2 vmap" in lookups and "dport" not in rest
    assert all("fib daddr type unicast" in ln for ln in (lookups, rest))       # an announcement on a LAN takes no turn
    check(text, tmp_path)


def test_sticky_hashes_client_and_destination(tmp_path):
    s = settings_of(TWO + "sticky = true\n")
    text = multiwan.ruleset(s, {"wan1", "wan2"})
    assert "jhash ip saddr . ip daddr mod 2 vmap" in text and "numgen" not in text
    check(text, tmp_path)


def test_a_down_uplink_is_not_in_the_map_and_one_left_takes_everything(tmp_path):
    s = settings_of(TWO)
    text = multiwan.ruleset(s, {"wan2"})
    assert "map" not in text and 'ct mark set ct mark & 0xff00ffff | 0x20000 comment "wan2 takes new connections"' in text
    check(text, tmp_path)


def test_failover_sends_everything_to_the_best_uplink_that_is_up(tmp_path):
    s = settings_of(TWO.replace("[multiwan]", '[multiwan]\nmode = "failover"'))
    assert 'comment "wan1 takes new connections"' in multiwan.ruleset(s, {"wan1", "wan2"})
    assert 'comment "wan2 takes new connections"' in multiwan.ruleset(s, {"wan2"})
    check(multiwan.ruleset(s, {"wan2"}), tmp_path)


def test_a_standby_uplink_carries_only_when_nothing_else_is_up(tmp_path):
    s = settings_of(net(TWO, "wan2", "weight = 0"))
    assert 'comment "wan1 takes' in multiwan.ruleset(s, {"wan1", "wan2"})
    assert 'comment "wan2 takes' in multiwan.ruleset(s, {"wan2"})


def test_replies_of_connections_that_came_in_on_an_uplink_stay_on_it(tmp_path):
    text = multiwan.ruleset(settings_of(TWO), {"wan1", "wan2"})
    assert 'ct state new iifname "ppp-wan1" ct mark set ct mark & 0xff00ffff | 0x10000' in text
    assert 'ct state new iifname "up2" ct mark set ct mark & 0xff00ffff | 0x20000' in text
    out = text.split("chain output")[1]
    assert "type route hook output" in out
    assert 'oifname "ppp-wan1"' in out and 'ct state new ct mark & 0x00ff0000 == 0 oifname' in out and "meta mark set ct mark & 0x00ff0000" in out
    assert "meta mark set meta mark" not in out            # two registers in one bitwise: Debian 13's kernel refuses it at load
    # and a down uplink still marks what arrives on it
    assert 'iifname "ppp-wan1"' in multiwan.ruleset(settings_of(TWO), {"wan2"})
    check(text, tmp_path)


def test_the_mark_is_restored_before_the_firewalls_own_chains_look_at_it():
    text = multiwan.ruleset(settings_of(TWO), {"wan1", "wan2"})
    assert "hook prerouting priority -160" in text       # conntrack is -200, the mangle priority antispoof uses -150
    assert "mangle" not in text.split("chain prerouting")[1].split("\n")[1]


def test_a_pinned_network(tmp_path):
    base = net(TWO, "iot", 'uplink = "wan2"')
    up = multiwan.ruleset(settings_of(base), {"wan1", "wan2"})
    assert 'iifname "in2" ct mark set ct mark & 0xff00ffff | 0x20000 comment "iot is pinned to wan2"' in up
    assert up.index("is pinned") < up.index("by weight")                 # before the balancing line
    check(up, tmp_path)
    # the pinned uplink is down: "any" leaves the network to the balancing, "block" refuses at once
    assert "pinned" not in multiwan.ruleset(settings_of(base), {"wan1"})
    blocked = multiwan.ruleset(settings_of(net(TWO, "iot", 'uplink = "wan2"\nfallback = "block"')), {"wan1"})
    assert 'iifname "in2" ct mark set ct mark & 0xff00ffff | 0xff0000 comment "iot: wan2 is down"' in blocked
    check(blocked, tmp_path)


def test_each_uplink_counts_connections_and_bytes_in_both_directions(tmp_path):
    text = multiwan.ruleset(settings_of(TWO), {"wan1", "wan2"})
    for kind in ("new", "rx", "tx"):
        assert f"counter {kind}_wan1 {{}}" in text and f'counter name "{kind}_wan2"' in text
    check(text, tmp_path)


def test_the_rule_set_never_names_what_the_firewall_owns():
    text = multiwan.ruleset(settings_of(TWO), {"wan1", "wan2"})
    assert "table inet swirlgate" not in text and text.count("delete table") == 1
    assert "table ip swirlgate_multiwan\ndelete table ip swirlgate_multiwan" in text


# ---- the routing policy -------------------------------------------------------------------------------------------------

def test_the_policy_band_for_two_uplinks():
    s = settings_of(TWO)
    rules = multiwan.desired_rules(s, {"wan1": "203.0.113.17", "wan2": "198.51.100.9"})
    assert rules[100] == ["from", "all", "lookup", "main", "suppress_prefixlength", "0"]
    assert rules[110] == ["from", "all", "fwmark", "0xff0000/0xff0000", "unreachable"]
    assert rules[160] == ["from", "all", "oif", "ppp-wan1", "lookup", "101"]
    assert rules[161] == ["from", "all", "oif", "up2", "lookup", "102"]
    assert rules[250] == ["from", "203.0.113.17/32", "lookup", "101"]
    assert rules[200] == ["from", "all", "fwmark", "0x10000/0xff0000", "lookup", "101"]
    assert rules[230] == ["from", "all", "fwmark", "0x10000/0xff0000", "unreachable"]
    assert all(multiwan.RULE_BAND[0] <= p <= multiwan.RULE_BAND[1] for p in rules)
    assert 251 in multiwan.desired_rules(s, {"wan1": "x", "wan2": "y"}) and 251 not in multiwan.desired_rules(s, {})


def test_main_defaults_are_ordered_by_health_and_priority():
    s = settings_of(net(TWO, "wan2", "priority = 1").replace('name = "wan1"\nports', 'name = "wan1"\npriority = 2\nports'))
    assert multiwan.main_metrics(s, {"wan1", "wan2"}, {"wan1", "wan2"}) == {"wan2": 100, "wan1": 200}
    assert multiwan.main_metrics(s, {"wan1", "wan2"}, {"wan1"}) == {"wan1": 100, "wan2": 900}
    assert multiwan.main_metrics(s, {"wan1"}, {"wan1", "wan2"}) == {"wan1": 100}


def test_the_unit_is_sandboxed_to_what_it_needs():
    unit = (Path(__file__).resolve().parent.parent / "packaging/systemd/swirlgate-multiwan.service").read_text()
    assert "CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW" in unit
    assert "ConditionPathExists=/run/swirlgate/multiwan-settings.json" in unit
    assert "ProtectSystem=strict" in unit and "RestrictAddressFamilies=AF_INET AF_NETLINK AF_UNIX" in unit
    assert "ExecStopPost=+/usr/bin/python3 -m swirlgate.multiwan cleanup" in unit


def test_no_unit_an_apply_starts_pulls_the_boot_render_in():
    """swirlgate-render.service writes what /etc has: started by an apply on a box that has not booted since the install,
    it would sweep the files of the change on trial. Only the firewall's boot unit requires it, and no apply starts that."""
    from swirlgate import apply
    units = Path(__file__).resolve().parent.parent / "packaging/systemd"
    pulls = {u.name for u in units.iterdir() if u.is_file()
             and re.search(r"^(Wants|Requires|Requisite|BindsTo|Upholds)=.*swirlgate-(render|firewall)\.service", u.read_text(), re.M)}
    assert pulls == {"swirlgate-firewall.service"}
    assert "After=swirlgate-render.service" in (units / "swirlgate-multiwan.service").read_text()     # the order at boot stays
    files, owner = apply.render(cfg_of(BASE + PPPOE + PPPOE2 + "[multiwan]\n"))
    commands = [" ".join(c) for c in apply.reload_commands(owner, set(files), set())]
    assert "systemctl restart swirlgate-multiwan.service" in commands
    assert not [c for c in commands if "swirlgate-firewall.service" in c or "swirlgate-render.service" in c]


# ---- one password per PPPoE session ------------------------------------------------------------------------------------

def test_each_of_several_sessions_reads_its_own_password_file():
    files = pppoe.MODULE.render(cfg_of(BASE + PPPOE + PPPOE2 + "[multiwan]\n"))
    assert "file /etc/swirlgate/pppoe-wan1.secret" in files[Path("/run/swirlgate/pppoe-wan1.options")]
    assert "file /etc/swirlgate/pppoe-wan2.secret" in files[Path("/run/swirlgate/pppoe-wan2.options")]
    assert "file /etc/swirlgate/pppoe.secret" in render(pppoe, TWO)[pppoe.PATH]            # one session: as it was


def test_a_session_password_is_stored_per_network(tmp_path):
    import subprocess
    from swirlgate import pppoe_secret
    calls = []
    run = lambda argv: calls.append(argv) or subprocess.CompletedProcess(argv, 0, "", "")     # noqa: E731
    opts = tmp_path / "run/swirlgate"
    opts.mkdir(parents=True)
    (opts / "pppoe-wan2.options").write_text("x")
    out = pppoe_secret.set_and_restart(tmp_path, "s3cret", run, "wan2")
    assert out == {"set": True, "restarted": True} and calls == [["systemctl", "restart", "swirlgate-pppoe@wan2.service"]]
    f = tmp_path / "etc/swirlgate/pppoe-wan2.secret"
    assert f.read_text() == 'password "s3cret"\n' and oct(f.stat().st_mode & 0o777) == "0o600"
    assert not pppoe_secret.is_set(tmp_path) and pppoe_secret.is_set(tmp_path, "wan2")
    import pytest
    with pytest.raises(pppoe_secret.SecretError):
        pppoe_secret.write(tmp_path, "x", "../x")


def test_the_session_unit_waits_for_its_own_password():
    unit = (Path(__file__).resolve().parent.parent / "packaging/systemd/swirlgate-pppoe@.service").read_text()
    assert "ConditionPathExists=/etc/swirlgate/pppoe-%i.secret" in unit and "pppoe.secret\n" not in unit.replace("pppoe-%i.secret", "")


def test_only_connections_that_leave_by_an_uplink_are_given_one(tmp_path):
    """Traffic to the box, between inside networks and into a tunnel must not move the counter that shares
    connections out, or a DNS query between every two connections would put every transfer on one line."""
    text = multiwan.ruleset(settings_of(net(TWO, "iot", 'uplink = "wan2"')), {"wan1", "wan2"})
    guard = 'fib daddr oifname { "ppp-wan1", "up2" }'
    pick = [ln for ln in text.splitlines() if "numgen" in ln or "pinned" in ln]
    assert len(pick) == 3 and all(guard in ln for ln in pick)
    assert not any(guard in ln for ln in text.splitlines() if "arrived on" in ln or "left by" in ln)
    check(text, tmp_path)


def test_an_upgrade_restarts_the_running_uplink_service_and_only_a_running_one():
    """A long-running unit keeps the code it started with: the package restarts it when it is set up, and with
    try-restart a box without several uplinks (the unit not running) is left alone."""
    from tests.conftest import ROOT
    text = (ROOT / "packaging/debian/postinst").read_text()
    assert "systemctl try-restart swirlgate-multiwan.service" in text
    assert "systemctl restart swirlgate-multiwan.service" not in text


# ---- the source address does not beat the mark, the ppp hooks put the resolver file back ------------------------------

def test_a_packet_with_a_mark_follows_the_mark_before_it_follows_its_source_address():
    """The box's own query to a provider's resolver: the source address was chosen by the first route (the other uplink's),
    and the mark of the resolver's uplink sends it out of that uplink, where masquerade gives it the right address.
    If the source rule came first the packet would go back out of the uplink whose address it carries."""
    rules = multiwan.desired_rules(settings_of(TWO), {"wan1": "203.0.113.17", "wan2": "198.51.100.9"})
    assert rules and min(p for p, w in rules.items() if "fwmark" in w and "lookup" in w) < \
        min(p for p, w in rules.items() if w[1].endswith("/32"))
    assert multiwan.MARK_PRIO < multiwan.UNREACH_PRIO < multiwan.FROM_PRIO


def test_the_entry_point_writes_only_while_the_section_is_applied(tmp_path, monkeypatch):
    f = tmp_path / "resolv.conf"
    f.write_text("nameserver 192.0.2.1\n")
    conf = tmp_path / "dnsmasq.conf"
    conf.write_text("x")
    keep = tmp_path / "keep"
    monkeypatch.setattr(multiwan, "RESOLV", f)
    monkeypatch.setattr(multiwan, "RESOLV_KEEP", keep)
    monkeypatch.setattr(multiwan, "DNSMASQ_CONF", conf)
    monkeypatch.setattr(multiwan.Resolver, "__init__", lambda self, path=f, keep=keep, dnsmasq=conf: (
        setattr(self, "path", path), setattr(self, "keep", keep), setattr(self, "dnsmasq", dnsmasq), setattr(self, "state", "")) and None)
    monkeypatch.setattr(multiwan, "SETTINGS", tmp_path / "settings.json")
    assert multiwan.main(["resolver"]) == 0 and f.read_text() == "nameserver 192.0.2.1\n"
    (tmp_path / "settings.json").write_text("{}")
    assert multiwan.main(["resolver"]) == 0 and f.read_text().startswith(multiwan.RESOLV_MARK)


def test_the_unit_writes_the_file_outside_its_sandbox_and_a_helper_unit_exists():
    unit = (Path(__file__).resolve().parent.parent / "packaging/systemd/swirlgate-multiwan.service").read_text()
    assert "ExecStartPre=+/usr/bin/python3 -m swirlgate.multiwan resolver" in unit
    assert "resolv.conf" not in "\n".join(ln for ln in unit.splitlines() if ln.startswith("ReadWritePaths"))
    helper = (Path(__file__).resolve().parent.parent / "packaging/systemd/swirlgate-multiwan-resolver.service").read_text()
    assert "ConditionPathExists=/run/swirlgate/multiwan-settings.json" in helper and "Type=oneshot" in helper
    assert "ProtectSystem" not in helper


def test_a_mark_whose_uplink_has_no_route_is_refused_before_the_source_address_is_looked_at():
    """A connection of the box's own that a rule gave to one uplink carries the other uplink's address as its source. While
    the first uplink's table is empty that packet must be answered unreachable, not sent out by the uplink its source names."""
    rules = multiwan.desired_rules(settings_of(TWO), {"wan1": "203.0.113.17", "wan2": "198.51.100.9"})
    refused = [p for p, w in rules.items() if "fwmark" in w and w[-1] == "unreachable" and w[3] != "0xff0000/0xff0000"]
    by_source = [p for p, w in rules.items() if w[1].endswith("/32")]
    assert refused and by_source and max(refused) < min(by_source)
