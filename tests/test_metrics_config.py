"""[metrics]: what is refused, and what the accepted table renders, opens and starts."""
import json
import subprocess
from pathlib import Path

import pytest

from swirlgate import apply, config
from swirlgate import metrics as exporter
from swirlgate.modules import all_modules, firewall, metrics
from tests.golden_util import chain_body
from tests.metrics_util import BASE, METRICS, SQM, cfg_of


def errors(extra: str, base: str = BASE) -> list[str]:
    cfg, schema = config.loads(base + extra)
    return [str(e) for e in schema] + ([str(e) for e in metrics.MODULE.validate(cfg)] if cfg is not None else [])


def table(networks='["lan"]', more="") -> str:
    return f"\n[metrics]\nenabled = true\nnetworks = {networks}\n{more}\n"


def test_the_plain_table_is_accepted_and_the_module_is_registered():
    assert errors(METRICS) == []
    assert metrics.MODULE in all_modules()


@pytest.mark.parametrize("text,path,words", [
    ('\n[metrics]\nenabled = true\n', "metrics.networks", "pick at least one"),
    (table('["nowhere"]'), "metrics.networks", "no network named 'nowhere'"),
    (table('["wan"]'), "metrics.networks", "'wan' is an uplink"),
    (table('["lan", "lan"]'), "metrics.networks", "listed twice"),
    (table('"lan"'), "metrics.networks", "a list of network names"),
    (table(more='port = 9100'), "metrics.port", "unknown key"),
    ('\n[metrics]\nenabled = "yes"\nnetworks = ["lan"]\n', "metrics.enabled", "true or false"),
    (table(more='allow = []'), "metrics.allow", "leave the key out"),
    (table(more='allow = "192.0.2.20"'), "metrics.allow", "a list of IPv4"),
    (table(more='allow = ["prometheus.example"]'), "metrics.allow", "not an IPv4 address or network"),
    (table(more='allow = ["2001:db8::9"]'), "metrics.allow", "not an IPv4 address or network"),
    (table(more='allow = ["192.0.2.20/28"]'), "metrics.allow", "not an IPv4 address or network"),
    (table(more='allow = ["0.0.0.0/0"]'), "metrics.allow", "is every address"),
    (table(more='allow = ["192.0.2.20", "192.0.2.16/28"]'), "metrics.allow", "overlaps another entry"),
    (table(more='allow = ["192.0.2.140"]'), "metrics.allow", "in network 'guest', which is not in metrics.networks"),
])
def test_each_mistake_is_named_on_its_key(text, path, words):
    got = errors(text)
    assert len(got) == 1 and got[0].startswith(path + ":") and words in got[0], got


def test_a_network_in_the_zone_of_an_uplink_is_refused():
    base = BASE.replace('address = "192.0.2.129/25"\nzone = "guest"', 'address = "192.0.2.129/25"\nzone = "wan"')
    got = errors(table('["guest"]'), base)
    assert len(got) == 1 and "'guest' is in zone 'wan'" in got[0]


def test_a_static_network_with_a_gateway_is_an_uplink():
    base = BASE.replace('address = "192.0.2.129/25"', 'address = "192.0.2.129/25"\ngateway = "192.0.2.254"')
    assert any("'guest' is an uplink" in e for e in errors(table('["guest"]'), base))


def test_the_only_sources_may_be_behind_a_listed_network_and_not_on_a_tunnel():
    assert errors(table(more='allow = ["192.0.2.20", "198.51.100.0/28"]')) == []         # the second is routed there
    tunnel = '\n[[wireguard]]\nname = "wg0"\naddress = "198.51.100.1/24"\nzone = "lan"\n'
    got = errors(table(more='allow = ["198.51.100.9"]') + tunnel)
    assert len(got) == 1 and "WireGuard interface 'wg0'" in got[0]


@pytest.mark.parametrize("other,named", [
    ('\n[[redirect]]\nname = "cam"\nproto = "tcp"\nsrc = "lan"\nsrc_dport = "9000-9200"\ndest_ip = "192.0.2.140"\n',
     "[[redirect]] 'cam'"),
    ('\n[[rule]]\nname = "mine"\nsrc = "lan"\ntarget = "accept"\nproto = "tcp"\ndest_port = "10099"\n', "[[rule]] 'mine'"),
    ('\n[[rule]]\nname = "shut"\nsrc = "lan"\ntarget = "drop"\nproto = "tcp"\ndest_port = "80,9100"\n', "[[rule]] 'shut'"),
    ('\n[openvpn]\nzone = "guest"\nnetwork = "198.51.100.0/24"\nport = 9100\nproto = "tcp"\n', "[openvpn] port 9100"),
])
def test_another_setting_on_one_of_the_ports_is_refused_with_both_named(other, named):
    got = errors(METRICS + other)
    assert len(got) == 1 and got[0].startswith("metrics.networks:") and named in got[0] and "metrics exporters" in got[0]
    assert errors(METRICS.replace("true", "false") + other) == []


def shut(more: str = "", target: str = "drop") -> str:
    return f'\n[[rule]]\nname = "away"\nsrc = "lan"\ntarget = "{target}"\n{more}\n'


@pytest.mark.parametrize("rule", [
    shut('src_ip = "192.0.2.50"'), shut('src_ip = "192.0.2.50"', "reject"), shut('src_ip = "192.0.2.50"\nproto = "tcp"'),
    shut('src_ip = "192.0.2.48/29"\ndest_ip = "192.0.2.1"'), shut(),
    shut('src_ip = "192.0.2.50"\nstart_time = "22:00"\nstop_time = "07:00"'),
])
def test_a_rule_that_shuts_a_source_out_of_the_box_is_refused_with_both_named(rule):
    """The exporters' accept comes ahead of the zone's rules, so the device the rule names would still be answered."""
    got = errors(METRICS + rule)
    assert len(got) == 1 and got[0].startswith("metrics.networks:") and "[[rule]] 'away'" in got[0] and "[metrics]" in got[0]
    assert errors(METRICS.replace("true", "false") + rule) == []


@pytest.mark.parametrize("rule", [
    shut('src_ip = "192.0.2.50"\nproto = "tcp"\ndest_port = "22"'), shut('src_ip = "192.0.2.50"\nproto = "udp"'),
    shut('src_ip = "192.0.2.50"\nproto = "icmp"'), shut('src_ip = "192.0.2.50"\ndest = "wan"'),
    shut('src_ip = "192.0.2.50"', "accept"), shut('src_ip = "192.0.2.50"\ndest_ip = "198.51.100.1"'),
    shut('src_ip = "2001:db8::50"'), shut('src_ip = "192.0.2.140"'), shut().replace('"lan"', '"guest"'),
])
def test_a_rule_that_leaves_the_exporters_alone_is_no_conflict(rule):
    assert errors(METRICS + rule) == []


def test_a_source_that_is_shut_out_and_not_allowed_is_no_conflict():
    named = table(more='allow = ["192.0.2.20"]')
    assert errors(named + shut('src_ip = "192.0.2.50"')) == []
    assert len(errors(named + shut('src_ip = "192.0.2.16/28"'))) == 1 and len(errors(named + shut())) == 1


def test_the_same_port_elsewhere_is_no_conflict():
    for other in ('\n[[redirect]]\nname = "cam"\nproto = "tcp"\nsrc = "wan"\nsrc_dport = "9100"\ndest_ip = "192.0.2.20"\n',
                  '\n[[rule]]\nname = "out"\nsrc = "lan"\ndest = "wan"\ntarget = "drop"\nproto = "tcp"\ndest_port = "9100"\n',
                  '\n[[rule]]\nname = "udp"\nsrc = "lan"\ntarget = "drop"\nproto = "udp"\ndest_port = "9100"\n'):
        assert errors(METRICS + other) == [], other


def test_a_decoy_port_on_an_exporter_port_is_refused():
    got = errors(METRICS + '\n[canary]\ntcp_ports = "9100"\nnetworks = ["lan"]\n')
    assert len(got) == 1 and got[0].startswith("canary.tcp_ports") and "the metrics exporters" in got[0]


# --- what it renders

def test_off_and_absent_render_nothing_and_open_nothing():
    for extra in ("", METRICS.replace("true", "false")):
        cfg = cfg_of(extra)
        assert metrics.MODULE.render(cfg) == {}
        assert "metrics" not in firewall.MODULE.render(cfg)[firewall.PATH]


def test_the_two_files():
    files = metrics.MODULE.render(cfg_of(table('["guest", "lan"]', 'allow = ["192.0.2.20"]') + SQM))
    assert set(files) == {metrics.LISTEN, metrics.SOURCES}
    assert json.loads(files[metrics.LISTEN]) == {
        "addresses": ["192.0.2.1", "192.0.2.129"], "node_port": 9100, "port": 10099, "networks": ["lan", "guest"],
        "allow": ["192.0.2.20"]}
    assert json.loads(files[metrics.SOURCES]) == {
        "uplinks": [{"name": "wan", "device": "up0", "proto": "dhcp"}],
        "cake": [{"network": "wan", "direction": "upload", "device": "up0", "mbit": 100},
                 {"network": "wan", "direction": "download", "device": "ifb-wan", "mbit": 900}],
        "pools": [{"network": "lan", "subnet": "192.0.2.0/25", "start": 10, "size": 50}], "addons": ["metrics"]}


def test_a_change_of_who_may_scrape_restarts_and_one_of_what_is_counted_does_not():
    old, new = metrics.MODULE.render(cfg_of()), metrics.MODULE.render(cfg_of(table(more='allow = ["192.0.2.20"]')))
    assert old[metrics.LISTEN] != new[metrics.LISTEN]
    assert metrics.MODULE.reload({metrics.SOURCES}) == []
    (cmd,) = metrics.MODULE.reload({metrics.LISTEN})
    assert cmd[:2] == ["sh", "-c"]


@pytest.mark.parametrize("on", [True, False])
def test_the_reload_restarts_or_stops_and_a_stop_takes_the_timer_too(on, tmp_path, monkeypatch):
    listen = tmp_path / "listen.json"
    if on:
        listen.write_text("{}")
    monkeypatch.setattr(metrics, "LISTEN", listen)
    (tmp_path / "systemctl").write_text(f'#!/bin/sh\necho "$@" > {tmp_path}/asked\n')
    (tmp_path / "systemctl").chmod(0o755)
    (cmd,) = metrics.MODULE.reload({listen})
    subprocess.run(cmd, env={"PATH": f"{tmp_path}:/usr/bin:/bin"}, check=True)
    asked = (tmp_path / "asked").read_text().split()
    units = ["swirlgate-node-exporter.service", "swirlgate-metrics.service"]
    assert asked == (["restart", *units] if on else ["stop", *units, "swirlgate-metrics-snapshot.timer"])


def input_chain(extra: str) -> list[str]:
    return [line.strip() for line in chain_body(firewall.MODULE.render(cfg_of(extra))[firewall.PATH], "input").splitlines()]


def test_the_ports_open_to_the_listed_networks_and_close_for_everybody_else_before_the_zones():
    """The zone `guest` accepts everything that comes in, so without the drop its devices could ask on lan's address."""
    rules = input_chain(METRICS)
    at = rules.index('iifname "br-lan" ip daddr 192.0.2.1 tcp dport { 9100, 10099 } accept comment "metrics"')
    assert rules[at + 1] == 'ip daddr 192.0.2.1 tcp dport { 9100, 10099 } drop comment "metrics"'
    assert at + 1 < min(i for i, r in enumerate(rules) if "jump input_" in r)


@pytest.mark.parametrize("more,source", [("", ""), ('allow = ["192.0.2.20"]', "ip saddr 192.0.2.20 ")])
def test_one_source_has_only_so_many_connections_to_both_ports_together(more, source):
    """The rule stands right before the accept, for the same packets: a source that is let in is counted."""
    rules = input_chain(table(more=more))
    way = f'iifname "br-lan" {source}ip daddr 192.0.2.1 tcp dport {{ 9100, 10099 }}'
    at = rules.index(f'{way} accept comment "metrics"')
    assert rules[at - 1] == (f"{way} ct state new add @metrics_conn {{ ip saddr ct count over 8 }} reject with tcp reset "
                             'comment "metrics: connections per address"')
    text = firewall.MODULE.render(cfg_of(table(more=more)))[firewall.PATH]
    assert "\tset metrics_conn {\n\t\ttype ipv4_addr\n\t\tsize 65535\n\t\tflags dynamic\n\t}" in text
    assert metrics.CONNECTIONS_PER_SOURCE < exporter.MAX_CONNECTIONS         # one source leaves slots for the others


def test_only_the_named_sources_are_let_in():
    rules = input_chain(table('["lan", "guest"]', 'allow = ["192.0.2.20", "192.0.2.144/28"]'))
    assert ('iifname { "br-lan", "in2" } ip saddr { 192.0.2.20, 192.0.2.144/28 } ip daddr { 192.0.2.1, 192.0.2.129 } '
            'tcp dport { 9100, 10099 } accept comment "metrics"') in rules
    assert 'ip daddr { 192.0.2.1, 192.0.2.129 } tcp dport { 9100, 10099 } drop comment "metrics"' in rules


def test_a_source_is_opened_as_validation_read_it():
    """nft reads the prefix length /024 as octal and would open a /20; it does not take a netmask."""
    written = table(more='allow = ["192.0.2.0/028", "192.0.2.32/255.255.255.240", "192.0.2.20/32", "192.0.2.21"]')
    assert errors(written) == []
    assert "ip saddr { 192.0.2.0/28, 192.0.2.32/28, 192.0.2.20, 192.0.2.21 } " in " ".join(input_chain(written))
    assert json.loads(metrics.MODULE.render(cfg_of(written))[metrics.LISTEN])["allow"] == [
        "192.0.2.0/28", "192.0.2.32/28", "192.0.2.20", "192.0.2.21"]


def test_apply_refuses_without_the_addon():
    files = metrics.MODULE.render(cfg_of())

    def run(argv):
        raise FileNotFoundError(argv[0])
    with pytest.raises(apply.ApplyError, match="install the Prometheus metrics add-on"):
        apply.check(files, run)
    asked = []
    apply.check(files, lambda argv: asked.append(argv) or subprocess.CompletedProcess(argv, 0, "", ""))
    assert asked == [["/usr/bin/prometheus-node-exporter", "--version"]]


def test_the_table_survives_a_save():
    cfg = cfg_of(table(more='allow = ["192.0.2.20"]'))
    again, errs = config.loads(config.dumps(cfg))
    assert not errs and again.extra["metrics"] == cfg.extra["metrics"]


def test_the_package_ships_the_units_the_code_names():
    units = Path(__file__).resolve().parent.parent / "packaging/systemd"
    for name in (metrics.UNIT, metrics.NODE_UNIT):
        text = (units / name).read_text()
        assert f"ConditionPathExists={metrics.LISTEN}\n" in text and "DynamicUser=yes" in text
        assert "\nMemoryMax=128M\n" in text and "\nCPUQuota=50%\n" in text          # the guide gives both figures
    assert f"ConditionPathExists={metrics.NODE_BIN}\n" in (units / metrics.NODE_UNIT).read_text()
    assert f"Wants={metrics.SNAPSHOT_TIMER}\n" in (units / metrics.UNIT).read_text()
    timer = (units / metrics.SNAPSHOT_TIMER).read_text()
    assert f"PartOf={metrics.UNIT}\n" in timer and "[Install]" not in timer
    assert f"ConditionPathExists={metrics.SOURCES}\n" in timer
