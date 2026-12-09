"""Sizing (tools/sizing): the parts that need no rig."""
import json
import sys
import tomllib
from pathlib import Path

import pytest

from swirlgate import config

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools" / "sizing"))
import measure  # noqa: E402
import run as runner  # noqa: E402

RIG = tomllib.loads((ROOT / "tools/sizing/rig.example.toml").read_text())

# A test box's running config, keys and names only
DUT_RUNNING = '''port = [
    { name = "lan1", mac = "02:00:00:00:00:01" },
    { name = "lan2", mac = "02:00:00:00:00:02" },
    { name = "lan3", mac = "02:00:00:00:00:03" },
]

[system]
hostname = "dut"

[[network]]
name = "mgmt"
ports = ["lan1"]
zone = "mgmt"
proto = "static"
address = "192.0.2.7/24"
gateway = "192.0.2.1"

[[zone]]
name = "mgmt"
input = "accept"
forward = "reject"
'''

STAT_A = """cpu  10 0 10 80 0 0 0 0 0 0
cpu0 10 0 10 80 0 0 0 0 0 0
cpu1 0 0 0 100 0 0 0 0 0 0
"""
# one second later: cpu0 90 % busy (40 of it softirq), cpu1 10 %
STAT_B = """cpu  0 0 0 0 0 0 0 0 0 0
cpu0 20 0 50 90 0 0 40 0 0 0
cpu1 5 0 5 190 0 0 0 0 0 0
"""


def test_core_usage_counts_iowait_as_idle_and_keeps_softirq_apart():
    busy, soft = measure.core_usage([0, 0, 0, 0, 0, 0, 0, 0], [10, 0, 10, 50, 30, 0, 0, 0])
    assert busy == 20.0 and soft == 0.0
    busy, soft = measure.core_usage([0] * 8, [0, 0, 0, 10, 0, 0, 90, 0])
    assert busy == 90.0 and soft == 90.0


def test_cpu_summary_reports_the_busiest_core_not_the_average():
    s = measure.cpu_summary([STAT_A, STAT_B])
    assert s["per_core_pct"] == [90.0, 10.0]
    assert s["busiest_core_pct"] == 90.0 and s["avg_pct"] == 50.0
    assert s["softirq_pct"] == 20.0                     # (40 % + 0 %) / 2
    assert measure.cpu_summary([STAT_A])["busiest_core_pct"] is None


IPERF_OK = json.dumps({"end": {"sum_sent": {"bits_per_second": 2.4e9, "retransmits": 7},
                               "sum_received": {"bits_per_second": 2.3415e9}}})


def test_iperf3_rate_is_what_was_received():
    assert measure.parse_iperf3(IPERF_OK) == {"mbit": 2341.5, "retransmits": 7}
    assert measure.parse_iperf3(json.dumps({"error": "unable to connect to server"})) == \
        {"error": "unable to connect to server"}


@pytest.mark.parametrize("sc", measure.load_scenarios(), ids=lambda s: s["id"])
def test_every_scenario_is_a_valid_config_on_top_of_the_duts(sc):
    text = measure.scenario_config(DUT_RUNNING, sc, RIG)
    cfg, errors = config.loads(text)
    assert errors == []
    assert not [e for e in config.validate(cfg) if not e.path.startswith(("suricata", "zeek"))]
    assert cfg.network("mgmt").address == "192.0.2.7/24"           # the management port is untouched
    assert {n.name for n in cfg.networks} == {"mgmt", "lan", "wan"}
    if sc["target"] == "pppoe":                                    # PPPoE's default route replaces mgmt's
        assert cfg.network("wan").proto == "pppoe" and cfg.network("mgmt").gateway is None
    else:
        assert cfg.network("mgmt").gateway == "192.0.2.1"
    for frag in sc["fragments"]:
        assert (ROOT / "tools/sizing/scenarios" / frag).is_file()
    assert set(sc.get("requires", [])) <= set(runner.REQUIRES) == set(runner.READY)


def test_the_target_is_the_sink_or_the_pppoe_server():
    scs = {s["id"]: s for s in measure.load_scenarios()}
    assert measure.target_address(scs["nat"], RIG) == "10.99.0.1"
    assert measure.target_address(scs["pppoe"], RIG) == "10.97.0.1"


def test_sampler_output_parses_into_samples_and_memory():
    text = (f"{runner.SPLIT}\n{STAT_A}{runner.SPLIT}\n{STAT_B}=== mem ===\n812\n9\nsuricata 524288\n"
            f"zeek 10240\nzeek 10240\n=== end mem ===\n{runner.SPLIT}\n{STAT_B}")
    samples, mem = runner.parse_sampler(text)
    assert len(samples) == 3
    assert mem == {"mem_used_mib": 812, "conntrack": 9, "rss_mib": {"suricata": 512, "zeek": 20}}


def _run(mbit, busiest, link=2500, sid="nat", name="n6005"):
    return {"schema": 1, "swirlgate": "0.0.43", "box": {"name": name, "cpu": "x", "cores": 4, "mem_mib": 15841,
                                                       "link_mbit": link},
            "scenarios": [{"id": sid, "results": [
                {"direction": "down", "mbit": mbit, "cpu": {"busiest_core_pct": busiest, "avg_pct": 20.0}},
                {"direction": "up", "mbit": mbit / 2, "cpu": {"busiest_core_pct": busiest, "avg_pct": 20.0}}]}]}


def test_derive_keeps_the_better_direction_and_says_what_limited_it():
    c = measure.derive([("a.json", _run(2341.5, 61.0))])
    e = c["scenarios"]["nat"]["n6005"]
    assert e["mbit"] == 2341.5 and e["direction"] == "down" and e["limited_by"] == "line"
    assert e["mbit_per_core"] == round(2341.5 * 100 / 61.0, 1)
    e = measure.derive([("b.json", _run(940.0, 98.0, sid="pppoe"))])["scenarios"]["pppoe"]["n6005"]
    assert e["limited_by"] == "box"
    e = measure.derive([("c.json", _run(300.0, 20.0))])["scenarios"]["nat"]["n6005"]
    assert e["limited_by"] == "unknown" and "mbit_per_core" not in e      # a ratio from an idle core is noise


def test_a_newer_run_replaces_an_older_one_for_the_same_box():
    c = measure.derive([("old.json", _run(900.0, 95.0)), ("new.json", _run(1200.0, 95.0))])
    assert c["scenarios"]["nat"]["n6005"]["mbit"] == 1200.0 and c["from"] == ["old.json", "new.json"]


def test_derive_cli_refuses_another_schema(tmp_path):
    import derive
    f = tmp_path / "x.json"
    f.write_text(json.dumps({"schema": 99}))
    assert derive.main([str(f), "--out", str(tmp_path / "c.json")]) == 1
    f.write_text(json.dumps(_run(1000.0, 95.0)))
    assert derive.main([str(f), "--out", str(tmp_path / "c.json")]) == 0
    assert json.loads((tmp_path / "c.json").read_text())["schema"] == 1


def _stats(packets, drops, decoder):
    return json.dumps({"event_type": "stats", "stats": {"capture": {"kernel_packets": packets,
                                                                    "kernel_drops": drops},
                                                        "decoder": {"pkts": decoder}}})


def test_suricata_drops_are_counted_over_the_test_only():
    """ids mode can fall behind while the box still forwards at line rate: the run records the
    capture drops between the first and the last sample, not since Suricata started."""
    text = (f"{runner.SPLIT}\n{STAT_A}=== suri ===\n{_stats(1000, 10, 990)}\n=== end suri ===\n"
            f"{runner.SPLIT}\n{STAT_B}=== suri ===\n{_stats(201000, 4010, 197000)}\n=== end suri ===\n")
    samples, mem = runner.parse_sampler(text)
    assert len(samples) == 2
    assert mem["suricata"] == {"kernel_packets": 200000, "kernel_drops": 4000, "drop_pct": 2.0,
                               "decoder_pkts": 196010}
    _, mem = runner.parse_sampler(f"{runner.SPLIT}\n{STAT_A}")
    assert "suricata" not in mem                                   # no Suricata, no figure


def test_a_rate_suricata_could_not_inspect_is_not_kept():
    run = _run(2300.0, 90.0, sid="suricata_ids")
    run["scenarios"][0]["results"][0]["suricata"] = {"drop_pct": 15.0}        # down: 2300, dropping
    run["scenarios"][0]["results"][1]["suricata"] = {"drop_pct": 0.01}        # up: 1150, keeping up
    e = measure.derive([("s.json", run)])["scenarios"]["suricata_ids"]["n6005"]
    assert e["mbit"] == 1150.0 and e["suricata_drop_pct"] == 0.01
    for r in run["scenarios"][0]["results"]:
        r["suricata"] = {"drop_pct": 15.0}
    e = measure.derive([("s.json", run)])["scenarios"]["suricata_ids"]["n6005"]
    assert e["limited_by"] == "suricata"


def test_both_directions_are_kept_with_their_own_limit():
    run = _run(1900.0, 57.0, sid="pppoe_cake")
    run["scenarios"][0]["results"][1].update({"mbit": 1830.0, "cpu": {"busiest_core_pct": 93.0, "avg_pct": 40.0}})
    e = measure.derive([("p.json", run)])["scenarios"]["pppoe_cake"]["n6005"]
    assert e["directions"]["up"] == {"mbit": 1830.0, "busiest_core_pct": 93.0, "limited_by": "box"}
    assert e["directions"]["down"]["limited_by"] == "unknown"


def test_errors_name_the_role_not_the_host():
    rig = {"dut": {"ssh": "admin@192.0.2.7"}, "generator": {"ssh": "me@192.0.2.11"}, "pppoe": {"ssh": "me@192.0.2.41"}}
    e = "Command ['ssh', 'me@192.0.2.11', 'iperf3 -c 10.99.0.1'] timed out; admin@192.0.2.7: sudo… exited 1"
    assert measure.scrub(e, rig) == "Command ['ssh', '<generator>', 'iperf3 -c 10.99.0.1'] timed out; <dut>: sudo… exited 1"


def test_suricata_counters_come_from_the_control_socket():
    """eve's stats come once a minute: the runner asks `dump-counters` before and
    after the test (after the next sync), whose reply carries the same counters under "message"."""
    reply = json.dumps({"message": {"capture": {"kernel_packets": 500, "kernel_drops": 5},
                                    "decoder": {"pkts": 495}}, "return": "OK"}, indent=2)
    assert runner.suricata_counters(reply) == {"packets": 500, "drops": 5, "decoder": 495}
    assert runner.suricata_counters(json.dumps({"message": "Unable to connect", "return": "NOK"})) is None
    assert "dump-counters" in runner.suricata_read_script(True)
    assert "dump-counters" not in runner.sampler_script(30)       # read around the test, not in it


# --- the VM rig (scenarios-vm.toml, rig-vm.example.toml): segments routed by a firewall VM ----------

VM_RIG = tomllib.loads((ROOT / "tools/sizing/rig-vm.example.toml").read_text())
VM_SCENARIOS = measure.load_scenarios(ROOT / "tools/sizing/scenarios-vm.toml")
VM_DUT_RUNNING = '''port = [
    { name = "uplink", mac = "02:00:00:00:00:01" },
    { name = "seg_a", mac = "02:00:00:00:00:02" },
    { name = "seg_b", mac = "02:00:00:00:00:03" },
    { name = "seg_c", mac = "02:00:00:00:00:04" },
    { name = "trunk", mac = "02:00:00:00:00:05" },
]

[[network]]
name = "uplink"
ports = ["uplink"]
zone = "uplink"
proto = "static"
address = "192.0.2.7/24"
gateway = "192.0.2.1"

[[zone]]
name = "uplink"
input = "drop"
forward = "drop"
masquerade = true
'''


@pytest.mark.parametrize("sc", VM_SCENARIOS, ids=lambda s: s["id"])
def test_every_vm_scenario_is_a_valid_config_on_top_of_the_uplink(sc):
    cfg, errors = config.loads(measure.scenario_config(VM_DUT_RUNNING, sc, VM_RIG))
    assert errors == []
    assert not [e for e in config.validate(cfg) if not e.path.startswith(("suricata", "zeek"))]
    assert cfg.network("uplink").address == "192.0.2.7/24"            # the management NIC is untouched
    names = {n.name for n in cfg.networks}
    assert names == ({"uplink", "lan", "wan"} if sc["id"] in ("nat", "cake")
                     else {"uplink", "inference", "storage", "management"})
    for frag in sc["fragments"]:
        assert (ROOT / "tools/sizing/scenarios" / frag).is_file()
    assert set(sc.get("requires", [])) <= set(runner.REQUIRES)


def test_the_trunk_scenarios_put_the_segments_on_vlans_of_one_port():
    sc = next(s for s in VM_SCENARIOS if s["id"] == "routed_trunk")
    cfg, _ = config.loads(measure.scenario_config(VM_DUT_RUNNING, sc, VM_RIG))
    assert [(v.name, v.port, v.id) for v in cfg.vlans] == [("vlan10", "trunk", 10), ("vlan20", "trunk", 20),
                                                           ("vlan30", "trunk", 30)]
    assert cfg.network("inference").ports == ["vlan10"] and cfg.network("management").ports == ["vlan30"]
    flat = next(s for s in VM_SCENARIOS if s["id"] == "routed")
    cfg, _ = config.loads(measure.scenario_config(VM_DUT_RUNNING, flat, VM_RIG))
    assert cfg.network("inference").ports == ["seg_a"] and cfg.network("storage").ports == ["seg_b"]


def test_the_routed_scenario_has_no_nat_between_segments():
    sc = next(s for s in VM_SCENARIOS if s["id"] == "routed")
    cfg, _ = config.loads(measure.scenario_config(VM_DUT_RUNNING, sc, VM_RIG))
    assert [z.name for z in cfg.zones if z.masquerade] == ["uplink"]


def test_a_vm_run_is_left_out_of_the_calculator_unless_named(tmp_path):
    import derive
    run = _run(6000.0, 30.0, link=100000, name="vm-4vcpu")
    run["box"]["virtual"] = True
    assert measure.is_virtual(run) and not measure.is_virtual(_run(1.0, 1.0))
    f = tmp_path / "vm.json"
    f.write_text(json.dumps(run))
    out = tmp_path / "c.json"
    assert derive.main([str(f), "--out", str(out)]) == 0
    assert "vm-4vcpu" in json.loads(out.read_text())["boxes"]


def _vm_result(direction, mbit, dut, gen=20.0, sink=20.0, host=50.0, drop=None):
    r = {"direction": direction, "mbit": mbit, "retransmits": 5,
         "cpu": {"busiest_core_pct": dut, "avg_pct": dut / 2},
         "generator_cpu": {"busiest_core_pct": gen, "avg_pct": gen / 2},
         "sink_cpu": {"busiest_core_pct": sink, "avg_pct": sink / 2},
         "host_cpu": {"busiest_core_pct": host, "avg_pct": host}}
    if drop is not None:
        r["suricata"] = {"drop_pct": drop}
    return r


def _vm_run(rates, dut=30.0, **kw):
    return {"schema": 1, "box": {"name": "vm", "virtual": True},
            "scenarios": [{"id": "routed", "results": [_vm_result("down", m, dut, **kw) for m in rates]
                           + [_vm_result("up", m, dut, **kw) for m in rates]}]}


def test_summarize_takes_the_median_and_reports_the_spread():
    import summarize
    t = summarize.summarise([_vm_run([6000.0]), _vm_run([6600.0]), _vm_run([6300.0])])["routed"]["down"]
    assert (t["n"], t["mbit"], t["min"], t["max"]) == (3, 6300.0, 6000.0, 6600.0)
    assert t["spread_pct"] == round(100 * 600 / 6300, 1)


def test_summarize_names_what_had_no_room_left():
    import summarize
    assert summarize.limited_by(_vm_result("down", 900.0, 95.0)) == "box"
    assert summarize.limited_by(_vm_result("down", 900.0, 40.0, gen=97.0)) == "generator"
    assert summarize.limited_by(_vm_result("down", 900.0, 40.0, sink=97.0)) == "sink"
    assert summarize.limited_by(_vm_result("down", 900.0, 40.0, host=99.0)) == "unknown"   # the host is shown, never named
    assert summarize.limited_by(_vm_result("down", 900.0, 95.0, drop=15.0)) == "suricata"
