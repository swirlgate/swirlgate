"""The execution gate and the agent-side checks (they mirror the firewall's; the firewall is the control)."""
import pytest
from pipeline_fakes import Chan, incident

from swirlagent import defense
from swirlagent.channel import ChannelDown
from swirlagent.signals import Signal

HOST = "192.0.2.10"
MAC = "02:00:5e:00:53:10"
OTHER = "198.51.100.7"
ALL = {"block_ip", "isolate_device"}


def inc(*extra):
    """An incident for HOST: ids.spread toward OTHER, plus `extra` signals."""
    _, i = incident(Signal("ids.spread", HOST, 5, {"inside_targets": 10, "targets": [OTHER]}), *extra, host=HOST)
    return i


def answer(*actions, verdict="real", severity="urgent"):
    return {"verdict": verdict, "severity": severity, "summary": "s", "reasons": [], "mode": "stay",
            "actions": [{"kind": k, "target": t, "minutes": m, "reason": "r"} for k, t, m in actions]}


def go(i, a, mode="defense", listed=ALL, running=(), lease=None):
    return defense.decide(i, a, mode, listed=set(listed), running=set(running), lease=lease)


# --- the gate: one test per condition ---------------------------------------------------------------------

def test_everything_holds_and_the_action_may_go():
    [d] = go(inc(), answer(("block_ip", OTHER, 30)))
    assert d.go and d.why is None


@pytest.mark.parametrize("mode", ["management", "monitoring"])
def test_not_in_defense_nothing_goes(mode):
    [d] = go(inc(), answer(("block_ip", OTHER, 30)), mode=mode)
    assert not d.go and d.why == f"the mode is {mode}, not defense"


@pytest.mark.parametrize("verdict", ["unclear", "false_alarm"])
def test_a_verdict_that_is_not_real_does_not_act(verdict):
    [d] = go(inc(), answer(("block_ip", OTHER, 30), verdict=verdict))
    assert d.why == f"the verdict is {verdict}, not real"


@pytest.mark.parametrize("severity", ["info", "warn"])
def test_a_severity_below_urgent_does_not_act(severity):
    [d] = go(inc(), answer(("block_ip", OTHER, 30), severity=severity))
    assert d.why == f"the severity is {severity}, not urgent"


def test_an_incident_without_a_signal_trips_the_assertion():
    i = inc()
    i.codes = {}
    with pytest.raises(AssertionError):
        go(i, answer(("block_ip", OTHER, 30)))


def test_a_kind_the_firewall_does_not_list_now_is_not_done():
    a = answer(("block_ip", OTHER, 30), ("isolate_device", MAC, 30))
    d = go(inc(Signal("ids.severe", HOST, 5, {"mac": MAC})), a, listed={"block_ip"})
    assert d[0].go and d[1].why == "isolate_device is not granted to the brain right now"


def test_listed_names_reads_the_tools_and_is_empty_when_the_firewall_is_down():
    assert defense.listed_names(Chan(listed=("block_ip", "alerts"))) == {"block_ip", "alerts"}

    class Down(Chan):
        def tools(self):
            raise ChannelDown("no route")
    assert defense.listed_names(Down()) == set()


# --- the agent-side checks --------------------------------------------------------------------------------

def test_at_most_three_actions_for_one_verdict():
    targets = [OTHER, "198.51.100.8", "198.51.100.9", "198.51.100.10"]
    i = inc(Signal("ban.local", HOST, 2, {"addresses": targets}))
    d = go(i, answer(*[("block_ip", t, 30) for t in targets]))
    assert [x.go for x in d] == [True, True, True, False]
    assert d[3].why == "at most 3 actions for one verdict"


@pytest.mark.parametrize("minutes, ok", [(4, False), (5, True), (240, True), (241, False), (1440, False)])
def test_minutes_from_five_to_two_hundred_forty(minutes, ok):
    [d] = go(inc(), answer(("block_ip", OTHER, minutes)))
    assert d.go is ok and (ok or d.why == "minutes must be 5-240")


def test_no_minutes_is_thirty():
    a = answer()
    a["actions"] = [{"kind": "block_ip", "target": OTHER, "reason": "r"}]
    assert defense.proposals(a)[0].minutes == 30


def test_a_target_already_covered_by_a_running_action_is_skipped():
    [d] = go(inc(), answer(("block_ip", OTHER, 30)), running={OTHER})
    assert d.why == "already covered by a running action"


def test_the_same_target_twice_in_one_verdict_is_done_once():
    d = go(inc(), answer(("block_ip", OTHER, 30), ("block_ip", OTHER, 60)))
    assert d[0].go and d[1].why == "already covered by a running action"


def test_a_model_that_names_a_mac_not_in_the_incident_is_refused():
    [d] = go(inc(), answer(("isolate_device", "02:00:5e:00:53:99", 30)),
             lease={"mac": MAC, "ip": HOST})
    assert d.why.startswith("not a device this incident saw")


def test_a_mac_from_the_hosts_lease_may_be_isolated():
    [d] = go(inc(), answer(("isolate_device", MAC.upper(), 30)), lease={"mac": MAC, "ip": HOST})
    assert d.go


def test_a_mac_from_the_signals_facts_may_be_isolated_without_a_lease():
    [d] = go(inc(Signal("ids.severe", HOST, 5, {"mac": MAC})), answer(("isolate_device", MAC, 30)))
    assert d.go


def test_a_mac_the_neighbour_table_maps_to_the_host_may_be_isolated_without_a_lease():
    [d] = go(inc(), answer(("isolate_device", MAC, 30)))
    assert d.why.startswith("not a device this incident saw")
    [d] = defense.decide(inc(), answer(("isolate_device", MAC.upper(), 30)), "defense", listed=ALL, running=set(),
                         neighbours={MAC})
    assert d.go


def test_neighbour_macs_keeps_only_the_hosts_own_rows_and_is_empty_when_not_listed():
    rows = {"neighbours": [{"address": HOST, "mac": MAC.upper()}, {"address": OTHER, "mac": "02:00:5e:00:53:99"},
                           {"address": HOST, "mac": "not a mac"}]}
    ch = Chan({"neighbours": rows}, listed=())
    assert defense.neighbour_macs(ch, HOST) == set() and ch.calls == []
    ch.listed = [{"name": "neighbours"}]
    assert defense.neighbour_macs(ch, HOST) == {MAC}
    assert defense.neighbour_macs(ch, "box") == set() and defense.neighbour_macs(ch, MAC) == set()


def test_a_block_target_must_be_an_address_from_the_incident():
    d = go(inc(), answer(("block_ip", "203.0.113.50", 30), ("block_ip", HOST, 30), ("block_ip", OTHER, 30)))
    assert d[0].why == "not an address from this incident" and d[1].go and d[2].go


def test_a_prefix_or_a_name_is_not_an_address_from_the_incident():
    d = go(inc(), answer(("block_ip", "192.0.2.0/24", 30), ("block_ip", "example.org", 30)))
    assert [x.why for x in d] == ["not an address from this incident"] * 2

