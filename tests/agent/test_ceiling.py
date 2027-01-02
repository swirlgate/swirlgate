"""`max_action_minutes` below 30 must not switch defense off."""
from pipeline_fakes import ANSWER, Chan, incident

from swirlagent import backstop, calibration, defense, modelcfg, triage
from swirlagent.channel import ToolRefused
from swirlagent.signals import Signal

NOW = 1_795_000_000.0
HOST = "192.0.2.10"
MAC = "02:00:5e:00:53:10"
LEASES = {"leases": [{"mac": MAC, "ip": HOST, "hostname": "laptop"}], "static_hosts": [], "untrusted": ["leases[].hostname"]}


def lifetime(top):
    return ToolRefused(f"minutes: the ceiling for the brain is {top} ([brain] max_action_minutes); you asked for 30. "
                       f"Nothing was started: ask for {top} or less")


class Firewall(Chan):
    """Refuses an isolate above `top` minutes with the firewall's own words, takes one within it."""
    def __init__(self, top):
        super().__init__({"leases": LEASES, "actions": {"live": [], "recent": []}})
        self.top = top

    def call(self, tool, args=None):
        if tool == "isolate_device" and args["minutes"] > self.top:
            self.calls.append((tool, args))
            raise lifetime(self.top)
        if tool == "isolate_device":
            self.calls.append((tool, args))
            return {"id": 9}
        return super().call(tool, args)


def inc():
    _, i = incident(Signal("ids.spread", HOST, 5, {"inside_targets": 10, "targets": ["192.0.2.20"]}), host=HOST)
    return i


def test_the_rules_and_the_default_ask_for_the_ceiling_when_it_is_below_30():
    assert defense.rule_minutes(None) == 30 and defense.rule_minutes(240) == 30 and defense.rule_minutes(10) == 10
    i, ch, d = inc(), Firewall(10), defense.Defense()
    d.ceiling = 10
    ans = {**ANSWER, "mode": "stay", "actions": [{"kind": "isolate_device", "target": MAC, "reason": "probing"}]}
    lines = d.act_on_verdict(ch, i, ans, "defense", NOW)
    assert [a["minutes"] for a in ch.told("isolate_device")] == [10]
    assert lines == ["Done: isolate_device 02:00:5e:00:53:10 for 10 min (action 9)"]


def test_a_longer_ask_is_refused_then_asked_once_more_at_the_ceiling_and_the_report_says_both():
    """Also without the ceiling from brain_config: the refusal names it."""
    i, ch, d = inc(), Firewall(10), defense.Defense()
    ans = {**ANSWER, "mode": "stay",
           "actions": [{"kind": "isolate_device", "target": MAC, "minutes": 30, "reason": "probing"}]}
    lines = d.act_on_verdict(ch, i, ans, "defense", NOW)
    assert [a["minutes"] for a in ch.told("isolate_device")] == [30, 10]
    assert lines == ["Done: isolate_device 02:00:5e:00:53:10 for 10 min (action 9) — 30 min was refused (lifetime): "
                     "10 min is the firewall's ceiling"]
    assert i.acted[0]["minutes"] == 10


def test_a_ceiling_below_the_agents_own_5_minutes_still_acts():
    i, ch, d = inc(), Firewall(2), defense.Defense()
    d.ceiling = 2
    ans = {**ANSWER, "mode": "stay", "actions": [{"kind": "isolate_device", "target": MAC, "reason": "probing"}]}
    d.act_on_verdict(ch, i, ans, "defense", NOW)
    assert [a["minutes"] for a in ch.told("isolate_device")] == [2]


def test_the_protected_host_rule_isolates_for_the_ceiling():
    owner = calibration.Owner.from_config({"protected": ["192.0.2.20"]})
    _, i = incident(Signal("zeek.scan", HOST, 5, {"targets": ["192.0.2.20"]}), host=HOST)
    ch, d = Firewall(10), defense.Defense()
    d.ceiling = 10
    out = backstop.run(d, ch, i, {**ANSWER, "verdict": "real", "severity": "warn", "actions": []}, "defense", NOW, owner)
    assert out is not None and [a["minutes"] for a in ch.told("isolate_device")] == [10]


def test_the_fallback_rule_isolates_for_the_ceiling():
    _, i = incident(Signal("ids.severe", HOST, 5, {"targets": ["192.0.2.20"]}),
                    Signal("ids.spread", HOST, 5, {"inside_targets": 10}), host=HOST)
    ch, d = Firewall(10), defense.Defense()
    d.ceiling = 10
    d.fallback(ch, i, "defense", "act", NOW)
    assert [a["minutes"] for a in ch.told("isolate_device")] == [10]


def test_brain_config_limits_reach_the_state_and_the_packet():
    ms = modelcfg.ModelState()
    ch = Chan({"brain_config": {"model": None, "limits": {"max_action_minutes": 10, "actions_per_hour": 2,
                                                              "extend_actions": True}}})
    ms.fetch(ch)
    assert ms.ceiling == 10 and ms.extends is True
    for older in ({}, {"limits": {"max_action_minutes": 10}}, {"limits": {"extend_actions": "yes"}}):
        ms.fetch(Chan({"brain_config": {"model": None, **older}}))
        assert ms.extends is False
    ms.fetch(Chan({"brain_config": {"model": None}}))
    assert ms.ceiling is None
    p = triage.packet(inc(), Chan(), "defense", ceiling=10)
    assert p["limits"] == {"max_action_minutes": 10}
    assert "limits" not in triage.packet(inc(), Chan(), "defense")
