"""The lighter action of a verdict, `block_pair`: one path between the incident's host and an outside address the evidence
shows as its peer. What the gate makes of it, what the firewall is asked for, and the words every report has for it.
Addresses and MACs are invented (private and documentation ranges, locally administered MACs)."""
import json

import pytest
from pipeline_fakes import ANSWER, MS, TOOLS, Scripted, alerts, incident, poll, spread
from test_evidence_packet import HOST, MAC, chan, view

from swirlagent import (calibration, defense, digest, incident_report, incidents, loop, powers, reports, timing, triage,
                        verdicts)
from swirlagent.channel import ToolRefused
from swirlagent.pipeline import Permit, Pipeline
from swirlagent.signals import Signal

NOW = 1_795_000_000.0
PEER, OTHER_PEER, STRANGER = "198.51.100.7", "203.0.113.20", "203.0.113.99"      # an alert's, a connection's, nobody's
PATH, WORDS = f"{HOST},{PEER}", f"traffic between {HOST} and {PEER}"
ASKED = f"block {WORDS} for 30 min"
PAIR = {"kind": "block_pair", "target": HOST, "outside": PEER, "minutes": 30, "reason": "it uploads there"}
ISOLATE = {"kind": "isolate_device", "target": MAC, "minutes": 30, "reason": "it spreads"}
SHOWN = view("laptop", not_granted=[], connections={
    "outside": [{"address": OTHER_PEER, "port": 443, "bytes_out": 9}, {"address": "10.9.9.9", "port": 443, "bytes_out": 1}],
    "inside": None})
RUNNING = {"id": 9, "kind": "isolate_device", "target": MAC, "actor": "admin", "created_at": NOW - 60,
           "expires_at": NOW + 1740, "seconds_left": 1740, "reason": "x"}


@pytest.fixture(autouse=True)
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))
    monkeypatch.setattr(powers, "UNMEASURED", "full")       # the one level that closes a path
    reports.reset()
    yield
    reports.reset()


def answer(*actions, **over):
    return {**ANSWER, "mode": "stay", "actions": list(actions), **over}


def firewall(listed=("block_pair",), **results):
    """The firewall's fake: it shows SHOWN about the host, and lists `listed` beside its usual tools."""
    ch = chan(SHOWN, **{"block_pair": {"id": 7, "minutes": 30, "expires_at": NOW + 1800}, **results})
    ch.listed = ch.listed + [{"name": n, "description": "", "schema": {"type": "object"}} for n in listed]
    return ch


def look(ch, verdict, mode="defense", rounds=1, **book):
    """The host's alerts in one round (or more), with a model that says `verdict`. Returns the pipeline and the incident."""
    p = Pipeline(MS(Scripted(verdict), **book), book=incidents.Book(), save=False)
    last = poll(NOW - 30, mode)
    for n in range(rounds):
        cur = poll(NOW + 30 * n, mode, alerts(spread(HOST)))
        p.on_poll(ch, last, cur)
        last = cur
    return p, next(i for i in p.book.incidents.values() if i.host == HOST)


def body(ch):
    return [r["body"] for r in ch.told("report") if r["kind"] == "incident"][-1]


# --- the answer's shape ----------------------------------------------------------------------------------------------

def test_the_answer_takes_a_path_and_an_answer_without_one_is_as_valid_as_before():
    assert loop.schema_error(loop.TRIAGE_SCHEMA, answer(PAIR)) is None
    assert loop.schema_error(loop.TRIAGE_SCHEMA, answer(ISOLATE)) is None
    assert loop.schema_error(loop.TRIAGE_SCHEMA, answer({**PAIR, "peer": PEER})) is not None


@pytest.mark.parametrize("field", ["target", "outside"])
def test_an_end_of_a_path_is_refused_when_too_long_never_trimmed(field):
    long = answer({**PAIR, field: "2" * 65})
    kept, trimmed = loop.trim_answer("triage", loop.TRIAGE_SCHEMA, long)
    assert kept == long and trimmed == []
    assert loop.schema_error(loop.TRIAGE_SCHEMA, kept) == f"answer.actions[0].{field}: 1-64 characters"
    assert loop.schema_error(loop.TRIAGE_SCHEMA, answer({**PAIR, field: ""})) is not None


@pytest.mark.parametrize("task", sorted(loop.DENY))
def test_no_task_hands_the_model_the_tool_that_closes_a_path(task):
    assert {"block_pair", "block_ip", "isolate_device", "action_extend", "action_release"} <= loop.DENY[task]


def test_the_model_does_not_see_the_tool_in_defense():
    ch = firewall()
    model = Scripted(answer())
    p = Pipeline(MS(model), book=incidents.Book(), save=False)
    p.on_poll(ch, poll(NOW - 30, "defense"), poll(NOW, "defense", alerts(spread(HOST))))
    assert "host_view" in model.last[1] and "block_pair" not in model.last[1]


# --- carried out, or only recorded -----------------------------------------------------------------------------------

@pytest.mark.parametrize("outside", [PEER, OTHER_PEER], ids=["an-alerts-peer", "a-connections-peer"])
def test_in_defense_the_path_is_closed_with_the_firewalls_own_arguments(outside):
    ch = firewall()
    _, inc = look(ch, answer({**PAIR, "outside": outside}))
    [args] = ch.told("block_pair")
    assert args == {"inside": HOST, "outside": outside, "minutes": 30, "reason": f"{inc.id}: the model's verdict"}
    [a] = inc.acted
    assert (a["kind"], a["target"], a["by"], a["id"]) == ("block_pair", f"{HOST},{outside}", "model", 7)
    assert f"Done: block traffic between {HOST} and {outside} for 30 min (action 7)" in body(ch)
    assert ch.told("isolate_device") == ch.told("block_ip") == [] and inc.not_done == []
    assert any(f"blocked traffic between {HOST} and {outside} for 30 min (action 7)" == e["what"] for e in inc.log)


@pytest.mark.parametrize("over, why", [({"severity": "warn"}, "the severity is warn, not urgent"),
                                       ({"verdict": "unclear"}, "the verdict is unclear, not real")])
def test_a_verdict_the_gate_does_not_pass_closes_nothing(over, why):
    ch = firewall()
    _, inc = look(ch, answer(PAIR, **over))
    assert ch.told("block_pair") == [] and [e["why"] for e in inc.not_done] == [why]


@pytest.mark.parametrize("mode", ["management", "monitoring"])
def test_below_defense_it_is_only_recorded_and_the_owner_is_told_in_words(mode):
    ch = firewall()
    _, inc = look(ch, answer(PAIR), mode)
    assert ch.told("block_pair") == [] and inc.acted == []
    assert inc.not_done == [{"kind": "block_pair", "target": PATH, "minutes": 30, "why": f"the mode is {mode}, not defense"}]
    assert f"Suggested, not done: {ASKED} \u2014 the mode is {mode}, not defense" in body(ch)
    [m] = [m for m in ch.told("notify") if m["severity"] == "urgent"]
    head = f"NOT blocked {WORDS}: the mode is {mode}, where the brain may not act \u2014 a person should block it, or isolate the device"
    assert head in m["text"] and m["title"].startswith(f"Incident {inc.id}: NOT blocked {WORDS}")
    assert "about" not in m and m.get("device") == HOST        # it says nothing of the device as a whole


def test_a_verdict_that_raises_the_mode_closes_the_path_in_the_same_look():
    ch = firewall()
    _, inc = look(ch, answer(PAIR, mode="defense"), "monitoring")
    assert [t for t, _ in ch.calls if t in ("mode_set", "block_pair")] == ["mode_set", "block_pair"]
    assert [a["target"] for a in inc.acted] == [PATH]


def test_an_outside_end_that_is_not_in_the_evidence_is_not_closed():
    ch = firewall()
    _, inc = look(ch, answer({**PAIR, "outside": STRANGER}))
    why = "not a path of this incident: the evidence does not show its outside end as a peer of the host"
    assert ch.told("block_pair") == [] and [e["why"] for e in inc.not_done] == [why]
    assert f"Suggested, not done: block traffic between {HOST} and {STRANGER} for 30 min \u2014 {why}" in body(ch)
    [m] = [m for m in ch.told("notify") if m["severity"] == "urgent"]
    assert f"NOT blocked traffic between {HOST} and {STRANGER}: {why} \u2014 a person should look at it" in m["text"]


def test_a_path_and_an_isolation_of_one_device_are_one_action():
    for actions in ([PAIR, ISOLATE], [ISOLATE, PAIR]):
        ch = firewall()
        _, inc = look(ch, answer(*actions))
        assert [a["mac"] for a in ch.told("isolate_device")] == [MAC] and ch.told("block_pair") == []
        assert [a["kind"] for a in inc.acted] == ["isolate_device"]
        assert [(e["kind"], e["target"], e["why"]) for e in inc.not_done] == [("block_pair", PATH, defense.PAIR_WITH_ISOLATE)]
        assert not [m for m in ch.told("notify") if "NOT blocked" in m["title"]]


def test_a_path_goes_when_the_isolation_beside_it_is_not_granted():
    ch = firewall()
    ch.listed = [t for t in ch.listed if t["name"] != "isolate_device"]
    _, inc = look(ch, answer(ISOLATE, PAIR))
    assert len(ch.told("block_pair")) == 1 and [e["kind"] for e in inc.not_done] == ["isolate_device"]


def test_a_firewall_that_does_not_list_the_kind_is_not_asked():
    ch = firewall(listed=())
    _, inc = look(ch, answer(PAIR))
    assert ch.told("block_pair") == []
    assert [e["why"] for e in inc.not_done] == ["block_pair is not granted to the brain right now"]


# --- what runs already ---------------------------------------------------------------------------------------------------

def test_a_running_isolation_of_the_device_covers_a_path():
    ch = firewall(actions={"live": [RUNNING]}, neighbours={"neighbours": [{"address": HOST, "mac": MAC}]})
    ch.listed = ch.listed + [{"name": "neighbours", "description": "", "schema": {"type": "object"}}]
    _, inc = incident(host=HOST)
    inc.peers = [PEER]
    lines = defense.Defense().act_on_verdict(ch, inc, answer(PAIR), "defense", NOW)
    assert ch.told("block_pair") == [] and [e["why"] for e in inc.not_done] == [defense.COVERED]
    assert lines == [f"{MAC} is already isolated by admin, 29 min left (action 9): nothing more to do while it runs."]


def test_a_running_path_does_not_keep_the_isolation_back():
    live = {**RUNNING, "kind": "block_pair", "target": PATH, "actor": "brain:test"}
    ch = firewall(actions={"live": [live]})
    look(ch, answer(ISOLATE))
    assert [a["mac"] for a in ch.told("isolate_device")] == [MAC]


def test_the_same_path_again_is_said_as_done_and_not_asked_for():
    ch = firewall()
    p, inc = look(ch, answer(PAIR))
    lines = p.defense.act_on_verdict(ch, inc, answer(PAIR), "defense", NOW + 60)
    assert len(ch.told("block_pair")) == 1
    assert lines == [f"Done: blocked {WORDS} for 30 min (action 7), by the model, before this verdict (it asked for it again: "
                     "nothing more to do)"]
    assert verdicts.once_done([f"Done: {ASKED} (action 7)", *lines]) == [f"Done: {ASKED} (action 7)"]


def test_a_path_under_the_rules_hold_is_covered_and_the_hold_is_lengthened():
    """The rules isolate: a real verdict that would have closed one path lengthens the hold it finds."""
    inc = held_incident()
    ch = firewall(("block_pair", "action_extend"), action_extend={"extended": True})
    dfn = defense.Defense()
    from swirlagent import ruleshold
    rest, lines = ruleshold.settle(dfn, ch, inc, answer(PAIR), "defense", NOW + 60, None)
    assert len(ch.told("action_extend")) == 1 and rest["actions"] == [PAIR]
    assert dfn.act_on_verdict(ch, inc, rest, "defense", NOW + 60) == [
        f"Suggested, not done: {ASKED} \u2014 already covered by a running action"]
    assert ch.told("block_pair") == [] and dfn.covered_now is False


def held_incident():
    _, inc = incident(host=HOST)
    inc.peers = [PEER]
    inc.did({"id": 3, "kind": "isolate_device", "target": MAC, "minutes": 5, "at": NOW, "by": "rule", "released": False,
             "hold": "open"})
    return inc


@pytest.mark.parametrize("running, target, covered", [
    ({PATH}, PATH, True), ({f"{HOST},198.51.100.0/24"}, PATH, True), ({f"{HOST},203.0.113.0/24"}, PATH, False),
    ({PEER}, PATH, True), ({HOST}, PATH, True), ({f"192.168.10.10,{PEER}"}, PATH, False), ({MAC}, PATH, False),
    ({PATH}, HOST, False), ({PATH}, PEER, False), ({PATH}, MAC, False), ({f"2001:db8::1,{PEER}"}, PATH, False)])
def test_what_a_running_action_covers(running, target, covered):
    assert defense.covers(running, target) is covered


# --- the gate's reasons ----------------------------------------------------------------------------------------------------

def why(action, owner=None, **over):
    _, inc = incident(host=HOST)
    inc.peers = [PEER, "2001:db8::7"]
    args = {"listed": {"block_pair", "block_ip", "isolate_device"}, "running": set(), "owner": owner, **over}
    return defense.decide(inc, answer(action), "defense", **args)[0].why


FORM = "not a path of this incident: it needs an inside address (`target`) and an outside address (`outside`) of one family"
INSIDE = "not a path of this incident: its inside end is not the address of the incident's host"
NO_PEER = "not a path of this incident: the evidence does not show its outside end as a peer of the host"


@pytest.mark.parametrize("over, text", [
    ({}, None), ({"outside": f" {PEER} "}, None),
    ({"target": MAC}, FORM), ({"outside": "2001:db8::7"}, FORM), ({"outside": "evil.example.com"}, FORM),
    ({"outside": f"{PEER},{STRANGER}"}, FORM), ({"target": "192.168.10.10"}, INSIDE), ({"target": PEER, "outside": HOST}, INSIDE),
    ({"outside": STRANGER}, NO_PEER), ({"outside": "198.51.100.0/24"}, NO_PEER), ({"outside": "192.168.10.20"}, NO_PEER),
    ({"minutes": 1}, "minutes must be 5-240")])
def test_the_reason_a_path_is_not_closed(over, text):
    assert why({**PAIR, **over}) == text


def test_a_path_without_its_outside_end_is_no_path():
    assert why({k: v for k, v in PAIR.items() if k != "outside"}) == FORM


@pytest.mark.parametrize("lists, text", [
    ({"protected": [HOST]}, calibration.PROTECTED_WHY), ({"testers": [HOST]}, calibration.TESTER_WHY),
    ({"protected": [PEER]}, "its outside end is a protected host ([actions] protected): never a target"),
    ({"testers": [PEER]}, "its outside end is a declared tester ([actions] testers): never a target"),
    ({"protected": [HOST], "testers": [PEER]}, calibration.PROTECTED_WHY)])
def test_an_owners_list_spares_a_path_for_either_end(lists, text):
    assert why(PAIR, calibration.Owner.from_config(lists)) == text


def test_a_protected_mac_spares_the_paths_of_its_address():
    owner = calibration.Owner.from_config({"protected": [MAC]})
    assert why(PAIR, owner, lease={"ip": HOST, "mac": MAC}) == why(PAIR, owner, neighbours=[MAC]) == calibration.PROTECTED_WHY


def test_what_a_person_released_and_another_devices_evidence_hold_a_path_as_they_hold_an_isolation():
    assert why(PAIR, released={HOST}) == defense.PERSON_RELEASED
    assert why(PAIR, other=({HOST}, "its evidence is from before x", {})) == "its evidence is from before x"
    permit = Permit("ok", None, True, True, True, True, "all", frozenset({HOST}))
    assert not permit.may_act(PATH) and permit.may_act(f"192.168.10.10,{STRANGER}")


def test_an_untied_isolation_in_the_same_verdict_wins_and_one_of_another_device_does_not():
    _, inc = incident(Signal("ids.spread", HOST, 5, {"mac": MAC}), host=HOST)
    inc.peers = [PEER]

    def kinds(**tie):
        out = defense.decide(inc, answer(PAIR, ISOLATE), "defense", listed={"block_pair", "isolate_device"}, running=set(), **tie)
        return [d.proposal.kind for d in out if d.go]
    assert kinds() == kinds(neighbours=[MAC]) == ["isolate_device"]
    assert kinds(lease={"ip": HOST, "mac": "02:00:00:00:00:77"}) == ["block_pair", "isolate_device"]


# --- the firewall's refusals ---------------------------------------------------------------------------------------------

@pytest.mark.parametrize("text, rule", [
    ("that target is protected: the firewall never lets the brain block or isolate it, and nothing was started", "protected"),
    ("that target is a declared tester ([actions] testers): the firewall never lets the brain block or isolate it", "tester")])
def test_a_refusal_for_one_end_does_not_mark_the_host_as_protected(text, rule):
    ch = firewall(block_pair=ToolRefused(text))
    _, inc = look(ch, answer(PAIR))
    assert inc.fw_spared is None and [e["why"] for e in inc.not_done] == [f"refused by the firewall ({rule})"]
    [m] = [m for m in ch.told("notify") if "NOT blocked" in m["text"]]
    assert f"NOT blocked {WORDS}: one of its two ends is " in m["text"] and "so the firewall refused it \u2014 " in m["text"]
    assert "a person should" not in m["text"].split("\n")[0]


def test_a_path_refused_at_the_hourly_limit_is_tried_again():
    refused = ToolRefused("the brain may start 20 actions an hour ([brain] actions_per_hour) and has started 20: the next is "
                          "possible in 5 min")
    ch = firewall(block_pair=refused)
    p, inc = look(ch, answer(PAIR))
    assert (p.defense.retries[inc.id]["kind"], p.defense.retries[inc.id]["target"]) == ("block_pair", PATH)
    ch.results["block_pair"] = {"id": 8}
    assert p.defense.retry_rules(ch, p.book, NOW + 400)
    assert ch.told("block_pair")[-1]["outside"] == PEER and inc.acted[-1]["id"] == 8


def test_above_the_ceiling_it_is_asked_for_once_more_at_the_ceiling():
    ch = firewall()
    call, asked = ch.call, []

    def capped(tool, args=None):
        if tool == "block_pair":
            asked.append(args["minutes"])
            if args["minutes"] > 10:
                raise ToolRefused("minutes: the ceiling for the brain is 10 ([brain] max_action_minutes); you asked for 30")
        return call(tool, args)
    ch.call = capped
    look(ch, answer(PAIR))
    assert asked == [30, 10]


# --- what is kept -----------------------------------------------------------------------------------------------------------

def test_the_peers_are_the_ones_the_model_was_shown_and_an_inside_one_is_none():
    shown = view("laptop", connections=SHOWN["connections"])
    shown["alerts"]["rows"].append({"peer": "192.168.10.20", "peer_port": 445})
    assert triage.peers_of({"evidence": shown}) == [PEER, OTHER_PEER, "10.9.9.9"]
    assert triage.peers_of({}) == triage.peers_of({"evidence": {"alerts": None, "connections": {"outside": "x"}}}) == []


def test_the_book_keeps_a_path_and_the_peers_over_a_restart(tmp_path):
    p, inc = look(firewall(), answer(PAIR))
    inc.not_doing({"kind": "block_pair", "target": PATH, "minutes": 30, "why": "x"})
    inc.verdict_owed = incidents.owed_of({"answer": p.model_state.model.answer, "at": NOW, "n": 0})
    p.defense.retries["x"] = {}
    p.book.save(tmp_path / "book.json")
    [kept] = [i for i in incidents.Book.load(tmp_path / "book.json").incidents.values() if i.id == inc.id]
    assert kept.acted == inc.acted and kept.not_done == inc.not_done and kept.peers == inc.peers and PEER in kept.peers
    assert kept.verdict["actions"] == [{"kind": "block_pair", "target": PATH, "minutes": 30}]
    assert [x.target for x in defense.proposals(kept.verdict_owed["answer"])] == [PATH]
    assert kept.times["acted_kind"] == "block_pair"


def test_the_peers_kept_have_a_bound_and_the_newest_stay():
    _, inc = incident()
    inc.saw_peers([f"203.0.113.{n}" for n in range(1, 70)])
    inc.saw_peers(["203.0.113.10", PEER])
    assert len(inc.peers) == incidents.PEERS_MAX and inc.peers[-2:] == ["203.0.113.10", PEER]


# --- the reports --------------------------------------------------------------------------------------------------------------

def test_the_incident_report_says_what_was_closed_and_what_runs():
    _, inc = look(firewall(), answer(PAIR))
    inc.not_doing({"kind": "block_pair", "target": f"{HOST},{STRANGER}", "minutes": 30, "why": NO_PEER})
    text = incident_report.render(incident_report.plain(inc, NOW + 60), inc, False)
    assert f"- blocked {WORDS} for 30 min (action 7), by the model's verdict" in text
    assert f"- blocked {WORDS} runs until " in text
    assert f"- block traffic between {HOST} and {STRANGER} for 30 min \u2014 {NO_PEER}" in text
    assert "to the block of one path by the model's verdict: " in text and "block_pair" not in text
    packet = incident_report.packet(inc, NOW + 60)
    assert packet["done"][0]["target"] == WORDS and packet["suggested_not_done"][0]["target"].startswith("traffic between")


def test_the_times_of_an_incident_name_the_kind():
    _, inc = look(firewall(), answer(PAIR))
    assert (inc.times["acted_kind"], inc.times["acted_by"]) == ("block_pair", "model")
    assert timing.sentence(inc).startswith("From the first evidence to the block of one path by the model's verdict: ")
    assert timing.clean(inc.times) == inc.times


def test_the_digest_names_the_path_in_words():
    live = {**RUNNING, "kind": "block_pair", "target": PATH, "actor": "brain:test"}
    [row] = digest.timed_actions(firewall(actions={"live": [live], "recent": []}))
    assert (row["kind"], row["target"], row["by"]) == ("block_pair", WORDS, "the brain")


def test_a_false_alarm_later_opens_the_path_again():
    ch = firewall()
    p, inc = look(ch, answer(PAIR))
    lines = p.defense.act_on_verdict(ch, inc, answer(verdict="false_alarm", severity="info"), "defense", NOW + 60)
    assert [a["id"] for a in ch.told("action_release")] == [7]
    assert lines == [f"Released: block {WORDS} (action 7) \u2014 it was a false alarm"]
    assert ch.told("notify")[-1]["title"] == f"Incident {inc.id}: released {WORDS}"


def test_a_rule_that_acts_beside_a_path_says_what_the_model_wanted():
    assert defense.said_of(answer(PAIR)) == "real, urgent, only the block of one path"
    assert defense.said_of(answer()) == "real, urgent, no action"
    assert defense.said_of(answer(PAIR, ISOLATE)) == "real, urgent, no action the agent carries out"


def test_the_prompt_says_what_each_kind_does_and_leaves():
    text = loop.system_prompt("triage")
    for kind in defense.ACT_KINDS:
        assert f"  - `{kind}` " in text
    assert "the lightest one that stops the harm is the right one" in text
    assert "a device seen changing its address or its MAC is isolated instead" in text
    assert json.dumps(sorted(loop.TRIAGE_SCHEMA["properties"]["actions"]["items"]["properties"]["kind"]["enum"])) \
        == json.dumps(sorted(defense.ACT_KINDS)) and "block_pair" not in {t["name"] for t in TOOLS}


# --- a protected host that calls out: the address it calls is what can be closed ---------------------------------------

def block(target, minutes=30):
    return {"kind": "block_ip", "target": target, "minutes": minutes, "reason": "it calls a command server"}


def test_a_peer_of_a_protected_host_may_be_blocked_and_of_any_other_host_not():
    protected = calibration.Owner.from_config({"protected": [HOST]})
    assert why(block(PEER), protected) is None
    assert why(block(PEER)) == why(block(PEER), calibration.Owner.from_config({"protected": ["192.0.2.200"]})) \
        == "not an address from this incident"
    assert why(block(PEER), calibration.Owner.from_config({"testers": [HOST]})) == "not an address from this incident"


def test_only_a_peer_the_evidence_shows_and_never_the_protected_host_itself():
    protected = calibration.Owner.from_config({"protected": [HOST]})
    assert why(block(STRANGER), protected) == why(block("198.51.100.0/24"), protected) == "not an address from this incident"
    assert why(block(HOST), protected) == why(PAIR, protected) == calibration.PROTECTED_WHY
    assert why(ISOLATE, protected, lease={"ip": HOST, "mac": MAC}) == calibration.PROTECTED_WHY


def test_blocking_a_peer_of_a_protected_host_needs_the_level_of_a_path(monkeypatch):
    protected = calibration.Owner.from_config({"protected": [HOST]})
    monkeypatch.setattr(powers, "UNMEASURED", "judges")
    assert why(block(PEER), protected) == powers.why_not("judges", powers.PAIR)
