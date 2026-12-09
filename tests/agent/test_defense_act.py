"""Carrying out a verdict's actions — the reason's prefix, the notification, each refusal, the hourly stop."""
import pytest
from pipeline_fakes import ANSWER, Chan, Scripted, incident

from swirlagent import defense, incidents
from swirlagent.channel import ToolRefused
from swirlagent.pipeline import Pipeline
from swirlagent.signals import Signal

NOW = 1_795_000_000.0
HOST = "192.0.2.10"
MAC = "02:00:5e:00:53:10"
OTHER = "198.51.100.7"
LEASES = {"leases": [{"mac": MAC, "ip": HOST, "hostname": "laptop"}], "static_hosts": [], "untrusted": ["leases[].hostname"]}

# What swirlgate/brain_act.py answers, one per rule
REFUSALS = {
    "protected": "that target is protected: the firewall never lets the brain block or isolate it, and nothing was started",
    "lifetime": "minutes: the ceiling for the brain is 120 ([brain] max_action_minutes); you asked for 200. Nothing was "
                "started: ask for 120 or less",
    "limit": "the brain may start 20 actions an hour ([brain] actions_per_hour) and has started 20: the next is possible "
             "in 12 min",
    "group": "the monitoring mode does not grant isolate, which isolate_device needs",
    "refusals": "the firewall turned down 30 of the brain's requests in the last 10 minutes: no more are tried for a while",
    "engine": "an action for that target is already running",
}


@pytest.fixture(autouse=True)
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))


def inc():
    _, i = incident(Signal("ids.spread", HOST, 5, {"inside_targets": 10, "targets": [OTHER]}), host=HOST)
    return i


def answer(*actions, **over):
    return {**ANSWER, "mode": "stay", **over,
            "actions": [{"kind": k, "target": t, "minutes": m, "reason": "probing its neighbours"} for k, t, m in actions]}


def chan(**results):
    return Chan({"leases": LEASES, "actions": {"live": [], "recent": []}, "block_ip": {"id": 7},
                 "isolate_device": {"id": 8}, **results})


def test_an_action_carries_the_incident_id_and_the_firewall_announces_it():
    """The urgent message about the action is the firewall's own (it holds the reason, and actions_per_hour bounds
    it); the brain sends no copy that its hourly notification cap could swallow."""
    i, ch, d = inc(), chan(), defense.Defense()
    lines = d.act_on_verdict(ch, i, answer(("isolate_device", MAC, 30)), "defense", NOW)
    assert ch.told("isolate_device") == [{"mac": MAC, "minutes": 30, "reason": f"{i.id}: the model's verdict"}]
    assert ch.told("notify") == []
    assert lines == ["Done: isolate_device 02:00:5e:00:53:10 for 30 min (action 8)"]
    assert i.acted == [{"id": 8, "kind": "isolate_device", "target": MAC, "minutes": 30, "at": NOW, "by": "model",
                        "released": False}]
    assert i.defense and "action 8" in i.log[-1]["what"]


def test_a_block_goes_with_its_address_argument():
    i, ch = inc(), chan()
    defense.Defense().act_on_verdict(ch, i, answer(("block_ip", OTHER, 60)), "defense", NOW)
    assert ch.told("block_ip")[0]["address"] == OTHER and ch.told("block_ip")[0]["minutes"] == 60


@pytest.mark.parametrize("rule", list(REFUSALS))
def test_each_refusal_is_recorded_reported_and_not_retried(rule):
    i, ch, d = inc(), chan(block_ip=ToolRefused(REFUSALS[rule])), defense.Defense()
    lines = d.act_on_verdict(ch, i, answer(("block_ip", OTHER, 30)), "defense", NOW)
    assert defense.refusal_kind(REFUSALS[rule]) == rule
    assert len(ch.told("block_ip")) == 1 and "notify" not in ch.names()
    assert lines[0].startswith(f"Suggested, not done: block_ip {OTHER} for 30 min — refused by the firewall ({rule}): ")
    assert i.not_done == [{"kind": "block_ip", "target": OTHER, "minutes": 30, "why": f"refused by the firewall ({rule})"}]
    assert i.acted == []
    d.act_on_verdict(ch, i, answer(("isolate_device", MAC, 30)), "defense", NOW + 60)
    assert len(ch.told("block_ip")) == 1                              # the refused one is not asked again


def test_a_limit_refusal_is_recorded_and_the_next_verdict_still_asks():
    """No agent-side stop: each ask past the limit is refused by the firewall, which names the device to the owner
    (once per device and hour); the stop's time still paces the rules' retries."""
    i, d = inc(), defense.Defense()
    ch = chan(block_ip=ToolRefused(REFUSALS["limit"]))
    lines = d.act_on_verdict(ch, i, answer(("block_ip", OTHER, 30), ("isolate_device", MAC, 30)), "defense", NOW)
    assert ch.names().count("block_ip") == 1 and ch.names().count("isolate_device") == 1
    assert "refused by the firewall (limit)" in lines[0]
    assert d.stopped(NOW + 719) and not d.stopped(NOW + 720)          # "the next is possible in 12 min"
    d2 = defense.Defense()
    d2.act_on_verdict(chan(block_ip=ToolRefused("the brain may start 2 actions an hour ([brain] actions_per_hour)")),
                      inc(), answer(("block_ip", OTHER, 30)), "defense", NOW)
    assert d2.stopped(NOW + 3599) and not d2.stopped(NOW + 3600)


def test_another_refusal_does_not_stop_the_next_action():
    i, ch = inc(), chan(block_ip=ToolRefused(REFUSALS["protected"]))
    defense.Defense().act_on_verdict(ch, i, answer(("block_ip", OTHER, 30), ("isolate_device", MAC, 30)), "defense", NOW)
    assert ch.names().count("isolate_device") == 1


def test_a_target_a_running_action_covers_is_not_called():
    ch = chan(actions={"live": [{"id": 3, "kind": "isolate", "target": MAC.upper(), "seconds_left": 600}], "recent": []})
    i = inc()
    lines = defense.Defense().act_on_verdict(ch, i, answer(("isolate_device", MAC, 30)), "defense", NOW)
    assert "isolate_device" not in ch.names() and lines[0].endswith("already covered by a running action")


def test_a_device_a_persons_isolation_holds_is_said_with_who_and_until():
    """A running isolate_device of the MAC behind the address (a person's) holds the device: not called, and the
    line says who holds it and until when (the report line only)."""
    ch = chan(actions={"live": [{"id": 3, "kind": "isolate_device", "target": MAC.upper(), "actor": "admin",
                                 "created_at": NOW - 60, "expires_at": NOW + 3600, "seconds_left": 3600}],
                       "recent": []}, neighbours={"neighbours": []})
    ch.listed = ch.listed + [{"name": "neighbours", "description": "neighbours", "schema": {"type": "object"}}]
    i = inc()                                                   # "held" needs the neighbour table readable
    lines = defense.Defense().act_on_verdict(ch, i, answer(("isolate_device", MAC, 30)), "defense", NOW)
    assert "isolate_device" not in ch.names() and "is already isolated by admin until" in lines[0]
    assert any(e["what"].endswith(defense.HELD_TAIL) for e in i.log)              # the report line, no latch


def test_what_the_incident_started_is_not_started_again_while_it_runs():
    i, d = inc(), defense.Defense()
    d.act_on_verdict(chan(), i, answer(("isolate_device", MAC, 30)), "defense", NOW)
    ch = chan()
    d.act_on_verdict(ch, i, answer(("isolate_device", MAC, 30)), "defense", NOW + 600)
    assert "isolate_device" not in ch.names()
    d.act_on_verdict(ch, i, answer(("isolate_device", MAC, 30)), "defense", NOW + 1800)
    assert ch.names().count("isolate_device") == 1                   # its own 30 minutes are over


def test_a_gate_that_fails_calls_nothing_at_all():
    for a, mode in ((answer(("block_ip", OTHER, 30)), "monitoring"), (answer(("block_ip", OTHER, 30), severity="warn"), "defense")):
        ch = chan()
        lines = defense.Defense().act_on_verdict(ch, inc(), a, mode, NOW)
        assert ch.calls == [] and lines[0].startswith(f"Suggested, not done: block_ip {OTHER} for 30 min")


def test_no_actions_no_calls_no_lines():
    ch = chan()
    assert defense.Defense().act_on_verdict(ch, inc(), answer(), "defense", NOW) == [] and ch.calls == []


# --- a static-address device, through the neighbour table ---------------------------------------------

NO_LEASE = {"leases": [], "static_hosts": [], "untrusted": ["leases[].hostname"]}


def static_chan(rows, **results):
    """No lease for HOST (a static address); `neighbours` listed, answering `rows` of (address, mac)."""
    ch = chan(leases=NO_LEASE, neighbours={"neighbours": [{"address": a, "mac": m, "network": "home", "state": "reachable"}
                                                          for a, m in rows], "truncated": False}, **results)
    ch.listed = ch.listed + [{"name": "neighbours", "description": "neighbours", "schema": {"type": "object"}}]
    return ch


def test_a_static_address_host_is_isolated_by_the_mac_the_neighbour_table_gives():
    i, ch = inc(), static_chan([(HOST, MAC.upper())])
    lines = defense.Defense().act_on_verdict(ch, i, answer(("isolate_device", MAC, 30)), "defense", NOW)
    assert ch.told("neighbours") == [{"address": HOST}]
    assert ch.told("isolate_device") == [{"mac": MAC, "minutes": 30, "reason": f"{i.id}: the model's verdict"}]
    assert lines == ["Done: isolate_device 02:00:5e:00:53:10 for 30 min (action 8)"]


def test_a_mac_the_neighbour_table_does_not_tie_to_the_host_is_refused():
    other_mac = "02:00:5e:00:53:99"
    i, ch = inc(), static_chan([(HOST, MAC), (OTHER, other_mac)])        # the table ties other_mac to OTHER, not HOST
    lines = defense.Defense().act_on_verdict(ch, i, answer(("isolate_device", other_mac, 30)), "defense", NOW)
    assert "isolate_device" not in ch.names()
    assert lines[0].startswith(f"Suggested, not done: isolate_device {other_mac} for 30 min — not a device this incident saw")


def test_without_the_neighbours_tool_a_static_host_is_not_isolated_and_nothing_asks_for_it():
    i, ch = inc(), chan(leases=NO_LEASE)
    lines = defense.Defense().act_on_verdict(ch, i, answer(("isolate_device", MAC, 30)), "defense", NOW)
    assert "neighbours" not in ch.names() and "isolate_device" not in ch.names()
    assert "not a device this incident saw" in lines[0]


# --- through the pipeline ---------------------------------------------------------------------------------

def test_in_defense_the_pipeline_acts_and_the_verdict_report_says_what_was_done(tmp_path):
    p = Pipeline(None, book=incidents.Book(), save=False)
    book, i = incident(Signal("ids.spread", HOST, 5, {"targets": [OTHER]}), host=HOST)
    p.book = book
    p.model_state = type("MS", (), {"model": Scripted(answer(("isolate_device", MAC, 30), ("block_ip", "203.0.113.99", 30))),
                                    "model_ok": True, "fallback": None})()
    ch = chan()
    assert p._one(ch, i, "defense", NOW) == "defense"
    assert ch.names().index("isolate_device") < ch.names().index("report")
    body = ch.told("report")[0]["body"]
    assert "Done: isolate_device 02:00:5e:00:53:10 for 30 min (action 8)" in body
    assert "Suggested, not done: block_ip 203.0.113.99 for 30 min — not an address from this incident" in body
    assert "Proposed (not executed)" not in body and i.defense


def test_outside_defense_the_pipeline_only_suggests():
    book, i = incident(Signal("ids.spread", HOST, 5, {"targets": [OTHER]}), host=HOST)
    p = Pipeline(type("MS", (), {"model": Scripted(answer(("block_ip", OTHER, 30))), "model_ok": True})(), book=book, save=False)
    ch = chan()
    p._one(ch, i, "monitoring", NOW)
    assert "block_ip" not in ch.names() and not i.defense
    assert "Suggested, not done: block_ip 198.51.100.7 for 30 min — the mode is monitoring, not defense" in ch.told("report")[0]["body"]


def test_the_record_survives_the_store_and_a_bad_record_is_dropped(tmp_path):
    book, i = incident(Signal("ids.spread", HOST, 5, {"targets": [OTHER]}), host=HOST)
    defense.Defense().act_on_verdict(chan(block_ip=ToolRefused(REFUSALS["protected"])), i,
                                     answer(("block_ip", OTHER, 30), ("isolate_device", MAC, 30)), "defense", NOW)
    i.reported = True
    book.save(tmp_path / "i.json")
    got = incidents.Book.load(tmp_path / "i.json").incidents[i.id]
    assert (got.acted, got.not_done, got.log, got.defense, got.reported) == (i.acted, i.not_done, i.log, True, True)
    assert "neighbours" not in (tmp_path / "i.json").read_text()       # the model's reason is not kept
    import json
    data = json.loads((tmp_path / "i.json").read_text())
    data["incidents"][0]["acted"].append({"id": "x", "kind": "rm", "target": "a b"})
    data["incidents"][0]["log"].append({"at": "soon", "what": "x"})
    (tmp_path / "i.json").write_text(json.dumps(data))
    got = incidents.Book.load(tmp_path / "i.json").incidents[i.id]
    assert got.acted == i.acted and got.log == i.log


# --- the book learns a person's release ----------------------------------------------

def test_a_hand_release_is_learnt_from_actions_and_the_target_is_not_isolated_again():
    i, d = inc(), defense.Defense()
    d.act_on_verdict(chan(), i, answer(("isolate_device", MAC, 30)), "defense", NOW)
    assert i.acted[0]["released"] is False
    released = {"live": [], "recent": [{"id": 8, "kind": "isolate_device", "target": MAC, "released_at": NOW + 20,
                                        "released_by": "root"}]}
    ch = chan(actions=released)
    assert defense.sync_releases(ch, [i], NOW + 60)
    assert i.acted[0]["released"] is True and i.acted[0]["person"] is True
    assert "action 8 (isolate_device 02:00:5e:00:53:10) released by a person" in i.log[-1]["what"]
    assert not defense.sync_releases(ch, [i], NOW + 90)                 # nothing left to look up: no second call
    # a re-triage asks for the same isolate: refused, the person's release stands while the action would have run
    lines = d.act_on_verdict(ch, i, answer(("isolate_device", MAC, 30)), "defense", NOW + 120)
    assert ch.told("isolate_device") == []
    assert lines == [f"Suggested, not done: isolate_device {MAC} for 30 min — {defense.PERSON_RELEASED}"]
    # once that time is over, a new verdict may isolate it again
    later = chan(actions=released)
    d.act_on_verdict(later, i, answer(("isolate_device", MAC, 30)), "defense", NOW + 31 * 60)
    assert later.told("isolate_device")


def test_a_release_by_the_brain_itself_is_not_a_persons():
    i, d = inc(), defense.Defense()
    d.act_on_verdict(chan(), i, answer(("isolate_device", MAC, 30)), "defense", NOW)
    ch = chan(actions={"live": [], "recent": [{"id": 8, "released_at": NOW + 5, "released_by": "brain:test"}]})
    assert defense.sync_releases(ch, [i], NOW + 60)
    assert i.acted[0]["released"] is True and i.acted[0]["person"] is False
    assert defense.released_by_person(i, NOW + 60) == set()


def test_a_book_with_a_person_flag_survives_the_store(tmp_path):
    from swirlagent import incidents
    i = inc()
    i.acted = [{"id": 8, "kind": "isolate_device", "target": MAC, "minutes": 30, "at": NOW, "by": "model",
                "released": True, "person": True}]
    i.codes = {"ids.severe": 5}
    book = incidents.Book()
    book.incidents[i.id] = i
    book.save(tmp_path / "b.json")
    again = incidents.Book.load(tmp_path / "b.json").incidents[i.id]
    assert again.acted[0]["person"] is True


def test_one_verdict_does_not_isolate_a_device_and_block_its_own_address_too():
    """Isolating 02:00:5e… and blocking 192.0.2.10, its lease, are two of the hour's actions for one device, and the
    block would outlive the lease: the block is dropped and the report says why."""
    i, ch, d = inc(), chan(), defense.Defense()
    lines = d.act_on_verdict(ch, i, answer(("isolate_device", MAC, 30), ("block_ip", HOST, 30)), "defense", NOW)
    assert ch.told("block_ip") == [] and len(ch.told("isolate_device")) == 1
    assert lines[1] == (f"Suggested, not done: block_ip {HOST} for 30 min — its device {MAC} is isolated: an inside "
                        "device is isolated, not blocked as well")
    i2, ch2 = inc(), chan(actions={"live": [{"kind": "isolate_device", "target": MAC}], "recent": []})
    defense.Defense().act_on_verdict(ch2, i2, answer(("block_ip", HOST, 30)), "defense", NOW)
    assert ch2.told("block_ip") == []                                  # a running isolation covers it as well
    i3, ch3 = inc(), chan()
    defense.Defense().act_on_verdict(ch3, i3, answer(("isolate_device", MAC, 30), ("block_ip", OTHER, 30)), "defense", NOW)
    assert len(ch3.told("block_ip")) == 1                              # another address is still blocked


def test_the_reason_does_not_repeat_the_incident_id():
    """The model writes the id itself, and the agent does not put it in front again."""
    i, ch, d = inc(), chan(), defense.Defense()
    a = answer(("isolate_device", MAC, 30))
    a["actions"][0]["reason"] = f"{i.id}: {i.id}: scanning the protected host"
    d.act_on_verdict(ch, i, a, "defense", NOW)
    assert ch.told("isolate_device")[0]["reason"] == f"{i.id}: the model's verdict"
