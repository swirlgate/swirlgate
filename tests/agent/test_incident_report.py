"""The incident report at the end of defense, with and without a model."""
import pytest
from agent_fakes import REPORT_LIMIT
from pipeline_fakes import MS, Chan, Scripted

from swirlagent import incident_report, incidents, loop, reports
from swirlagent.channel import ToolRefused
from swirlagent.pipeline import Pipeline
from swirlagent.signals import Signal

NOW = 1_795_000_000.0
HOST = "192.0.2.10"
MAC = "02:00:5e:00:53:10"
REPORT = {"title": "192.0.2.10 scanned the network and was isolated",
          "timeline": ["10:00 the scan began", "10:01 isolated for 30 minutes"],
          "done": ["isolated 02:00:5e:00:53:10 for 30 minutes"], "open": ["the isolation runs until 10:31"],
          "for_a_person": ["Look at 192.0.2.10 before the isolation ends."]}


@pytest.fixture(autouse=True)
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))


def handled(book=None, at=NOW):
    """An incident handled in defense: one isolate by the model, one suggestion not taken."""
    if book is None:
        book = incidents.Book()
    i = book.add([Signal("ids.spread", HOST, 5, {"inside_targets": 10})], at)[0]
    i.defense = True
    i.did({"id": 8, "kind": "isolate_device", "target": MAC, "minutes": 30, "at": at + 60, "by": "model", "released": False})
    i.note(at + 60, "isolated 02:00:5e:00:53:10 for 30 min (action 8)")
    i.not_doing({"kind": "block_ip", "target": "203.0.113.9", "minutes": 30, "why": "not an address from this incident"})
    return book, i


def test_with_a_model_the_sections_are_its_and_the_suggestions_are_appended():
    _, i = handled()
    m, ch = Scripted(answers={"incident_report": REPORT}), Chan()
    incident_report.run(ch, m, i, NOW + 600)
    [r] = ch.told("report")
    assert r["kind"] == "incident" and r["incident"] == i.id and r["severity"] == "warn" and r["title"] == f"Incident {i.id}: {i.host}, defense report"
    body = r["body"]
    for heading in ("Timeline:", "Done:", "Open:", "For a person:", "Suggested, not done:"):
        assert heading in body
    assert "- 10:00 the scan began" in body and "Written by the model" in body
    assert "- block_ip 203.0.113.9 for 30 min — not an address from this incident" in body
    assert i.reported and m.tasks == ["incident_report"]


def test_the_report_task_has_no_act_tool_and_its_own_budget():
    _, i = handled()
    m = Scripted(answers={"incident_report": REPORT})
    incident_report.run(Chan(), m, i, NOW + 600)
    _, names, schema = m.last
    assert not {"block_ip", "isolate_device", "action_release", "mode_set", "report", "notify"} & set(names)
    assert schema is loop.SCHEMAS["incident_report"] and loop.BUDGETS["incident_report"] == loop.Budget(20, 300, 8192)


def test_without_a_model_the_record_fills_the_same_sections():
    _, i = handled()
    ch = Chan()
    incident_report.run(ch, None, i, NOW + 600)
    r = ch.told("report")[0]
    body = r["body"]
    assert r["title"] == f"Incident {i.id}: {HOST}, defense report" and "(no model)" in body
    assert "Timeline:\n- " in body and "first signal (ids.spread)" in body and "isolated 02:00:5e:00:53:10 for 30 min (action 8)" in body
    assert "Done:\n- isolated 02:00:5e:00:53:10 for 30 min (action 8), by the model's verdict" in body
    assert "runs until" in body and incident_report.UNDO in body
    assert "Suggested, not done:\n- block_ip 203.0.113.9 for 30 min" in body and i.reported


def test_a_failed_report_task_falls_back_to_the_record():
    _, i = handled()
    ch = Chan()
    incident_report.run(ch, Scripted(answers={"incident_report": {"title": "x"}}), i, NOW + 600)
    assert "(no model)" in ch.told("report")[0]["body"]


def test_a_rules_action_and_no_model_say_so():
    _, i = handled()
    i.acted[0]["by"] = "rule"
    i.verdict = {"no_model": True}
    ch = Chan()
    incident_report.run(ch, None, i, NOW + 3600)
    body = ch.told("report")[0]["body"]
    assert "by the rule ids.severe+ids.spread (no model verdict, or one that took no action)" in body and "No model looked at this incident" in body
    assert "Nothing this incident started is still running." in body


# --- when the pipeline writes it ---------------------------------------------------------------------------

def pipe(book, model=None):
    return Pipeline(MS(model), book=book, save=False)


def test_leaving_defense_writes_the_report_once():
    book, i = handled()
    p = pipe(book)
    p.defense.last_mode = "monitoring"
    ch = Chan()
    p._defense_round(ch, "defense", NOW + 60)
    assert "report" not in ch.names()
    assert p._defense_round(ch, "defense", NOW + 60 + 1201) == "monitoring"
    assert [r["incident"] for r in ch.told("report")] == [i.id] and i.reported
    p._defense_round(ch, "monitoring", NOW + 3000)
    assert len(ch.told("report")) == 1


def test_defense_left_by_the_firewall_clock_also_writes_it():
    book, i = handled()
    p = pipe(book)
    p.defense.last_mode = "defense"
    p._confirmed = True                                     # the firewall's mode_get said monitoring
    ch = Chan()
    p._defense_round(ch, "monitoring", NOW + 120)
    assert [r["incident"] for r in ch.told("report")] == [i.id]


def test_an_hour_without_a_new_signal_writes_it_while_defense_goes_on():
    book, i = handled()
    other = book.add([Signal("ids.spread", "192.0.2.20", 5, {})], NOW + 3500)[0]
    other.defense = True
    p = pipe(book)
    p.defense.last_mode = "defense"
    p.defense.enter(NOW)
    ch = Chan()
    p._defense_round(ch, "defense", NOW + 3599)
    assert "report" not in ch.names()
    p._defense_round(ch, "defense", NOW + 3600)
    assert [r["incident"] for r in ch.told("report")] == [i.id] and not other.reported


def test_an_incident_never_in_defense_gets_no_end_report():
    book = incidents.Book()
    book.add([Signal("ids.spread", HOST, 5, {})], NOW)
    p = pipe(book)
    p.defense.last_mode = "defense"
    ch = Chan()
    p._defense_round(ch, "monitoring", NOW + 4000)
    assert ch.calls == []


def test_the_pipeline_uses_the_model_for_the_report_when_there_is_one():
    book, i = handled()
    m = Scripted(answers={"incident_report": REPORT})
    p = pipe(book, m)
    p.defense.last_mode = "defense"
    p._confirmed = True                                     # the firewall's mode_get said monitoring
    ch = Chan()
    p._defense_round(ch, "monitoring", NOW + 120)
    assert m.tasks == ["incident_report"] and ch.told("report")[0]["title"].endswith(", defense report")


def test_the_report_is_marked_in_the_store(tmp_path):
    book, i = handled()
    i.reported = True
    book.save(tmp_path / "i.json")
    assert incidents.Book.load(tmp_path / "i.json").incidents[i.id].reported is True


def test_an_end_report_the_hourly_limit_refuses_is_marked_and_tried_again_next_round():
    _, i = handled()
    m, ch = Scripted(answers={"incident_report": REPORT}), Chan({"report": ToolRefused(REPORT_LIMIT)})
    incident_report.run(ch, m, i, NOW + 600)                    # raises nothing
    assert i.reported and m.calls == 1 and reports.waiting() == {"urgent": 1, "other": 0}
    ch.results.pop("report")
    reports.round_end(ch)                                       # the round it was refused in
    reports._S.retry_at = 0                                     # the back-off is over
    reports.round_end(ch)                                       # the next: it goes out, the model is not asked again
    assert len(ch.told("report")) == 2 and ch.told("report")[1]["title"].endswith(", defense report") and m.calls == 1
