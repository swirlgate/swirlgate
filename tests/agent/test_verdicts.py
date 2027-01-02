"""What happens with a verdict, the no-model path, the hourly guard, quiet -> management, and the
whole pipeline from a poll pair to a report with the fake model server."""
import copy
import json
from pathlib import Path

import pytest
from model_fakes import FAKE_KEY, fake_model, fixture  # noqa: F401  (the fixture)
from pipeline_fakes import ANSWER, Chan, Scripted, incident, sources

from swirlagent import incidents, modelcfg, monitor, pipeline, verdicts
from swirlagent.channel import ToolRefused
from swirlagent.model import Model
from swirlagent.pipeline import Pipeline
from swirlagent.signals import Poll, Signal

FIX = Path(__file__).parent / "fixtures"
NOW = 1_795_000_000.0


@pytest.fixture(autouse=True)
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))
    return tmp_path


def ans(**over):
    return {**ANSWER, **over}


def modes(ch):
    return [(a["mode"], a["reason"]) for a in ch.told("mode_set")]


# --- a model verdict --------------------------------------------------------------------------------------

def test_a_real_urgent_verdict_reports_notifies_and_raises_the_mode():
    _, inc = incident()
    ch = Chan()
    after = verdicts.with_verdict(ch, inc, ans(), "management")
    assert after == "monitoring"
    assert ch.names() == ["mode_set", "notify", "report"]
    assert modes(ch) == [("monitoring", f"{inc.id}: the model's verdict (real, urgent)")]  # prompt injection: a fixed reason, never the model's words
    r = ch.told("report")[0]
    assert r["kind"] == "incident" and r["incident"] == inc.id and r["severity"] == "urgent"
    assert "ids.spread" in r["body"] and ANSWER["summary"] in r["body"] and "ten inside targets" in r["body"]
    n = ch.told("notify")[0]
    assert n["severity"] == "urgent" and inc.id in n["title"]


@pytest.mark.parametrize("verdict, severity, notified", [
    ("real", "info", False), ("real", "warn", True), ("unclear", "warn", True), ("unclear", "info", False),
    ("false_alarm", "urgent", False), ("false_alarm", "warn", False)])
def test_notify_only_for_real_or_unclear_at_warn_or_above(verdict, severity, notified):
    _, inc = incident()
    ch = Chan()
    verdicts.with_verdict(ch, inc, ans(verdict=verdict, severity=severity, mode="stay"), "management")
    assert ch.names().count("report") == 1 and (ch.names().count("notify") == 1) is notified
    assert ch.told("report")[0]["severity"] == severity


@pytest.mark.parametrize("verdict, want, current, expected", [
    ("real", "defense", "management", "defense"), ("real", "monitoring", "management", "monitoring"),
    ("unclear", "monitoring", "management", "monitoring"), ("unclear", "defense", "management", None),
    ("unclear", "defense", "monitoring", None), ("false_alarm", "defense", "management", None),
    ("false_alarm", "management", "monitoring", None), ("real", "stay", "monitoring", None),
    ("real", "monitoring", "monitoring", None), ("real", "management", "defense", "management"),
    ("unclear", "management", "monitoring", "management")])
def test_which_verdicts_may_change_the_mode(verdict, want, current, expected):
    assert verdicts.wanted_mode({"verdict": verdict, "mode": want}, current) == expected


def test_a_stay_or_false_alarm_verdict_calls_no_mode_set():
    _, inc = incident()
    for a in (ans(mode="stay"), ans(verdict="false_alarm", mode="defense")):
        ch = Chan()
        verdicts.with_verdict(ch, inc, a, "management")
        assert "mode_set" not in ch.names()


def test_the_firewall_refusing_the_mode_is_reported_and_notified_as_not_permitted():
    _, inc = incident()
    ch = Chan({"mode_set": ToolRefused("the brain may not enter defense")})
    after = verdicts.with_verdict(ch, inc, ans(mode="defense", severity="warn"), "monitoring")
    assert after == "monitoring"
    assert "wanted defense, not permitted" in ch.told("report")[0]["body"]
    titles = [n["title"] for n in ch.told("notify")]
    assert any("wanted defense, not permitted" in t for t in titles) and len(titles) == 2


def test_a_refusal_is_notified_even_for_a_verdict_that_alone_would_not_notify():
    _, inc = incident()
    ch = Chan({"mode_set": ToolRefused("no")})
    verdicts.with_verdict(ch, inc, ans(mode="defense", severity="info"), "monitoring")
    assert [n["severity"] for n in ch.told("notify")] == ["warn"]


def test_proposed_actions_are_reported_and_never_executed():
    _, inc = incident()
    ch = Chan()
    a = ans(actions=[{"kind": "block_ip", "target": "203.0.113.9", "minutes": 30, "reason": "scan"}])
    verdicts.with_verdict(ch, inc, a, "monitoring")
    assert "block_ip 203.0.113.9 for 30 min" in ch.told("report")[0]["body"]
    assert "block_ip" not in ch.names() and "isolate_device" not in ch.names()


# --- no model, and the hourly guard -----------------------------------------------------------------------

def test_without_a_verdict_the_signals_are_reported_and_notified_and_nothing_else():
    _, inc = incident(Signal("box.fail", "box", 3, {"check": "ssh"}), host="box")
    ch = Chan()
    assert verdicts.without_model(ch, inc, "management") == "management"
    assert ch.names() == ["notify", "report"]
    assert "no model verdict" in ch.told("report")[0]["body"] and "box.fail" in ch.told("report")[0]["body"]
    assert ch.told("report")[0]["incident"] == inc.id and ch.told("notify")[0]["severity"] == "warn"


def test_without_a_verdict_a_score_of_five_raises_management_to_monitoring():
    _, inc = incident()                                # ids.spread = 5
    ch = Chan()
    assert verdicts.without_model(ch, inc, "management") == "monitoring"
    assert modes(ch) == [("monitoring", f"{inc.id}: no model verdict, score 5")]
    ch = Chan()
    verdicts.without_model(ch, inc, "monitoring")
    verdicts.without_model(ch, inc, "defense")
    assert "mode_set" not in ch.names()


def test_over_the_hourly_limit_the_signals_are_folded_and_one_notice_is_sent():
    from swirlagent import reports
    reports.reset()
    _, inc = incident()
    ch = Chan()
    verdicts.over_limit(ch, inc, True)
    verdicts.over_limit(ch, inc, False)
    assert ch.names().count("report") == 0 and ch.names().count("notify") == 1      # folded, one an hour
    assert reports._S.fold and inc.id in next(iter(reports._S.fold))
    assert "kept busy" in ch.told("notify")[0]["title"] and "mode_set" not in ch.names()
    reports.reset()


def test_quiet_goes_back_to_management_with_its_reason():
    ch = Chan()
    assert verdicts.quiet(ch) is True and modes(ch) == [("management", "quiet for 60 minutes")]
    assert verdicts.quiet(Chan({"mode_set": ToolRefused("no")})) is False


# --- the pipeline -----------------------------------------------------------------------------------------

def fx(name):
    return json.loads((FIX / f"signals_{name}.json").read_text())


def spread_alerts(n):
    a = fx("alerts")
    a["minutes"] = 10
    a["suricata"]["by_sid"] = [{"sid": 100 + i, "count": 1, "severity": 2, "signature": "ET TEST", "category": "x",
                                "top_src": [{"address": "192.168.10.9", "count": 1}],
                                "top_dst": [{"address": f"192.168.10.{20 + i}", "count": 1}]} for i in range(n)]
    a["suricata"]["sources"] = sources(a["suricata"]["by_sid"])
    return a


def poll(at, mode="management", alerts=None):
    r = {"alerts": alerts or fx("alerts"), "events": fx("events"), "uplink": fx("uplink"), "doctor": fx("doctor")}
    return Poll(at, mode, copy.deepcopy(r), frozenset())


class MS:
    """A stand-in for modelcfg.ModelState."""

    def __init__(self, model=None, ok=True):
        self.model, self.model_ok = model, ok


def pipe(model=None, ok=True, **kw):
    return Pipeline(MS(model, ok), book=incidents.Book(), **kw)


def test_a_poll_pair_with_an_ids_spread_goes_through_to_a_report_with_the_scripted_model():
    p, ch = pipe(Scripted()), Chan(listed=("alerts",))
    p.on_poll(ch, poll(NOW - 30), poll(NOW, alerts=spread_alerts(10)))
    assert ch.names()[-3:] == ["mode_set", "notify", "report"] or "report" in ch.names()
    assert ch.told("report")[0]["kind"] == "incident" and modes(ch)[0][0] == "monitoring"
    inc = next(iter(p.book.incidents.values()))
    assert inc.triaged_score == 8 and inc.verdict["verdict"] == "real" and "summary" not in inc.verdict
    ch2 = Chan(listed=("alerts",))                                       # the same incident is not triaged again
    p.on_poll(ch2, poll(NOW), poll(NOW + 30, mode="monitoring", alerts=spread_alerts(10)))
    assert "report" not in ch2.names()


def test_the_book_is_saved_after_a_change_and_a_new_pipeline_reads_it(state):
    p = Pipeline(MS(Scripted()), book=incidents.Book())
    p.on_poll(Chan(listed=("alerts",)), poll(NOW - 30), poll(NOW, alerts=spread_alerts(10)))
    stored = json.loads((state / "incidents.json").read_text())
    assert len(stored["incidents"]) == 1 and "summary" not in json.dumps(stored)
    assert len(incidents.Book.load().incidents) == 1


@pytest.mark.parametrize("model", [None, "down", "failed"])
def test_no_model_down_model_or_failed_task_takes_the_deterministic_path(model):
    if model == "failed":
        p = pipe(Scripted(ans(verdict="maybe")))
    else:
        p = pipe(Scripted() if model == "down" else None, ok=model != "down")
    ch = Chan(listed=("alerts",))
    p.on_poll(ch, poll(NOW - 30), poll(NOW, alerts=spread_alerts(10)))
    # the firewall's mode first; and again after a model call, before its outcome acts
    # the firewall's mode is asked again right before the brain changes it
    assert ch.names() == ["mode_get"] + (["mode_get"] if model == "failed" else []) + ["mode_get", "mode_set", "notify",
                                                                                    "report"]
    assert "no model verdict" in ch.told("report")[0]["body"] and modes(ch)[0][0] == "monitoring"
    assert next(iter(p.book.incidents.values())).verdict == {"no_model": True}


def test_more_than_twelve_triage_runs_an_hour_report_signals_only_with_one_notice():
    p, ch = pipe(Scripted(ans(mode="stay", severity="info"))), Chan(listed=("alerts",))
    m = p.model_state.model
    for n in range(14):
        p.guard.allow(NOW) if n < 12 else None
    p.on_poll(ch, poll(NOW - 30), poll(NOW, alerts=spread_alerts(10)))
    assert m.calls == 0 and ch.names() == ["mode_get", "notify", "report"] and "kept busy" in ch.told("notify")[0]["title"]
    assert "mode_set" not in ch.names()


def test_monitoring_with_no_incident_for_sixty_minutes_returns_to_management():
    p, ch = pipe(Scripted()), Chan(listed=("alerts",))
    p.on_poll(ch, poll(NOW - 30, "monitoring"), poll(NOW, "monitoring"))
    p.on_poll(ch, poll(NOW), poll(NOW + 3599, "monitoring"))
    assert "mode_set" not in ch.names()
    p.on_poll(ch, poll(NOW + 3599), poll(NOW + 3600, "monitoring"))
    assert modes(ch) == [("management", "quiet for 60 minutes")]


def test_a_new_incident_postpones_the_quiet_return():
    p, ch = pipe(Scripted(ans(mode="stay"))), Chan(listed=("alerts",))
    p.on_poll(ch, poll(NOW - 30, "monitoring"), poll(NOW, "monitoring"))
    p.on_poll(ch, poll(NOW), poll(NOW + 1800, "monitoring", alerts=spread_alerts(10)))
    p.on_poll(ch, poll(NOW + 1800), poll(NOW + 3700, "monitoring"))
    assert "mode_set" not in ch.names()


def test_the_end_to_end_with_the_fake_model_server(fake_model):
    answer = json.dumps(ans(mode="stay", severity="warn", summary="A host in the network is probing its neighbours."))
    body = json.loads(fixture("openai_finish.json"))
    body["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"] = answer
    fake_model.queue = [(200, json.dumps(body).encode())]
    model = Model("openai", fake_model.url + "/v1", "test-model", FAKE_KEY)
    p, ch = pipe(model), Chan(listed=("alerts",))
    p.on_poll(ch, poll(NOW - 30), poll(NOW, alerts=spread_alerts(10)))
    assert ch.names() == ["mode_get", "mode_get", "notify", "report"] and len(fake_model.requests) == 1
    assert ch.told("report")[0]["body"].startswith("The model's words: \"A host in the network is probing")
    sent = json.dumps(fake_model.requests[0][3])
    assert "ids.spread" in sent and "mode_set" not in sent and FAKE_KEY not in sent


def test_the_job_runs_the_pipeline_by_default(monkeypatch, state):
    calls = []
    monkeypatch.setattr(pipeline.Pipeline, "on_poll", lambda self, ch, prev, cur: calls.append((prev, cur.mode)))
    job = monitor.monitor_job(modelcfg.ModelState(), lambda: "monitoring", wall=lambda: NOW)

    class C(Chan):
        def call(self, tool, args=None):
            return {"events": [], "last_id": 0} if tool == "events" else {}
    job.run(C(listed=("alerts",)))
    assert calls == [(None, "monitoring")]


def test_the_mode_reason_and_the_title_are_cut_at_a_word():
    """The reason limit cut 192.0.2.131 to 192.0.2.1, a different, real host."""
    from swirlagent import verdicts
    from pipeline_fakes import Chan, incident
    book, inc = incident()
    head = f"{inc.id}: "
    pad = "w" * (195 - len(head) - len(" protected host "))
    summary = pad + " protected host 192.0.2.131 was scanned"          # the address spans the 200th character
    ch = Chan({})
    verdicts.with_verdict(ch, inc, {"verdict": "real", "severity": "urgent", "summary": summary, "reasons": [],
                                    "mode": "monitoring", "actions": []}, "management")
    [m] = ch.told("mode_set")
    assert m["reason"] == head + "the model's verdict (real, urgent)"   # never the model's words
    title = verdicts._title(inc, "x" * 80 + " 192.0.2.131 more")              # the title's 112 fall in the address
    assert title.endswith("x…") and len(title) <= 112


@pytest.mark.parametrize("model", [None, "down"])
def test_a_round_that_began_before_a_person_lowered_the_mode_still_raises(model):
    """The round's mode is the last heartbeat's when it began; a person lowered monitoring to management
    in between (the round polled `counters`, refused). The score-5 raise must see management: the firewall's
    `mode_get` is the mode the incidents are decided in."""
    p = pipe(Scripted() if model == "down" else None, ok=model != "down")
    ch = Chan({"mode_get": {"mode": "management", "since": "2026-11-29T03:40:30Z"}}, listed=("alerts",))
    p.on_poll(ch, poll(NOW - 30, "monitoring"), poll(NOW, "monitoring", alerts=spread_alerts(10)))
    assert modes(ch)[0][0] == "monitoring" and "no model verdict" in modes(ch)[0][1]
    # the firewall cannot say: the round's mode (no raise from monitoring)
    p2 = pipe(None)
    ch2 = Chan({"mode_get": ToolRefused("the root helper did not answer")}, listed=("alerts",))
    p2.on_poll(ch2, poll(NOW - 30, "monitoring"), poll(NOW, "monitoring", alerts=spread_alerts(10)))
    assert ch2.told("mode_set") == [] and ch2.told("report")
