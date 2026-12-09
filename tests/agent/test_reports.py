"""A refused or failed report never stops watching, triage, defense, actions or the fallback rule
(swirlagent/reports.py; the firewall's hourly report limit, swirlgate/brain_reports.py PER_HOUR)."""
import pytest
from agent_fakes import REPORT_LIMIT
from pipeline_fakes import ANSWER, MS, Chan, Scripted, alerts, poll, spread

from swirlagent import defense, incidents, monitor, reports
from swirlagent.channel import ChannelDown, ToolRefused
from swirlagent.pipeline import Pipeline

NOW = 1_795_000_000.0
SRC = "192.168.10.9"
MAC = "02:00:5e:00:53:10"
LEASES = {"leases": [{"mac": MAC, "ip": SRC, "hostname": "laptop"}], "untrusted": ["leases[].hostname"]}


@pytest.fixture(autouse=True)
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))
    monkeypatch.delenv("SWIRLAGENT_TEST", raising=False)
    for name in defense.DEFAULTS:
        monkeypatch.delenv(f"SWIRLAGENT_TEST_{name}", raising=False)


@pytest.fixture
def clock(monkeypatch):
    now = [NOW]
    monkeypatch.setattr(reports, "clock", lambda: now[0])
    return now


def refusing(**results):
    """Every `report` refused with the firewall's limit text."""
    return Chan({"report": ToolRefused(REPORT_LIMIT), "leases": LEASES, "actions": {"live": []},
                 "isolate_device": {"id": 4}, **results})


def modes(ch):
    return [a["mode"] for a in ch.told("mode_set")]


def urgent(ch):
    return [n for n in ch.told("notify") if n["severity"] == "urgent"]


def incident_report(severity="urgent", incident="i-1"):
    return {"kind": "incident", "severity": severity, "incident": incident, "title": "t", "body": "b"}


# --- the job goes on --------------------------------------------------------------------------------------

def test_with_every_report_refused_monitoring_still_triages_enters_defense_isolates_and_notifies(clock):
    act = [{"kind": "isolate_device", "target": MAC, "minutes": 30, "reason": "it scans the network"}]
    p = Pipeline(MS(Scripted({**ANSWER, "mode": "defense", "actions": act})), book=incidents.Book(), save=False)
    ch = refusing()
    poller = monitor.Poller()
    poller.prev = poll(NOW - 30, "monitoring")
    p.on_poll(ch, poller.prev, poll(NOW, "monitoring", alerts(spread(SRC))))
    assert p.model_state.model.calls == 1                              # its own raise, then its isolate
    assert modes(ch)[0] == "defense" and ch.told("isolate_device")[0]["mac"] == MAC
    # the urgent action message is the firewall's own (priv's action-add), not a brain notify
    [inc] = p.book.incidents.values()
    assert inc.verdict is not None and inc.defense and inc.acted       # the verdict is stored, the action recorded
    assert ch.told("report") and reports.waiting()["urgent"] >= 1


def test_the_monitor_job_does_not_fail_round_after_round_on_refused_reports(clock):
    p = Pipeline(MS(Scripted({**ANSWER, "mode": "stay"})), book=incidents.Book(), save=False)
    ch = refusing(alerts=alerts(spread(SRC)), events={"events": [], "last_id": 1}, uplink={}, doctor={"checks": []},
                  counters={})
    job = monitor.monitor_job(MS(), lambda: "monitoring", wall=lambda: clock[0], hook=p.on_poll)
    for n in range(3):
        clock[0] = NOW + 30 * n
        job.run(ch)                                                    # raises nothing
    assert p.model_state.model.calls >= 1


def test_the_fallback_rule_still_acts_with_every_report_refused(clock):
    p = Pipeline(MS(None, fallback="act"), book=incidents.Book(), save=False)
    ch = refusing()
    p.on_poll(ch, poll(NOW - 30, "management"), poll(NOW, "management", alerts(spread(SRC, severe=True))))
    assert "defense" in modes(ch)
    [isolate] = ch.told("isolate_device")
    assert isolate["mac"] == MAC and isolate["minutes"] == 30 and isolate["reason"].endswith(defense.FALLBACK_REASON)
    assert any("the rule ids.severe+ids.spread acted" in n["title"] for n in urgent(ch))


def test_any_other_tool_refused_in_a_round_does_not_fail_the_job():
    def hook(channel, prev, cur):
        raise ToolRefused("the tool failed")
    ch = Chan({"events": {"events": [], "last_id": 1}})
    monitor.run_once(ch, monitor.Poller(), "management", NOW, hook)  # logged, not raised


# --- the helper -------------------------------------------------------------------------------------------

def test_the_refusal_line_is_logged_at_most_once_a_minute_per_kind(clock, capsys):
    ch = Chan({"report": ToolRefused(REPORT_LIMIT)})
    for n in range(5):
        clock[0] = NOW + n
        assert reports.send(ch, incident_report()) is False
    reports.send(ch, {"kind": "checkup", "severity": "info", "title": "t", "body": "b"})
    clock[0] = NOW + reports.LOG_EVERY_S
    reports.send(ch, incident_report())
    lines = [x for x in capsys.readouterr().err.splitlines() if x.startswith("report_refused")]
    assert [x.split()[1] for x in lines] == ["kind=incident", "kind=checkup", "kind=incident"]
    assert "30 reports an hour" in lines[0]


def test_after_the_limit_non_urgent_reports_wait_for_the_hour(clock):
    ch = Chan({"report": ToolRefused(REPORT_LIMIT)})
    assert reports.send(ch, {"kind": "checkup", "severity": "warn", "title": "t", "body": "b"}) is False
    assert reports.held()
    ch.results.pop("report")                                           # the firewall would take one now
    for kind in ("checkup", "digest"):
        assert reports.send(ch, {"kind": kind, "severity": "info", "title": "t2", "body": "b"}) is False
    assert reports.send(ch, incident_report("info")) is False
    assert len(ch.told("report")) == 1                                 # none of them was asked
    assert reports.waiting() == {"urgent": 0, "other": 3}              # the newest checkup replaced the first
    clock[0] = NOW + reports.HOLD_S - 1
    reports.round_end(ch)
    assert len(ch.told("report")) == 1
    clock[0] = NOW + reports.HOLD_S
    reports.round_end(ch)                                              # the hour has turned: all three go out
    assert [r["kind"] for r in ch.told("report")[1:]] == ["checkup", "digest", "incident"]
    assert ch.told("report")[1]["title"] == "t2" and reports.waiting() == {"urgent": 0, "other": 0}


def test_urgent_reports_are_tried_again_at_most_once_a_round(clock):
    ch = Chan({"report": ToolRefused(REPORT_LIMIT)})
    assert reports.send(ch, incident_report("urgent", "i-1")) is False
    assert reports.send(ch, incident_report("warn", "i-2")) is False  # tried at once, held or not
    assert len(ch.told("report")) == 2
    reports.round_end(ch)                                              # the round they were refused in: not again
    assert len(ch.told("report")) == 2
    clock[0] += reports.BACKOFF_S                                      # after the back-off
    reports.round_end(ch)                                              # next round: once, and the first refusal ends it
    assert len(ch.told("report")) == 3
    ch.results.pop("report")
    clock[0] += 2 * reports.BACKOFF_S
    reports.round_end(ch)                                              # the window has room: both, once each
    assert [r["incident"] for r in ch.told("report")[3:]] == ["i-1", "i-2"]
    reports.round_end(ch)
    assert len(ch.told("report")) == 5 and reports.waiting() == {"urgent": 0, "other": 0}


def test_a_refused_report_backs_off_instead_of_a_row_every_round(clock):
    """A refused report is not retried every defense round (an audit row each time): the retries back off."""
    ch = Chan({"report": ToolRefused(REPORT_LIMIT)})
    reports.send(ch, incident_report("urgent", "i-1"))
    tries = []
    for step in range(220):                                            # 2200 s of 10-second rounds
        clock[0] += 10
        reports.round_end(ch)
        tries.append(len(ch.told("report")))
    assert tries[-1] == 1 + 3                       # at +300, +900 and +2100 s, not once a round (220 times)
    ch.results.pop("report")
    clock[0] += reports.BACKOFF_MAX_S
    reports.round_end(ch)
    assert reports.waiting()["urgent"] == 0 and reports._S.backoff == 0


def test_signals_only_incidents_are_folded_into_one_report_an_hour(clock):
    ch = Chan()
    for n in range(5):
        reports.fold(f"i-{n}", f"i-{n} 192.0.2.{n}: zeek.scan; score 5")
    reports.fold("i-0", "i-0 192.0.2.0: zeek.scan, ids.many; score 8")      # the newer line replaces the older
    reports.round_end(ch)
    [r] = ch.told("report")
    assert r["title"] == "Triage limit reached: 5 incidents with signals only" and r["incident"] == ""
    assert "ids.many" in r["body"] and r["body"].count("\n") == 5
    reports.fold("i-9", "i-9 192.0.2.9: zeek.scan; score 5")
    clock[0] += 600
    reports.round_end(ch)
    assert len(ch.told("report")) == 1                                 # once an hour
    clock[0] += reports.FOLD_EVERY_S
    reports.round_end(ch)
    assert len(ch.told("report")) == 2 and "i-9" in ch.told("report")[1]["body"]


def test_a_channel_down_keeps_the_report_without_holding_the_others(clock):
    ch = Chan({"report": ChannelDown("no route")})
    assert reports.send(ch, {"kind": "checkup", "severity": "info", "title": "t", "body": "b"}) is False
    assert not reports.held() and reports.waiting() == {"urgent": 0, "other": 1}
    ch.results.pop("report")
    reports.round_end(ch)
    assert len(ch.told("report")) == 2 and reports.waiting() == {"urgent": 0, "other": 0}


def test_any_other_refusal_is_final():
    ch = Chan({"report": ToolRefused("severity: must be one of info, warn, urgent")})
    assert reports.send(ch, incident_report()) is False
    assert not reports.held() and reports.waiting() == {"urgent": 0, "other": 0}


# --- what the final report says about an action --------------------------------------

def test_an_isolate_refused_in_monitoring_and_done_under_defense_is_not_suggested_and_is_stamped_when_done(clock):
    act = [{"kind": "isolate_device", "target": MAC, "minutes": 30, "reason": "it scans the network"}]
    ticks = iter([0.0, 75.0] + [80.0] * 50)                       # the round's own clock: the action comes 75 s in
    p = Pipeline(MS(Scripted({**ANSWER, "mode": "defense", "actions": act})), book=incidents.Book(), save=False,
                 clock=lambda: next(ticks))
    ch = Chan({"leases": LEASES, "actions": {"live": [], "recent": []}, "isolate_device": {"id": 4}})
    prev = poll(NOW - 30, "monitoring")
    p.on_poll(ch, prev, poll(NOW, "monitoring", alerts(spread(SRC))))
    [inc] = p.book.incidents.values()
    assert inc.acted and inc.acted[0]["kind"] == "isolate_device"
    assert inc.not_done == []                                     # the first verdict's refusal was dropped when done
    assert inc.acted[0]["at"] > NOW                               # the time it was done, not the poll's
    done = [e for e in inc.log if e["what"].startswith(f"isolated {MAC}")]
    assert done and done[0]["at"] == inc.acted[0]["at"]
