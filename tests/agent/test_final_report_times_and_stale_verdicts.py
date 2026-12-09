"""Final reports quote local time, not UTC; the model's verdict that comes after the rule isolated says first what
was done (not "is not isolated", which its older reads would say); after a freeze the rule's urgent is not
followed by a "no model verdict" warn for the same incident."""
import os
import threading
import time

import pytest
from pipeline_fakes import MS, Chan, Scripted

from swirlagent import incident_report, incidents, reports
from swirlagent import pipeline as pl
from swirlagent.calibration import Owner
from swirlagent.pipeline import Pipeline
from swirlagent.signals import Signal

NOW = 1_795_000_000.0            # 2026-11-18 11:06:40 UTC
SRC, DST, MAC = "192.168.10.140", "192.168.10.131", "02:00:5e:00:53:8c"
LEASES = {"leases": [{"mac": MAC, "ip": SRC, "hostname": "x"}], "untrusted": ["leases[].hostname"]}


@pytest.fixture(autouse=True)
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))
    reports.reset()


@pytest.fixture
def ahead_of_utc(monkeypatch):
    monkeypatch.setenv("TZ", "Africa/Nairobi")
    time.tzset()
    yield
    monkeypatch.delenv("TZ")
    time.tzset()


def test_a_final_report_quotes_local_time_never_utc(ahead_of_utc):
    book = incidents.Book()
    [i] = book.add([Signal("ids.spread", SRC, 5, {"inside_targets": 10})], NOW)
    i.acted.append({"id": 7, "kind": "isolate_device", "target": MAC, "minutes": 30, "at": NOW + 60, "by": "rule",
                    "released": True})
    i.note(NOW + 120, "defense left: quiet")
    pkt = incident_report.packet(i, NOW + 600)
    assert pkt["times"] == "local time (UTC+03:00)"
    assert pkt["now"] == time.strftime("%Y-%m-%d %H:%M", time.localtime(NOW + 600))
    utc = time.strftime("%H:%M", time.gmtime(NOW + 600))
    assert pkt["now"].endswith("14:16") and utc == "11:16"                    # that zone is UTC+3
    assert "UTC" not in str({k: v for k, v in pkt.items() if k != "times"})
    assert pkt["timeline"][0]["at"].endswith("14:08")
    body = incident_report.render(incident_report.plain(i, NOW + 600), i, False)
    assert "14:06 first signal" in body and body.count("UTC") == 1 and "Times are local (UTC+03:00)." in body


class HangsTriage(Scripted):
    def __init__(self, answer):
        super().__init__(answer)
        self.started, self.release = threading.Event(), threading.Event()

    def chat(self, messages, tools, **kw):
        self.started.set()
        self.release.wait(10)
        return super().chat(messages, tools, **kw)


def slow_model_case(monkeypatch, answer):
    """The protected-host rule isolates while the model is still answering, then the verdict comes."""
    monkeypatch.setattr(pl, "WATCH_EVERY", 0.02)
    monkeypatch.setattr(pl, "RULE_WAIT_S", 0.0)
    book = incidents.Book()
    [a] = book.add([Signal("ids.severe", SRC, 5, {"sids": [2019232], "count": 3, "targets": [DST]})], NOW)
    model = HangsTriage(answer)
    ms = MS(model, True, "act")
    ms.owner = Owner.from_config({"protected": [DST]})
    p = Pipeline(ms, book=book, save=False)
    p.watch = lambda ch: (None, type("P", (), {"at": NOW + 15, "mode": "defense"})())
    monkeypatch.setattr(pl.signals, "evaluate", lambda prev, cur, st: [])
    ch = Chan({"leases": LEASES, "actions": {"live": []}, "isolate_device": {"id": 71}})
    t = threading.Thread(target=lambda: p._one(ch, a, "defense", NOW), daemon=True)
    t.start()
    assert model.started.wait(5)
    for _ in range(300):
        if ch.told("isolate_device"):
            break
        time.sleep(0.01)
    model.release.set()
    t.join(10)
    return ch, a


def test_the_verdict_after_the_rule_acted_says_first_what_was_done(monkeypatch):
    answer = {"verdict": "real", "severity": "urgent", "summary": f"{SRC} attacked {DST}; it is not isolated.",
              "reasons": ["severe signatures"], "mode": "stay", "actions": []}
    ch, a = slow_model_case(monkeypatch, answer)
    assert len(ch.told("isolate_device")) == 1                               # the rule's; the verdict adds none
    # one message per look: the rule's urgent went out; the verdict's words go to its report only,
    # which says first what was done
    assert not [n for n in ch.told("notify") if answer["summary"] in n["text"]]
    report = [r for r in ch.told("report") if r.get("incident") == a.id and answer["summary"] in r["body"]]
    assert report and report[-1]["body"].count("by the rule while the model was answering") == 1


def test_after_a_freeze_the_rules_urgent_is_not_followed_by_a_no_verdict_warn(monkeypatch):
    """The rule's urgent while the model hangs, then no warn "no model verdict (…)" when the call fails."""
    from swirlagent import loop
    monkeypatch.setattr(pl.triage, "run", lambda *a, on_slot=None, **k: (on_slot and on_slot(), time.sleep(0.1),
                                                                         loop.Outcome(False, why="time"))[2])
    monkeypatch.setattr(pl, "WATCH_EVERY", 0.02)
    monkeypatch.setattr(pl, "RULE_WAIT_S", 0.0)
    book = incidents.Book()
    [a] = book.add([Signal("ids.severe", SRC, 5, {"sids": [2019232], "count": 3, "targets": [DST]})], NOW)
    ms = MS(Scripted(), True, "act")
    ms.owner = Owner.from_config({"protected": [DST]})
    p = Pipeline(ms, book=book, save=False)
    p.watch = lambda ch: (None, type("P", (), {"at": NOW + 15, "mode": "defense"})())
    monkeypatch.setattr(pl.signals, "evaluate", lambda prev, cur, st: [])
    ch = Chan({"leases": LEASES, "actions": {"live": []}, "isolate_device": {"id": 72}})
    p._one(ch, a, "defense", NOW)
    urgent = [n for n in ch.told("notify") if n["severity"] == "urgent"]
    warn = [n for n in ch.told("notify") if n["severity"] == "warn" and "no model verdict" in n["title"]]
    assert len(urgent) == 1 and "the model had not answered after" in urgent[0]["text"] and warn == []
    assert any("no model verdict" in r["title"] for r in ch.told("report"))   # the report still goes
