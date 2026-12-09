"""No model call stops the watching. A model that hangs inside a final report (or a digest, a checkup:
test_agent_daemon.py) must not keep the round from polling, from opening the next incident or from the two rules;
the final reports of one leave of defense are bounded; what a thread beside the round reads is a copy."""
import threading
import time

import pytest
from pipeline_fakes import MS, Chan, Scripted

from swirlagent import incidents, loop, reports
from swirlagent import pipeline as pl
from swirlagent.calibration import Owner
from swirlagent.model import Reply, ToolCall
from swirlagent.pipeline import Pipeline
from swirlagent.signals import Signal

NOW = 1_795_000_000.0
SRC, DST, MAC = "192.168.10.140", "192.168.10.131", "02:00:5e:00:53:8c"     # documentation-style test values
LEASES = {"leases": [{"mac": MAC, "ip": SRC, "hostname": "x"}], "untrusted": ["leases[].hostname"]}
REPORT = {"title": "Incident report", "timeline": ["t"], "done": ["d"], "open": ["o"], "for_a_person": ["p"]}
VERDICT = {"verdict": "real", "severity": "urgent", "summary": "An inside host attacked a protected one.",
           "reasons": ["severe signatures"], "mode": "stay", "actions": []}


@pytest.fixture(autouse=True)
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))
    reports.reset()
    monkeypatch.setattr(pl, "WATCH_EVERY", 0.02)
    monkeypatch.setattr(pl, "RULE_WAIT_S", 0.0)
    yield
    reports.reset()


class HangsOn(Scripted):
    """Answers at once, except a call for `task`, which hangs until `release` (a model server stopped by a signal)."""

    def __init__(self, task):
        super().__init__(VERDICT, {"incident_report": REPORT, "triage": VERDICT})
        self.task, self.started, self.release = task, threading.Event(), threading.Event()

    def chat(self, messages, tools, **kw):
        if messages[1]["text"].startswith(f"Task: {self.task}"):
            self.started.set()
            self.release.wait(10)
        return super().chat(messages, tools, **kw)


class P:
    def __init__(self, at, mode):
        self.at, self.mode = at, mode


def defended_book(n):
    """n incidents handled in defense (for instance 11), the first three with an action each."""
    book = incidents.Book()
    for k in range(n):
        [i] = book.add([Signal("ids.spread", f"192.168.10.{20 + k}", 5, {"inside_targets": 10})], NOW - 1800 + k)
        i.defense = True
        i.triaged_score = i.score
        i.verdict = {"verdict": "real", "severity": "warn"}
        if k < 3:
            i.acted.append({"id": 100 + k, "kind": "isolate_device", "target": f"02:00:5e:00:54:{k:02x}",
                            "minutes": 30, "at": NOW - 1700, "by": "model", "released": False})
    return book


def pipeline(model, book, attack_at=None):
    ms = MS(model, True, "act")
    ms.owner = Owner.from_config({"protected": [DST]})
    p = Pipeline(ms, book=book, save=False)
    p.watch = lambda ch: (None, P(NOW + 30, "monitoring"))
    return p


def leave_defense(p, ch, monkeypatch, attack_rounds):
    """Round 1 leaves defense (the firewall says monitoring); later rounds bring what `attack_rounds` says."""
    calls = {"n": 0}

    def evaluate(prev, cur, state):
        calls["n"] += 1
        return attack_rounds.get(calls["n"], [])
    monkeypatch.setattr(pl.signals, "evaluate", evaluate)
    if hasattr(ch, "results"):                  # only the firewall's own answer ends the agent's defense
        ch.results.setdefault("mode_get", {"mode": "monitoring"})
    p.defense.last_mode, p.defense.entered_at, p.defense.renewed_at = "defense", NOW - 1800, NOW - 900


def wait_for(cond, seconds=5.0):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.01)
    return cond()


def test_a_hung_final_report_does_not_hold_the_round_and_the_next_attack_gets_its_rule(monkeypatch):
    """A hang in a final report must not hold the round: the round that leaves defense returns at once, the next
    round opens B's incident, and the rule for attacks on protected hosts isolates B while the report still
    hangs."""
    model = HangsOn("incident_report")
    p = pipeline(model, defended_book(2))
    ch = Chan({"leases": LEASES, "actions": {"live": []}, "isolate_device": {"id": 68}})
    attack_b = [Signal("ids.severe", SRC, 5, {"sids": [2019232], "count": 3, "targets": [DST]})]
    leave_defense(p, ch, monkeypatch, {2: attack_b})
    began = time.monotonic()
    p.on_poll(ch, None, P(NOW, "monitoring"))                 # round 1: defense left, the reports handed over
    assert time.monotonic() - began < 2.0
    assert model.started.wait(5)                              # the worker's report hangs in the model
    done = []
    t = threading.Thread(target=lambda: done.append(p.on_poll(ch, None, P(NOW + 10, "monitoring"))), daemon=True)
    t.start()                                                 # round 2: B's attack, the model slot still held
    try:
        assert wait_for(lambda: ch.told("isolate_device"))
        b = next(i for i in p.book.incidents.values() if i.host == SRC)
        assert ch.told("isolate_device")[0]["mac"] == MAC and b.protected_rule
        assert not model.release.is_set() and t.is_alive()   # while the report and B's triage still wait
    finally:
        model.release.set()
        t.join(10)
    assert p.reports.idle(10)
    p.on_poll(ch, None, P(NOW + 20, "monitoring"))
    assert all(i.reported for i in p.book.incidents.values() if i.defense and i.host != SRC)


def test_one_leave_of_defense_with_eleven_incidents_asks_the_model_for_three_reports(monkeypatch):
    """One leave of defense with 11 incidents: the model writes REPORTS_BY_MODEL of the final reports (those that
    acted first), the others come from the record at once, not 11 model calls one after the other."""
    model = Scripted(VERDICT, {"incident_report": REPORT})
    p = pipeline(model, defended_book(11))
    ch = Chan({"actions": {"live": []}})
    leave_defense(p, ch, monkeypatch, {})
    p.on_poll(ch, None, P(NOW, "monitoring"))
    assert p.reports.idle(10)
    sent = [r for r in ch.told("report") if r["kind"] == "incident"]
    assert len(sent) == 11
    assert model.tasks.count("incident_report") == pl.REPORTS_BY_MODEL == 3
    by_model = [r for r in sent if "Written by the model" in r["body"]]
    assert sorted(r["incident"] for r in by_model) == sorted(i.id for i in p.book.incidents.values() if i.acted)
    assert sum("From the agent's record (no model)" in r["body"] for r in sent) == 8
    p.on_poll(ch, None, P(NOW + 10, "monitoring"))
    assert all(i.reported for i in p.book.incidents.values())
    p.on_poll(ch, None, P(NOW + 20, "monitoring"))
    assert len([r for r in ch.told("report") if r["kind"] == "incident"]) == 11      # once each


def test_a_report_that_waited_past_the_bound_is_written_from_the_record(monkeypatch):
    model = Scripted(VERDICT, {"incident_report": REPORT})
    now = [0.0]
    w = pl.ReportWorker(lambda: model, clock=lambda: now[0])
    first, second = defended_book(2).incidents.values()
    ch = Chan()
    busy, gate = threading.Event(), threading.Event()
    real_run = pl.incident_report.run

    def slow(channel, m, i, at):
        if i is first:                                        # the report before it takes long
            busy.set()
            gate.wait(5)
        return real_run(channel, m, i, at)
    monkeypatch.setattr(pl.incident_report, "run", slow)
    w.put(ch, first, NOW, True)
    assert busy.wait(5)
    w.put(ch, second, NOW, True)
    now[0] = pl.REPORT_STALE_S + 1                            # the second waited past the bound
    gate.set()
    assert w.idle(5) and w.done() == [(first.id, True), (second.id, True)]
    assert model.tasks == ["incident_report"]                 # the first one's only
    assert "From the agent's record" in ch.told("report")[1]["body"]


def test_without_a_watch_the_reports_are_written_in_the_round():
    model = Scripted(VERDICT, {"incident_report": REPORT})
    ms = MS(model, True)
    p = Pipeline(ms, book=defended_book(4), save=False)
    ch = Chan()
    p._end_reports(ch, NOW, True)
    assert all(i.reported for i in p.book.incidents.values()) and len(ch.told("report")) == 4
    assert model.tasks.count("incident_report") == 3


def test_a_triage_reads_a_copy_of_the_incident_never_the_one_the_watch_changes(monkeypatch):
    """The watch's book.add changes an incident (codes, signals) while the model call reads it, so the call gets a
    copy taken by the round."""
    seen = []
    monkeypatch.setattr(pl.triage, "run", lambda inc, *a, **k: (seen.append(inc), loop.Outcome(True, answer=VERDICT))[1])
    book = incidents.Book()
    [a] = book.add([Signal("ids.spread", SRC, 5, {"inside_targets": 10})], NOW)
    p = pipeline(Scripted(VERDICT), book)
    p._one(Chan({"leases": LEASES, "actions": {"live": []}}), a, "monitoring", NOW)
    assert seen and seen[0] is not a and seen[0].id == a.id and seen[0].signals == a.signals
    assert seen[0].signals is not a.signals and seen[0].codes is not a.codes


def test_defense_is_renewed_while_a_triage_hangs(monkeypatch):
    """Mode handling while a model call runs: a defense whose renewal falls due during a long triage is renewed by
    the watch, not when the call ends."""
    model = HangsOn("triage")
    book = incidents.Book()
    [a] = book.add([Signal("ids.spread", SRC, 5, {"inside_targets": 10})], NOW)
    p = pipeline(model, book)
    p.watch = lambda ch: (None, P(NOW + 30, "defense"))
    monkeypatch.setattr(pl.signals, "evaluate", lambda prev, cur, state: [])
    d = p.defense
    d.last_mode, d.entered_at, d.renewed_at = "defense", NOW - 1800, NOW - 1000      # due (RENEW_S 900)
    ch = Chan({"leases": LEASES, "actions": {"live": []}, "mode_get": {"mode": "defense"}})
    t = threading.Thread(target=lambda: p._one(ch, a, "defense", NOW), daemon=True)
    t.start()
    try:
        assert model.started.wait(5)
        assert wait_for(lambda: any(m["mode"] == "defense" for m in ch.told("mode_set")))
        assert "still active" in ch.told("mode_set")[0]["reason"]
    finally:
        model.release.set()
        t.join(10)


class TwoSteps:
    """A digest that reads one tool, then finishes; its first step waits for `go` (so a triage can queue behind it)."""
    context_tokens = 32768

    def __init__(self):
        self.order, self.go, self.first = [], threading.Event(), threading.Event()

    def chat(self, messages, tools, **kw):
        task = messages[1]["text"].split("\n", 1)[0].removeprefix("Task: ")
        steps = sum(1 for m in messages if m["role"] == "assistant")
        self.order.append((task, steps))
        if task == "digest" and steps == 0:
            self.first.set()
            self.go.wait(5)
            return Reply("", [ToolCall("c1", "alerts", {})], {"input": 1, "output": 1})
        answer = (VERDICT if task == "triage" else
                  {"title": "Digest", "body": "Nothing new.", "severity": "info"})
        return Reply("", [ToolCall("f", "finish", answer)], {"input": 1, "output": 1})


def test_a_task_that_is_not_triage_gives_the_model_slot_to_a_waiting_triage_between_its_steps():
    model, ch = TwoSteps(), Chan({"alerts": {"suricata": {}}})
    out = {}
    d = threading.Thread(target=lambda: out.setdefault("digest", loop.run("digest", {"task": "digest"}, channel=ch,
                                                                             model=model)), daemon=True)
    d.start()
    assert model.first.wait(5)
    t = threading.Thread(target=lambda: out.setdefault("triage", loop.run("triage", {"task": "triage"}, channel=ch,
                                                                             model=model)), daemon=True)
    t.start()
    assert wait_for(lambda: loop._LOCK._urgent == 1)
    model.go.set()
    d.join(10)
    t.join(10)
    assert out["digest"].ok and out["triage"].ok
    assert model.order == [("digest", 0), ("triage", 0), ("digest", 1)]     # the triage went between the two steps
    assert loop._LOCK.acquire(timeout=0.1)                                    # and the slot is free again
    loop._LOCK.release()


def test_a_report_that_raises_is_written_from_the_record_or_handed_over_again(monkeypatch):
    model = Scripted(VERDICT, {"incident_report": REPORT})
    w = pl.ReportWorker(lambda: model)
    [inc] = defended_book(1).incidents.values()
    real_run = pl.incident_report.run
    calls = []

    def flaky(channel, m, i, at):
        calls.append(m)
        if m is not None:
            raise ValueError("render")
        return real_run(channel, m, i, at)
    monkeypatch.setattr(pl.incident_report, "run", flaky)
    ch = Chan()
    w.put(ch, inc, NOW, True)
    assert w.idle(5) and w.done() == [(inc.id, True)] and calls == [model, None]
    monkeypatch.setattr(pl.incident_report, "run", lambda *a: (_ for _ in ()).throw(ValueError("x")))
    w.put(ch, inc, NOW, True)
    assert w.idle(5) and w.done() == [(inc.id, False)]          # not marked: the round hands it over again
