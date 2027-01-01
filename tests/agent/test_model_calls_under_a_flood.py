"""How often an attack can make the brain ask the model: a rolling hour's bound that does not depend on how the incidents
arrive, measured through the whole pipeline. Whoever can make incidents would otherwise set the bill of a hosted model."""
from collections import Counter

import pytest
from pipeline_fakes import MS, Chan, Scripted

from swirlagent import incidents, loop, reports, triage
from swirlagent import pipeline as pl
from swirlagent.calibration import Owner
from swirlagent.pipeline import Pipeline
from swirlagent.signals import Poll, Signal

NOW = 1_795_000_000.0
PROTECTED = "192.168.10.250"
VERDICT = {"verdict": "real", "severity": "warn", "summary": "An inside host trips many rules.", "reasons": ["many rules"],
           "mode": "stay", "actions": []}
REPORT = {"title": "Incident report", "timeline": ["t"], "done": ["d"], "open": ["o"], "for_a_person": ["p"]}
LEASES = {"leases": [{"ip": f"192.168.10.{n + 1}", "mac": f"02:00:5e:00:53:{n:02x}"} for n in range(240)], "untrusted": []}


@pytest.fixture(autouse=True)
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))
    reports.reset()
    yield
    reports.reset()


class Firewall(Chan):
    """Its mode follows the brain's `mode_set`."""
    mode = "management"

    def call(self, tool, args=None):
        out = super().call(tool, args)
        if tool == "mode_set":
            self.mode = args["mode"]
        return {"mode": self.mode, "since": NOW - 9000, "by": "brain:test"} if tool == "mode_get" else out


def attack(monkeypatch, signal, every, count, hours):
    """`count` hosts, one new incident every `every` seconds, for `hours`. (the channel, [(second, task)])."""
    model = Scripted(VERDICT, {"incident_report": REPORT})
    ms = MS(model)
    ms.owner = Owner.from_config({"protected": [PROTECTED]})
    ch = Firewall({"actions": {"live": []}, "isolate_device": {"id": 3}, "leases": LEASES})
    p, asked, n = Pipeline(ms, book=incidents.Book(), save=False), [], 0
    clock = [NOW]
    monkeypatch.setattr(reports, "clock", lambda: clock[0])
    t = 0
    while t < hours * 3600:
        clock[0] = NOW + t
        while n < count and n * every <= t:
            p.book.add([signal(f"192.168.10.{n % 240 + 1}", NOW + n * every)], NOW + t)
            n += 1
        before = len(model.tasks)
        p.on_poll(ch, Poll(NOW + t - 1, ch.mode, {}, frozenset()), Poll(NOW + t, ch.mode, {}, frozenset()))
        reports.round_end(ch)
        asked += [(t, task) for task in model.tasks[before:]]
        t += every if n < count and every < 30 else 30
    return ch, asked


def most_in_an_hour(asked, task):
    times = [t for t, name in asked if name == task]
    return max((sum(t <= u < t + 3600 for u in times) for t in times), default=0)


def many(host, at):
    """Evidence that no rule acts on: only the model's looks answer it."""
    return Signal("ids.many", host, 3, {"sids": [2019232, 2019233, 2019234, 2019235, 2019236], "distinct_sids": 5}, at=at)


def severe(host, at):
    return Signal("ids.severe", host, 5, {"sids": [2019232], "count": 3, "targets": [PROTECTED]}, at=at)


def test_two_hundred_incidents_one_a_second_are_twelve_triages_and_none_is_hidden(monkeypatch):
    ch, asked = attack(monkeypatch, many, 1, 200, 1)
    assert Counter(task for _, task in asked) == {"triage": triage.RUNS_PER_HOUR} and triage.RUNS_PER_HOUR == 12
    assert [n["title"] for n in ch.told("notify") if n.get("class") == "busy"] == ["The brain is being kept busy"]
    assert reports._S.fold or any("Triage limit reached" in r["title"] for r in ch.told("report"))
    counted = [r["title"] for r in ch.told("report") if r["title"].startswith("Triage limit reached")]
    waiting = len(reports._S.fold) + len(reports._S.fold_gone)
    told = sum(int(title.split(": ")[1].split()[0]) for title in counted) + waiting
    assert told >= 200 - triage.RUNS_PER_HOUR


@pytest.mark.parametrize("every", [30, 50, 120])
def test_a_long_attack_stays_under_the_hourly_bound_in_every_hour(monkeypatch, every):
    """Attacks on a protected host, for four hours: the rule acts, defense is on, and incidents end one after the other
    (each a final report) while new ones come."""
    ch, asked = attack(monkeypatch, severe, every, 4 * 3600 // every, 4)
    assert most_in_an_hour(asked, "triage") == triage.RUNS_PER_HOUR
    assert most_in_an_hour(asked, "incident_report") <= pl.REPORTS_BY_MODEL_PER_HOUR
    if every > 30:                                       # (one in 30 s: the incidents merge before they end)
        assert most_in_an_hour(asked, "incident_report") == pl.REPORTS_BY_MODEL_PER_HOUR
        ended = [r["body"] for r in ch.told("report") if r["title"].endswith("defense report")]
        assert sum("From the agent's record (no model)" in body for body in ended) > 0      # the others are still written
    assert {task for _, task in asked} <= {"triage", "incident_report"}


def test_the_bound_the_guide_names():
    calls = triage.RUNS_PER_HOUR * max(loop.BUDGETS["triage"], triage.WITHOUT_EVIDENCE, key=lambda b: b.steps).steps + \
        pl.REPORTS_BY_MODEL_PER_HOUR * loop.BUDGETS["incident_report"].steps
    assert calls == 264
