"""Single cases of the scan counts, the mode a verdict may set, the re-look of a verdict and the dating of a
person's decision (the contract tests, test_contract_chain.py, hold the end-to-end cases). Addresses and MACs are
invented."""
from __future__ import annotations

import time as _time

import pytest
from pipeline_fakes import Scripted
from test_decision_table import D, DST, ISOLATE, MAC, NOW, OTHER, SRC, ByHost, Fw
from test_decision_and_clock_cases import Slow, notes, owner_ms, rnd, severe

from swirlagent import incidents, reports, signals
from swirlagent import pipeline as pl
from swirlagent.pipeline import Pipeline
from swirlagent.signals import Poll, Signal
from swirlgate import addon_summary as A


@pytest.fixture(autouse=True)
def quiet(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))
    from swirlagent import log
    events: list = []
    monkeypatch.setattr(log, "event", lambda name, **k: events.append((name, k)))
    reports.reset()
    yield events
    reports.reset()


def test_the_agent_keeps_the_firewalls_four_number_rows():
    """The firewall's own summary, through signals._zeek_scan:
    60 new unanswered hosts after a release are the scan going on."""
    box, dev = "192.168.10.1", "192.168.10.140"
    R = 1_795_000_000 - 1_795_000_000 % 60 + 20
    scan: dict = {}

    def conn(t, resp):
        A._scan_add(scan, {"local_orig": True, "local_resp": True, "id.orig_h": dev, "id.resp_h": resp,
                           "id.resp_p": 445, "ts": t, "conn_state": "S0", "resp_bytes": 0}, t, frozenset({box}))
    for i in range(40):
        conn(R - 200 + i, f"192.168.10.{100 + i}")
    for i in range(60):
        conn(R + 70 + i, f"192.168.11.{1 + i}")
    o = A.scans({"scan": scan}, R + 200, frozenset({box}))["origins"][0]
    sigs = signals._zeek_scan(Poll(R + 200, "defense", {"scans": {"available": True, "window_s": 600,
                                                                   "origins": [o]}}, frozenset()))
    assert [len(r) for r in sigs[0].facts["failed_minutes"]] == [4, 4, 4]
    book = incidents.Book()
    book.add([Signal("zeek.scan", dev, 5, {"failed": 40, "conns": 40}, at=R - 161)], R - 150)
    inc = next(iter(book.incidents.values()))
    book.add(sigs, R + 200)
    assert incidents.fw_scan_after(inc, R) == 60 and incidents.judge_new(inc, R, R + 30) is True


def test_no_minutes_is_no_count():
    book = incidents.Book()
    book.add([Signal("zeek.scan", SRC, 5, {"failed": 40, "conns": 40, "failed_minutes": []}, at=NOW)], NOW)
    assert incidents.fw_scan_after(next(iter(book.incidents.values())), NOW - 60) is None


def test_a_harmless_verdict_does_not_lower_the_defense_another_incident_needs():
    """An attacker's rule raised defense and isolated it; a minor incident's verdict
    'real, warn, mode management' sets nothing while the attacker is active; its report says why."""
    calm = {"verdict": "real", "severity": "warn", "summary": "Minor.", "reasons": ["few"], "mode": "management",
            "actions": []}
    p = Pipeline(owner_ms(ByHost(calm)), book=incidents.Book(), save=False)
    ch = Fw("monitoring", "brain:test", NOW - 5000)
    p.book.add([severe(OTHER, NOW - 5, targets=(DST,), count=9)], NOW - 3)
    rnd(p, ch, NOW)
    assert ch.mode == "defense"
    p.book.add([severe(SRC, NOW + 25, count=2)], NOW + 28)
    p.book.add([severe(OTHER, NOW + 29, targets=(DST,), count=12)], NOW + 29)
    rnd(p, ch, NOW + 30)
    assert ch.mode == "defense" and [a for a in ch.told("mode_set") if a["mode"] == "management"] == []
    body = " ".join(r["body"] for r in ch.told("report"))
    assert "Mode: wanted management, not lowered: incident" in body


def test_a_verdict_may_lower_when_nothing_else_needs_the_mode():
    calm = {"verdict": "real", "severity": "warn", "summary": "Minor.", "reasons": ["few"], "mode": "management",
            "actions": []}
    p = Pipeline(owner_ms(ByHost(calm)), book=incidents.Book(), save=False)
    ch = Fw("monitoring", "brain:test", NOW - 5000)
    p.book.add([severe(SRC, NOW - 5, count=2)], NOW - 3)
    rnd(p, ch, NOW)
    assert ch.mode == "management"


def test_the_re_look_that_adds_nothing_sends_no_second_urgent(monkeypatch):
    """The first look isolated on its stale copy; the re-look at the next round asks for the same isolate
    (running): its words go to its report."""
    monkeypatch.setattr(pl, "WATCH_EVERY", 0.05)
    p = Pipeline(owner_ms(Slow(ISOLATE)), book=incidents.Book(), save=False)
    ch = Fw("defense", "brain:test", D - 100)
    ch.set_by("monitoring", "admin", D)
    p.book.add([severe(SRC, D - 100)], D - 90)
    fed = {"n": 0}

    def ev(prev, cur, st):
        if cur.at == D + 55 and not fed["n"]:
            fed["n"] = 1
            return [severe(SRC, D + 50, count=9)]
        return []
    monkeypatch.setattr(pl.signals, "evaluate", ev)
    p.watch = lambda c: (None, Poll(D + 55, ch.mode, {}, frozenset()))
    rnd(p, ch, D + 1)
    p.watch = None
    rnd(p, ch, D + 90)
    assert [a["mac"] for a in ch.told("isolate_device")] == [MAC]
    assert len([n for n in notes(ch, "urgent") if "It attacks" in n["text"]]) == 1


def test_a_decision_is_never_dated_before_the_last_read_that_did_not_show_it(quiet):
    """A firewall clock BEHIND when the person clicked: the decision is dated at the last read that did
    not show it yet (evidence between is not taken as newer than it)."""
    p = Pipeline(owner_ms(None), book=incidents.Book(), save=False)
    ch = Fw("defense", "brain:test", NOW - 100)
    p.book.add([severe(SRC, NOW - 30)], NOW - 20)
    rnd(p, ch, NOW)                                     # a read at NOW: brain's defense
    ch.set_by("monitoring", "admin", NOW - 600)         # the person's click, stamped ten minutes too early
    rnd(p, ch, NOW + 30)
    assert p.book.person_mode_at >= NOW and any(e[0] == "decision_time_behind" for e in quiet)


def test_the_brain_reads_the_mode_right_before_it_raises(quiet):
    """A person's change between the round's read and a rule's raise is recorded before the raise
    (the brain's own `by` would replace it)."""
    p = Pipeline(owner_ms(None), book=incidents.Book(), save=False)
    ch = Fw("monitoring", "brain:test", NOW - 5000)
    p.book.add([severe(SRC, NOW - 5, targets=(DST,), count=9)], NOW - 3)
    rnd(p, ch, NOW)
    names = ch.names()
    assert names.index("mode_set") > 0 and names[names.index("mode_set") - 1] == "mode_get"


def test_the_framing_urgent_is_not_held_by_a_persons_lowering():
    """An incident about the brain's own address is told whatever a person's decision holds."""
    p = Pipeline(owner_ms(None), book=incidents.Book(), save=False)
    # (the own test of who the brain's host is lives in test_brain_self.py; here: the channel it is handed)
    p._framed = lambda channel, inc, now: (channel.call("notify", {"severity": "urgent", "title": "framed",
                                                                   "text": "x"}), True)[1]
    ch = Fw("defense", "brain:test", NOW - 100)
    ch.set_by("monitoring", "admin", NOW - 10)
    p.book.add([severe(SRC, NOW - 30)], NOW - 20)
    rnd(p, ch, NOW)
    assert [n["title"] for n in notes(ch, "urgent")] == ["framed"]
