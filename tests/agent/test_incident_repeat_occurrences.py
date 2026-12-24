"""Repeats are counted per occurrence of the evidence, not per poll: one stretch of activity is seen by many polls a few
seconds apart and is one repeat; the same activity again after a quiet longer than an incident's window is the next. The
bounds and the owner's reports follow the occurrences. A count of distinct things (rules, targets, responders) that
grows is new evidence at once; a count of events is judged by its jump. Addresses are invented."""
from __future__ import annotations

import json

import pytest
from pipeline_fakes import MS, Chan, Scripted
from test_incident_repeats import FALSE, HOST, LATER, MIN, judged_book, severe, state  # noqa: F401

from swirlagent import incidents
from swirlagent.incidents import REPEAT_MAX, WINDOW_S, Book
from swirlagent.pipeline import Pipeline
from swirlagent.signals import Signal


def dated(at, **kw):
    """The severe signal of the evidence that happened at `at` (the firewall's clock)."""
    return Signal("ids.severe", HOST, 5, {"sids": [2014939], "count": 1, **kw}, at=at)


def test_one_occurrence_seen_by_three_polls_is_one_repeat():
    b, inc = judged_book()
    for k in range(3):
        assert b.add([severe()], LATER + 10 * k) == []
    assert inc.repeats == 1 and b.repeated == [] and len(b.incidents) == 1
    assert inc.repeat_first == LATER and inc.repeat_at == LATER + 20


def test_only_the_poll_that_starts_an_occurrence_is_listed_for_the_owners_report():
    b, inc = judged_book()
    b.add([severe()], LATER)
    assert b.repeated == [inc.id]
    b.add([severe()], LATER + 10)
    assert b.repeated == []


def test_the_evidences_own_time_decides_not_the_polls():
    """Polls an hour apart that all carry evidence from the same minute are one occurrence; evidence 16 minutes later
    is the next one."""
    b, inc = judged_book()
    b.add([dated(LATER - 30)], LATER)
    b.add([dated(LATER - 30)], LATER + 3600)
    assert inc.repeats == 1
    b.add([dated(LATER - 30 + WINDOW_S)], LATER + 3700)          # still the same stretch (the window is the limit)
    assert inc.repeats == 1
    b.add([dated(LATER - 30 + 2 * WINDOW_S + 60)], LATER + 4000)
    assert inc.repeats == 2


def test_an_occurrence_that_goes_on_for_an_hour_is_one_repeat():
    b, inc = judged_book()
    for k in range(0, 3600, 20):
        b.add([severe()], LATER + k)
    assert inc.repeats == 1 and len(b.incidents) == 1


def test_a_quiet_longer_than_the_window_starts_the_next_occurrence_and_each_counts_once():
    b, inc = judged_book()
    for occurrence in range(3):
        start = LATER + occurrence * 40 * MIN
        for poll_ in range(5):
            b.add([severe()], start + 10 * poll_)
    assert inc.repeats == 3 and len(b.incidents) == 1


def test_the_bound_counts_occurrences_and_does_not_cut_the_last_one_short():
    b, inc = judged_book()
    for occurrence in range(REPEAT_MAX):
        start = LATER + occurrence * 20 * MIN
        for poll_ in range(6):
            assert b.add([severe()], start + 10 * poll_) == []
    assert inc.repeats == REPEAT_MAX and len(b.incidents) == 1
    # the eighth occurrence goes on: still the closed incident's
    assert b.add([severe()], LATER + (REPEAT_MAX - 1) * 20 * MIN + 100) == [] and len(b.incidents) == 1
    # the ninth is judged again
    due = b.add([severe()], LATER + REPEAT_MAX * 20 * MIN)
    assert len(b.incidents) == 2 and len(due) == 1


def test_three_polls_of_one_occurrence_never_use_up_the_bound():
    b, inc = judged_book()
    for k in range(3 * REPEAT_MAX):
        b.add([severe()], LATER + 10 * k)
    assert inc.repeats == 1 and len(b.incidents) == 1


@pytest.mark.parametrize("new", [
    severe(sids=(2014939, 2014940)), severe(targets=("192.0.2.77",)), severe(protected=("192.0.2.30",)),
    Signal("ids.spread", HOST, 5, {"inside_targets": 12, "targets": []}),
], ids=["sid", "target", "protected", "code"])
def test_something_new_inside_an_occurrence_opens_an_incident_at_once(new):
    b, inc = judged_book()
    b.add([severe()], LATER)
    due = b.add([new], LATER + 10)
    assert len(b.incidents) == 2 and len(due) == 1 and inc.repeats == 1


def test_a_jump_in_volume_inside_an_occurrence_opens_an_incident_at_once():
    b, inc = judged_book(sig=severe(count=2))
    b.add([severe(count=2)], LATER)
    due = b.add([severe(count=40)], LATER + 10)
    assert len(b.incidents) == 2 and len(due) == 1


def test_the_owner_reads_a_report_per_occurrence_not_per_poll():
    """Polls of one occurrence are one report; the reports then follow the occurrences 1, 2, 4."""
    p = Pipeline(MS(Scripted(FALSE), True), book=Book(), save=False)
    ch = Chan({}, listed=("report",))
    p.book, inc = judged_book()
    for occurrence in range(5):
        start = LATER + occurrence * 40 * MIN
        for k in range(6):
            p.book.add([severe()], start + 10 * k)
            p._repeat_reports(ch)
    assert inc.repeats == 5
    titles = [r["title"] for r in ch.told("report") if "repeated" in r["title"]]
    assert titles == [f"Incident {inc.id}: repeated {n} times, {HOST}" for n in (1, 2, 4)]


# --- growth ----------------------------------------------------------------------------------------------------

def spread(n, targets=()):
    return Signal("ids.spread", HOST, 5, {"inside_targets": n, "targets": list(targets)})


def many(n):
    return Signal("ids.many", HOST, 3, {"sids": list(range(1, min(n, 10) + 1)), "distinct_sids": n})


def scan(responders=40, ports=200, failed=380):
    return Signal("zeek.scan", HOST, 5, {"responders": responders, "max_responder_ports": ports, "conns": 400,
                                         "failed": failed})


@pytest.mark.parametrize("seen, now, new", [
    (spread(10), spread(10), False),
    (spread(10), spread(11), True),
    (spread(10), spread(39), True),
    (spread(10), spread(8), False),
    (many(5), many(5), False),
    (many(5), many(6), True),
    (scan(), scan(), False),
    (scan(), scan(responders=41), True),
    (scan(), scan(ports=201), True),
    (scan(), scan(failed=390), False),
    (scan(), scan(failed=1600), True),
    (severe(count=10), severe(count=39), False),
    (severe(count=10), severe(count=40), True),
], ids=["spread-same", "spread-plus1", "spread-10-to-39", "spread-fewer", "many-same", "many-plus1", "scan-same",
        "scan-more-responders", "scan-more-ports", "scan-failed-noise", "scan-failed-jump", "severe-3.9x",
        "severe-4x"])
def test_growth_per_kind_of_count(seen, now, new):
    b, inc = judged_book(sig=seen)
    assert incidents.new_evidence(inc, [now]) is new


def test_a_shape_kept_before_distinct_counts_were_kept_still_judges_the_old_counts():
    b, inc = judged_book(sig=spread(10))
    inc.judged = {"ids.spread": {"keys": [], "max": 10}}
    assert incidents.new_evidence(inc, [spread(10)]) is False
    assert incidents.new_evidence(inc, [spread(11)]) is True
    inc.judged = {"zeek.scan": {"keys": [], "max": 380}}
    assert incidents.new_evidence(inc, [scan(responders=500)]) is False       # its one count was another: not compared


def test_the_occurrence_record_round_trips_and_a_book_without_it_loads(tmp_path):
    b, inc = judged_book()
    b.add([severe()], LATER)
    path = tmp_path / "incidents.json"
    b.save(path)
    again = Book.load(path).incidents[inc.id]
    assert again.repeat_seen == LATER and again.judged == inc.judged
    data = json.loads(path.read_text())
    del data["incidents"][0]["repeat_seen"]
    path.write_text(json.dumps(data))
    old = Book.load(path).incidents[inc.id]
    assert old.repeat_seen is None and old.repeats == 1
    old_book = old
    assert old_book.repeatable(LATER + 10)
    b2 = Book.load(path)
    b2.add([severe()], LATER + 10)                  # no time of the last one: a new occurrence, not a lost repeat
    assert b2.incidents[inc.id].repeats == 2
