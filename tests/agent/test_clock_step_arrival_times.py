"""A decision's arrival is the time it was read; a band is at most 15 minutes; past it a decision from before a
step holds only the evidence values it knew; remembered scan and alert times are forgotten on a followed step
only. Addresses and MACs are invented."""
from __future__ import annotations

from pathlib import Path

import pytest
from test_decision_table import D, NOW, SRC, WARN, ByHost, Fw, iso
from test_decision_and_clock_cases import owner_ms
from test_clock_step_band_rule import AHEAD, EVERY, acted, alert, first_acted, held_by_a_person, pipe, read, rnd

from swirlagent import incidents, log, pipeline, reports


@pytest.fixture(autouse=True)
def quiet(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))
    events: list = []
    monkeypatch.setattr(log, "event", lambda name, **k: events.append((name, k)))
    reports.reset()
    yield events
    reports.reset()
    incidents.BANDS.clear()
    incidents.ARRIVED.clear()
    incidents.BIG.clear()



def test_a_decision_learnt_mid_round_holds_an_incident_the_round_read_before_it():
    """Inside a band, by order of arrival: the watch read the evidence 20 s into the round, the mode read that
    learnt the person's lowering came 40 s into it. The incident did not arrive after the decision: held."""
    ms = owner_ms(ByHost(WARN))
    ch = Fw("management", "brain:test", NOW - 5000)
    t = [0.0]
    p = pipe(ms, ch)
    p.clock = lambda: t[0]
    p._round = (D, 0.0)
    incidents.BANDS[:] = [(D - 300, D + 300)]
    p.book.add([alert(ch, SRC, D - 10)], D + 20, D + 20)            # the watch's read, 20 s into the round
    inc = next(iter(p.book.incidents.values()))
    t[0] = 40.0                                                       # the mode read, 40 s into the round
    p._note_decision({"by": "admin", "mode": "management", "since": iso(D + 10), "from": "defense"}, "defense")
    assert p.book.person_mode_at == D + 10
    assert incidents.ARRIVED[p.book.person_mode_seen] == D + 40
    assert incidents.newer_than(inc, D + 10, p.book.person_mode_seen) is None     # undatable: inside the band
    assert incidents.judge_new(inc, D + 10, p.book.person_mode_seen) is False
    assert p._person_held(inc)


def test_ties_are_not_after():
    inc = incidents.Incident("x", SRC, D, D)
    incidents.BANDS[:] = [(D - 300, D + 300)]
    incidents.note_arrival(D + 5, D)
    inc.code_unsure = ["ids.many"]
    inc.codes = {"ids.many": 3}
    inc.timed = True
    assert incidents.judge_new(inc, D + 5, D + 5) is False



BIG = [-1800, -3600, -10800, 3600]


@pytest.mark.parametrize("step", BIG)
def test_a_large_step_has_no_band_and_is_kept(step, quiet, tmp_path):
    ms, ch, p, old = held_by_a_person(step)
    for k in range(3):
        read(p, old, D + 30 + EVERY * k)
        rnd(p, ch, D + 35 + EVERY * k)
    assert p.book.steps == [] and len(p.book.big) == 1 and p.book.big[0][1] == AHEAD + step
    assert [k for n, k in quiet if n == "firewall_clock_step"][0].get("beyond_band") is True
    path = Path(tmp_path) / "book.json"
    p.book.save(path)
    assert incidents.Book.load(path).big == p.book.big


@pytest.mark.parametrize("step", [-120, -600, -899])
def test_a_band_is_at_most_fifteen_minutes(step):
    ms, ch, p, old = held_by_a_person(step)
    for k in range(3):
        read(p, old, D + 30 + EVERY * k)
        rnd(p, ch, D + 35 + EVERY * k)
    assert p.book.big == [] and all(hi - lo <= pipeline.BAND_MAX_S for _, lo, hi, _ in p.book.steps) \
        or (p.book.steps == [] and len(p.book.big) == 1)


@pytest.mark.parametrize("step", [-1800, -3600, -10800])
def test_a_decision_after_a_large_step_back_holds_the_old_evidence_read_again(step):
    """The clock steps back by `step`; afterwards a person lowers the mode (stamped by the new clock, lower than the
    old evidence's stamps). The old alert, read again, keeps its old (higher) value: it was read before the step,
    the decision after it: held."""
    ms = owner_ms(ByHost(WARN))
    ch = Fw("defense", "brain:test", NOW - 5000, AHEAD)
    p = pipe(ms, ch)
    p.fwclock.set_offset(AHEAD)
    old = alert(ch, SRC, D - 100)
    read(p, old, D - 95)
    rnd(p, ch, D - 90)
    ch.skew = AHEAD + step
    for k in range(3):
        read(p, old, D - 60 + EVERY * k)
        rnd(p, ch, D - 55 + EVERY * k)
    assert len(p.book.big) == 1
    mark = len(ch.calls)
    ch.set_by("management", "admin", D + 40, stamp=ch.stamp(D + 40))
    ch.frm = "defense"
    for k in range(10):
        read(p, old, D + 45 + EVERY * k)
        rnd(p, ch, D + 50 + EVERY * k)
    assert acted(ch, mark) == []
    inc = next(iter(p.book.incidents.values()))
    assert inc.code_at["ids.severe"] == old.at                  # never rewritten
    # its new attack: acted on within two rounds
    delay = first_acted(p, ch, SRC, D + 400, rounds=4)
    assert delay is not None and delay <= 2 * EVERY + 5


def test_values_and_minutes_read_are_kept_across_a_restart(tmp_path):
    book = incidents.Book()
    inc = incidents.Incident("20251118-001", SRC, D, D)
    inc.codes = {"ids.severe": 5, "auth.fail": 3}
    incidents.remember_value(inc, "ids.severe", D - 7, D)
    inc.minute_read = {str(int(D - 60)): D}
    inc.code_read = {"auth.fail": D + 3}
    book.incidents[inc.id] = inc
    path = Path(tmp_path) / "b.json"
    book.save(path)
    back = incidents.Book.load(path).incidents[inc.id]
    assert back.values == inc.values and back.minute_read == inc.minute_read and back.code_read == inc.code_read



def test_one_outlier_measure_forgets_no_scan_or_alert_time():
    ms = owner_ms(ByHost(WARN))
    ch = Fw("monitoring", "brain:test", NOW - 5000, 0.0)
    p = pipe(ms, ch)
    rnd(p, ch, D)
    p.state.scan_last = {SRC: (D - 5, D)}
    p.state.sev_last = {SRC: (D - 5, D)}
    ch.skew = 3.0                                    # one sample 3 s off, then back
    rnd(p, ch, D + 30)
    ch.skew = 0.0
    rnd(p, ch, D + 60)
    assert p.state.scan_last == {SRC: (D - 5, D)} and p.state.sev_last == {SRC: (D - 5, D)}
    ch.skew = -120.0                                 # a step that is followed: forgotten
    for k in range(3):
        rnd(p, ch, D + 90 + EVERY * k)
    assert p.state.scan_last == {} and p.state.sev_last == {}
