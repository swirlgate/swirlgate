"""Band merging by the bands' widths, a margin for the order
of arrival inside a band, and the dead band's edge. Times are invented."""
from __future__ import annotations

import math
import random

import pytest
from pipeline_fakes import MS

from swirlagent import fwclock, incidents, pipeline, reports
from swirlagent.pipeline import Pipeline

NOW = 1_795_000_000.0


@pytest.fixture(autouse=True)
def quiet(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))
    from swirlagent import log
    events: list = []
    monkeypatch.setattr(log, "event", lambda name, **k: events.append((name, k)))
    reports.reset()
    yield events
    reports.reset()


def _pipe():
    p = Pipeline(MS(None), book=incidents.Book(), save=False)
    p._first_measure = False
    return p


def _step(p, now, before, after, prev=None):
    """A step from `before` to `after` noticed and followed at agent time `now`; the last agreeing round `prev`."""
    p._prev_round_agent = now - 30 if prev is None else prev
    p._pending, p._sensed_at = False, None
    p._step_seen(now, before, after)


# --- merging by the bands' widths ------------------------------------------------------------------------------

def test_a_wide_band_and_a_2_s_step_600_s_later_are_two_bands():
    p = _pipe()
    p.book.steps = [[NOW, NOW - 150, NOW, -150]]                    # a band [0, 150] of a real step
    _step(p, NOW + 600, -150, -148)                                 # 2 s, 600 s later
    assert len(p.book.steps) == 2
    assert p.book.steps[0][1:3] == [NOW - 150, NOW]


def test_two_30_s_steps_50_s_apart_are_one_band():
    p = _pipe()
    _step(p, NOW, 0, -30)
    _step(p, NOW + 50, -30, -60)
    assert len(p.book.steps) == 1                                   # their stamps overlap: one band


def test_nine_phantom_bands_never_push_out_the_real_wide_band():
    p = _pipe()
    p.book.steps = [[NOW, NOW - 300, NOW, -300]]                    # the real step's band (300 s)
    off = -300
    for k in range(9):                                              # phantom 2 s bands, ten minutes apart
        t = NOW + 1200 + 600 * k                                    # (beyond the real band's reach)
        _step(p, t, off, off + 2)
        off += 2
    assert len(p.book.steps) == pipeline.STEP_KEEP
    assert [NOW - 300, NOW] in [s[1:3] for s in p.book.steps]
    assert p.book.steps[-1][0] == NOW + 1200 + 600 * 8                     # the newest is kept too


# --- the order of arrival needs ARRIVAL_LAG_S ------------------------------------------------------------------

def _undatable(prior):
    inc = incidents.Incident("x", "192.168.10.140", NOW, NOW)
    inc.codes, inc.timed, inc.code_unsure, inc.prior_round = {"ids.many": 3}, True, ["ids.many"], prior
    return inc


def test_across_a_large_step_by_arrival_only_with_the_lag():
    """The BIG path (a step wider than a band, sensed at NOW+50): the decision arrived at NOW+5, before the step; an
    incident first seen after the step but within ARRIVAL_LAG_S of the decision's arrival is not new by arrival; one
    first seen more than ARRIVAL_LAG_S after it is."""
    incidents.BIG[:] = [NOW + 50]
    incidents.note_arrival(NOW + 20, NOW + 5)
    inc = _undatable(None)
    inc.opened_at = NOW + 60                            # after the step, 55 s after the decision arrived
    assert incidents.judge_new(inc, NOW + 20, NOW + 20) is False
    inc.opened_at = NOW + 5 + incidents.ARRIVAL_LAG_S + 1
    assert incidents.judge_new(inc, NOW + 20, NOW + 20) is True


@pytest.mark.parametrize("step", [-200, -600])
def test_a_new_attacker_first_seen_within_the_lag_waits_at_most_the_band(step):
    """A different attacker first seen 25 s after a person's decision reached the agent, while a backward step's band
    covers its stamps: not new by arrival (inside ARRIVAL_LAG_S); it is acted on once its stamps pass the band, within
    about the step's size plus the rounds that notice it."""
    from test_decision_table import D
    from test_clock_step_band_rule import EVERY, OTHER, first_acted, held_by_a_person
    ms, ch, p, old = held_by_a_person(step)
    delay = first_acted(p, ch, OTHER, D + 25, rounds=abs(step) // EVERY + 12)
    assert delay is not None and delay <= abs(step) + 3 * EVERY + 5, (step, delay)



# --- phantoms: the real FwClock under a constant offset, sampled with random round trips -------------------

def _rtt(jitter, rng):
    if jitter == "loaded" and rng.random() < 0.05:
        return rng.uniform(0.8, 2.9)
    r = rng.lognormvariate(math.log(0.04), 0.9)
    return min(r, 0.8) if rng.random() > 0.01 else rng.uniform(0.3, 0.8)


def _phantoms(true_off, stamps="whole", jitter="loaded", rounds=3000, seed=0):
    """Offset changes of a real FwClock after it settled (round 20), one heartbeat and one mode_get sample a round
    with random, asymmetric round trips; every change is a phantom (the true offset never moves)."""
    rng = random.Random(seed)
    c = fwclock.FwClock()
    t = 1_796_000_000.0 + rng.random()
    changes = 0
    for k in range(rounds):
        t += 30 + rng.uniform(-0.3, 0.3)
        for kind in ("beat", "mode_get"):
            rt = _rtt(jitter, rng)
            sent = t + rng.uniform(0, 5)
            at_fw = sent + rt * rng.random() + true_off
            whole = stamps == "whole" or (stamps == "mixed" and kind == "beat")
            v = fwclock.sample(math.floor(at_fw) if whole else at_fw, sent, sent + rt, whole)
            if v is not None:
                c.add(v)
        before = c.offset
        c.begin_round()
        if k > 20 and c.offset != before:
            changes += 1
    return changes


@pytest.mark.parametrize("off", [-59.43, 60.43])
@pytest.mark.parametrize("stamps", ["fraction", "whole", "mixed"])
def test_phantom_a_constant_offset_near_a_minute_makes_no_change(off, stamps):
    assert _phantoms(off, stamps) == 0


@pytest.mark.parametrize("off", [1.5, -1.5])
@pytest.mark.parametrize("stamps", ["fraction", "whole", "mixed"])
def test_deadband_a_constant_1_5_s_offset_never_flips(off, stamps):
    """An offset of 1-2 s (a brain without NTP) never flips 0 <-> +-2, also with loaded jitter and whole-second
    stamps: the offset leaves 0 only at |median| >= 2.5 s."""
    assert sum(_phantoms(off, stamps, seed=s) for s in range(3)) == 0


@pytest.mark.parametrize("step, followed", [(2.6, 3), (3.0, 3), (60.0, 60), (-2.6, -3), (-60.0, -60)])
def test_deadband_a_real_step_from_0_is_still_followed(step, followed):
    c = fwclock.FwClock()
    for _ in range(3):
        c.add(0.0)
    c.begin_round()
    for _ in range(3):
        c.add(step)
    assert c.begin_round() == followed


def test_deadband_back_to_0_below_1_s():
    c = fwclock.FwClock()
    c.set_offset(60)
    for _ in range(3):
        c.add(0.4)
    assert c.begin_round() == 0
