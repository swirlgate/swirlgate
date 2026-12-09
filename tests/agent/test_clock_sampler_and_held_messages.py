"""The clock sampler (non-finite measures, a lone slow measure) and urgent messages held across a dropped
channel. Addresses and MACs are invented."""
from __future__ import annotations

import math

import pytest

from swirlagent import fwclock, incidents, log, reports


@pytest.fixture(autouse=True)
def quiet(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))
    events: list = []
    monkeypatch.setattr(log, "event", lambda name, **k: events.append((name, k)))
    reports.reset()
    yield events
    reports.reset()


# --- non-finite measures ---------------------------------------------------------------------------------------

@pytest.mark.parametrize("bad", [float("nan"), float("inf"), float("-inf")])
def test_a_non_finite_measure_is_no_measure(bad):
    assert fwclock.sample(bad, 100.0, 100.2) is None
    assert fwclock.sample(1000.0, bad, 100.2) is None
    c = fwclock.FwClock()
    c.add(0.1)
    c.add(bad)
    assert c._samples == [0.1]
    assert c.begin_round() == 0


def test_the_pipeline_never_raises_on_non_finite_heartbeat_measures():
    from test_decision_table import D, NOW, WARN, ByHost, Fw
    from test_decision_and_clock_cases import owner_ms, rnd
    from swirlagent.pipeline import Pipeline
    vals = [float("nan")] * 3 + [0.0] * 9
    ch = Fw("monitoring", "brain:test", NOW - 5000)
    p = Pipeline(owner_ms(ByHost(WARN)), book=incidents.Book(), save=False, fw_offset=lambda: vals.pop(0))
    for k in range(12):
        rnd(p, ch, D + 30 * k)
    assert p.fwclock.offset == 0 and all(math.isfinite(s) for s in p.fwclock._samples)


# --- a lone slow measure; a repeated stale one ----------------------------------------------------------------

def _pipe(beats):
    from test_decision_table import NOW, WARN, ByHost, Fw
    from test_decision_and_clock_cases import owner_ms
    from swirlagent.pipeline import Pipeline
    ch = Fw("monitoring", "brain:test", NOW - 5000)
    it = iter(beats)
    return ch, Pipeline(owner_ms(ByHost(WARN)), book=incidents.Book(), save=False, fw_offset=lambda: next(it, None))


def test_a_slow_call_gives_no_measure():
    assert fwclock.sample(1035.0, 1000.0, 1000.0 + 35) is None
    assert fwclock.sample(1002.0, 1000.0, 1000.0 + fwclock.RTT_MAX) is not None


def test_a_round_trip_over_3_s_gives_no_measure():
    """A 3.5 s round trip's error (up to half of it, plus 0.5 s for a whole second) could exceed
    the 2 s dead band; the bound is 3 s, so the error stays under 1.5 s + 0.5 s."""
    assert fwclock.sample(1003.0, 1000.0, 1003.5) is None
    assert fwclock.sample(1003.0, 1000.0, 1003.0) is not None


def test_a_first_heartbeat_that_took_35_s_then_normal_ones_is_no_offset_no_step_no_band(quiet):
    from test_decision_table import D
    from test_decision_and_clock_cases import rnd
    slow = fwclock.sample(D + 35.0, D, D + 35.0, whole_seconds=False)      # answered at the end of a 35 s call
    ch, p = _pipe([slow] + [0.01 * k for k in range(1, 12)])
    for k in range(12):
        rnd(p, ch, D + 30 * k)
    assert p.fwclock.offset == 0 and p.book.steps == [] and incidents.BANDS == []
    assert [n for n, _ in quiet if n == "firewall_clock_step"] == []


def test_a_repeated_stale_measure_is_added_once():
    from test_decision_table import D
    from test_decision_and_clock_cases import rnd
    ch, p = _pipe([0.3] * 5)
    for k in range(5):
        rnd(p, ch, D + 30 * k)
    assert p.fwclock._samples.count(0.3) == 1


@pytest.mark.parametrize("step", [60.0, -900.0])
def test_a_real_step_is_still_followed_at_the_third_quick_measure(quiet, step):
    from test_decision_table import D
    from test_decision_and_clock_cases import rnd
    beats = [0.01 * k for k in range(1, 5)] + [step + 0.01 * k for k in range(1, 8)]
    ch, p = _pipe(beats)
    offsets = []
    for k in range(len(beats)):
        ch.skew = 0.0 if k < 4 else step
        rnd(p, ch, D + 30 * k)
        offsets.append(p.fwclock.offset)
    assert offsets[4:7] == [0, 0, int(step)] and offsets[-1] == int(step)
    assert len([n for n, _ in quiet if n == "firewall_clock_step"]) == 1


def test_the_first_offset_after_a_start_is_still_reported_once(quiet):
    from test_decision_table import D
    from test_decision_and_clock_cases import rnd
    ch, p = _pipe([120.0 + 0.01 * k for k in range(1, 6)])
    ch.skew = 120.0
    for k in range(5):
        rnd(p, ch, D + 30 * k)
    assert p.fwclock.offset == 120
    assert len([n for n, _ in quiet if n == "firewall_offset_first"]) == 1
    assert [n for n, _ in quiet if n == "firewall_clock_step"] == []


# --- held urgent messages and a dropped channel --------------------------------------------

class _Down:
    """A channel that has dropped (every call raises ChannelDown) until `up` is set."""

    def __init__(self, inner):
        self.inner, self.up = inner, False

    def call(self, tool, args=None):
        from swirlagent.channel import ChannelDown
        if not self.up:
            raise ChannelDown("the firewall is not answering")
        return self.inner.call(tool, args) if args is not None else self.inner.call(tool)

    def __getattr__(self, name):
        return getattr(self.inner, name)


def _held_round_parts():
    from test_decision_table import D, NOW, SRC, WARN, ByHost, Fw
    from test_decision_and_clock_cases import owner_ms, severe
    from swirlagent.pipeline import Pipeline
    ch = Fw("monitoring", "brain:test", NOW - 5000)
    p = Pipeline(owner_ms(ByHost(WARN)), book=incidents.Book(), save=False)
    p.book.add([severe(SRC, D - 5)], D - 3)
    inc = next(iter(p.book.incidents.values()))
    args = {"severity": "urgent", "title": f"Incident {inc.id}: NOT isolated 02:00:5e:00:53:8c", "text": "x",
            "about": {"isolate": "02:00:5e:00:53:8c"}}
    return ch, p, inc, args


def test_a_held_not_isolated_urgent_is_kept_when_the_channel_drops_and_sent_next_round_once():
    from swirlagent.channel import ChannelDown
    from test_decision_table import D
    from test_decision_and_clock_cases import rnd
    ch, p, inc, args = _held_round_parts()
    down = _Down(ch)
    p._not_isolated_held = [(down, inc, dict(args), len(inc.acted), D)]
    with pytest.raises(ChannelDown):
        p._flush_not_isolated()
    assert len(p._not_isolated_held) == 1 and ch.told("notify") == []
    down.up = True                                       # the next round: the channel is back
    rnd(p, ch, D + 30)
    rnd(p, ch, D + 60)
    assert [n["title"] for n in ch.told("notify")].count(args["title"]) == 1


def test_a_drop_during_the_rounds_end_still_expires_and_saves_the_book(monkeypatch):
    from swirlagent.channel import ChannelDown
    from test_decision_table import D
    from swirlagent.signals import Poll
    ch, p, inc, args = _held_round_parts()
    old = incidents.Incident("20251101-001", "192.168.10.99", D - 30 * 86400, D - 30 * 86400)   # due to expire
    p.book.incidents[old.id] = old
    saved = []
    monkeypatch.setattr(p, "_save_book", lambda: saved.append(True))
    down = _Down(ch)
    p._not_isolated_held = [(down, inc, dict(args), len(inc.acted), D)]

    def drop(*a, **k):
        raise ChannelDown("the firewall is not answering")
    monkeypatch.setattr(p, "_defense_round", drop)
    ch.clock = D + 30
    with pytest.raises(ChannelDown):
        p.on_poll(ch, Poll(D, ch.mode, {}, frozenset()), Poll(D + 30, ch.mode, {}, frozenset()))
    assert old.id not in p.book.incidents and saved and len(p._not_isolated_held) == 1


def test_a_held_verdict_message_a_drop_kept_goes_at_the_next_round_once():
    from test_decision_table import D
    from test_decision_and_clock_cases import rnd
    ch, p, inc, args = _held_round_parts()
    sent = []
    p._unsent.append((lambda: sent.append(ch.call("notify", args)), D, inc.id))
    rnd(p, ch, D + 30)
    rnd(p, ch, D + 60)
    assert len(sent) == 1 and p._unsent == []


@pytest.mark.parametrize("age, sent_n", [(14 * 60, 1), (16 * 60, 0)])
def test_a_kept_not_isolated_urgent_older_than_15_minutes_is_dropped(age, sent_n, quiet):
    """A kept urgent goes at the next round only while it is at most 15 minutes old; an older one is dropped (one
    journal line), not sent late."""
    from test_decision_table import D
    from test_decision_and_clock_cases import rnd
    ch, p, inc, args = _held_round_parts()
    p._not_isolated_held = [(ch, inc, dict(args), len(inc.acted), D + 30 - age)]
    rnd(p, ch, D + 30)
    assert [n["title"] for n in ch.told("notify")].count(args["title"]) == sent_n
    assert [e for e, k in quiet if e == "kept_urgent_dropped"] == ["kept_urgent_dropped"] * (1 - sent_n)


@pytest.mark.parametrize("age, sent_n", [(14 * 60, 1), (16 * 60, 0)])
def test_a_kept_verdict_message_older_than_15_minutes_is_dropped(age, sent_n, quiet):
    from test_decision_table import D
    from test_decision_and_clock_cases import rnd
    ch, p, inc, args = _held_round_parts()
    sent = []
    p._unsent.append((lambda: sent.append(ch.call("notify", args)), D + 30 - age, inc.id))
    rnd(p, ch, D + 30)
    assert len(sent) == sent_n and p._unsent == []
    assert [e for e, k in quiet if e == "kept_urgent_dropped"] == ["kept_urgent_dropped"] * (1 - sent_n)
