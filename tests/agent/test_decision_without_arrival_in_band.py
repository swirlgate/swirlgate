"""Inside a clock step's band, a decision with no arrival known for it stands (`incidents.judge_new` never falls
back to comparing the raw round time with the decision's across a band). The clocks are consistent: the fake wall
clock, the agent's monotonic clock and the firewall's clock all run from one virtual clock. Addresses and MACs are
invented."""
from __future__ import annotations

import pytest
from test_decision_table import DST, MAC, MS, NOW, OTHER, SRC, WARN, ByHost, Fw

from swirlagent import incidents, log, pipeline as pl, reports
from swirlagent.calibration import Owner
from swirlagent.signals import Poll, Signal


@pytest.fixture(autouse=True)
def quiet(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))
    monkeypatch.setattr(log, "event", lambda *a, **k: None)
    reports.reset()
    yield
    reports.reset()


def _band_during_call(monkeypatch, when, kind, skew=60.0):
    """The firewall's clock `skew` s ahead, then NTP steps it back (a band); in the next round a model call runs, the
    watch reads SRC's attack at the protected host `when` the owner's apply (taking SRC off `kind`) is fetched during
    the call. Deterministic: one virtual clock for the wall, the agent's monotonic clock and the firewall; the
    model call is a stub of `_triage_watched` that advances it and runs the real watch step (`_interim`) before and
    after the apply. Returns the round after the call that isolated SRC (0: in the call's round), or None."""
    clk = {"t": 0.0}

    def wall():
        return NOW - 300 + clk["t"]

    def mono():
        return 5000.0 + clk["t"]

    class Clocked(Fw):
        def call(self, tool, args=None):
            self.clock = wall()
            return super().call(tool, args)
    before = {"protected": [DST] + ([SRC] if kind == "protected" else []), "testers": [SRC] if kind == "tester" else []}
    ms = MS(ByHost(WARN), True, "act")
    ms.owner = Owner.from_config(before)
    ch = Clocked("monitoring", "brain:test", NOW - 5000, skew)
    book = incidents.Book()
    p = pl.Pipeline(ms, book=book, save=False, clock=mono, fw_offset=ch.beat)
    phase = {"applied": None, "fed": 0}

    def ev(prev, cur, st):
        applied = phase["applied"] is not None
        if phase["fed"] == 0 and (applied if when == "after" else not applied):
            phase["fed"] = 1
            return [Signal("ids.severe", SRC, 5, {"sids": [2019232], "count": 3, "targets": [DST]}, at=cur.at - 1)]
        return []
    orig = pl.Pipeline._triage_watched

    def watched(self, channel, inc, model, mode, owner, same):
        if inc.host != OTHER or self.watch is None:
            return orig(self, channel, inc, model, mode, owner, same)
        monkeypatch.setattr(pl.signals, "evaluate", ev)
        clk["t"] += 15
        self._interim(channel, inc, 15, 15)                     # the watch, before the apply
        ms.owner = Owner.from_config({"protected": [DST], "testers": []})
        ms.owner_since = phase["applied"] = wall()                # the owner's apply, fetched during the call
        clk["t"] += 10
        self._interim(channel, inc, 25, 25)                     # the watch, after it
        clk["t"] += 15
        monkeypatch.setattr(pl.signals, "evaluate", lambda prev, cur, st: [])
        watch, self.watch = self.watch, None
        try:
            return orig(self, channel, inc, model, mode, owner, same)
        finally:
            self.watch = watch
    monkeypatch.setattr(pl.Pipeline, "_triage_watched", watched)

    def rnd():
        at, st = wall(), mono()
        p.on_poll(ch, Poll(at - 30, ch.mode, {}, frozenset()), Poll(at, ch.mode, {}, frozenset(), started=st))
    for _ in range(4):
        rnd()
        clk["t"] += 30
    ch.skew = 0.0
    rnd()
    clk["t"] += 30
    book.add([Signal("ids.severe", OTHER, 5, {"sids": [1], "count": 3, "targets": ["192.168.10.21"]}, at=wall())],
             wall())
    p.watch = lambda c: (None, Poll(wall(), ch.mode, {}, frozenset(), started=mono()))
    rnd()
    p.watch = None
    assert phase["fed"] == 1
    acted = 0 if ch.told("isolate_device") else None
    for k in range(1, 6):
        clk["t"] += 30
        if when == "after" and acted is None:
            book.add([Signal("ids.severe", SRC, 5, {"sids": [2019232], "count": 3 + k, "targets": [DST]},
                             at=wall() - 1)], wall(), wall())
        rnd()
        if acted is None and ch.told("isolate_device"):
            acted = k
    assert [a["mac"] for a in ch.told("isolate_device")] in ([], [MAC])
    return acted


@pytest.mark.parametrize("kind", ["tester", "protected"])
def test_an_alert_from_before_the_apply_read_in_a_band_stays_the_old_status(monkeypatch, kind):
    assert _band_during_call(monkeypatch, "before", kind) is None


@pytest.mark.parametrize("kind", ["tester", "protected"])
def test_an_alert_after_the_apply_in_a_band_is_acted_on_a_round_later(monkeypatch, kind):
    assert _band_during_call(monkeypatch, "after", kind) == 1


# --- judge_new itself ----------------------------------------------------------------------------------------------

def _undatable(prior):
    inc = incidents.Incident("x", SRC, NOW, NOW)
    inc.codes, inc.timed, inc.code_unsure, inc.prior_round = {"ids.many": 3}, True, ["ids.many"], prior
    return inc


def test_inside_a_band_with_no_arrival_the_decision_stands():
    incidents.BANDS[:] = [(NOW - 100, NOW + 100)]
    assert incidents.judge_new(_undatable(NOW + 50), NOW + 20, NOW + 20) is False      # prior at/after: still held
    assert incidents.judge_new(_undatable(NOW + 20), NOW + 20) is False


def test_inside_a_band_by_arrival_only_with_the_lag():
    """Inside a band an incident counts as new by order of arrival only when first seen more than ARRIVAL_LAG_S
    (120 s) after the decision arrived: 5 s after is the decision's own evidence read late, 121 s after is a new
    one."""
    incidents.BANDS[:] = [(NOW - 100, NOW + 100)]
    incidents.note_arrival(NOW + 20, NOW + 5)
    inc = _undatable(NOW + 50)
    inc.opened_at = NOW + 10                            # 5 s after the decision arrived
    assert incidents.judge_new(inc, NOW + 20, NOW + 20) is False
    inc.opened_at = NOW + 5 + 121
    assert incidents.judge_new(inc, NOW + 20, NOW + 20) is True
    inc.opened_at = NOW
    assert incidents.judge_new(inc, NOW + 20, NOW + 20) is False


def test_with_no_band_the_prior_round_decides():
    assert incidents.BANDS == []
    assert incidents.judge_new(_undatable(NOW + 50), NOW + 20, NOW + 20) is True
    assert incidents.judge_new(_undatable(NOW + 10), NOW + 20, NOW + 20) is False
