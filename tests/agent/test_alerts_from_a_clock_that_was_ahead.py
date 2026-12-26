"""A firewall whose clock was set back a year still holds the alerts of the hours before, stamped by the clock that
was right. Read again, they are not new evidence: the agent opens no incident for evidence dated after the firewall's
own clock, once the firewall's clock has been measured to be where it is. Addresses are invented."""
from __future__ import annotations

import pytest
from test_decision_and_clock_cases import owner_ms
from test_decision_table import DST, NOW, Fw, ByHost, WARN, YEAR

from swirlagent import incidents, log, reports
from swirlagent.pipeline import Pipeline
from swirlagent.signals import Poll

HOSTS = [f"192.168.10.{n}" for n in range(150, 180)]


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


def alerts_result(stamps):
    """The alert tool's answer: severity-1 sources, each with its newest severe alert's time."""
    return {"minutes": 10, "suricata": {
        "available": True, "by_sid": [],
        "sources": [{"src": h, "inside": True, "dsts": 1, "inside_dsts": 1, "sids": [2019232], "sid_count": 1,
                     "inside_dst_list": [DST], "last_at": int(t), "severe_last_at": int(t),
                     "severe": [{"sid": 2019232, "count": 3, "inside_dst_list": [DST]}]}
                    for h, t in stamps.items()],
        "protected_dsts": []}}


def round_(p, ch, at, stamps):
    ch.clock = at
    p.on_poll(ch, Poll(at - 10, ch.mode, {}, frozenset()),
              Poll(at, ch.mode, {"alerts": alerts_result(stamps)}, frozenset()))


def box():
    ms = owner_ms(ByHost(WARN))
    ch = Fw("management", "brain:test", NOW - 5000)
    p = Pipeline(ms, book=incidents.Book(), save=False, fw_offset=ch.beat)
    p.guard.allow = lambda now: False
    return p, ch


def test_old_alerts_stamped_after_the_firewalls_clock_open_no_incident_after_a_step_back(quiet):
    p, ch = box()
    for k in range(3):
        round_(p, ch, NOW + 30 * k, {})
    ch.skew = -YEAR                                           # the firewall's clock is set back a year
    old = {h: NOW + 20 for h in HOSTS}                        # earlier alerts, stamped by the clock that was right
    round_(p, ch, NOW + 120, {})                              # the first measure after the step
    round_(p, ch, NOW + 150, {})                              # the second agrees: the clock is where it says
    round_(p, ch, NOW + 180, old)
    round_(p, ch, NOW + 210, old)
    assert p.book.incidents == {}
    assert ("evidence_from_the_future", {"dropped": len(HOSTS)}) in quiet


def test_a_real_alert_under_the_set_back_clock_still_opens_its_incident(quiet):
    p, ch = box()
    for k in range(3):
        round_(p, ch, NOW + 30 * k, {})
    ch.skew = -YEAR
    round_(p, ch, NOW + 120, {})
    round_(p, ch, NOW + 150, {})
    round_(p, ch, NOW + 180, {HOSTS[0]: NOW + 175 - YEAR})   # stamped by the firewall's clock of now
    assert [i.host for i in p.book.incidents.values()] == [HOSTS[0]]


def test_evidence_under_a_clock_that_stepped_forward_is_kept(quiet):
    p, ch = box()
    for k in range(3):
        round_(p, ch, NOW + 30 * k, {})
    ch.skew = YEAR
    round_(p, ch, NOW + 120, {})
    round_(p, ch, NOW + 150, {})
    round_(p, ch, NOW + 180, {HOSTS[0]: NOW + 175 + YEAR})
    assert [i.host for i in p.book.incidents.values()] == [HOSTS[0]]


def test_while_the_firewalls_clock_is_not_measured_steadily_nothing_is_dropped(quiet):
    p, ch = box()
    round_(p, ch, NOW, {})
    ch.skew = YEAR                                            # the first measure after a forward step
    round_(p, ch, NOW + 30, {HOSTS[0]: NOW + 25 + YEAR})
    assert [i.host for i in p.book.incidents.values()] == [HOSTS[0]]


# --- the guard acts only on a measure it can trust ------------------------------------------------------------------

class Beats:
    """The round's measure of the firewall's clock: a new one on each call, or none."""

    def __init__(self, skew=0.0):
        self.skew, self.n, self.fresh = skew, 0, True

    def __call__(self):
        if not self.fresh:
            return None
        self.n += 1
        return self.skew + self.n * 1e-6


def stepped_box():
    ms = owner_ms(ByHost(WARN))
    ch = Fw("management", "brain:test", NOW - 5000)
    beats = Beats()
    p = Pipeline(ms, book=incidents.Book(), save=False, fw_offset=beats)
    p.guard.allow = lambda now: False
    return p, ch, beats


def test_a_real_alert_in_the_window_of_a_forward_step_opens_its_incident_one_round_later(quiet):
    """The firewall's clock stepped ahead; the heartbeat that would say so has not come yet, so the two newest
    measures still agree on the old clock. An alert stamped by the corrected clock looks like one from the future:
    it is not lost, it is looked at again in the next round."""
    p, ch, beats = stepped_box()
    for k in range(3):
        round_(p, ch, NOW + 30 * k, {})
    ch.skew = YEAR
    real = {HOSTS[0]: NOW + 95 + YEAR}
    round_(p, ch, NOW + 100, real)                            # the measure is still the old one
    assert p.book.incidents == {}
    beats.skew = YEAR                                         # the next heartbeat tells
    round_(p, ch, NOW + 115, real)
    assert [i.host for i in p.book.incidents.values()] == [HOSTS[0]]


def test_evidence_that_stays_in_the_future_is_dropped_for_good_after_the_one_round(quiet):
    p, ch, beats = stepped_box()
    for k in range(3):
        round_(p, ch, NOW + 30 * k, {})
    ch.skew = beats.skew = -YEAR
    round_(p, ch, NOW + 90, {})
    round_(p, ch, NOW + 105, {})
    old = {h: NOW + 20 for h in HOSTS}
    for k in range(4):
        round_(p, ch, NOW + 120 + 15 * k, old)
    assert p.book.incidents == {}
    assert ("evidence_from_the_future", {"dropped": len(HOSTS)}) in quiet


def test_measures_that_are_not_fresh_hold_back_nothing(quiet):
    """The newest measure is old: whatever it says about the firewall's clock is not
    what the clock reads now."""
    p, ch, beats = stepped_box()
    for k in range(3):
        round_(p, ch, NOW + 30 * k, {})
    beats.fresh = False                                       # no measure since
    ch.skew = YEAR
    round_(p, ch, NOW + 600, {HOSTS[0]: NOW + 595 + YEAR})
    assert [i.host for i in p.book.incidents.values()] == [HOSTS[0]]


def test_the_guard_does_not_take_two_old_measures_for_the_clock_of_now():
    from swirlagent.fwclock import FwClock
    fc = FwClock()
    fc.add(-3600.0, at=1000.0)
    fc.add(-3600.0, at=1015.0)
    assert fc.reading(1020.0) == pytest.approx(1020.0 - 3600)
    assert fc.reading(1015.0 + 600) is None
    stale = FwClock()
    stale.add(-3600.0)
    stale.add(-3600.0)                                        # no time known for either: not fresh
    assert stale.reading(1020.0) is None
