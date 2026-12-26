"""One box, one clock, and somebody sets it: the firewall stamps on the box's clock before and after the step, and the
agent's rounds run on a clock of its own that did not step (boxclock.py). Wired as the monitor's job wires it. The
addresses are invented."""
from __future__ import annotations

import time

import pytest
from test_clock_step_band_rule import EVERY, acted, alert, first_acted, pipe, read, rnd
from test_decision_and_clock_cases import owner_ms
from test_decision_table import D, NOW, OTHER, SRC, WARN, ByHost, Fw

from swirlagent import boxclock, digest, incident_report, incidents, log, modelcfg, monitor, pipeline, reports

BACK = [-60, -200, -600, -1800, -10800]
STEPS = [*BACK, 600, 10800]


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


class Box(Fw):
    """The firewall and the agent on one box. `clock` is the time that really passed; the box's clock shows it plus what
    it was set by (`skew`), and both sides read that one clock."""

    def __init__(self, mode, monkeypatch):
        super().__init__(mode, "brain:test", NOW - 5000)
        self.boot = NOW - 90_000
        self.start(monkeypatch)

    def start(self, monkeypatch, kept=None):
        self.agent = boxclock.BoxClock(wall=lambda: self.clock + self.skew, steady=lambda: self.clock - self.boot)
        self.agent.resume(kept)
        monkeypatch.setattr(boxclock, "CLOCK", self.agent)

    def beat(self):
        return self.agent.offset()


def held(monkeypatch, book=None):
    """A person lowered the mode at D, after SRC's alert: held."""
    ch = Box("management", monkeypatch)
    p = pipe(owner_ms(ByHost(WARN)), ch, book)
    old = alert(ch, SRC, D - 100)
    read(p, old, D - 95)
    ch.set_by("management", "admin", D, stamp=ch.stamp(D))
    ch.frm = "defense"
    rnd(p, ch, D + 5)
    assert acted(ch, 0) == []
    return ch, p, old


def test_the_agents_clock_runs_on_when_the_boxs_clock_is_set():
    wall, steady = [1_000_000.0], [500.0]
    c = boxclock.BoxClock(wall=lambda: wall[0], steady=lambda: steady[0])
    assert (c.now(), c.offset()) == (1_000_000.0, 0)
    wall[0], steady[0] = 1_000_010.0 - 3600, 510.0
    assert (c.now(), c.offset()) == (1_000_010.0, -3600)
    assert c.to_wall(1_000_010.0) == wall[0] and c.from_wall(wall[0]) == 1_000_010.0
    again = boxclock.BoxClock(wall=lambda: wall[0], steady=lambda: steady[0])      # the agent starts again
    again.resume(-3600)
    assert (again.now(), again.offset()) == (1_000_010.0, -3600)


def test_the_agents_real_clock_keeps_the_boxs_pace():
    c = boxclock.BoxClock()
    a, wall = c.now(), time.time()
    time.sleep(0.05)
    assert abs(a - wall) < 0.5 and 0.04 < c.now() - a < 5 and abs(c.offset()) < 0.5


@pytest.mark.parametrize("step", STEPS)
def test_a_decision_just_before_the_clock_is_set_does_not_hold_off_a_new_attacker(step, monkeypatch, quiet):
    ch, p, old = held(monkeypatch)
    ch.skew = step
    for k in range(3):
        rnd(p, ch, D + 35 + EVERY * k)
    assert [k["delta_s"] for n, k in quiet if n == "firewall_clock_step"] == [step]
    delay = first_acted(p, ch, OTHER, D + 130, rounds=3)
    assert delay is not None and delay <= EVERY + 5


@pytest.mark.parametrize("step", STEPS)
def test_the_held_hosts_new_attack_is_acted_on_within_the_steps_size(step, monkeypatch):
    ch, p, old = held(monkeypatch)
    ch.skew = step
    for k in range(3):
        read(p, old, D + 30 + EVERY * k)
        rnd(p, ch, D + 35 + EVERY * k)
    assert acted(ch, 0) == []                              # its old alert, read again, changes nothing
    delay = first_acted(p, ch, SRC, D + 130, rounds=abs(step) // EVERY + 12)
    bound = 2 * EVERY + 5 if step > 0 or abs(step) > pipeline.BAND_MAX_S else abs(step) + 3 * EVERY
    assert delay is not None and delay <= bound


@pytest.mark.parametrize("step", BACK)
def test_an_alert_from_before_a_step_back_does_not_overrule_a_decision_made_after_it(step, monkeypatch):
    ch = Box("monitoring", monkeypatch)
    p = pipe(owner_ms(ByHost(WARN)), ch)
    old = alert(ch, SRC, D - 100)
    read(p, old, D - 95)
    rnd(p, ch, D - 90)
    ch.skew = step
    for k in range(3):
        rnd(p, ch, D - 55 + EVERY * k)
    ch.set_by("management", "admin", D + 40, stamp=ch.stamp(D + 40))        # an earlier time than the old alert's
    ch.frm = "defense"
    mark = len(ch.calls)
    for k in range(10):
        read(p, old, D + 45 + EVERY * k)
        rnd(p, ch, D + 50 + EVERY * k)
    assert acted(ch, mark) == []


@pytest.mark.parametrize("step", [-600, -10800])
def test_a_start_after_a_step_goes_on_with_the_books_clock(step, monkeypatch, quiet, tmp_path):
    ch, p, old = held(monkeypatch)
    ch.skew = step
    for k in range(3):
        read(p, old, D + 30 + EVERY * k)
        rnd(p, ch, D + 35 + EVERY * k)
    p.book.save(tmp_path / "book.json")
    book = incidents.Book.load(tmp_path / "book.json")
    assert book.fw_offset == step
    quiet.clear()
    ch.start(monkeypatch, book.fw_offset)
    p = pipe(p.model_state, ch, book)
    for k in range(6):
        ch.clock = D + 130 + EVERY * k
        assert ch.agent.now() == pytest.approx(ch.clock)
        read(p, old, D + 130 + EVERY * k)
        rnd(p, ch, D + 135 + EVERY * k)
    assert acted(ch, 0) == [] and [n for n, _ in quiet if n == "firewall_clock_step"] == []


def test_what_a_person_reads_is_the_boxs_time(monkeypatch):
    ch = Box("management", monkeypatch)
    ch.skew = -3600
    assert incident_report.stamp(NOW) == time.strftime("%Y-%m-%d %H:%M", time.localtime(NOW - 3600))
    ch.skew = -86400
    assert incidents._day(NOW) == time.strftime("%Y%m%d", time.localtime(NOW - 86400))


@pytest.mark.parametrize("step", [-3 * 86400, 3 * 86400])
def test_the_digest_finds_the_days_incidents_after_a_step_of_days(step, monkeypatch):
    """The digest asks with the box's time; the book's are the agent's."""
    ch = Box("management", monkeypatch)
    ch.clock, ch.skew = NOW, step
    book = incidents.Book()
    inc = incidents.Incident("20251118-001", SRC, NOW - 600, NOW - 300)
    inc.told, inc.tester, inc.repeats, inc.repeat_at = True, True, 1, NOW - 300
    book.incidents[inc.id] = inc
    wall = NOW + step                                      # what time.time() says, which is what digest.run passes on
    assert [r["host"] for r in digest.told_incidents(wall, book)] == [SRC]
    assert digest.tester_lines(wall, book) == [{"host": SRC, "incidents": 1}]
    assert [r["last_seen"] for r in digest.repeat_lines(wall, book)] == [digest._local(wall - 300)]
    assert digest.told_incidents(wall + 2 * 86400, book) == []


def test_the_monitor_runs_on_the_agents_clock_and_measures_the_boxs(monkeypatch):
    ch = Box("management", monkeypatch)
    ch.clock, ch.skew = NOW, -3600
    made = []

    class Pipe:
        def __init__(self, model, **kw):
            made.append(kw)

        def on_poll(self, channel, prev, cur):
            made.append(cur.at)
    monkeypatch.setattr(pipeline, "Pipeline", Pipe)
    job = monitor.monitor_job(modelcfg.ModelState(), lambda: "management", own_refused=lambda: [[NOW - 3660, None]])
    job.run(ch)
    assert made[1] == NOW and made[0]["fw_offset"]() == -3600
    assert made[0]["own_refused"]() == [[NOW - 60, None]]


def test_a_step_is_one_step_and_never_half_of_it():
    """Two measures of the old offset and two of the new one: the mean of the middle two was never the clock's."""
    from swirlagent import fwclock
    c, seen = fwclock.FwClock(), []
    for v in (0.0, 0.0, -3600.0, -3600.0, -3600.0):
        c.add(v)
        seen.append(c.begin_round())
    assert seen == [0, 0, 0, 0, -3600]
