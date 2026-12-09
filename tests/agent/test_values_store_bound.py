"""The values store is bounded by time, not by count, and windowless evidence is
compared with a decision on the agent's own clock. Real incidents.Book and judge_new with the module's BIG/ARRIVED as
the pipeline sets them. Addresses are invented."""
from __future__ import annotations

from pathlib import Path

import pytest

from swirlagent import incidents, monitor
from swirlagent.signals import Signal

SRC = "192.168.10.140"
A0 = 1_795_000_000.0                    # the agent's clock
OFF = 3 * 3600                          # the firewall's clock three hours ahead until the step


@pytest.fixture(autouse=True)
def clean():
    yield
    incidents.BANDS.clear()
    incidents.ARRIVED.clear()
    incidents.BIG.clear()


def severe(at, n):
    return Signal("ids.severe", SRC, 5, {"sids": [1], "count": n}, at=at)


def attacked(n, every=5.0):
    """`n` reads, each with a new newest severe second, then a person's decision read 10 s later (before any step)."""
    book = incidents.Book()
    for k in range(n):
        t = A0 + every * k
        book.add([severe(t + OFF - 1, 1 + k)], t, t + OFF)
    decided = A0 + every * n + 10
    incidents.note_arrival(decided + OFF, decided)
    return book, next(iter(book.incidents.values())), decided


@pytest.mark.parametrize("n", [100, 200, 1000, 5000])
@pytest.mark.parametrize("step", [-3 * 3600, -1800, 3600])
def test_a_new_attack_after_a_large_step_is_new_however_many_values_came_before(n, step):
    book, inc, decided = attacked(n, every=5.0)
    incidents.BIG[:] = [decided + 60]
    t = decided + 92             # (not on the old reads' 5 s grid: a new stamp equal to a remembered one IS that one)
    book.add([severe(t + OFF + step - 1, 9)], t, t + OFF + step)
    assert incidents.judge_new(inc, decided + OFF, decided + OFF) is True


@pytest.mark.parametrize("n", [200, 1000])
@pytest.mark.parametrize("step", [-3 * 3600, -1800, 3600])
def test_old_evidence_still_in_the_read_window_read_again_after_the_step_is_held(n, step, tmp_path):
    book, inc, decided = attacked(n, every=5.0)
    last = A0 + 5.0 * (n - 1)
    incidents.BIG[:] = [decided + 60]
    for k in range(10):                               # the window read again, five minutes after the step
        t = decided + 90 + 30 * k
        book.add([severe(last + OFF - 1, n)], t, t + OFF + step)
    assert incidents.judge_new(inc, decided + OFF, decided + OFF) is False
    # a restart between: the store comes back from the book
    path = Path(tmp_path) / "b.json"
    book.save(path)
    back = incidents.Book.load(path)
    inc2 = back.incidents[inc.id]
    assert inc2.values == inc.values
    t = decided + 400
    back.add([severe(last + OFF - 1, n)], t, t + OFF + step)
    assert incidents.judge_new(inc2, decided + OFF, decided + OFF) is False
    back.add([severe(t + OFF + step + 5, n + 1)], t + 30, t + 30 + OFF + step)
    assert incidents.judge_new(inc2, decided + OFF, decided + OFF) is True


def test_a_value_read_again_at_the_end_of_the_longest_read_window_is_still_held():
    """The slowest poll brain_config allows reads alerts of the last hour: a value first read 65 minutes ago can still
    come back; it is remembered (VALUES_KEEP_S is that hour plus 10 minutes)."""
    book, inc, decided = attacked(1)
    incidents.BIG[:] = [decided + 60]
    t = A0 + 65 * 60
    book.add([severe(A0 + OFF - 1, 1)], t, t + OFF - 3 * 3600)
    assert incidents.judge_new(inc, decided + OFF, decided + OFF) is False


def test_no_mode_reads_longer_than_the_store_keeps():
    longest_alerts = monitor.window_minutes(monitor.MAX_INTERVAL) * 60      # poll_<mode> at its maximum
    from swirlagent import signals
    from swirlgate import addon_summary
    longest_scans = addon_summary.SCAN_WINDOW + 12 * 60
    assert max(longest_alerts, longest_scans, signals.IDS_WINDOW) + 600 <= incidents.VALUES_KEEP_S
    assert incidents.VALUES_CAP > incidents.VALUES_KEEP_S // monitor.MIN_INTERVAL * 4


def test_the_store_forgets_by_time_and_at_the_safety_cap():
    inc = incidents.Incident("x", SRC, A0, A0)
    incidents.remember_value(inc, "ids.severe", A0 + OFF, A0)
    incidents.remember_value(inc, "ids.severe", A0 + OFF + 1, A0 + incidents.VALUES_KEEP_S)
    assert set(inc.values["ids.severe"]) == {str(int(A0 + OFF)), str(int(A0 + OFF + 1))}
    incidents.remember_value(inc, "ids.severe", A0 + OFF + 2, A0 + incidents.VALUES_KEEP_S + 1)
    assert str(int(A0 + OFF)) not in inc.values["ids.severe"] and len(inc.values["ids.severe"]) == 2
    inc2 = incidents.Incident("y", SRC, A0, A0)
    for k in range(incidents.VALUES_CAP + 5):
        incidents.remember_value(inc2, "ids.severe", A0 + k, A0 + k * 0.01)
    v = inc2.values["ids.severe"]
    assert len(v) == incidents.VALUES_CAP and str(int(A0)) not in v and str(int(A0 + incidents.VALUES_CAP + 4)) in v
    # scan minutes the same way
    inc3 = incidents.Incident("z", SRC, A0, A0)
    incidents.merge_scan_minutes(inc3, [[int(A0), 3, A0, 0]], A0)
    incidents.merge_scan_minutes(inc3, [[int(A0) + 60, 3, A0 + 60, 0]], A0 + incidents.VALUES_KEEP_S + 1)
    assert set(inc3.minute_read) == {str(int(A0) + 60)}



def logins(n):
    return Signal("login.failures", SRC, 3, {"count": n})


@pytest.mark.parametrize("step", [-1800, -10800, 3600, 0])
def test_failed_logins_after_a_release_are_new_across_a_step_old_ones_held(step):
    book = incidents.Book()
    book.add([logins(5)], A0, A0 + OFF)                       # failed logins read before the release
    inc = next(iter(book.incidents.values()))
    released_fw, released = A0 + OFF + 40, A0 + 40            # a release, learnt by the agent at A0+40
    incidents.note_arrival(released_fw, released)
    if step:
        incidents.BIG[:] = [A0 + 60]
    assert incidents.judge_new(inc, released_fw, released_fw) is False          # old: held
    t = A0 + 120                                               # new failed logins after the step
    book.add([logins(9)], t, t + OFF + step)
    assert incidents.judge_new(inc, released_fw, released_fw) is True


@pytest.mark.parametrize("step", [-60, -120, -600, -1800, -3600, -10800])
@pytest.mark.parametrize("decision", ["a person's lowering", "a removal from the testers"])
def test_failed_logins_after_any_decision_are_new_across_a_step_back(step, decision):
    """Any decision the agent registers the arrival of (a person's mode change, a removal: `note_arrival`), and any step
    back, banded or not: new failed logins read after the decision reached the agent are new, the earlier ones not."""
    book = incidents.Book()
    book.add([logins(5)], A0, A0 + OFF)
    inc = next(iter(book.incidents.values()))
    decided_fw, decided = A0 + OFF + 40, A0 + 40
    incidents.note_arrival(decided_fw, decided)
    if abs(step) > 900:
        incidents.BIG[:] = [A0 + 60]
    assert incidents.judge_new(inc, decided_fw, decided_fw) is False
    assert incidents.newer_than(inc, decided_fw, arrived=decided_fw) is False
    t = A0 + 120
    book.add([logins(9)], t, t + OFF + step)
    assert incidents.judge_new(inc, decided_fw, decided_fw) is True
    assert incidents.newer_than(inc, decided_fw, arrived=decided_fw) is True


@pytest.mark.parametrize("step", [-3 * 3600, -1800, 3600])
@pytest.mark.parametrize("which", [0, 50, 199])
def test_any_value_of_the_last_hour_read_again_after_the_step_is_held(step, which):
    """200 reads, 5 s apart (17 minutes): the first, a middle and the last value, read again after a large step,
    are each held (every one of them can still be in the firewall's read window)."""
    book, inc, decided = attacked(200)
    incidents.BIG[:] = [decided + 60]
    t = decided + 90
    book.add([severe(A0 + 5.0 * which + OFF - 1, 1 + which)], t, t + OFF + step)
    assert incidents.judge_new(inc, decided + OFF, decided + OFF) is False


def test_a_closed_incidents_values_are_pruned_when_the_book_is_saved(tmp_path):
    book = incidents.Book()
    book.add([severe(A0 + OFF - 1, 1)], A0, A0 + OFF)
    inc0 = next(iter(book.incidents.values()))
    # five hours of values (as a store that was never pruned since its last add); the incident's last signal at the end
    inc0.values["ids.severe"] = {str(int(A0 + OFF + 60 * k)): A0 + 60 * k for k in range(300)}
    inc0.minute_read = {str(int(A0 + 60 * k)): A0 + 60 * k for k in range(300)}
    inc0.last_at = A0 + 60 * 299
    path = Path(tmp_path) / "b.json"
    book.save(path)
    inc = next(iter(incidents.Book.load(path).incidents.values()))
    assert 60 <= len(inc.values["ids.severe"]) <= incidents.VALUES_KEEP_S // 60 + 1
    assert 60 <= len(inc.minute_read) <= incidents.VALUES_KEEP_S // 60 + 1
