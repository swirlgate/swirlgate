"""A device a running isolation holds is described by the time the action has left, not by a clock time: a firewall's
wall clock can be wrong while its actions still end correctly. Addresses and MACs are invented."""
import re

import pytest

from swirlagent import defense, hold, incidents, verdicts
from swirlagent.signals import Signal

MAC = "02:00:5e:00:53:10"
HELD = ("about.isolate: 192.0.2.10 has had its action: the firewall's action 3 holds it now "
       "(until 2026-12-04 14:00) (23 min left)")
CLOCK_ONLY = "about.isolate: 192.0.2.10 has had its action: the firewall's action 3 holds it now (until 2026-12-04 14:00)"

def test_the_line_says_the_time_left_when_the_firewall_gives_it():
    row = {"id": 3, "target": MAC, "actor": "admin", "expires_at": 1_795_000_000.0, "seconds_left": 1321}
    assert hold.held_line(row) == f"{MAC} is already isolated by admin, 23 min left (action 3){defense.HELD_TAIL}"


@pytest.mark.parametrize("left, said", [(1, "1 min left"), (59, "1 min left"), (60, "1 min left"), (61, "2 min left"),
                                        (0, "1 min left")])
def test_the_time_left_is_whole_minutes_rounded_up_and_never_zero(left, said):
    assert f", {said} " in hold.held_line({"id": 1, "target": MAC, "seconds_left": left})


def test_without_the_time_left_the_line_says_the_clock_time():
    row = {"id": 3, "target": MAC, "actor": "admin", "expires_at": 1_795_000_000.0}
    assert re.fullmatch(rf"{MAC} is already isolated by admin until \d{{4}}-\d\d-\d\d \d\d:\d\d:\d\d \(action 3\)"
                        + re.escape(defense.HELD_TAIL), hold.held_line(row))


def test_the_refusal_is_read_with_and_without_the_time_left():
    assert verdicts.HELD_RE.search(HELD).groups() == ("192.0.2.10", "action 3", "2026-12-04 14:00", "23")
    assert verdicts.HELD_RE.search(CLOCK_ONLY).groups() == ("192.0.2.10", "action 3", "2026-12-04 14:00", None)


@pytest.mark.parametrize("refusal, said", [(HELD, "23 min left"), (CLOCK_ONLY, "until 2026-12-04 14:00")])
def test_the_report_line_of_a_held_refusal_says_the_time_left_or_the_clock_time(refusal, said):
    inc = incidents.Book().add([Signal("ids.spread", "192.0.2.10", 5, {"inside_targets": 10})], 1_795_000_000.0)[0]
    verdicts.tell_rest(None, inc, refusal, [{"kind": "isolate_device", "target": "192.0.2.10", "minutes": 30,
                                              "why": "x"}])
    assert [e["what"] for e in inc.log] == [f"192.0.2.10 is already isolated (the firewall's action 3, {said})"
                                            + defense.HELD_TAIL]
