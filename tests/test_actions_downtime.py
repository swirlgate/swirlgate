"""The time a box was switched off counts against its timed actions, but only when the clock can be believed: an action
comes back at boot with the time it had left at the last look, and at the first look of the boot at which the wall
clock is set by a time source the time that nothing counted is taken off, once. In doubt nothing is taken off, so an
action lasts longer, never shorter."""
import ctypes
import json
import subprocess

import pytest

from swirlgate import actions, bootclock, db
from tests.test_actions_clock_step import MAC, YEAR, Box

BUILD_DATE = 1_514_764_800                 # a clock that fell back to the date of its image


class Clocked(Box):
    """The fake firewall of the clock-step tests, plus a clock that a time source may or may not have set, and boots."""

    def __init__(self, conn, monkeypatch):
        super().__init__(conn, monkeypatch)
        self.synced = False
        self.number = 0
        monkeypatch.setattr(actions, "_synced", lambda: self.synced)

    def look(self):
        return actions.look(self.conn, self.wall, self.mono, self.boot, run=self)

    def stop(self):
        """The look the box makes as it stops."""
        self.look()

    def restart(self, off, wall=None, boot_s=3.0, loaded_look=True):
        """The box is off for `off` seconds and boots: the kernel's sets are empty, the monotonic clock starts again,
        the wall clock is the true time (or `wall`, what the hardware says), the actions unit puts the ledger back and
        makes the first look of the boot, `boot_s` seconds after the start."""
        self.number += 1
        self.synced = False                                     # a boot starts with a clock no source has set yet
        self.boot, self.mono = f"boot-{self.number}", boot_s
        self.wall = self.wall + off + boot_s if wall is None else float(wall)
        for elems in self.sets.values():
            elems.clear()
        actions.load(self.conn, self, now=self.wall, bridged=False, netdev=False, mono=self.mono, boot=self.boot)
        if loaded_look:
            actions.look_after_load(self.conn, self.wall, self.mono, self.boot)

    def kernel(self, n=1):
        return self.sets["act_isolate"].get(MAC % n)

    def end_wall(self, n=1):
        """When the kernel's element ends, on the true wall clock."""
        return self.wall + self.kernel(n)


@pytest.fixture
def clocked(tmp_path, monkeypatch):
    c = db.connect(tmp_path / "state")
    yield Clocked(c, monkeypatch)
    c.close()


def six_minutes_synced(box, stopped_after=60):
    """An isolation of 6 minutes, looked at with a synchronised clock `stopped_after` seconds in; returns it and the
    wall time it was promised to end at."""
    box.synced = True
    a = box.isolate(1, 6)
    promised = box.wall + 360
    box.advance(stopped_after)
    box.stop()
    return a, promised


# --- the rule ---------------------------------------------------------------------------------------------------

def test_a_reboot_with_90_seconds_off_takes_them_off_at_the_first_synchronised_look(clocked):
    box = clocked
    a, promised = six_minutes_synced(box)
    box.restart(90)
    assert box.kernel() == 300                                  # put back as it was at the last look: nothing taken yet
    box.advance(180)                                            # up, the clock not synchronised yet
    box.look()
    assert abs(box.left()[a.id] - 120) <= 1
    box.synced = True
    box.look()
    assert abs(box.left()[a.id] - (300 - 180 - 93)) <= 1        # the 90 s off and the 3 s of boot before the first look
    assert abs(box.kernel() - box.left()[a.id]) <= 1
    assert abs(box.end_wall() - promised) <= 3
    assert box.odd() == []


def test_a_downtime_longer_than_the_time_left_ends_the_action_at_that_look(clocked):
    box = clocked
    a, _ = six_minutes_synced(box)
    box.restart(400)
    assert box.kernel() == 300
    box.advance(60)
    box.synced = True
    box.look()
    assert a.id not in box.left() and box.kernel() is None
    assert [x.id for x in actions.recent(box.conn, 5, box.wall, box.mono, box.boot)] == [a.id]
    assert box.odd() == []


def test_a_clock_that_is_not_synchronised_at_boot_is_believed_three_minutes_later_and_the_time_is_taken_once(clocked):
    box = clocked
    a, promised = six_minutes_synced(box, 30)
    box.restart(60)
    for _ in range(3):
        box.advance(60)
        box.look()                                              # a look a minute, the clock not synchronised
    assert abs(box.left()[a.id] - (330 - 180)) <= 1
    box.synced = True
    box.look()
    taken = box.left()[a.id]
    assert abs(taken - (330 - 180 - 63)) <= 1
    box.advance(30)
    box.look()
    box.synced = False
    box.look()
    box.synced = True
    box.look()
    assert abs(box.left()[a.id] - (taken - 30)) <= 1


def test_a_clock_that_never_synchronises_takes_nothing_off(clocked):
    box = clocked
    a, _ = six_minutes_synced(box, 10)
    box.restart(100)
    box.advance(200)
    box.look()
    assert abs(box.left()[a.id] - (350 - 200)) <= 1
    assert abs(box.kernel() - box.left()[a.id]) <= 1


def test_a_look_before_the_boot_that_did_not_see_a_synchronised_clock_takes_nothing_off(clocked):
    box = clocked
    box.synced = False
    a = box.isolate(1, 6)
    box.advance(60)
    box.stop()                                                  # the last look: the clock was not set by a source
    box.restart(90)
    box.advance(120)
    box.synced = True
    box.look()
    assert abs(box.left()[a.id] - (300 - 120)) <= 1


def test_a_hardware_clock_a_year_ahead_is_corrected_by_the_source_and_costs_only_the_real_downtime(clocked):
    box = clocked
    a, promised = six_minutes_synced(box)
    true_now = box.wall + 90 + 3
    box.restart(0, wall=true_now + YEAR)                        # booted a year ahead
    box.advance(30)
    box.look()                                                  # not synchronised: nothing believed
    assert abs(box.left()[a.id] - (300 - 30)) <= 1
    box.advance(60)
    box.wall -= YEAR                                            # the source sets the clock right
    box.synced = True
    box.look()
    assert abs(box.left()[a.id] - (300 - 90 - 93)) <= 1
    assert abs(box.end_wall() - promised) <= 3


def test_a_hardware_clock_at_the_build_date_is_corrected_and_the_real_downtime_is_taken_not_a_negative_or_huge_one(clocked):
    box = clocked
    a, promised = six_minutes_synced(box)
    true_now = box.wall + 90 + 3
    box.restart(0, wall=BUILD_DATE)
    box.advance(45)
    box.look()
    assert abs(box.left()[a.id] - (300 - 45)) <= 1
    box.wall = true_now + 45                                    # set right by the source
    box.synced = True
    box.look()
    assert abs(box.left()[a.id] - (300 - 45 - 93)) <= 1
    assert abs(box.end_wall() - promised) <= 3


def test_a_clock_set_ahead_before_synchronisation_shortens_nothing(clocked):
    box = clocked
    a, _ = six_minutes_synced(box)
    box.restart(5)
    box.advance(20)
    box.wall += 86400                                           # set ahead by hand: still not synchronised
    box.look()
    box.advance(20)
    box.look()
    assert abs(box.left()[a.id] - (300 - 40)) <= 1


def test_a_reload_a_reconcile_and_a_second_synchronised_look_never_take_it_twice(clocked):
    box = clocked
    a, _ = six_minutes_synced(box, 30)
    box.restart(60)
    box.advance(20)
    actions.load(box.conn, box, now=box.wall, bridged=False, netdev=False, mono=box.mono, boot=box.boot)   # before
    box.synced = True
    box.look()
    first = box.left()[a.id]
    assert abs(first - (330 - 20 - 63)) <= 1
    actions.load(box.conn, box, now=box.wall, bridged=False, netdev=False, mono=box.mono, boot=box.boot)
    actions.note_clock(box.conn, box.wall, box.mono, box.boot)
    box.look()
    box.synced = False
    box.look()
    box.synced = True
    box.look()
    assert box.left()[a.id] in (first, first - 1)
    assert actions.drift(box.conn, box, box.wall) == []


def test_a_second_reboot_settles_only_the_time_before_it(clocked):
    box = clocked
    a, promised = six_minutes_synced(box)
    box.restart(40)
    box.advance(60)
    box.look()                                                  # the clock is not synchronised in this boot
    box.stop()
    box.restart(50)
    box.advance(60)
    box.synced = True
    box.look()
    # the middle boot's last look did not see a synchronised clock: neither downtime is taken off, only the uptime counts
    assert abs(box.left()[a.id] - (300 - 60 - 60)) <= 1


def test_two_reboots_that_each_see_a_synchronised_clock_take_both_downtimes_off(clocked):
    box = clocked
    a, promised = six_minutes_synced(box)
    box.restart(40)
    box.advance(30)
    box.synced = True
    box.look()
    box.stop()
    box.restart(50)
    box.advance(30)
    box.synced = True
    box.look()
    assert abs(box.left()[a.id] - (300 - 30 - 43 - 30 - 53)) <= 1
    assert abs(box.end_wall() - promised) <= 4


def test_an_action_added_in_this_boot_is_never_touched(clocked):
    box = clocked
    old, _ = six_minutes_synced(box)
    box.restart(90)
    box.advance(30)
    new = box.isolate(2, 5)
    box.advance(30)
    box.synced = True
    box.look()
    assert abs(box.left()[new.id] - (300 - 30)) <= 1
    assert abs(box.left()[old.id] - (300 - 60 - 93)) <= 1
    assert abs(box.kernel(2) - box.left()[new.id]) <= 1


def test_a_record_without_the_wall_clock_takes_nothing_off(clocked):
    box = clocked
    a, _ = six_minutes_synced(box)
    record = json.loads(db.get_setting(box.conn, actions.CLOCK_KEY))
    for field in ("wall", "sync", "carry"):
        record.pop(field, None)
    db.set_setting(box.conn, actions.CLOCK_KEY, json.dumps(record))
    box.restart(90)
    box.advance(60)
    box.synced = True
    box.look()
    assert abs(box.left()[a.id] - (300 - 60)) <= 1


def test_a_record_in_the_old_format_in_the_same_boot_gets_its_clock_at_the_next_look(clocked):
    box = clocked
    box.synced = True
    a = box.isolate(1, 6)
    promised = box.wall + 360
    box.advance(60)
    record = json.loads(db.get_setting(box.conn, actions.CLOCK_KEY))
    for field in ("wall", "sync", "carry"):
        record.pop(field, None)
    db.set_setting(box.conn, actions.CLOCK_KEY, json.dumps(record))      # as an older version wrote it
    box.look()                                                           # the look of the new code, in the same boot
    assert "wall" in json.loads(db.get_setting(box.conn, actions.CLOCK_KEY))
    box.advance(30)
    box.look()                                                           # a second look to compare the first with
    box.restart(90)
    box.advance(30)
    box.synced = True
    box.look()
    assert abs(box.end_wall() - promised) <= 3


def test_a_record_in_the_old_format_in_the_new_boot_takes_nothing_off(clocked):
    box = clocked
    a, _ = six_minutes_synced(box)
    box.restart(90, loaded_look=False)
    box.advance(5)
    record = {"boot": box.boot, "mono": box.mono, "left": {actions._key(box.conn.execute("SELECT id, created_at FROM actions").fetchone()): 295.0},
              "ended": []}
    db.set_setting(box.conn, actions.CLOCK_KEY, json.dumps(record))
    box.advance(60)
    box.synced = True
    box.look()
    assert abs(box.left()[a.id] - (295 - 60)) <= 1


def test_a_downtime_within_the_slack_takes_nothing_off(clocked):
    box = clocked
    a, _ = six_minutes_synced(box)
    box.restart(0, boot_s=2.0)
    box.advance(30)
    box.synced = True
    box.look()
    assert abs(box.left()[a.id] - (300 - 30)) <= 1


def test_a_downtime_below_zero_takes_nothing_off(clocked):
    box = clocked
    a, _ = six_minutes_synced(box)
    box.restart(0, wall=box.wall - 3600)                        # the clock at the last look was ahead of the true one
    box.advance(30)
    box.synced = True
    box.look()
    assert abs(box.left()[a.id] - (300 - 30)) <= 1


def test_nft_refusing_the_shorter_time_keeps_the_ledger_and_the_next_look_tries_again(clocked):
    box = clocked
    a, _ = six_minutes_synced(box)
    box.restart(90)
    box.advance(60)
    box.synced = True
    refuse = {"on": True}

    def run(argv, input=None):
        if refuse["on"] and input and "add element" in input:
            return subprocess.CompletedProcess(argv, 1, "", "Error: busy")
        return box(argv, input)

    actions.look(box.conn, box.wall, box.mono, box.boot, run=run)
    assert abs(box.left()[a.id] - (300 - 60)) <= 1                 # nothing was taken off
    refuse["on"] = False
    box.advance(30)
    box.look()
    assert abs(box.left()[a.id] - (300 - 90 - 93)) <= 1


def test_the_command_that_looks_takes_the_downtime_off_with_the_real_runner(clocked, monkeypatch, tmp_path):
    box = clocked
    a, _ = six_minutes_synced(box)
    box.restart(90)
    box.advance(60)
    box.synced = True
    monkeypatch.setattr(db, "state_dir", lambda: tmp_path / "state")
    monkeypatch.setattr(actions, "_mono", lambda: box.mono)
    monkeypatch.setattr(actions.time, "time", lambda: box.wall)
    assert actions.main(["look"], run=box) == 0
    assert abs(box.left()[a.id] - (300 - 60 - 93)) <= 1


# --- the reading of "synchronised" ---------------------------------------------------------------------------------

class FakeKernel:
    def __init__(self, state, status):
        self.state, self.status = state, status

    def adjtimex(self, ref):
        ref._obj.status = self.status
        return self.state


@pytest.mark.parametrize("state, status, answer", [
    (0, 0, True),                                    # TIME_OK, nothing flagged
    (1, 0x0001, True),                               # a leap second announced
    (5, 0x0040, False),                              # TIME_ERROR with STA_UNSYNC: no source
    (0, 0x0040, False),
    (5, 0, False),
    (-1, 0, False),                                  # the call failed
])
def test_synchronised_reads_the_kernels_unsynchronised_flag(monkeypatch, state, status, answer):
    monkeypatch.setattr(ctypes, "CDLL", lambda *a, **k: FakeKernel(state, status))
    assert bootclock.synchronised() is answer


def test_synchronised_is_false_when_the_call_cannot_be_made(monkeypatch):
    def boom(*a, **k):
        raise OSError("no libc")
    monkeypatch.setattr(ctypes, "CDLL", boom)
    assert bootclock.synchronised() is False


def test_the_kernels_record_has_the_size_the_kernel_writes():
    assert ctypes.sizeof(bootclock._Timex) == 208               # struct timex on a 64-bit kernel



# --- a wall clock that was set while the kernel still called it synchronised ------------------------------------------

def stepped_isolation(box, step, looks_after=2):
    """An isolation of 6 minutes, a synchronised look 30 s in, then the wall clock set by `step` seconds (the kernel's
    flag stays set), then `looks_after` more looks 10 s apart, the last one as the box stops. Returns the action and the
    seconds it truly had left at the stop."""
    box.synced = True
    a = box.isolate(1, 6)
    box.advance(30)
    box.look()
    box.wall += step
    for _ in range(looks_after):
        box.advance(10)
        box.look()
    return a, 360 - 30 - 10 * looks_after


def test_a_wall_clock_stepped_back_before_the_reboot_does_not_end_the_action_early(clocked):
    box = clocked
    a, truly = stepped_isolation(box, -3600)
    box.restart(60, wall=box.wall + 3600 + 63)                  # at boot the clock shows the true time again
    box.advance(60)
    box.synced = True
    box.look()
    assert a.id in box.left()
    assert box.left()[a.id] >= truly - 63 - 60 - 1
    assert box.kernel() is not None and box.odd() == []


def test_a_wall_clock_stepped_forward_before_the_reboot_never_shortens_the_action(clocked):
    box = clocked
    a, truly = stepped_isolation(box, 3600)
    box.restart(60, wall=box.wall - 3600 + 63)
    box.advance(60)
    box.synced = True
    box.look()
    assert box.left()[a.id] >= truly - 63 - 60 - 1


def test_a_boot_poisoned_by_a_step_carries_nothing_however_many_looks_agree_after_it(clocked):
    box = clocked
    a, truly = stepped_isolation(box, -3600, looks_after=1)
    for _ in range(8):
        box.advance(15)
        box.look()
    truly -= 120
    box.restart(90, wall=box.wall + 3600 + 93)
    box.advance(30)
    box.synced = True
    box.look()
    assert a.id in box.left() and box.left()[a.id] >= truly - 93 - 30 - 1


def minute_looks_through_a_step(box, reboot_at, step=-3600):
    """An isolation of 6 minutes at time 0; the wall clock set by `step` at 50 s (the kernel's flag stays set); a look
    every minute from 60 s on and a last one as the box stops at `reboot_at`. Returns the action."""
    box.synced = True
    a = box.isolate(1, 6)
    box.advance(50)
    box.wall += step
    at = 50
    for t in [*range(60, reboot_at, 60), reboot_at]:
        box.advance(t - at)
        at = t
        box.look()
    return a


def test_a_clock_set_back_an_hour_is_not_believed_when_the_box_stops_two_minutes_later(clocked):
    box = clocked
    a = minute_looks_through_a_step(box, 173)
    box.restart(60, wall=box.wall + 3600 + 63)
    box.advance(30)
    box.synced = True
    box.look()
    assert box.left()[a.id] >= 360 - 173 - 63 - 30 - 1


def test_a_clock_set_back_an_hour_is_not_believed_when_the_box_stops_a_minute_later(clocked):
    box = clocked
    a = minute_looks_through_a_step(box, 105)
    box.restart(60, wall=box.wall + 3600 + 63)
    box.advance(30)
    box.synced = True
    box.look()
    assert box.left()[a.id] >= 360 - 105 - 63 - 30 - 1


def test_a_flag_that_is_lost_and_set_again_does_not_clear_a_poisoned_boot(clocked):
    box = clocked
    a, truly = stepped_isolation(box, -3600, looks_after=1)
    box.synced = False
    box.advance(30)
    box.look()
    truly -= 30
    box.synced = True
    for _ in range(4):
        box.advance(30)
        box.look()
    truly -= 120
    box.restart(90, wall=box.wall + 3600 + 93)
    box.advance(30)
    box.synced = True
    box.look()
    assert box.left()[a.id] >= truly - 93 - 30 - 1


def test_a_correction_by_the_time_source_after_boot_poisons_nothing(clocked):
    box = clocked
    box.synced = True
    a = box.isolate(1, 6)
    box.advance(20)
    box.look()
    box.restart(60, wall=box.wall + 3600 * 24 * 365)           # a hardware clock a year ahead
    box.advance(60)
    box.look()                                                   # not synchronised yet
    box.wall -= 3600 * 24 * 365                                  # the time source sets it
    box.synced = True
    box.advance(10)
    box.look()
    box.advance(60)
    box.look()
    box.advance(30)
    box.look()
    box.restart(60, wall=box.wall + 60 + 3)
    box.advance(30)
    box.synced = True
    box.look()
    assert a.id in box.left()


def test_a_step_followed_by_one_agreeing_look_is_not_believed_yet(clocked):
    box = clocked
    a, truly = stepped_isolation(box, -3600, looks_after=2)
    box.restart(90, wall=box.wall + 3600 + 93)
    box.advance(30)
    box.synced = True
    box.look()
    assert abs(box.left()[a.id] - (truly - 30)) <= 1


def test_a_boot_with_one_look_carries_nothing(clocked):
    box = clocked
    box.synced = True
    a = box.isolate(1, 6)
    box.restart(90)
    box.advance(30)
    box.synced = True
    box.look()
    assert abs(box.left()[a.id] - (360 - 30)) <= 1


# --- numbers that are not finite --------------------------------------------------------------------------------

NOT_FINITE = [float("-inf"), float("inf"), float("nan")]


@pytest.mark.parametrize("bad", NOT_FINITE)
def test_a_record_with_a_wall_clock_that_is_not_finite_takes_nothing_off(clocked, bad):
    box = clocked
    a, truly = six_minutes_synced(box)
    box.advance(5)
    box.look()
    record = json.loads(db.get_setting(box.conn, actions.CLOCK_KEY))
    record["wall"] = bad
    db.set_setting(box.conn, actions.CLOCK_KEY, json.dumps(record))
    box.restart(90)
    box.advance(30)
    box.synced = True
    box.look()
    assert a.id in box.left() and box.left()[a.id] >= 295 - 30 - 1


@pytest.mark.parametrize("bad", NOT_FINITE)
@pytest.mark.parametrize("field", ["wall", "mono"])
def test_a_carry_with_a_number_that_is_not_finite_takes_nothing_off(clocked, bad, field):
    box = clocked
    a, _ = six_minutes_synced(box)
    box.advance(5)
    box.look()
    box.restart(90)
    record = json.loads(db.get_setting(box.conn, actions.CLOCK_KEY))
    assert record["carry"]
    record["carry"][field] = bad
    db.set_setting(box.conn, actions.CLOCK_KEY, json.dumps(record))
    box.advance(30)
    box.synced = True
    box.look()
    assert a.id in box.left() and box.left()[a.id] >= 295 - 30 - 1


@pytest.mark.parametrize("bad", NOT_FINITE)
def test_a_record_with_a_monotonic_clock_that_is_not_finite_is_not_read(clocked, bad):
    box = clocked
    a, _ = six_minutes_synced(box)
    record = json.loads(db.get_setting(box.conn, actions.CLOCK_KEY))
    record["mono"] = bad
    db.set_setting(box.conn, actions.CLOCK_KEY, json.dumps(record))
    assert actions._tick(box.conn) == {}
    box.restart(90)
    box.advance(30)
    box.synced = True
    box.look()
    assert box.left().get(a.id, 0) >= 0 and box.odd() == []
