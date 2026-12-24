"""The brain's hourly limit while the wall clock is stepped: an action is in the window for an hour counted on the
box's own clock, whatever the wall clock says; across a reboot it keeps the age it had at the last look."""
import sqlite3

import pytest

from swirlgate import actions, brain_act, db, mcp
from tests.test_brain_act import conn, limited, run_tool, sent    # noqa: F401 — fixtures

YEAR = 365 * 86400


class Boot:
    """The boot clock beside the fake wall clock: it is advanced with real time only."""
    def __init__(self, monkeypatch, clock):
        self.mono, self.clock, self.id = 1000.0, clock, "boot-a"
        monkeypatch.setattr(actions, "_mono", lambda: self.mono)
        monkeypatch.setattr(actions, "_boot_id", lambda: self.id)

    def advance(self, seconds):
        self.mono += seconds
        self.clock.now += seconds


@pytest.fixture
def rig(conn, sent, monkeypatch):
    cfg, clock, engine, ctx = limited(conn, 3)
    return clock, Boot(monkeypatch, clock), ctx


def isolate(ctx, n):
    return run_tool("isolate_device", ctx, mac=f"02:00:00:aa:bb:{n:02x}", reason="x")


def test_a_clock_a_year_ahead_does_not_let_the_hours_actions_go_uncounted(rig):
    clock, boot, ctx = rig
    for n in (1, 2, 3):
        isolate(ctx, n)
        boot.advance(300)
    clock.now += YEAR                                         # the rows of the real hour look a year old
    with pytest.raises(mcp.ToolError, match=r"has started 3.*next is possible in 45 min"):
        isolate(ctx, 4)


def test_a_clock_a_year_back_counts_the_hours_actions_by_boot_time_and_frees_them_on_time(rig, conn):
    clock, boot, ctx = rig
    for n in (1, 2, 3):
        isolate(ctx, n)
        boot.advance(600)
    clock.now -= YEAR                                         # the rows are dated in the future
    with pytest.raises(mcp.ToolError, match=r"counts 3 \(3 of them dated after the box's own clock.*next is possible in 30 min"):
        isolate(ctx, 4)
    boot.advance(1801)                                        # the first started 3601 s of boot time ago
    isolate(ctx, 4)
    assert brain_act.count_last_hour(conn, "brain:test", clock.now) == 3


def test_an_hour_of_boot_time_ends_the_window_though_the_wall_clock_says_less(rig, conn):
    clock, boot, ctx = rig
    isolate(ctx, 1)
    boot.advance(3601)
    clock.now -= 7200                                         # by its date the row is 59 minutes old
    assert brain_act.count_last_hour(conn, "brain:test", clock.now) == 0


def test_a_row_the_record_does_not_name_counts_for_an_hour_from_the_first_time_it_is_seen(rig, conn):
    clock, boot, ctx = rig
    isolate(ctx, 1)
    db.set_setting(conn, actions.STARTED_KEY, "")             # nothing names the row
    assert len(brain_act.used_this_hour(conn, "brain:test", clock.now, record=True)) == 1
    clock.now += 2 * 3600                                     # a forward step: by its date the row is two hours old
    assert brain_act.count_last_hour(conn, "brain:test", clock.now) == 1
    boot.advance(1200)
    assert brain_act.count_last_hour(conn, "brain:test", clock.now) == 1
    boot.advance(2401)
    assert brain_act.count_last_hour(conn, "brain:test", clock.now) == 0


def test_a_record_that_cannot_be_read_leaves_the_rows_of_the_last_hour_by_their_date(rig, conn):
    clock, boot, ctx = rig
    isolate(ctx, 1)
    boot.advance(1800)
    db.set_setting(conn, actions.STARTED_KEY, "{not json")
    assert brain_act.count_last_hour(conn, "brain:test", clock.now) == 1
    clock.now += 1801
    assert brain_act.count_last_hour(conn, "brain:test", clock.now) == 0


def test_the_start_is_written_in_the_transaction_of_the_row(conn, monkeypatch):
    from tests.test_actions_clock_step import Box
    box = Box(conn, monkeypatch)
    box.isolate(1, 30)
    assert list(actions.started_this_boot(conn, box.boot)) == ["1:%d" % box.wall]


def test_a_record_that_cannot_be_written_never_stops_the_action_and_the_row_still_counts(rig, conn, monkeypatch):
    clock, boot, ctx = rig
    real = db.set_setting

    def failing(c, key, value):
        if key == actions.STARTED_KEY:
            raise sqlite3.OperationalError("disk I/O error")
        return real(c, key, value)

    monkeypatch.setattr(db, "set_setting", failing)
    isolate(ctx, 1)
    monkeypatch.setattr(db, "set_setting", real)
    assert conn.execute("SELECT COUNT(*) FROM actions").fetchone()[0] == 1
    assert len(brain_act.used_this_hour(conn, "brain:test", clock.now, record=True)) == 1
    clock.now += 2 * 3600                                     # first seen before the step: held for its hour
    assert brain_act.count_last_hour(conn, "brain:test", clock.now) == 1


@pytest.mark.parametrize("ahead", [3 * 3600, -YEAR])
def test_rows_of_an_earlier_boot_keep_the_age_they_had_whatever_the_new_boots_clock_says(rig, conn, ahead):
    clock, boot, ctx = rig
    isolate(ctx, 1)
    boot.advance(600)
    brain_act.used_this_hour(conn, "brain:test", clock.now, record=True)     # the last sight: 600 s old
    boot.id, boot.mono = "boot-b", 5.0
    clock.now += ahead
    assert brain_act.count_last_hour(conn, "brain:test", clock.now) == 1
    boot.advance(2900)                                        # 600 + 5 + 2900 s: within the hour
    assert brain_act.count_last_hour(conn, "brain:test", clock.now) == 1
    boot.advance(100)
    assert brain_act.count_last_hour(conn, "brain:test", clock.now) == 0


def test_the_looks_keep_the_age_of_the_rows_across_a_reboot(rig, conn):
    clock, boot, ctx = rig
    isolate(ctx, 1)
    boot.advance(1200)
    assert actions.look(conn, clock.now, boot.mono, boot.id)
    boot.id, boot.mono = "boot-b", 5.0
    boot.advance(2300)                                        # 1200 + 5 + 2300 s
    assert brain_act.count_last_hour(conn, "brain:test", clock.now) == 1
    boot.advance(200)
    assert brain_act.count_last_hour(conn, "brain:test", clock.now) == 0


def test_rows_of_an_earlier_boot_that_look_future_count_for_an_hour_from_first_seen(rig, conn):
    clock, boot, ctx = rig
    isolate(ctx, 1)
    boot.id, boot.mono = "boot-b", 5.0
    clock.now -= YEAR
    brain_act.used_this_hour(conn, "brain:test", clock.now, record=True)
    boot.advance(3000)
    assert brain_act.count_last_hour(conn, "brain:test", clock.now) == 1
    boot.advance(700)
    assert brain_act.count_last_hour(conn, "brain:test", clock.now) == 0


def test_the_record_of_starts_keeps_the_last_two_hours_and_carries_them_over_a_reboot(rig, conn):
    clock, boot, ctx = rig
    isolate(ctx, 1)
    boot.advance(3 * 3600)
    isolate(ctx, 2)
    assert len(actions.started_this_boot(conn, "boot-a")) == 1
    carried = actions.started_this_boot(conn, "boot-b")
    assert list(carried) == list(actions.started_this_boot(conn, "boot-a")) and all(v <= 0 for v in carried.values())
