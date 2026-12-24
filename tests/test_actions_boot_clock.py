"""The ledger put back into the nft sets after a boot with the clock far in the past or the future: an action that
ended is never loaded again, one that is running comes back for the time it had left by a clock that cannot jump,
and a wall clock that is wrong for a while, then corrected, drops nothing."""
import time

import pytest

from swirlgate import actions, db
from tests.test_actions import Nft, cfg_with

DAY = 86400
NOW = 1_800_000_000


@pytest.fixture
def conn(tmp_path):
    c = db.connect(tmp_path / "state")
    yield c
    c.close()


def row(conn, kind, target, created, minutes, released=None):
    conn.execute("INSERT INTO actions (kind, target, created_at, expires_at, actor, reason, released_at, released_by) "
                 "VALUES (?, ?, ?, ?, 'brain:x', 't', ?, ?)",
                 (kind, target, created, created + minutes * 60, released, "root" if released else None))


def loaded(conn, clock, mono=0.0, boot="boot-a"):
    script, n = actions.load_script(conn, clock, mono=mono, boot=boot)
    return n, [line.split("{")[1].split("}")[0].strip() for line in script.splitlines() if line.startswith("add")]


def look(conn, wall, mono=0.0, boot="boot-a"):
    """The look of a ledger the dated rows of which no record names yet (written by a version that kept none): their
    time is read from the wall clock this once, as the settle of the kernel's set would give it, then the look."""
    named = set(actions._tick(conn).get("left", {})) | set(actions._tick(conn).get("ended", ()))
    adopt, end = {}, set()
    for r in conn.execute("SELECT id, created_at, expires_at FROM actions WHERE released_at IS NULL"):
        key = actions._key(r)
        if key not in named:
            (adopt.__setitem__(key, r["expires_at"] - wall) if r["expires_at"] > wall else end.add(key))
    actions._note(conn, wall, mono, boot, False, adopt, end)


def test_an_action_that_ended_is_not_put_back_by_a_clock_in_the_past(conn):
    row(conn, "isolate_device", "02:00:00:00:00:09", NOW - 40 * DAY, 1)       # ended 40 days ago, never released
    row(conn, "block_ip", "203.0.113.7", NOW - 3 * DAY, 30)                    # ended 3 days ago
    look(conn, NOW)                                                            # the hourly watch's look: the ends are seen
    for clock in (NOW, NOW - DAY, 1_514_764_800):                              # right, a day behind, a dead RTC
        assert loaded(conn, clock, mono=5.0, boot="boot-b") == (0, []), clock


def test_without_a_look_a_row_shows_its_own_length_whatever_the_other_rows_or_the_clock_say(conn):
    """No record names these rows, and no clock is believed about them: each shows its whole length until the
    kernel's set says what it has left (`settle_unnamed`)."""
    row(conn, "isolate_device", "02:00:00:00:00:09", NOW - 40 * DAY, 1)
    row(conn, "block_ip", "203.0.113.7", NOW - 3 * DAY, 30)
    for clock in (NOW, 1_514_764_800, NOW + 5 * DAY):
        assert actions.remaining(conn, clock, mono=5.0, boot="boot-a") == {1: 60, 2: 1800}


def test_without_a_look_the_sets_are_filled_with_what_the_rows_own_dates_leave_and_never_more_than_their_length(conn):
    """The sets are empty after a boot, so there is no kernel time to take. A row no look names gets what its end
    leaves on the clock, capped at its length; one the clock says is over is not put back."""
    row(conn, "isolate_device", "02:00:00:00:00:09", NOW - 40 * DAY, 1)
    row(conn, "block_ip", "203.0.113.7", NOW - 3 * DAY, 30)
    row(conn, "block_ip", "203.0.113.8", NOW - 600, 30)
    assert loaded(conn, NOW, mono=5.0, boot="boot-a") == (1, ["203.0.113.8 timeout 1200s"])
    assert loaded(conn, 1_514_764_800, mono=5.0, boot="boot-a")[0] == 3              # a clock far behind: the lengths
    assert actions.load_script(conn, 1_514_764_800, mono=5.0, boot="boot-a")[0].count("timeout 1800s") == 2
    assert loaded(conn, NOW + 5 * DAY, mono=5.0, boot="boot-a") == (0, [])


def test_a_running_action_comes_back_for_the_time_it_had_left_by_the_monotonic_clock(conn):
    row(conn, "block_ip", "203.0.113.7", NOW - 600, 60)                         # 50 minutes left at NOW
    look(conn, NOW, mono=100.0)
    script, n = actions.load_script(conn, 1_514_764_800, mono=100.0, boot="boot-a")       # the clock says 2018
    assert n == 1 and "timeout 3000s" in script
    script, n = actions.load_script(conn, NOW + 99999, mono=1100.0, boot="boot-a")        # 1000 s of uptime later
    assert "timeout 2000s" in script


def test_after_a_reboot_the_time_it_was_off_counts_as_nothing(conn):
    row(conn, "block_ip", "203.0.113.7", NOW - 600, 60)
    look(conn, NOW, mono=100.0, boot="boot-a")
    for clock in (1_514_764_800, NOW + 5 * DAY):                                # a clock in the past, or one far ahead
        script, n = actions.load_script(conn, clock, mono=3.0, boot="boot-b")
        assert n == 1 and "timeout 3000s" in script, clock


def test_a_reading_far_in_the_future_that_is_corrected_does_not_expire_live_actions(conn):
    row(conn, "block_ip", "203.0.113.7", NOW - 600, 60)
    look(conn, NOW, mono=100.0)
    look(conn, NOW + 365 * DAY, mono=160.0)                                     # a bad reading, noted by the watch
    n, elems = loaded(conn, NOW + 300, mono=400.0)                              # the clock is right again
    assert n == 1 and elems == ["203.0.113.7 timeout 2700s"]
    script, _ = actions.load_script(conn, NOW + 300, mono=400.0, boot="boot-a")
    assert "timeout 2700s" in script                                            # 3000 s minus 300 s of uptime


def test_an_action_the_watch_saw_end_stays_over_even_when_the_clock_goes_back(conn):
    row(conn, "block_ip", "203.0.113.7", NOW - 600, 10)
    look(conn, NOW - 300, mono=1.0)                                             # 5 minutes left
    look(conn, NOW, mono=400.0)                                                 # its end has passed in uptime
    assert loaded(conn, NOW - 10 * DAY, mono=401.0) == (0, [])


def test_a_released_action_is_never_put_back(conn):
    row(conn, "block_ip", "203.0.113.7", NOW - 600, 60, released=NOW - 300)
    assert loaded(conn, 1_514_764_800)[0] == 0


def test_the_look_is_taken_by_add_release_and_the_hourly_reconcile(conn, tmp_path, monkeypatch):
    cfg = cfg_with()
    a = actions.add(conn, cfg, "block_ip", "203.0.113.7", 30, actor="root", reason="", run=Nft(), now=NOW)
    assert actions._tick(conn)["left"] == {f"{a.id}:{a.created_at}": 1800}
    actions.release(conn, a.id, actor="root", run=Nft(), now=NOW + 100)
    assert actions._tick(conn)["left"] == {}
    rendered = tmp_path / "nftables.nft"
    rendered.write_text("table inet swirlgate {\n}\n")
    monkeypatch.setattr(actions, "RENDERED", rendered)
    monkeypatch.setattr(db, "state_dir", lambda: tmp_path / "state")
    b = actions.add(conn, cfg, "block_ip", "203.0.113.8", 30, actor="root", reason="", run=Nft(), now=NOW + 200)
    actions.reconcile(Nft(), now=NOW + 7200)
    assert f"{b.id}:{b.created_at}" in actions._tick(conn)["left"]


def test_a_tick_written_by_the_older_version_is_ignored(conn):
    db.set_setting(conn, actions.CLOCK_KEY, str(NOW))                           # a bare number, as it wrote it
    row(conn, "block_ip", "203.0.113.7", NOW - 600, 60)
    assert loaded(conn, NOW)[0] == 1


def add_block(conn, target, now, minutes=60, mono=None):
    return actions.add(conn, cfg_with(), actions.BLOCK, target, minutes, actor="brain:x", reason="t", run=Nft(), now=now,
                       mono=mono)


def test_a_clock_far_ahead_does_not_hide_a_running_action_from_the_duplicate_check(conn):
    add_block(conn, "203.0.113.7", NOW)
    with pytest.raises(actions.ActionError, match="already covers"):
        add_block(conn, "203.0.113.7", NOW + 30 * DAY)


def test_a_clock_far_ahead_does_not_hide_a_running_action_from_the_overlap_check(conn):
    add_block(conn, "203.0.113.0/24", NOW)
    with pytest.raises(actions.ActionError, match="overlaps"):
        add_block(conn, "203.0.113.9", NOW + 30 * DAY)


def test_a_clock_far_ahead_does_not_hide_running_actions_from_the_limit(conn, monkeypatch):
    monkeypatch.setattr(actions, "MAX_LIVE", 2)
    add_block(conn, "203.0.113.1", NOW)
    add_block(conn, "203.0.113.2", NOW)
    with pytest.raises(actions.ActionError, match="release one first"):
        add_block(conn, "203.0.113.3", NOW + 30 * DAY)


def test_an_action_that_ran_out_is_not_in_the_way_of_a_new_one(conn):
    add_block(conn, "203.0.113.7", NOW, minutes=1)
    assert add_block(conn, "203.0.113.7", NOW + 600, mono=time.monotonic() + 600).target == "203.0.113.7"


def test_actions_started_while_the_clock_was_a_year_back_are_still_running_and_releasable_once_it_is_right(conn):
    """The clock is set back a year, actions start, the clock is corrected: the ledger's wall-clock dates are a year
    apart, but each action has what the box measured itself left, the same as the kernel's timer."""
    back = NOW - 365 * DAY
    a = add_block(conn, "203.0.113.7", back, minutes=30, mono=1000.0)
    b = actions.add(conn, cfg_with(), actions.ISOLATE, "02:00:00:00:00:09", 30, actor="brain:x", reason="t", run=Nft(),
                    now=back + 60, mono=1060.0)
    left = actions.remaining(conn, NOW, 1120.0, actions._tick(conn)["boot"])
    assert left == {a.id: 1800 - 120, b.id: 1800 - 60}
    assert [x.id for x in actions.live(conn, NOW, 1120.0, actions._tick(conn)["boot"])] == [a.id, b.id]
    actions.release(conn, b.id, actor="root", run=Nft(), now=NOW, mono=1121.0)
