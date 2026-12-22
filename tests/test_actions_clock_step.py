"""A step of the wall clock inside one boot (set back, set ahead, corrected) must not make the ledger and the kernel's
sets disagree, make an action unreleasable, or let a row dated by the wrong clock change what another action has left."""
import json
import re
import subprocess
from pathlib import Path

import pytest

from swirlgate import actions, bootclock, config, db
from tests.conftest import EXAMPLE

REAL = 1_800_000_000
YEAR = 365 * 86400
MAC = "02:00:00:aa:bb:%02x"


class Box:
    """One firewall: a ledger, a fake kernel whose elements run down with real time, a wall clock that can be
    stepped and a monotonic clock that cannot."""

    def __init__(self, conn, monkeypatch):
        self.conn, self.wall, self.mono, self.boot = conn, float(REAL), 100.0, "boot-a"
        self.sets: dict[str, dict[str, int]] = {s: {} for s in actions.SETS}
        self.real_mono = actions._mono
        monkeypatch.setattr(actions, "_mono", lambda: self.mono)
        monkeypatch.setattr(actions, "_boot_id", lambda: self.boot)
        self.cfg, errors = config.loads(EXAMPLE.read_text())
        assert errors == []

    def __call__(self, argv, input=None):
        if argv[:4] == ["nft", "-j", "list", "set"]:
            elems = [{"elem": {"val": e, "expires": left}} for e, left in self.sets[argv[-1]].items()]
            body = {"nftables": [{"metainfo": {}}, {"set": {"name": argv[-1], **({"elem": elems} if elems else {})}}]}
            return subprocess.CompletedProcess(argv, 0, json.dumps(body), "")
        for line in (input or "").splitlines():
            m = re.match(r"(add|delete) element inet swirlgate (\S+) \{ (\S+)(?: timeout (\d+)s)? \}", line)
            if m and m[1] == "add":
                self.sets[m[2]][m[3]] = int(m[4])
            elif m:
                self.sets[m[2]].pop(m[3], None)
            elif line.startswith("flush set inet swirlgate "):
                self.sets[line.split()[-1]].clear()
        return subprocess.CompletedProcess(argv, 0, "", "")

    def add(self, kind, target, minutes, actor="root"):
        return actions.add(self.conn, self.cfg, kind, target, minutes, actor=actor, reason="t", run=self,
                           now=self.wall, mono=self.mono, boot=self.boot, bridged=False, netdev=False)

    def isolate(self, n, minutes, actor="root"):
        return self.add("isolate_device", MAC % n, minutes, actor)

    def release(self, action_id):
        return actions.release(self.conn, action_id, actor="root", run=self, now=self.wall, bridged=False,
                               netdev=False)

    def advance(self, seconds):
        """Real time passes: the wall clock and the monotonic one together, and the kernel's timeouts."""
        self.wall += seconds
        self.mono += seconds
        for elems in self.sets.values():
            for e in [e for e, left in elems.items() if left - seconds <= 0]:
                del elems[e]
            for e in elems:
                elems[e] -= seconds

    def step(self, seconds):
        self.wall += seconds

    def reboot(self, wall):
        """The box starts again: the kernel's sets are empty until the ledger is loaded, the monotonic clock starts
        over, the wall clock is whatever the hardware says."""
        self.boot, self.mono, self.wall = "boot-b", 3.0, float(wall)
        for elems in self.sets.values():
            elems.clear()
        actions.load(self.conn, self, now=self.wall, bridged=False, netdev=False)

    def left(self):
        return {a.id: a.left for a in actions.live(self.conn, self.wall)}

    def odd(self):
        return actions.drift(self.conn, self, self.wall)


@pytest.fixture
def box(tmp_path, monkeypatch):
    c = db.connect(tmp_path / "state")
    yield Box(c, monkeypatch)
    c.close()


def test_an_action_added_while_the_clock_is_back_runs_for_its_whole_time(box):
    before = box.isolate(1, 30)
    box.advance(60)
    box.step(-YEAR)                                           # the clock reads a year ago; the ledger holds a row of "later"
    a = box.isolate(2, 5)
    assert box.left()[a.id] == 300 and box.left()[before.id] in range(1735, 1741)
    assert box.odd() == []
    box.advance(30)
    assert box.left()[a.id] == 270 and box.odd() == []
    assert box.release(a.id).released_at is not None
    assert MAC % 2 not in box.sets["act_isolate"] and box.odd() == []


def test_an_action_added_while_the_clock_is_back_ends_with_the_kernels_element(box):
    box.step(-YEAR)
    box.isolate(1, 1)
    box.step(-5)
    a = box.isolate(2, 5)
    box.advance(61)
    assert list(box.left()) == [a.id] and box.odd() == []


def test_rows_dated_by_an_ahead_clock_do_not_end_the_actions_added_after_the_correction(box):
    box.step(YEAR)
    ahead = [box.isolate(1, 30), box.isolate(2, 9, actor="brain:b")]
    box.advance(120)
    box.step(-YEAR)                                           # the clock is corrected
    new = box.isolate(3, 30, actor="brain:b")
    assert box.left()[new.id] == 1800
    assert box.left()[ahead[0].id] in range(1675, 1681)
    assert box.odd() == []
    box.advance(600)
    assert box.release(new.id).released_at is not None
    assert box.odd() == []
    box.advance(9 * 60)                                       # the ahead row of 9 minutes is over, in both places
    assert sorted(box.left()) == [ahead[0].id] and box.odd() == []


@pytest.mark.parametrize("delta", [-YEAR, YEAR, -3600, 7200])
def test_a_step_of_the_wall_clock_during_a_running_action_does_not_change_its_time(box, delta):
    a = box.isolate(1, 30)
    box.advance(600)
    box.step(delta)
    assert box.left()[a.id] in range(1199, 1201) and box.odd() == []
    box.advance(600)
    box.step(-delta)
    assert box.left()[a.id] in range(599, 601) and box.odd() == []
    box.advance(601)
    assert box.left() == {} and box.sets["act_isolate"] == {} and box.odd() == []


@pytest.mark.parametrize("delta", [-YEAR, YEAR])
def test_a_reboot_between_the_step_and_the_next_look_brings_back_what_the_last_look_saw(box, delta):
    first = box.isolate(1, 30)
    box.advance(60)
    box.step(delta)
    second = box.isolate(2, 10)                               # started under the wrong clock
    box.advance(120)                                          # (the look of the add is the last one)
    box.reboot(REAL + 4000 if delta > 0 else REAL + 4000 - YEAR)
    left = box.left()
    assert left[second.id] == 600 and left[first.id] in range(1735, 1741)
    assert box.sets["act_isolate"][MAC % 2] == 600 and box.odd() == []
    third = box.isolate(3, 5)
    assert box.left()[third.id] == 300 and box.odd() == []
    for a in (first, second, third):
        box.release(a.id)
    assert box.sets["act_isolate"] == {} and box.odd() == []


def test_a_row_dated_later_than_now_says_nothing_about_a_row_no_look_has_seen(box):
    """A ledger written without the look's record (an older version): the row of a year ahead is no evidence about
    the others, and neither is the wall clock: each shows its own length until the kernel's set says more."""
    for created, minutes in ((REAL + YEAR, 30), (REAL, 5)):
        box.conn.execute("INSERT INTO actions (kind, target, created_at, expires_at, actor, reason) "
                         "VALUES ('block_ip', ?, ?, ?, 'root', '')",
                         (f"203.0.113.{minutes}", created, created + minutes * 60))
    assert actions.remaining(box.conn, REAL + 10, mono=5.0, boot="x") == {1: 1800, 2: 300}


def test_release_works_on_what_the_kernels_set_still_holds(box):
    a = box.isolate(1, 30)
    json_ended = json.dumps({"boot": box.boot, "mono": box.mono, "left": {}, "ended": [f"{a.id}:{a.created_at}"]})
    db.set_setting(box.conn, actions.CLOCK_KEY, json_ended)   # the ledger believes it is over, the kernel does not
    assert a.id not in box.left()
    assert box.release(a.id).released_at is not None
    assert box.sets["act_isolate"] == {}


def test_release_still_says_so_when_the_kernel_has_let_go_too(box):
    a = box.isolate(1, 1)
    box.advance(70)
    with pytest.raises(actions.ActionError, match="already ended by itself"):
        box.release(a.id)


def test_releasing_an_ended_action_does_not_lift_a_running_one_of_the_same_target(box):
    old = box.isolate(1, 1)
    box.advance(70)
    box.sets["act_isolate"][MAC % 1] = 900                    # the kernel holds the element of the newer action
    new = box.isolate(1, 30)
    with pytest.raises(actions.ActionError, match="already ended by itself"):
        box.release(old.id)
    assert MAC % 1 in box.sets["act_isolate"] and new.id in box.left()


# --- the ledger counts on the clock the kernel's timeouts follow ------------------------------------------------

class Suspendable:
    """The two readings `bootclock` takes: CLOCK_MONOTONIC stands still while the box is suspended, CLOCK_BOOTTIME
    goes on, and so does the wall clock (corrected on resume)."""
    CLOCK_BOOTTIME = 7

    def __init__(self):
        self.up, self.asleep = 500.0, 0.0

    def monotonic(self):
        return self.up

    def clock_gettime(self, which):
        return self.up + self.asleep


@pytest.fixture
def suspendable(box, monkeypatch):
    clocks = Suspendable()
    monkeypatch.setattr(actions, "_mono", box.real_mono)
    monkeypatch.setattr(bootclock, "time", clocks)
    return clocks


def add_now(box, minutes, n=1):
    return actions.add(box.conn, box.cfg, "isolate_device", MAC % n, minutes, actor="root", reason="t", run=box,
                       now=box.wall, boot=box.boot, bridged=False, netdev=False)


def test_a_suspend_does_not_run_the_ledger_ahead_of_the_kernels_timeouts(box, suspendable):
    """Set elements time out in jiffies, which stop while the box is suspended: the ledger counts on the same clock,
    or its action would end early and the hourly watch would take the element out of the kernel."""
    a = add_now(box, 30)
    suspendable.asleep += 3600
    box.wall += 3600
    assert actions.remaining(box.conn, box.wall, boot=box.boot)[a.id] in range(1799, 1801)
    assert actions.drift(box.conn, box, box.wall) == []
    suspendable.up += 600
    box.advance(600)
    assert actions.remaining(box.conn, box.wall, boot=box.boot)[a.id] in range(1199, 1201)


def test_a_look_of_the_boot_clock_does_not_overstate_how_long_an_action_has_run(box):
    """A record written on a clock that is never behind this one (it counts the suspended time too) gives an
    elapsed time that is too small, never too large: the action is not ended, and not shown with more time than the
    record gave it."""
    a = box.isolate(1, 30)
    record = json.loads(db.get_setting(box.conn, actions.CLOCK_KEY))
    record["mono"] = box.mono + 7200                          # the other clock reads two hours more
    db.set_setting(box.conn, actions.CLOCK_KEY, json.dumps(record))
    left = box.left()[a.id]
    assert left <= 1800 and left > 1790


# --- an action no look names ------------------------------------------------------------------------------------

def forget_the_looks(box):
    db.set_setting(box.conn, actions.CLOCK_KEY, "")


def test_a_row_dated_far_ahead_does_not_end_an_unnamed_action_the_kernel_holds(box):
    a = box.isolate(1, 60)
    forget_the_looks(box)                                     # the look that named it is gone
    box.advance(60)
    box.step(2 * 3600)                                        # the clock is set ahead
    box.isolate(2, 60)                                        # a later row, dated by the ahead clock
    assert a.id in box.left() and MAC % 1 in box.sets["act_isolate"]
    assert box.left()[a.id] <= 3600
    assert not any(str(a.id) in k.split(":")[0] for k in json.loads(db.get_setting(box.conn, actions.CLOCK_KEY))["ended"])


def test_an_unnamed_action_shows_no_more_than_its_own_length_after_a_step_back(box):
    a = box.isolate(1, 30)
    forget_the_looks(box)
    box.step(-YEAR)
    assert box.left()[a.id] <= 1800


def test_an_unnamed_action_the_kernel_no_longer_holds_is_over(box):
    a = box.isolate(1, 30)
    forget_the_looks(box)
    box.advance(10)
    box.sets["act_isolate"].clear()                           # the kernel let go (or never had it)
    actions.settle_unnamed(box.conn, box, box.wall, box.mono, box.boot)
    assert box.left() == {}


def test_an_unnamed_action_the_kernel_holds_takes_the_kernels_time(box):
    a = box.isolate(1, 30)
    forget_the_looks(box)
    box.advance(600)
    actions.settle_unnamed(box.conn, box, box.wall, box.mono, box.boot)
    assert box.left()[a.id] in range(1199, 1201)
    box.step(YEAR)
    assert box.left()[a.id] in range(1199, 1201)
    assert box.odd() == []


def test_an_older_unnamed_row_of_a_target_a_newer_one_holds_is_over(box):
    old = box.isolate(1, 30)
    forget_the_looks(box)
    box.advance(60)
    cur = box.conn.execute("INSERT INTO actions (kind, target, created_at, expires_at, actor, reason) "
                           "VALUES ('isolate_device', ?, ?, ?, 'root', '')", (MAC % 1, int(box.wall), int(box.wall) + 1800))
    actions.note_clock(box.conn, box.wall, box.mono, box.boot)   # the newer row is named at its start
    actions.settle_unnamed(box.conn, box, box.wall, box.mono, box.boot)
    assert list(box.left()) == [cur.lastrowid]


# --- an unnamed running action takes the kernel's time at the next look, not at the hourly check ------------------

class CountingBox:
    """The fake kernel with a count of how often the action sets were listed."""
    def __init__(self, box):
        self.box, self.listings = box, 0

    def __call__(self, argv, input=None):
        self.listings += argv[:4] == ["nft", "-j", "list", "set"]
        return self.box(argv, input)


def written_without_a_record(box, minutes, kernel_left, n=1):
    """A row as a version that kept no record of its own leaves it, and the kernel's element it put in the set."""
    start = int(box.wall) - (minutes * 60 - kernel_left)
    cur = box.conn.execute("INSERT INTO actions (kind, target, created_at, expires_at, actor, reason) "
                           "VALUES ('isolate_device', ?, ?, ?, 'root', '')", (MAC % n, start, start + minutes * 60))
    box.sets["act_isolate"][MAC % n] = kernel_left
    assert db.get_setting(box.conn, actions.CLOCK_KEY) is None
    return cur.lastrowid


def test_the_look_gives_a_row_without_a_record_the_kernels_time(box):
    row = written_without_a_record(box, 30, 1500)
    assert box.left()[row] == 1500                            # before: what its own dates leave, flagged as a ceiling
    actions.look(box.conn, box.wall, box.mono, box.boot, run=box)
    assert abs(box.left()[row] - 1500) <= 1 and box.sets["act_isolate"][MAC % 1] == 1500
    box.advance(60)
    assert abs(box.left()[row] - 1440) <= 1 and box.odd() == []


def test_a_row_no_look_names_shows_what_its_dates_leave_not_its_whole_length(box):
    """The minutes between the new code being unpacked and the package's own look: the list must not show a whole
    length that reads like an estimate of the time left."""
    row = written_without_a_record(box, 30, 1721)             # 79 s into a 30 minute action
    shown = {a.id: a for a in actions.live(box.conn, box.wall)}[row]
    assert shown.ceiling and shown.left == 1721
    assert shown.as_dict(box.wall)["seconds_left"] == 1721 and shown.as_dict(box.wall)["time_is_a_ceiling"] is True
    box.advance(7)
    assert box.left()[row] == 1714


def test_a_row_no_look_names_keeps_its_length_when_its_dates_say_it_is_over_or_are_ahead(box):
    row = written_without_a_record(box, 30, 1500)
    box.step(2 * 3600)                                        # the clock says it ended long ago
    assert box.left()[row] == 1800
    box.step(-4 * 3600)                                       # the clock says it has not started: never above the length
    assert box.left()[row] == 1800


def test_the_look_gives_an_action_whose_record_was_lost_the_kernels_time(box):
    a = box.isolate(1, 30)
    forget_the_looks(box)
    box.advance(600)
    actions.look(box.conn, box.wall, box.mono, box.boot, run=box)
    assert abs(box.left()[a.id] - 1200) <= 1


def test_the_look_of_the_command_settles_an_unnamed_row(box, tmp_path, monkeypatch):
    row = written_without_a_record(box, 30, 1500)
    box.conn.close()
    monkeypatch.setattr(db, "state_dir", lambda: tmp_path / "state")
    assert actions.main(["look"], run=box) == 0
    box.conn = db.connect(tmp_path / "state")
    assert abs(box.left()[row] - 1500) <= 1


def test_the_look_reads_the_kernel_only_when_a_row_is_unnamed(box):
    box.isolate(1, 30)
    counter = CountingBox(box)
    actions.look(box.conn, box.wall, box.mono, box.boot, run=counter)
    assert counter.listings == 0
    box.advance(10)
    forget_the_looks(box)
    actions.look(box.conn, box.wall, box.mono, box.boot, run=counter)
    assert counter.listings == len(actions.SETS)
    actions.look(box.conn, box.wall, box.mono, box.boot, run=counter)
    assert counter.listings == len(actions.SETS)              # named now: no second reading


def test_a_look_without_a_runner_never_reads_the_kernel(box):
    written_without_a_record(box, 30, 1500)
    counter = CountingBox(box)
    actions.look(box.conn, box.wall, box.mono, box.boot)
    assert counter.listings == 0


def test_a_look_that_cannot_list_the_sets_ends_nothing(box):
    row = written_without_a_record(box, 30, 1500)
    gone = lambda argv, input=None: subprocess.CompletedProcess(argv, 1, "", "no ruleset")
    actions.look(box.conn, box.wall, box.mono, box.boot, run=gone)
    assert row in box.left() and box.left()[row] == 1500


def test_a_look_ends_an_unnamed_row_only_when_the_set_no_longer_holds_it(box):
    row = written_without_a_record(box, 30, 1500)
    box.sets["act_isolate"].clear()
    actions.look(box.conn, box.wall, box.mono, box.boot, run=box)
    assert box.left() == {} and row not in box.left()


def test_a_row_that_started_a_moment_ago_does_not_make_the_look_read_the_kernel(box):
    cur = box.conn.execute("INSERT INTO actions (kind, target, created_at, expires_at, actor, reason) "
                           "VALUES ('isolate_device', ?, ?, ?, 'root', '')", (MAC % 1, int(box.wall) - 2, int(box.wall) + 1800))
    counter = CountingBox(box)
    actions.look(box.conn, box.wall, box.mono, box.boot, run=counter)
    assert counter.listings == 0 and cur.lastrowid in box.left()


def test_the_list_marks_the_time_of_a_row_no_look_names(box):
    row = written_without_a_record(box, 30, 1500)
    named = box.isolate(2, 30)
    shown = {a["id"]: a for a in (a.as_dict(box.wall) for a in actions.live(box.conn, box.wall))}
    assert shown[row]["time_is_a_ceiling"] is True
    assert "time_is_a_ceiling" not in shown[named.id]
    actions.look(box.conn, box.wall, box.mono, box.boot, run=box)
    shown = {a.id: a.as_dict(box.wall) for a in actions.live(box.conn, box.wall)}
    assert "time_is_a_ceiling" not in shown[row]


def test_the_upgrade_step_is_a_look_made_after_the_new_code_is_in_place():
    post = (Path(__file__).resolve().parent.parent / "packaging/debian/postinst").read_text()
    step = [ln for ln in post.splitlines() if "-m swirlgate.actions look" in ln]
    assert step and "-I" in step[0]
    assert post.index("swirlgate.actions look") < post.index("reactivate_step\n")


def test_the_upgrade_looks_before_any_service_is_restarted():
    post = (Path(__file__).resolve().parent.parent / "packaging/debian/postinst").read_text()
    assert post.index("-m swirlgate.actions look") < post.index("systemctl restart swirlgate-priv.socket")


# --- a boot re-arms an action no look names with no more than it can still have -----------------------------------

def armed(box, n=1):
    return box.sets["act_isolate"].get(MAC % n)


def test_a_reboot_before_any_settle_re_arms_an_unnamed_action_with_what_its_own_dates_leave(box):
    written_without_a_record(box, 30, 1800)
    box.advance(300)
    box.reboot(box.wall)
    assert 1495 <= armed(box) <= 1500


def test_a_reboot_re_arms_an_unnamed_action_dated_ahead_with_at_most_its_length(box):
    start = int(box.wall) + 3600                              # written while the clock was set ahead
    box.conn.execute("INSERT INTO actions (kind, target, created_at, expires_at, actor, reason) "
                     "VALUES ('isolate_device', ?, ?, ?, 'root', '')", (MAC % 1, start, start + 1800))
    box.reboot(box.wall)
    assert armed(box) == 1800


def test_a_reboot_does_not_re_arm_an_unnamed_action_the_wall_clock_says_is_long_over(box):
    start = int(box.wall) - 4000
    box.conn.execute("INSERT INTO actions (kind, target, created_at, expires_at, actor, reason) "
                     "VALUES ('isolate_device', ?, ?, ?, 'root', '')", (MAC % 1, start, start + 1800))
    box.reboot(box.wall)
    assert armed(box) is None


def test_a_reboot_re_arms_a_named_action_from_its_last_look_whatever_the_dates_say(box):
    a = box.isolate(1, 30)
    box.advance(300)
    actions.look(box.conn, box.wall, box.mono, box.boot)
    box.reboot(box.wall - YEAR)                               # the clock boots a year back
    assert 1495 <= armed(box) <= 1500 and a.id in box.left()


def test_the_look_after_such_a_reboot_takes_the_kernels_time_for_the_row(box):
    row = written_without_a_record(box, 30, 1800)
    box.advance(300)
    box.reboot(box.wall)
    box.advance(60)
    actions.look(box.conn, box.wall, box.mono, box.boot, run=box)
    assert abs(box.left()[row] - 1440) <= 1


# --- the baseline of a look keeps the fraction ---------------------------------------------------------------------

def test_sixty_looks_in_thirty_minutes_leave_the_ledger_with_the_kernel(box):
    a = box.isolate(1, 60)
    for _ in range(60):
        box.advance(30.3)
        actions.look(box.conn, box.wall, box.mono, box.boot)
    kernel = box.sets["act_isolate"][MAC % 1]
    assert abs(box.left()[a.id] - kernel) <= 1
