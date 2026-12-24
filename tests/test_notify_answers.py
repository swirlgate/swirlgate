"""The end of a problem goes to the channels that were told of the problem (`opens` and `answers` in notify.emit)."""
import json
import urllib.error

import pytest

from swirlgate import notify
from tests.test_notify import T0, Box, hook

WARN = {"severity": "warn", "title": "It is broken", "opens": "thing"}
OVER = {"severity": "info", "title": "It works again", "answers": "thing"}


class Post(Box):
    def __init__(self, tmp_path, *channels):
        super().__init__(tmp_path, *channels)
        self.spool.mkdir()
        self.down: set[str] = set()

    def put(self, msg, at, **kw):
        assert notify.emit("system", msg["severity"], msg["title"], "", spool=self.spool, state=self.state, now=at,
                           opens=msg.get("opens"), answers=msg.get("answers"), **kw)

    def run(self, at, **kw):
        """One run of the sender; what arrived, as (channel, title)."""
        got = []

        def opener(req, timeout=None):
            name = req.full_url.rsplit("/", 1)[1]
            if name in self.down:
                raise urllib.error.URLError("down")
            got.append((name, json.loads(req.data)["title"]))
            return self.net(req, timeout)
        notify.send(self.cfg, opener=opener, now=at, spool=self.spool, state=self.state, secrets_dir=self.secrets, **kw)
        return got

    def waiting(self):
        return len(list(self.spool.iterdir()))


def ch(name, **kw):
    return hook(name, url=f"https://hooks.example.net/{name}", **kw)


def test_only_the_channels_that_were_told_hear_the_end(tmp_path):
    b = Post(tmp_path, ch("warn"), ch("urgent", min_severity="urgent"), ch("info", min_severity="info"),
             ch("off", enabled=False), ch("other", events=["actions"]))
    b.put(WARN, T0)
    assert b.run(T0) == [("warn", "It is broken"), ("info", "It is broken")]
    b.put(OVER, T0 + 60)
    assert b.run(T0 + 60) == [("warn", "It works again"), ("info", "It works again")]
    b.put(OVER, T0 + 120)                                 # nothing is open any more
    assert b.run(T0 + 120) == [("info", "It works again")] and b.waiting() == 0


def test_a_state_that_cannot_be_written_does_not_send_the_message_again(tmp_path, monkeypatch):
    b = Post(tmp_path, ch("warn"))
    b.put(WARN, T0)
    write = notify._write

    def full(path, data, mode):
        if path == b.state:
            raise OSError(28, "No space left on device")
        write(path, data, mode)
    monkeypatch.setattr(notify, "_write", full)
    got = []
    for minute in range(3):
        with pytest.raises(OSError):                      # the write at the end still says so
            b.run(T0 + 60 * minute)
        got.append(len(b.net.reqs))
    assert got == [1, 1, 1] and b.waiting() == 0


def test_another_key_is_another_problem(tmp_path):
    b = Post(tmp_path, ch("warn"))
    b.put(WARN, T0)
    b.put(OVER | {"answers": "another"}, T0 + 1)
    assert b.run(T0 + 2) == [("warn", "It is broken")]


def test_a_channel_switched_off_or_narrowed_in_between_hears_nothing(tmp_path):
    b = Post(tmp_path, ch("a"), ch("b"))
    b.put(WARN, T0)
    b.run(T0)
    b.cfg.notify[0].enabled, b.cfg.notify[1].events = False, ["brain"]
    b.put(OVER, T0 + 60)
    assert b.run(T0 + 60) == [] and b.waiting() == 0


def test_the_end_waits_while_the_problem_is_undelivered(tmp_path):
    b = Post(tmp_path, ch("up"), ch("down"))
    b.down = {"down"}
    b.put(WARN, T0)
    b.put(OVER, T0 + 1)
    assert b.run(T0 + 2) == [("up", "It is broken"), ("up", "It works again")] and b.waiting() == 2
    b.down = set()
    assert b.run(T0 + 60) == [("down", "It is broken"), ("down", "It works again")] and b.waiting() == 0


def test_a_problem_nobody_took_in_a_day_takes_its_end_with_it(tmp_path):
    b = Post(tmp_path, ch("down"))
    b.down = {"down"}
    b.put(WARN, T0)
    b.run(T0)
    b.put(OVER, T0 + 60)
    b.run(T0 + 61)
    b.down = set()
    b.run(T0 + notify.EXPIRY + 30)                         # the problem is dropped here, untold
    assert b.run(T0 + notify.EXPIRY + 40) == [] and b.waiting() == 0


def test_the_hourly_cap_does_not_hold_the_end_back(tmp_path):
    b = Post(tmp_path, ch("warn"))
    b.put(WARN, T0)
    for i in range(notify.HOURLY_CAP + 3):
        b.put({"severity": "warn", "title": f"noise {i}"}, T0 + 1 + i)
    b.put(OVER, T0 + 100)
    assert b.run(T0 + 101)[-1] == ("warn", "It works again")


def test_a_suppressed_problem_was_not_told(tmp_path):
    b = Post(tmp_path, ch("warn"))
    for i in range(notify.HOURLY_CAP):
        b.put({"severity": "warn", "title": f"noise {i}"}, T0 + i)
    b.put(WARN, T0 + 100)
    b.put(OVER, T0 + 101)
    assert not {"It is broken", "It works again"} & {t for _, t in b.run(T0 + 102)}


def test_an_end_dated_before_its_problem_by_a_reset_clock_comes_after_it(tmp_path):
    """The box shut down with the message still waiting, and came back without a battery clock."""
    b = Post(tmp_path, ch("warn"))
    b.put(WARN, T0, mono=500.0, boot="one")
    back = T0 - 86400 * 300
    b.put(OVER, back, mono=30.0, boot="two")
    assert b.run(back + 5, mono=35.0, boot="two") == [("warn", "It is broken"), ("warn", "It works again")]
    assert b.waiting() == 0


def test_a_clock_that_is_set_right_does_not_lose_the_end(tmp_path):
    """The box starts with a date far behind, tells the problem, and NTP sets the date."""
    b = Post(tmp_path, ch("warn"))
    behind = T0 - 40 * 86400
    b.put(WARN, behind, mono=30.0, boot="one")
    assert b.run(behind + 1, mono=31.0, boot="one") == [("warn", "It is broken")]
    b.put(OVER, T0, mono=90.0, boot="one")
    assert b.run(T0 + 1, mono=91.0, boot="one") == [("warn", "It works again")]


def test_a_problem_of_another_boot_is_forgotten_after_a_month(tmp_path):
    b = Post(tmp_path, ch("warn"))
    b.put(WARN, T0, mono=30.0, boot="one")
    b.run(T0 + 1, mono=31.0, boot="one")
    b.put(OVER, T0 + notify.TOLD_S + 5, mono=30.0, boot="two")
    assert b.run(T0 + notify.TOLD_S + 6, mono=31.0, boot="two") == []


@pytest.mark.parametrize("entry", [T0, [T0, "one"], [T0, ""]])
def test_a_record_with_and_without_a_boot_is_read(entry):
    assert notify.still_open({"thing": entry}, T0 + 5, "two") == {"thing": entry if isinstance(entry, list) else [T0, ""]}
    for damaged in (None, [], {"thing": "x"}, {"thing": [1, 2, 3]}, {"thing": [None, "one"]}):
        assert notify.still_open(damaged, T0, "one") == {}


def test_messages_of_one_moment_are_sent_in_the_order_they_were_queued(tmp_path):
    """Twenty in one millisecond: an order left to chance would pass here once in 20! runs."""
    b = Post(tmp_path, ch("one"), ch("two"))
    names = [f"message {i}" for i in range(20)]
    for n in names:
        b.put({"severity": "warn", "title": n}, T0)
    assert b.run(T0 + 1) == [(c, n) for n in names for c in ("one", "two")]


def test_a_problem_and_its_end_in_one_moment_both_arrive_in_order(tmp_path):
    b = Post(tmp_path, ch("warn"))
    for i in range(20):
        b.put(WARN, T0 + i)
        b.put(OVER, T0 + i)
        assert b.run(T0 + i) == [("warn", "It is broken"), ("warn", "It works again")]


def test_the_place_in_the_spool():
    from pathlib import Path
    files = [Path("000000000005000-aaaa.json"), Path("000000000009000-bbbb.json"), Path("notes.json")]
    assert notify._next_stamp([], 7.0) == 7000 and notify._next_stamp(files, 9.5) == 9500
    assert notify._next_stamp(files, 9.0) == 9001 and notify._next_stamp(files, 1.0) == 9001


def test_the_record_is_written_before_the_next_channel_is_tried(tmp_path):
    """A poweroff may end the sender while another channel hangs."""
    b = Post(tmp_path, ch("first"), ch("hangs"))
    seen = []

    def opener(req, timeout=None):
        if req.full_url.endswith("hangs"):
            seen.append(json.loads(b.state.read_text())["channels"]["first"]["_told"])
        return b.net(req, timeout)
    b.put(WARN, T0)
    notify.send(b.cfg, opener=opener, now=T0, spool=b.spool, state=b.state, secrets_dir=b.secrets)
    assert seen == [{"thing": [int(T0), ""]}] and b.state.stat().st_mode & 0o777 == 0o640


def test_the_record_ends_after_its_time_and_stays_small(tmp_path):
    b = Post(tmp_path, ch("warn", min_severity="urgent"))
    for i in range(notify.TOLD_MAX + 5):
        b.put({"severity": "urgent", "title": "x", "opens": f"k{i}"}, T0 + i)
        b.run(T0 + i * 3600)
    told = json.loads(b.state.read_text())["channels"]["warn"]["_told"]
    assert len(told) == notify.TOLD_MAX and "k0" not in told
    later = T0 + notify.TOLD_S + 200 * 3600
    b.put(OVER | {"answers": f"k{notify.TOLD_MAX}"}, later)
    assert b.run(later) == []


def test_it_does_not_show_in_the_status(tmp_path):
    b = Post(tmp_path, ch("warn"))
    b.put(WARN, T0)
    b.run(T0)
    assert "_told" not in notify.status(b.cfg, state=b.state, spool=b.spool, secrets_dir=b.secrets)["channels"]["warn"]


@pytest.mark.parametrize("told", [[], "thing", {"thing": "x"}, None])
def test_a_damaged_record_is_no_record(tmp_path, told):
    b = Post(tmp_path, ch("warn"))
    b.state.parent.mkdir(parents=True, exist_ok=True)
    b.state.write_text(json.dumps({"channels": {"warn": {"_told": told}}}))
    b.put(OVER, T0)
    assert b.run(T0) == []
    b.put(WARN, T0 + 1)
    assert b.run(T0 + 1) == [("warn", "It is broken")]


@pytest.mark.parametrize("key", ["", "Has Capitals", "a" * 65, "../x y", 3])
def test_a_key_that_is_none_is_left_out(tmp_path, key):
    b = Post(tmp_path, ch("warn"))
    b.put(WARN | {"opens": key}, T0)
    (f,) = b.spool.iterdir()
    assert "opens" not in json.loads(f.read_text())
