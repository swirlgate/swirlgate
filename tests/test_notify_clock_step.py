"""A message that waits in the spool is as old as the boot clock says while the box stays in one boot: a date set a
year back or ahead, and corrected, neither drops it as expired nor leaves it without its late note."""
import json
import urllib.error

from swirlgate import notify
from tests.test_notify import T0, Box, hook

YEAR = 365 * 86400


def emit(b, now, mono, boot="boot-a", **kw):
    return notify.emit("system", "warn", "t", "body", spool=b.spool, state=b.state, now=now, mono=mono, boot=boot, **kw)


def send(b, now, mono, boot="boot-a"):
    return notify.send(b.cfg, b.net, now=now, spool=b.spool, state=b.state, secrets_dir=b.secrets, host="gw-test",
                       mono=mono, boot=boot)


def test_a_message_queued_under_a_clock_a_year_back_is_not_dropped_when_the_clock_is_corrected(tmp_path):
    b = Box(tmp_path, hook())
    emit(b, T0 - YEAR, mono=100.0)
    b.net.fail = urllib.error.URLError("down")
    send(b, T0 - YEAR + 60, mono=160.0)
    send(b, T0 + 120, mono=220.0)                                  # corrected: the dates now say a year of waiting
    assert len(b.waiting()) == 1 and b.rec("hook")["dropped"] == 0
    b.net.fail = None
    send(b, T0 + 600, mono=700.0)                                  # 10 minutes of boot time have passed
    assert b.waiting() == [] and "queued 10 min ago" in b.net.bodies()[-1]["text"]


def test_a_message_queued_under_a_clock_ahead_still_expires_after_a_day_of_boot_time(tmp_path):
    b = Box(tmp_path, hook())
    emit(b, T0 + YEAR, mono=100.0)
    b.net.fail = urllib.error.URLError("down")
    send(b, T0 + 60, mono=100.0 + 23 * 3600)                       # corrected back: dates say it is in the future
    assert len(b.waiting()) == 1
    send(b, T0 + 120, mono=100.0 + 24 * 3600)
    assert b.waiting() == [] and b.rec("hook")["dropped"] == 1


def test_a_message_that_waited_in_the_spool_says_how_long_by_the_boot_clock_when_the_date_jumped_ahead(tmp_path):
    b = Box(tmp_path, hook())
    emit(b, T0, mono=100.0)
    send(b, T0 + YEAR, mono=100.0 + 20 * 60)
    assert "queued 20 min ago" in b.net.bodies()[0]["text"]


def test_a_message_of_an_earlier_boot_is_aged_by_its_dates(tmp_path):
    b = Box(tmp_path, hook())
    emit(b, T0, mono=5000.0, boot="boot-a")
    b.net.fail = urllib.error.URLError("down")
    send(b, T0 + 23 * 3600, mono=3.0, boot="boot-b")
    assert len(b.waiting()) == 1
    send(b, T0 + 24 * 3600, mono=4.0, boot="boot-b")
    assert b.waiting() == [] and b.rec("hook")["dropped"] == 1


def test_a_message_from_a_version_without_the_stamp_is_aged_by_its_date(tmp_path):
    b = Box(tmp_path, hook())
    b.emit("system", "warn", "t")                                   # a caller that gives `now` alone: no stamp
    assert "boot" not in json.loads(b.waiting()[0].read_text())
    b.net.fail = urllib.error.URLError("down")
    send(b, T0 + 24 * 3600, mono=1.0)
    assert b.waiting() == []


def test_the_stamp_is_the_box_clocks_by_default(tmp_path):
    b = Box(tmp_path, hook())
    notify.emit("system", "warn", "t", "x", spool=b.spool, state=b.state)
    msg = json.loads(b.waiting()[0].read_text())
    assert isinstance(msg["mono"], float) and isinstance(msg["boot"], str)
