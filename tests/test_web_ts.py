"""The one console time filter: fmt_ts follows the box's zone at once and prints its offset.

TZ (not /etc/localtime) is the zone under test here: time.tzset() re-reads both, so setting the
variable between two calls is the same re-read an Apply to [system] timezone causes.
"""
import pytest

from swirlgate.web.app import fmt_ts

EPOCH = 1763600400                      # 2025-11-20 01:00:00 UTC


@pytest.mark.parametrize("zone,shown", [
    ("Etc/GMT-3", "2025-11-20 04:00:00 +03"),   # trailing zero minutes drop
    ("America/New_York", "2025-11-19 20:00:00 -05"),  # the day moves with the zone
    ("Asia/Kolkata", "2025-11-20 06:30:00 +0530"),    # non-zero minutes stay
    ("UTC", "2025-11-20 01:00:00 +00"),
])
def test_the_offset_follows_the_zone_and_the_time_is_local(zone, shown, monkeypatch):
    monkeypatch.setenv("TZ", zone)
    assert fmt_ts(EPOCH) == shown


def test_a_zone_change_between_two_calls_shows_at_once(monkeypatch):
    """What tzset is for: the console process keeps running, the zone on disk does not."""
    monkeypatch.setenv("TZ", "Etc/GMT-3")
    before = fmt_ts(EPOCH)
    monkeypatch.setenv("TZ", "America/New_York")
    after = fmt_ts(EPOCH)
    assert before == "2025-11-20 04:00:00 +03"
    assert after == "2025-11-19 20:00:00 -05"


def test_no_time_still_prints_a_dash(monkeypatch):
    monkeypatch.setenv("TZ", "Etc/GMT-3")
    assert fmt_ts(None) == "—"
    assert fmt_ts(0) == "—"
