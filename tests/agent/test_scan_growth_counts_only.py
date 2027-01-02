"""The growth check for an answer without scan times looks at counts only."""
from swirlagent import signals


def test_unchanged_counts_are_not_growth_whatever_the_time_slot_holds():
    assert signals._scan_grew((None, 40, 12, 3), (None, 40, 12, 3)) is False
    assert signals._scan_grew((100, 40, 12, 3), (200, 40, 12, 3)) is False   # a moved time alone is not compared here


def test_each_count_growing_is_growth():
    base = (None, 40, 12, 3)
    assert signals._scan_grew(base, (None, 41, 12, 3)) is True
    assert signals._scan_grew(base, (None, 40, 13, 3)) is True
    assert signals._scan_grew(base, (None, 40, 12, 4)) is True
    assert signals._scan_grew(None, base) is True
    assert signals._scan_grew((None, 40, 12, 3), (None, 30, 10, 2)) is False
