"""An integer too large for a float inside an incident (opened_at, last_at) does not crash the loader; and every
damaged book is kept as `incidents.json.bad-<time>` (one copy, replacing the previous one) with one journal line
`book_damaged`. A missing book (a first start) is no damage."""
import json

import pytest

from swirlagent import incidents, log
from swirlagent.signals import Signal

HUGE = "1" + "0" * 400


@pytest.fixture
def stored(tmp_path, monkeypatch):
    events: list = []
    monkeypatch.setattr(log, "event", lambda name, **k: events.append((name, k)))
    b = incidents.Book()
    b.add([Signal("ids.severe", "192.168.10.140", 5, {"sids": [1], "count": 3, "targets": ["192.168.10.20"]},
                  at=1_800_000_000)], 1_800_000_002)
    b.add([Signal("ids.severe", "192.168.10.141", 5, {"sids": [1], "count": 3, "targets": ["192.168.10.20"]},
                  at=1_800_000_000)], 1_800_000_002)
    p = tmp_path / "incidents.json"
    b.save(p)
    return p, p.read_text(), events


def bad_copies(p):
    return sorted(p.parent.glob(p.name + ".bad-*"))


@pytest.mark.parametrize("field", ["opened_at", "last_at"])
def test_a_huge_integer_inside_an_incident_skips_that_incident_only(stored, field):
    p, good, events = stored
    p.write_text(good.replace(f'"{field}": ', f'"{field}": {HUGE}, "x_": ', 1))
    book = incidents.Book.load(p)
    assert len(book.incidents) == 1
    assert [e for e, _ in events] == ["book_damaged"] and len(bad_copies(p)) == 1
    assert bad_copies(p)[0].read_text() == p.read_text()


@pytest.mark.parametrize("damage", ["not json", '{"incidents": 3}', '{"no": 1}', "huge top"])
def test_every_damaged_book_is_kept_once_and_journaled(stored, damage, monkeypatch):
    p, good, events = stored
    text = good.replace('"incidents"', f'"last_round": {HUGE}, "seq": {{"20261203": {HUGE}}}, "incidents"', 1) \
        if damage == "huge top" else damage
    p.write_text(text)
    old = p.with_name(p.name + ".bad-20200101T000000")
    old.write_text("an older damaged copy")
    incidents.Book.load(p)
    if damage == "huge top":                                        # top-level: the field is dropped, nothing lost
        assert events == [] and bad_copies(p) == [old]
        return
    assert [e for e, _ in events] == ["book_damaged"]
    assert bad_copies(p) != [old] and len(bad_copies(p)) == 1 and bad_copies(p)[0].read_text() == text


def test_a_missing_book_is_no_damage(tmp_path, monkeypatch):
    events: list = []
    monkeypatch.setattr(log, "event", lambda name, **k: events.append((name, k)))
    assert incidents.Book.load(tmp_path / "incidents.json").incidents == {} and events == []
    assert list(tmp_path.iterdir()) == []


def test_a_good_book_is_not_copied(stored):
    p, good, events = stored
    assert len(incidents.Book.load(p).incidents) == 2 and events == [] and bad_copies(p) == []
    json.loads(good)
