"""The daily digest carries the same incident rows as the catch-up (`already_told`, `held`, `evidence_of`), and an
incident a running isolation held, which got no message of its own, has its row too."""
from test_digest import Chan, Scripted, at, box, packets, state, told_book  # noqa: F401

from swirlagent import digest, incidents
from swirlagent.defense import HELD_TAIL
from swirlagent.signals import Signal

HELD_NOTE = "02:00:5e:00:53:55 is already isolated by root until 2026-12-04 14:00 (action 7)" + HELD_TAIL


def held_only_book(now):
    """An incident with no verdict and no message of any kind; its only entry says a running isolation held the device."""
    book = incidents.Book.load()
    [inc] = book.add([Signal("ids.severe", "192.168.10.95", 5, {"count": 2})], now - 500)
    inc.note(now - 499, HELD_NOTE)
    book.save()
    return inc


def test_the_daily_digest_packet_has_the_told_and_held_rows(box, packets):  # noqa: F811
    told = told_book()
    held = held_only_book(at(7))
    ch, m = Chan({}), Scripted()
    assert digest.run(ch, state(m), now=lambda: at(7))
    p = packets[0]
    assert "catch_up" not in p
    assert [r["incident"] for r in p["already_told"]] == [told.id]
    assert [r["incident"] for r in p["held"]] == [held.id]


def test_an_incident_a_running_isolation_held_has_a_row_without_any_message(box):  # noqa: F811
    held = held_only_book(at(7))
    [row] = digest.told_incidents(at(7), incidents.Book.load())
    assert row["incident"] == held.id and row["held"].startswith("02:00:5e:00:53:55 is already isolated")


def test_an_untold_incident_with_nothing_held_has_no_row(box):  # noqa: F811
    book = incidents.Book.load()
    book.add([Signal("ids.severe", "192.168.10.96", 5, {"count": 2})], at(7) - 500)
    book.save()
    assert digest.told_incidents(at(7), incidents.Book.load()) == []


def test_a_message_that_went_out_after_the_hold_makes_it_a_told_row_not_a_held_one(box):  # noqa: F811
    inc = held_only_book(at(7))
    book = incidents.Book.load()
    again = book.incidents[inc.id]
    again.told = True
    book.save()
    [row] = digest.told_incidents(at(7), incidents.Book.load())
    assert "held" not in row


def test_a_book_that_cannot_be_read_leaves_the_daily_digest_without_rows(box, packets, monkeypatch):  # noqa: F811
    def broken(now, book=None):
        raise ValueError("damaged")
    monkeypatch.setattr(digest, "told_incidents", broken)
    ch, m = Chan({}), Scripted()
    assert digest.run(ch, state(m), now=lambda: at(7))
    assert "already_told" not in packets[0] and "held" not in packets[0] and len(packets) == 1


def test_the_prompt_says_how_to_read_the_rows_in_the_daily_digest_and_the_rule_that_did_not_act():
    from pathlib import Path
    text = (Path(digest.__file__).parent / "prompts" / "digest.md").read_text()
    assert "The daily digest's packet carries the same `already_told` and `held` rows" in text
    assert "is not a failure of the isolation rule" in text
