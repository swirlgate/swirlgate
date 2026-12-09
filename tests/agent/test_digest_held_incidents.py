"""An incident that was not sent (held: a running isolation held its device and nothing went out) is not among
the catch-up digest's `already_told`: it goes in `held` of its own, so no count or range of what was sent can
include it."""
from test_digest import (ANSWER, SWEEP, SWEEPER, Chan, Scripted, alerts_answer, at, away, box, packets, sid_row,  # noqa: F401
                         state, told_book)

from swirlagent import digest
from swirlagent.defense import HELD_TAIL


def test_a_held_incident_is_not_among_the_already_told(box, packets):  # noqa: F811
    from swirlagent import incidents
    from swirlagent.signals import Signal
    sent_inc = told_book()                                    # a verdict that was told
    book = incidents.Book.load()
    book.add([Signal("ids.severe", "192.168.10.95", 5, {"count": 2})], at(5) - 500)
    held = next(i for i in book.incidents.values() if i.host == "192.168.10.95")
    held.verdict = {"verdict": "real", "severity": "warn", "summary": "x", "mode": "stay", "actions": []}
    held.note(at(5) - 499, "02:00:5e:00:53:55 is already isolated by root until 2026-12-04 14:00 (action 7)" + HELD_TAIL)
    book.save()
    ch, m = Chan({"alerts": alerts_answer(sid_row(2019232, 1, SWEEPER)), "scans": SWEEP}), \
        Scripted({**ANSWER, "title": "t", "severity": "warn"})
    aw, _ = away(at(5) - 540, at(5) - 480)
    digest.run(ch, state(m, hour=7), now=lambda: at(5), away=aw)
    told = packets[0].get("already_told") or []
    assert [r["incident"] for r in told] == [sent_inc.id], told
    assert [r["incident"] for r in packets[0].get("held") or []] == [held.id]


def test_the_held_sentence_claims_only_what_the_record_knows():
    """A delivered WARN verdict sets no latch, so a held row may be an incident whose warning went out: the prompt says
    only that no urgent was sent (the record keeps no fact of a delivered warning)."""
    from pathlib import Path
    text = (Path(digest.__file__).parent / "prompts" / "digest.md").read_text()
    assert "were NOT sent as news" not in text and "never count as sent" not in text
    assert "no urgent was sent about them (a warning may have been)" in text
