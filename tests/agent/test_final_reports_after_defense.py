"""The final reports of defense.

A "defense is over" report is written only when the firewall confirms defense is over. A round whose mode is the
last heartbeat's (older than the agent's own raise) is not enough: the agent asks the firewall (`mode_get`) whenever
the round's mode and the agent's defense disagree, and when that read fails the stale mode does not end the
defense either.

A written report is noted at once in its own ledger: a restart right after a report was written (before the round
saved the book) does not write it twice, and the first round after a start writes the reports a restart left owed
when the firewall confirms defense is over."""
import pytest
from pipeline_fakes import MS, Chan, Scripted, alerts, poll, spread
from test_verdict_with_default_grants import SRC, URGENT, Firewall, owner_ms

from swirlagent import incidents, paths, reports
from swirlagent import pipeline as pl
from swirlagent.channel import ChannelDown, ToolRefused
from swirlagent.pipeline import Pipeline
from swirlagent.signals import Signal

NOW = 1_795_000_000.0
OTHER = "192.168.10.150"


@pytest.fixture(autouse=True)
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))
    reports.reset()
    yield
    reports.reset()


def in_defense(book, host=OTHER, at=NOW - 30):
    [inc] = book.add([Signal("ids.spread", host, 5, {"inside_targets": 10})], at)
    inc.defense, inc.triaged_score = True, inc.score
    return inc


def final_reports(ch):
    return [r["incident"] for r in ch.told("report") if r.get("kind") == "incident"]


class Unsure(Firewall):
    """The firewall holds defense, but its mode_get cannot answer right now."""

    def __init__(self, error):
        super().__init__("defense")
        self.error = error

    def call(self, tool, args=None):
        if tool == "mode_get":
            self.calls.append((tool, args))
            raise self.error
        return super().call(tool, args)



def test_a_stale_heartbeat_after_the_agents_raise_writes_no_end_report_when_the_firewall_holds_defense():
    book = incidents.Book()
    inc = in_defense(book)
    p = Pipeline(owner_ms(Scripted()), book=book, save=False)
    p.defense.last_mode, p.defense.entered_at, p.defense.renewed_at = "defense", NOW - 13, NOW - 13
    ch = Firewall("defense")
    p.on_poll(ch, poll(NOW - 10, "management"), poll(NOW, "management"))     # the beat before the raise
    assert not inc.reported and final_reports(ch) == []
    assert p.defense.last_mode == "defense" and p.defense.entered_at == NOW - 13


@pytest.mark.parametrize("error", [ChannelDown("the firewall did not answer (timed out)"),
                                   ToolRefused("the brain is offline", "offline")])
def test_when_the_firewall_cannot_say_the_stale_mode_never_ends_the_agents_defense(error, capsys):
    book = incidents.Book()
    inc = in_defense(book)
    p = Pipeline(owner_ms(Scripted()), book=book, save=False)
    p.defense.last_mode, p.defense.entered_at, p.defense.renewed_at = "defense", NOW - 13, NOW - 13
    ch = Unsure(error)
    p.on_poll(ch, poll(NOW - 10, "management"), poll(NOW, "management"))
    assert not inc.reported and final_reports(ch) == []                       # written here
    assert p.defense.last_mode == "defense" and p.defense.entered_at == NOW - 13
    assert "defense_end_unconfirmed" in capsys.readouterr().err
    ch2 = Firewall("management")                                              # then the firewall says it is over
    p.on_poll(ch2, poll(NOW, "management"), poll(NOW + 10, "management"))
    assert inc.reported and len(ch2.told("report")) == 1
    p.on_poll(ch2, poll(NOW + 10, "management"), poll(NOW + 20, "management"))
    assert len(ch2.told("report")) == 1                                       # once


def test_the_verdict_raises_defense_and_the_next_stale_round_keeps_it():
    """The model's verdict raises defense; the round after the raise still carries the heartbeat's monitoring and
    writes no 'defense is over' reports."""
    book = incidents.Book()
    earlier = in_defense(book, at=NOW - 600)                                  # one left from earlier
    p = Pipeline(owner_ms(Scripted(URGENT)), book=book, save=False)
    ch = Firewall("monitoring")
    p.on_poll(ch, poll(NOW - 10, "monitoring"), poll(NOW, "monitoring", alerts(spread(SRC, severe=True))))
    assert ch.mode == "defense" and p.defense.last_mode == "defense"
    raised = [i for i in book.incidents.values() if i.host == SRC][0]
    before = len(ch.told("report"))
    p.on_poll(ch, poll(NOW, "monitoring"), poll(NOW + 13, "monitoring"))     # stale: the beat was older
    assert not raised.reported and len(ch.told("report")) == before
    ch.mode = "monitoring"                                                     # the real leave (a person)
    p.on_poll(ch, poll(NOW + 13, "defense"), poll(NOW + 60, "monitoring"))
    assert raised.reported and earlier.reported



def saved_book(*hosts):
    book = incidents.Book()
    incs = [in_defense(book, host=h) for h in hosts]
    book.save()
    return incs


def test_a_restart_right_after_a_report_was_written_does_not_write_it_again():
    [a, b] = saved_book(OTHER, "192.168.10.151")
    pl.ledger_add(paths.reports_written_file(), a.id, a.opened_at)     # the worker wrote a's, the book was not saved
    p = Pipeline(MS(None), save=True)                                  # the restart
    assert p.book.incidents[a.id].reported and not p.book.incidents[b.id].reported
    ch = Firewall("monitoring")
    p.on_poll(ch, None, poll(NOW, "monitoring"))
    assert [r["incident"] for r in ch.told("report")] == [b.id]         # a's is not written again
    p2 = Pipeline(MS(None), save=True)                                 # and once more: nothing
    ch2 = Firewall("monitoring")
    p2.on_poll(ch2, None, poll(NOW + 10, "monitoring"))
    assert ch2.told("report") == []


def test_a_restart_mid_report_writes_the_rest_at_the_first_round_not_an_hour_later():
    incs = saved_book(OTHER, "192.168.10.151", "192.168.10.152")
    p = Pipeline(MS(None), save=True)
    ch = Firewall("monitoring")
    p.on_poll(ch, None, poll(NOW, "monitoring"))
    assert sorted(r["incident"] for r in ch.told("report")) == sorted(i.id for i in incs)
    assert all(p.book.incidents[i.id].reported for i in incs)


def test_after_a_restart_in_a_defense_that_goes_on_the_reports_wait_for_its_end():
    [a] = saved_book(OTHER)
    p = Pipeline(MS(None), save=True)
    ch = Firewall("defense")
    p.on_poll(ch, None, poll(NOW, "defense"))
    assert ch.told("report") == []


def test_a_firewall_that_cannot_say_is_asked_again_at_the_next_round():
    [a] = saved_book(OTHER)
    p = Pipeline(MS(None), save=True)
    ch = Unsure(ChannelDown("x"))
    ch.mode = "monitoring"
    p.on_poll(ch, None, poll(NOW, "monitoring"))
    assert ch.told("report") == [] and p._resume
    ok = Firewall("monitoring")
    p.on_poll(ok, poll(NOW, "monitoring"), poll(NOW + 10, "monitoring"))
    assert [r["incident"] for r in ok.told("report")] == [a.id] and not p._resume


def test_the_worker_notes_a_written_report_before_the_round_marks_it():
    book = incidents.Book()
    inc = in_defense(book)
    w = pl.ReportWorker(lambda: None, ledger=paths.reports_written_file())
    w.put(Chan(), inc, NOW, False)
    assert w.idle(5)
    assert pl.ledger_read(paths.reports_written_file()) == {inc.id: inc.opened_at}


def test_the_ledger_keeps_the_newest_ids_and_survives_damage():
    path = paths.reports_written_file()
    path.write_text("not json")
    assert pl.ledger_read(path) == {}
    for i in range(pl.LEDGER_KEEP + 5):
        pl.ledger_add(path, f"20251130-{i:03d}", NOW + i)
    got = pl.ledger_read(path)
    assert len(got) == pl.LEDGER_KEEP and "20251130-000" not in got and f"20251130-{pl.LEDGER_KEEP + 4:03d}" in got


def test_a_reused_id_after_a_lost_book_is_not_taken_for_written():
    """The book lost (ids restart from its counter), the ledger kept: a new incident with an old id still reports."""
    [a] = saved_book(OTHER)
    pl.ledger_add(paths.reports_written_file(), a.id, a.opened_at - 86400)        # yesterday's incident of that id
    p = Pipeline(MS(None), save=True)
    assert not p.book.incidents[a.id].reported
    ch = Firewall("monitoring")
    p.on_poll(ch, None, poll(NOW, "monitoring"))
    assert [r["incident"] for r in ch.told("report")] == [a.id]
