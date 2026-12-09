"""The failed-login and brain.refused signals carry the firewall's time of the newest row they count (`at`), so
they are dated by the firewall's stamps like every other dated code. Through the real start path: the agent's
poller (`monitor.Poller`, as `monitor_job` builds it) and pipeline. A restart through that path never reads old
rows again (its first round only sets the mark). The same rows under HIGHER ids is no known path (a recreated
firewall database starts below the mark: rows are missed, not re-read); it stands for any way old rows could come
back. Addresses and MACs are invented."""
from __future__ import annotations

import pytest
from firewall_chain import MAC, SRC, T0, Agent
from pipeline_fakes import Scripted
from test_repeated_audit_rows_are_not_new_evidence import ISOLATE, Audit, _logins, _refusals, _urgents, quiet  # noqa: F401  (the fixture)

from swirlagent import incidents
from swirlagent.pipeline import Pipeline
from swirlagent.signals import Signal


def _agent(tmp_path, model=True, mode="defense", skew=0.0):
    from firewall_chain import Firewall
    fw = Firewall(tmp_path)
    a = Agent(fw, model=Scripted(ISOLATE) if model else None, mode=mode, skew=skew)
    a.ch.__class__ = Audit
    a.ch.rows = []
    a.round(T0)                                         # the first round sets the events mark only
    return fw, a


def _renumber(a):
    """The firewall numbers the same rows anew (a rebuilt audit store): same times, details, actions; new ids."""
    a.ch.rows += [{**r, "id": 5000 + k} for k, r in enumerate(list(a.ch.rows))]


def _restart(a, tmp_path, model=True):
    """The agent restarts: a new process builds a new poller, signal state and pipeline on the saved book (the real
    start path, `monitor_job`: its poller's first round asks for the newest rows and only sets the mark)."""
    path = tmp_path / "book.json"
    a.book.save(path)
    b = Agent(a.fw, model=Scripted(ISOLATE) if model else None, mode=a.ch.mode)
    b.ch = a.ch
    b.book = incidents.Book.load(path)
    b.p = Pipeline(b.ms, book=b.book, save=False, fw_offset=b._sample)
    return b


def _released(tmp_path, skew=0.0, model=True):
    fw, a = _agent(tmp_path, model=model, skew=skew)
    _logins(a, T0 + 10 + skew)
    a.round(T0 + 30)
    assert a.ch.isolated() == [MAC]
    a.ch.release(501, T0 + 33 + skew)
    a.round(T0 + 60)                                    # the round that learns the release
    return fw, a


def _lowered(tmp_path, refusals=False, model=True):
    fw, a = _agent(tmp_path, model=model, mode="monitoring")
    (_refusals if refusals else _logins)(a, T0 + 10)
    a.round(T0 + 30)
    a.ch.set_by("management", "admin", T0 + 33)
    a.round(T0 + 60)
    return fw, a


def _raised(a, mark):
    return [x for t, x in a.ch.calls[mark:] if t == "mode_set" and x.get("mode") != "monitoring"]


# --- restart inside the window (the real start path: the rows are not read again) ---------------------------------

def test_restart_after_a_release_overrides_nothing(tmp_path, quiet):
    fw, a = _released(tmp_path)
    b = _restart(a, tmp_path)
    mark = len(a.ch.calls)
    for k in range(3, 11):
        b.round(T0 + 30 * k)
    assert a.ch.isolated(mark) == [] and _urgents(a, mark) == []


@pytest.mark.parametrize("refusals", [False, True])
@pytest.mark.parametrize("model", [True, False])
def test_restart_after_a_lowering_lifts_nothing(tmp_path, quiet, refusals, model):
    fw, a = _lowered(tmp_path, refusals, model)
    b = _restart(a, tmp_path, model)
    mark = len(a.ch.calls)
    for k in range(3, 11):
        b.round(T0 + 30 * k)
    assert _raised(a, mark) == []


# --- the firewall numbers the same rows anew ----------------------------------------------------------------------

@pytest.mark.parametrize("skew", [0.0, 2.0, -2.0])
def test_renumbered_rows_after_a_release_are_not_new(tmp_path, quiet, skew):
    fw, a = _released(tmp_path, skew)
    _renumber(a)
    mark = len(a.ch.calls)
    for k in range(3, 11):
        a.round(T0 + 30 * k)
    assert a.ch.isolated(mark) == [] and _urgents(a, mark) == []
    assert not [e for e, k in quiet if e == "rearmed_after_release"]


@pytest.mark.parametrize("refusals", [False, True])
@pytest.mark.parametrize("model", [True, False])
def test_renumbered_rows_after_a_lowering_lift_nothing(tmp_path, quiet, refusals, model):
    fw, a = _lowered(tmp_path, refusals, model)
    _renumber(a)
    mark = len(a.ch.calls)
    for k in range(3, 11):
        a.round(T0 + 30 * k)
    assert _raised(a, mark) == []


def test_restart_and_renumbered_rows_after_a_release(tmp_path, quiet):
    fw, a = _released(tmp_path)
    b = _restart(a, tmp_path)
    b.round(T0 + 90)                                    # the new poller's first round: the mark
    _renumber(a)
    mark = len(a.ch.calls)
    for k in range(4, 11):
        b.round(T0 + 30 * k)
    assert a.ch.isolated(mark) == [] and _urgents(a, mark) == []


# --- controls: new rows ------------------------------------------------------------------------------------------

@pytest.mark.parametrize("skew", [0.0, 2.0, -2.0])
def test_one_new_row_after_the_release_acts(tmp_path, quiet, skew):
    fw, a = _released(tmp_path, skew)
    mark = len(a.ch.calls)
    a.ch.row(T0 + 70 + skew, "login.fail", SRC)          # one new failed login, written after the release
    a.round(T0 + 90)
    a.round(T0 + 120)
    assert a.ch.isolated(mark) == [MAC]


def test_one_new_row_after_a_restart_acts(tmp_path, quiet):
    fw, a = _released(tmp_path)
    b = _restart(a, tmp_path)
    b.round(T0 + 90)                                    # the mark
    mark = len(a.ch.calls)
    _logins(a, T0 + 100)               # a new batch (the new state counts only what it read: the window restarts)
    b.round(T0 + 120)
    b.round(T0 + 150)
    assert a.ch.isolated(mark) == [MAC]


@pytest.mark.parametrize("second, acts", [(0, True), (-1, False)])
def test_same_second_rule_a_new_row_in_the_release_second_counts_as_after(tmp_path, quiet, second, acts):
    """Both are the firewall's whole-second stamps; a row in the release's second counts as after it, a row
    a second earlier (read only after the release) does not."""
    fw, a = _agent(tmp_path)
    _logins(a, T0 + 10)
    a.round(T0 + 30)
    a.ch.release(501, T0 + 50)
    a.ch.row(T0 + 50 + second, "login.fail", SRC)
    mark = len(a.ch.calls)
    a.round(T0 + 60)                                    # learns the release and reads the row in the same round
    a.round(T0 + 90)
    a.round(T0 + 120)
    assert a.ch.isolated(mark) == ([MAC] if acts else [])


# --- dating, clock bands, an older firewall --------------------------------------------------------------------------

def _book_with_rows(at, fresh=True):
    book = incidents.Book()
    book.add([Signal("login.failures", "box", 3, {"count": 12, "addresses": 1}, fresh=fresh, at=at)],
             T0 + 30, T0 + 30)
    return book, next(iter(book.incidents.values()))


def test_the_rows_are_dated_by_their_firewall_time():
    book, inc = _book_with_rows(T0 + 10)
    assert inc.code_at["login.failures"] == T0 + 10
    assert "login.failures" not in inc.code_seen and "login.failures" not in inc.code_read
    incidents.note_arrival(T0 + 33, T0 + 33)
    book.add([Signal("login.failures", "box", 3, {"count": 12, "addresses": 1}, at=T0 + 10)], T0 + 300, T0 + 300)
    assert incidents.judge_new(inc, T0 + 33, T0 + 33) is False      # read again after a restart: old


def test_inside_a_clock_band_the_rows_are_not_late_arrivals(monkeypatch):
    """A release inside a clock step's band: the re-read rows' stamp is undatable there, and judge_new falls to the
    order of arrival: the incident opened before the release reached the agent, so the release stands; rows after
    the band are new."""
    monkeypatch.setattr(incidents, "BANDS", [(T0 - 60, T0 + 60)])
    monkeypatch.setattr(incidents, "ARRIVED", {})
    book, inc = _book_with_rows(T0 + 10)
    incidents.note_arrival(T0 + 33, T0 + 40)
    book.add([Signal("login.failures", "box", 3, {"count": 12, "addresses": 1}, at=T0 + 10)], T0 + 300, T0 + 300)
    assert incidents.judge_new(inc, T0 + 33, T0 + 33, arrived=T0 + 33) is False
    book.add([Signal("login.failures", "box", 3, {"count": 13, "addresses": 1}, at=T0 + 200)], T0 + 330, T0 + 330)
    assert incidents.judge_new(inc, T0 + 33, T0 + 33, arrived=T0 + 33) is True


def test_an_older_firewall_without_row_times_falls_back_to_new_rows_only(tmp_path, quiet):
    """No readable `time`: no `at`; the signal is dated by the poll, and only a poll that brought a new row is news:
    re-read rows stay old, a new row acts."""
    fw, a = _agent(tmp_path)
    _logins(a, T0 + 10)
    for r in a.ch.rows:
        r.pop("time")
    a.round(T0 + 30)
    a.ch.release(501, T0 + 33)
    mark = len(a.ch.calls)
    for k in range(2, 8):
        a.round(T0 + 30 * k)
    assert a.ch.isolated(mark) == []
    a.ch.row(T0 + 250, "login.fail", SRC)
    a.ch.rows[-1].pop("time")
    a.round(T0 + 270)
    a.round(T0 + 300)
    assert a.ch.isolated(mark) == [MAC]
