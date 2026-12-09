"""A host taken off `[actions] protected` (or `testers`) that attacks about 35 s after the apply is acted on, not
treated as the protected host / the tester. The agent fetches the new lists right after the heartbeat shows the
apply (the model job, ~T+20 s) and dates the removal by that fetch: the monitor round that notes the removal can
come after the host's first new evidence (T+35 s), which must not read as "before the removal". Shape: apply at T,
the lists fetched at T+20, the attack at T+35, read at the round at T+45; the incident opens after the removal.
Addresses and MACs are invented."""
from __future__ import annotations

import pytest
from pipeline_fakes import Scripted
from test_decision_table import D, DST, ISOLATE, MAC, NOW, SRC, WARN, ByHost, Fw
from test_decision_and_clock_cases import owner_ms, rnd, severe

from swirlagent import incidents, reports
from swirlagent.calibration import Owner
from swirlagent.pipeline import Pipeline

LISTS = {"protected_addr": ({"protected": [DST, SRC], "testers": []}, {"protected": [DST], "testers": []}),
         "protected_mac": ({"protected": [DST, MAC], "testers": []}, {"protected": [DST], "testers": []}),
         "tester_mac": ({"protected": [DST], "testers": [MAC]}, {"protected": [DST], "testers": []})}


@pytest.fixture(autouse=True)
def quiet(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))
    from swirlagent import log
    monkeypatch.setattr(log, "event", lambda *a, **k: None)
    reports.reset()
    yield
    reports.reset()


@pytest.mark.parametrize("path", ["rule", "model_verdict"])
@pytest.mark.parametrize("status", sorted(LISTS))
@pytest.mark.parametrize("gap", [35, 120])
def test_a_host_taken_off_a_list_that_attacks_35_s_after_the_apply_is_acted_on(status, path, gap):
    before, after = LISTS[status]
    ms = owner_ms(Scripted(ISOLATE) if path == "model_verdict" else ByHost(WARN))
    ms.owner = Owner.from_config(before)
    ch = Fw("monitoring", "brain:test", NOW - 5000)
    p = Pipeline(ms, book=incidents.Book(), save=False)
    T = D
    rnd(p, ch, T - 15)
    rnd(p, ch, T + 15)                                     # the last round before the agent fetched the lists
    ms.owner, ms.owner_since = Owner.from_config(after), T + 20    # the model job fetched brain_config at T+20
    # the rule path: an attack at the protected host; the verdict path: at an ordinary one (the model's isolate)
    target = DST if path == "rule" else "192.168.10.31"
    for k in range(3):
        t = T + 15 + 30 * (k + 1)
        if t - 10 >= T + gap - 10:
            p.book.add([severe(SRC, T + gap, targets=(target,))], t)
        rnd(p, ch, t)
    if gap > 75:
        for k in range(4):
            t = T + 105 + 30 * k
            p.book.add([severe(SRC, T + gap, targets=(target,))], t)
            rnd(p, ch, t)
    assert [a["mac"] for a in ch.told("isolate_device")] == [MAC], (status, path, gap)


def test_the_removal_is_never_dated_before_the_round_that_last_read_the_old_lists():
    """A fetch time from before the previous round (a stale value) is not used: the removal is this round's."""
    ms = owner_ms(ByHost(WARN))
    ms.owner = Owner.from_config(LISTS["protected_addr"][0])
    ch = Fw("monitoring", "brain:test", NOW - 5000)
    p = Pipeline(ms, book=incidents.Book(), save=False)
    rnd(p, ch, D - 15)
    rnd(p, ch, D + 15)
    ms.owner, ms.owner_since = Owner.from_config(LISTS["protected_addr"][1]), D - 100
    rnd(p, ch, D + 45)
    assert p.book.removed and p.book.removed[-1][3] == D + 45
    ms2 = owner_ms(ByHost(WARN))
    ms2.owner = Owner.from_config(LISTS["protected_addr"][0])
    p2 = Pipeline(ms2, book=incidents.Book(), save=False)
    rnd(p2, ch, D - 15)
    rnd(p2, ch, D + 15)
    ms2.owner, ms2.owner_since = Owner.from_config(LISTS["protected_addr"][1]), D + 20
    rnd(p2, ch, D + 45)
    assert p2.book.removed[-1][3] == D + 20


# --- the fetch time dates the removal for time-stamped evidence only -------------------------------

def _logins(book, n, read_at):
    from swirlagent.signals import Signal
    book.add([Signal("login.failures", SRC, 5, {"count": n, "addresses": 1})], read_at, read_at)


@pytest.mark.parametrize("entry", [SRC, MAC])
@pytest.mark.parametrize("read_at", [45, 30, 55])
@pytest.mark.parametrize("fetched", [True, False])
def test_a_removed_testers_last_failed_logins_read_after_the_fetch_stay_its_test(fetched, read_at, entry):
    """A declared tester's SSH-login test; taken off the list at D, the lists fetched at D+20; its
    last failures (logged before the apply, no firewall time) read at D+45: nothing."""
    ms = owner_ms(Scripted(ISOLATE))
    ms.owner = Owner.from_config({"protected": [DST], "testers": [entry]})
    ch = Fw("defense", "brain:test", NOW - 5000)
    p = Pipeline(ms, book=incidents.Book(), save=False)
    _logins(p.book, 6, D - 60)
    rnd(p, ch, D - 55)
    assert ch.told("isolate_device") == []
    ms.owner = Owner.from_config({"protected": [DST], "testers": []})
    if fetched:
        ms.owner_since = D + 20
    _logins(p.book, 9, D + read_at)
    rnd(p, ch, D + read_at)
    rnd(p, ch, D + 75)
    assert ch.told("isolate_device") == []
    # new failed logins, logged and read clearly after the removal: acted on
    _logins(p.book, 15, D + 105)
    rnd(p, ch, D + 105)
    rnd(p, ch, D + 135)
    assert [a["mac"] for a in ch.told("isolate_device")] == [MAC]


# --- a removal during the model call is dated by the lists' fetch during the call -----------------

def _during_call(monkeypatch, listed, after_apply, entry_kind="tester"):
    """Another host's incident is due; while its model call runs, the watch reads SRC's attack at the protected host,
    stamped `after_apply` s after the round began (the apply and the lists' fetch are at +20 s). `listed`: SRC's entry
    (its address or MAC) in `entry_kind`."""
    import time as _t
    from test_decision_table import OTHER, WARN, MS
    from swirlagent import pipeline as pl
    from swirlagent.signals import Poll, Signal
    before = {"protected": [DST] + ([listed] if entry_kind == "protected" else []),
              "testers": [listed] if entry_kind == "tester" else []}
    ms = MS(None, True, "act")
    ms.owner = Owner.from_config(before)
    ch = Fw("monitoring", "brain:test", NOW - 5000)
    p = Pipeline(ms, book=incidents.Book(), save=False)

    class Slow(ByHost):
        def chat(self, messages, tools, **kw):
            if "Task: triage" in messages[1]["text"]:
                _t.sleep(0.15)
                ms.owner, ms.owner_since = Owner.from_config({"protected": [DST], "testers": []}), D + 20
                _t.sleep(0.15)
            return super().chat(messages, tools, **kw)
    ms.model = Slow(WARN)
    rnd(p, ch, D - 30)
    p.book.add([Signal("ids.severe", OTHER, 5, {"sids": [1], "count": 3, "targets": ["192.168.10.21"]}, at=D - 2)],
               D - 1)
    fed = {"n": 0}

    def ev(prev, cur, st):
        if fed["n"] == 0:
            fed["n"] = 1
            return [Signal("ids.severe", SRC, 5, {"sids": [2019232], "count": 3, "targets": [DST]}, at=D + after_apply)]
        return []
    monkeypatch.setattr(pl, "WATCH_EVERY", 0.05)
    monkeypatch.setattr(pl.signals, "evaluate", ev)
    p.watch = lambda c: (None, Poll(D + 25, ch.mode, {}, frozenset()))
    rnd(p, ch, D)
    assert fed["n"] == 1
    monkeypatch.setattr(pl.signals, "evaluate", lambda prev, cur, st: [])
    p.watch = None
    for t in (D + 30, D + 60):
        rnd(p, ch, t)
    ch.pipeline = p
    return ch


@pytest.mark.parametrize("kind,entry", [("tester", SRC), ("tester", MAC), ("protected", SRC), ("protected", MAC)])
def test_traffic_read_during_the_call_before_the_apply_stays_the_old_status(monkeypatch, kind, entry):
    ch = _during_call(monkeypatch, entry, 10, kind)
    assert ch.told("isolate_device") == []


@pytest.mark.parametrize("kind,entry", [("tester", SRC), ("tester", MAC), ("protected", SRC), ("protected", MAC)])
def test_traffic_after_the_apply_is_still_acted_on(monkeypatch, kind, entry):
    ch = _during_call(monkeypatch, entry, 22, kind)
    assert [a["mac"] for a in ch.told("isolate_device")] == [MAC]
