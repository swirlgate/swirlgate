"""The counts behind the scan and failed-login signals are settings: the defaults are what a brain with no
setting uses, a lower or higher box gets its own, a change reaches a running agent at its next fetch, and what the
state already holds is judged by the new numbers without a false alarm."""
from __future__ import annotations

import pytest
from firewall_chain import T0, Agent, Firewall
from pipeline_fakes import Chan

from swirlagent import log, modelcfg, signals
from swirlagent.signals import Poll, SignalState, Thresholds, evaluate

NOW = 1_795_000_000.0
SCANNER = "192.0.2.140"


@pytest.fixture(autouse=True)
def quiet(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path / "agent"))
    (tmp_path / "agent").mkdir()
    monkeypatch.setattr(log, "event", lambda *a, **k: None)


def origin(responders, ports, conns, failed, addr=SCANNER):
    return {"origin": addr, "responders": responders, "ports": ports, "max_responder_ports": ports, "conns": conns,
            "failed": failed, "top_responders": [], "capped": False, "window_s": 600, "updated": int(NOW)}


def scan_poll(*rows, at=NOW):
    res = {"available": True, "window_s": 600, "updated": int(at), "age_s": 5, "origins": list(rows),
           "truncated": False, "untrusted": []}
    return Poll(at, "monitoring", {"scans": res})


def scans(row, th=None, at=NOW):
    st = SignalState()
    if th is not None:
        st.th = th
    return [s for s in evaluate(None, scan_poll(row, at=at), st) if s.code == "zeek.scan"]


def row(i, action="login.fail", detail="192.0.2.77", actor="x", **marks):
    return {"id": i, "time": int(NOW) + i, "actor": actor, "action": action, "detail": detail, **marks}


def login_poll(at, *rows):
    ev = {"events": list(rows), "last_id": rows[-1]["id"] if rows else 0, "truncated": False, "untrusted": []}
    return Poll(at, "monitoring", {"events": ev})


def fails(st, at, first, n, detail="192.0.2.77"):
    """`n` failed logins (ids from `first`) read at agent time `at`; the signals the round shows."""
    return [s for s in evaluate(None, login_poll(at, *[row(first + k, detail=detail) for k in range(n)]), st)
            if s.code == "login.failures"]


# --- the defaults ----------------------------------------------------------------------------------------

def test_the_defaults_are_the_numbers_every_box_had():
    assert signals.DEFAULT_THRESHOLDS == Thresholds(10, 50, 70, 10, 5, 8, 5, 10, 3, 500, 30)
    assert (signals.SCAN_RESPONDERS, signals.SCAN_PORTS, signals.SCAN_FAILED_PCT) == (10, 50, 70)
    assert (signals.LOGIN_FAILURES, signals.LOGIN_WINDOW) == (10, 300)
    assert SignalState().th is signals.DEFAULT_THRESHOLDS and Thresholds().login_window_s == 300


def test_from_config_keeps_defaults_for_what_it_cannot_use():
    assert Thresholds.from_config(None) == Thresholds.from_config({}) == Thresholds.from_config("x") == Thresholds()
    got = Thresholds.from_config({"scan_hosts": 6, "scan_ports": "9", "scan_unanswered_percent": 101,
                                  "login_failures": True, "login_window_minutes": 0, "something_new": 3})
    assert got == Thresholds(scan_hosts=6)


# --- the scan --------------------------------------------------------------------------------------------

def test_a_lower_box_sees_a_smaller_sweep_and_the_default_does_not():
    small = origin(6, 1, 100, 100)
    assert scans(small) == []
    [s] = scans(small, Thresholds(scan_hosts=5))
    assert (s.host, s.weight, s.facts["responders"]) == (SCANNER, 5, 6)


def test_a_higher_box_ignores_a_sweep_the_default_would_see():
    sweep = origin(10, 1, 100, 100)
    assert len(scans(sweep)) == 1
    assert scans(sweep, Thresholds(scan_hosts=11)) == []
    assert scans(sweep, Thresholds(scan_hosts=10))


def test_the_port_and_the_share_thresholds_move_too():
    ports = origin(1, 30, 100, 100)
    assert scans(ports) == [] and len(scans(ports, Thresholds(scan_ports=30))) == 1
    assert scans(ports, Thresholds(scan_ports=31)) == []
    half = origin(40, 1, 100, 60)
    assert scans(half) == [] and len(scans(half, Thresholds(scan_unanswered_percent=60))) == 1
    assert scans(origin(40, 1, 100, 99), Thresholds(scan_unanswered_percent=100)) == []


# --- the failed logins -----------------------------------------------------------------------------------

def test_a_lower_box_counts_fewer_failed_logins():
    assert fails(SignalState(), 0, 1, 6) == []
    low = SignalState()
    low.th = Thresholds(login_failures=6)
    [s] = fails(low, 0, 1, 6)
    assert (s.code, s.weight, s.facts["count"]) == ("login.failures", 3, 6)


def test_a_higher_box_needs_more_failed_logins():
    st = SignalState()
    st.th = Thresholds(login_failures=12)
    assert fails(st, 0, 1, 11) == [] and len(fails(st, 30, 20, 1)) == 1


def test_the_login_window_is_the_one_set():
    for minutes, still in ((2, False), (5, True), (10, True)):
        st = SignalState()
        st.th = Thresholds(login_failures=5, login_window_minutes=minutes)
        assert fails(st, 0, 1, 4) == []
        assert (len(fails(st, 200, 10, 1)) == 1) is still        # the fifth one, 200 s after the first four


# --- a change under a running state ----------------------------------------------------------------------

def test_lowering_the_login_threshold_over_a_half_full_window_is_not_news_by_itself():
    st = SignalState()
    assert fails(st, 0, 1, 7) == []                              # seven rows: under 10
    st.th = Thresholds(login_failures=5)                         # the next fetch brings the lower number
    [s] = [x for x in evaluate(None, login_poll(30), st) if x.code == "login.failures"]
    assert s.facts["count"] == 7 and s.fresh is False            # the window is judged, but no new evidence
    [s] = fails(st, 60, 8, 1)
    assert s.facts["count"] == 8 and s.fresh is True             # the next failed login is


def test_raising_it_again_ends_the_signal_at_the_next_poll():
    st = SignalState()
    st.th = Thresholds(login_failures=5)
    assert len(fails(st, 0, 1, 6)) == 1
    st.th = Thresholds()
    assert [x for x in evaluate(None, login_poll(30), st) if x.code == "login.failures"] == []


def test_a_shorter_window_drops_the_older_failures_and_a_longer_one_does_not_bring_them_back():
    st = SignalState()
    assert fails(st, 0, 1, 6) == [] and fails(st, 150, 7, 1) == []
    st.th = Thresholds(login_failures=5, login_window_minutes=2)      # 120 s: the six at 0 s are over
    assert [x for x in evaluate(None, login_poll(160), st) if x.code == "login.failures"] == []
    st.th = Thresholds(login_failures=5, login_window_minutes=10)
    assert [x for x in evaluate(None, login_poll(170), st) if x.code == "login.failures"] == []   # they are gone
    assert len(fails(st, 180, 8, 4)) == 1                                                         # 1 + 4 now


def test_a_scan_going_on_over_a_lowered_threshold_is_seen_by_the_running_agent(tmp_path):
    fw = Firewall(tmp_path)
    a = Agent(fw)
    for i in range(6):
        fw.conn(T0 + 5 + i * 0.5, f"192.168.40.{100 + i}", 445, "S0")
    a.round(T0 + 60)
    assert a.incident() is None                                  # six hosts: below the default of ten
    a.ms.thresholds = Thresholds(scan_hosts=5)                   # what the next brain_config fetch sets
    fw.conn(T0 + 70, "192.168.40.110", 445, "S0")                # the device goes on
    a.round(T0 + 90)
    inc = a.incident()
    assert inc is not None and "zeek.scan" in inc.codes


def test_a_scan_the_default_sees_is_not_seen_by_a_box_set_higher(tmp_path):
    fw = Firewall(tmp_path)
    a = Agent(fw)
    a.ms.thresholds = Thresholds(scan_hosts=30)
    for i in range(12):
        fw.conn(T0 + 5 + i * 0.5, f"192.168.40.{100 + i}", 445, "S0")
    a.round(T0 + 60)
    a.round(T0 + 90)
    assert a.incident() is None
    a.ms.thresholds = Thresholds()
    a.round(T0 + 120)
    assert a.incident() is None                                  # what was read under the higher number is not news
    fw.conn(T0 + 125, "192.168.40.115", 445, "S0")               # the device goes on
    a.round(T0 + 150)
    assert a.incident() is not None


def test_the_model_state_hands_the_pipeline_what_the_firewall_sent():
    ms = modelcfg.ModelState()
    ms.fetch(Chan({"brain_config": {"model": None, "thresholds": {"login_failures": 7}}}))
    assert ms.thresholds.login_failures == 7


# --- evidence seen before a change opens no incident by itself ---------------------------------------------------

def timed(row_, last_at):
    return {**row_, "last_at": last_at}


@pytest.mark.parametrize("last_at", [None, 1_794_999_900])          # scans without times, and with
def test_a_sweep_seen_under_the_old_threshold_is_not_new_when_the_threshold_is_lowered(last_at):
    from swirlagent import incidents
    sweep = origin(7, 1, 100, 100)
    row_ = sweep if last_at is None else timed(sweep, last_at)
    st, book = SignalState(), incidents.Book()
    assert [s for s in evaluate(None, scan_poll(row_, at=NOW), st) if s.code == "zeek.scan"] == []
    st.th = Thresholds(scan_hosts=5)
    [s] = [s for s in evaluate(None, scan_poll(row_, at=NOW + 360), st) if s.code == "zeek.scan"]
    assert s.fresh is False
    assert book.add([s], NOW + 360) == [] and book.incidents == {}
    # the same device going on is new evidence, one more connection or minute is enough
    more = {**sweep, "conns": 101, "failed": 101}
    more = timed(more, last_at + 60) if last_at else more
    [s] = [s for s in evaluate(None, scan_poll(more, at=NOW + 420), st) if s.code == "zeek.scan"]
    assert s.fresh is True
    assert len(book.add([s], NOW + 420)) == 1


def test_a_sweep_that_grows_across_the_threshold_is_still_new_evidence():
    st = SignalState()
    assert [s for s in evaluate(None, scan_poll(timed(origin(9, 1, 90, 90), int(NOW) - 60), at=NOW), st) if s.code == "zeek.scan"] == []
    [s] = [s for s in evaluate(None, scan_poll(timed(origin(10, 1, 100, 100), int(NOW)), at=NOW + 30), st) if s.code == "zeek.scan"]
    assert s.fresh is True


def test_failed_logins_read_under_the_old_numbers_open_no_incident_when_they_are_lowered():
    from swirlagent import incidents
    st, book = SignalState(), incidents.Book()
    assert fails(st, 0, 1, 7) == []
    st.th = Thresholds(login_failures=5)
    [s] = [x for x in evaluate(None, login_poll(100), st) if x.code == "login.failures"]
    assert s.fresh is False and book.add([s], NOW) == []
    st.th = Thresholds(login_failures=5, login_window_minutes=10)
    [s] = fails(st, 150, 8, 1)
    assert s.fresh is True and len(book.add([s], NOW + 1)) == 1


def test_an_agent_whose_threshold_was_lowered_does_not_open_an_incident_from_an_old_sweep(tmp_path):
    fw = Firewall(tmp_path)
    a = Agent(fw)
    for i in range(7):
        fw.conn(T0 + 5 + i * 0.5, f"192.168.40.{100 + i}", 445, "S0")
    a.round(T0 + 60)
    a.ms.thresholds = Thresholds(scan_hosts=5)
    a.round(T0 + 420)
    a.round(T0 + 480)
    assert a.incident() is None
    fw.conn(T0 + 500, "192.168.40.120", 445, "S0")                    # the same device, going on
    a.round(T0 + 540)
    assert a.incident() is not None
