"""The agent's clock step, scan freshness, release of an address and notes on large scans (the firewall's side is
in test_addon_summary.py, an end-to-end case in test_contract_chain.py). Addresses and MACs are invented."""
from __future__ import annotations

import pytest
from pipeline_fakes import Scripted
from test_decision_table import D, DST, ISOLATE, MAC, NOW, SRC, WARN, ByHost, Fw
from test_decision_and_clock_cases import owner_ms, rnd, severe
from test_release_holds_and_clock_step import BLOCK, acts, released

from swirlagent import defense, incidents, reports, signals
from swirlagent.calibration import Owner
from swirlagent.pipeline import Pipeline
from swirlagent.signals import Poll, Signal


@pytest.fixture(autouse=True)
def quiet(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))
    from swirlagent import log
    monkeypatch.setattr(log, "event", lambda *a, **k: None)
    reports.reset()
    yield
    reports.reset()


@pytest.mark.parametrize("step", [0, 60, -60, -600, 3600, -1800, -3600, -10800])
def test_a_step_either_way_keeps_the_old_test_and_acts_on_the_new_attack(step):
    """The firewall's clock steps in the round a tester is removed. Its last test alert (30 s before the removal)
    stays the tester's whatever the step; its new attack 90 s after the removal is acted on once its stamps are
    past the step's band."""
    ms = owner_ms(ByHost(WARN), testers=(SRC,))
    ch = Fw("monitoring", "brain:test", NOW - 5000, 0.0)
    p = Pipeline(ms, book=incidents.Book(), save=False, fw_offset=ch.beat)

    def alert(real_t, n):
        return Signal("ids.severe", SRC, 5, {"sids": [2019232], "count": n, "targets": [DST]}, at=ch.stamp(real_t))
    for k in range(4):
        p.book.add([alert(D - 300 + 60 * k, 3 + k)], D - 290 + 60 * k, ch.stamp(D - 290 + 60 * k))
        rnd(p, ch, D - 280 + 60 * k)
    ch.skew = step
    mark = len(ch.calls)
    p.book.add([alert(D - 30, 9)], D - 25, p._fw(D - 25))     # as a round reads it: with the offset it uses now
    ms.owner = Owner.from_config({"protected": [DST], "testers": []})
    for t in (D, D + 30, D + 60, D + 80):                  # the step is followed
        rnd(p, ch, t)
    assert [c for c, _ in ch.calls[mark:] if c in ("isolate_device", "notify")] == []
    assert p.fwclock.offset == step and p.fwclock.settled()
    # the attack goes on (a new alert every round); it is acted on once its stamps are past
    # the step's band: at once for a forward step, after about the step for a backward one (an alert stamped inside
    # the band could be from before the removal)
    for k in range(abs(step) // 30 + 6):
        p.book.add([alert(D + 90 + 30 * k, 30 + k)], D + 95 + 30 * k, p._fw(D + 95 + 30 * k))
        rnd(p, ch, D + 100 + 30 * k)
        if [c for c, _ in ch.calls[mark:] if c == "isolate_device"]:
            break
    assert [c for c, _ in ch.calls[mark:] if c == "isolate_device"] == ["isolate_device"]
    assert k * 30 <= (0 if step >= 0 or abs(step) > 900 else abs(step))     # past the cap at once


def test_a_forward_step_is_capped():
    from swirlagent import fwclock
    c = fwclock.FwClock()
    c.add(3600.0)
    assert c.uncertainty() == fwclock.FUTURE_S and not c.settled()
    c.set_offset(0)
    c.add(-600.0)
    assert c.uncertainty() == 0.0 and not c.settled()


def test_an_origin_that_leaves_the_answer_and_comes_back_is_fresh_only_if_its_scan_time_moved():
    """Once the firewall gives scans' times, the rule holds for every origin and every poll, also when the scan's
    own minutes have left the window (no time) or the origin was missing from an answer."""
    st = signals.SignalState()

    def poll(t, last_at, conns):
        row = {"origin": SRC, "responders": 12, "ports": 1, "max_responder_ports": 1, "conns": conns, "failed": conns,
               "last_at": last_at, "top_responders": [], "failed_minutes": []}
        return signals._zeek_scan(Poll(t, "defense", {"scans": {"available": True, "window_s": 600, "origins": [row]}},
                                       frozenset()), st)
    T = int(NOW)
    assert poll(NOW, T - 5, 40)[0].fresh is True
    signals._zeek_scan(Poll(NOW + 30, "defense", {"scans": {"available": True, "window_s": 600, "origins": []}},
                            frozenset()), st)                     # missing from one answer
    assert poll(NOW + 60, T - 5, 50)[0].fresh is False             # back, same scan time, more connections
    assert poll(NOW + 90, None, 60)[0].fresh is False                # its minutes left the window: no time
    assert poll(NOW + 120, T + 110, 61)[0].fresh is True           # its time moved


def test_an_address_release_does_not_hold_an_incident_opened_later_with_no_mac_known():
    """A person released the block of 192.168.10.140; in management no lease can be read, so the MAC of
    a later incident under that address is unknown: it opened after the release, so the release does not hold it (the
    address may be another device's now). An incident that was open when the release was made stays held."""
    p, ch, book = released(BLOCK, "block_ip", SRC)
    rnd(p, ch, D + 30)                                     # the release is learnt (the device: its MAC, its address)
    ch.mode = "management"                                 # no leases from here on
    for inc in book.incidents.values():
        inc.last_at = D - 2000                            # the first incident has closed
    p.model_state.model = Scripted(BLOCK)
    book.add([severe(SRC, D - 50)], D + 40)               # opened after the release, evidence from before it
    [later] = [i for i in book.incidents.values() if i.opened_at == D + 40]
    held = p._released_for(later, D + 50)
    assert SRC not in held


def test_an_incident_open_at_the_release_is_held_by_the_address():
    p, ch, book = released(BLOCK, "block_ip", SRC)
    [first] = list(book.incidents.values())
    rnd(p, ch, D + 30)
    first.device_mac = None
    assert SRC in p._released_for(first, D + 50)


def test_the_owner_is_told_when_a_scan_was_too_large_to_list_every_host(monkeypatch):
    """A cut responder list with protected hosts configured: every message and report about the incident says protected hosts may be among the hosts not listed."""
    p = Pipeline(owner_ms(Scripted(WARN)), book=incidents.Book(), save=False)
    ch = Fw("monitoring", "brain:test", NOW - 5000)
    p.book.add([Signal("zeek.scan", SRC, 5, {"responders": 40000, "failed": 40000, "conns": 40000, "targets": [],
                                             "protected_unknown": True}, at=NOW - 5)], NOW - 3)
    rnd(p, ch, NOW)
    texts = [n["text"] for n in ch.told("notify")] + [r["body"] for r in ch.told("report")]
    assert any(defense.PROTECTED_UNKNOWN_NOTE in t for t in texts)



def test_an_older_firewall_without_scan_times_keeps_count_growth_as_fresh():
    """A firewall that never gives scans' times (no `last_at` at all): growth of its counts (connections,
    responders, ports) is what is new."""
    st = signals.SignalState()

    def poll(t, conns, responders):
        row = {"origin": SRC, "responders": responders, "ports": 1, "max_responder_ports": 1, "conns": conns,
               "failed": conns, "top_responders": []}
        return signals._zeek_scan(Poll(t, "defense", {"scans": {"available": True, "window_s": 600, "origins": [row]}},
                                       frozenset()), st)
    assert poll(NOW, 40, 12)[0].fresh is True and st.scan_timed is False
    assert poll(NOW + 30, 40, 12)[0].fresh is False                   # read again
    assert poll(NOW + 60, 40, 14)[0].fresh is True                    # two more hosts, same connections count
