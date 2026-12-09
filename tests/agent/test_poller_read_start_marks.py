"""The dating of the `mode_get` sample, a late verdict for a device the rule already isolated, and the protected
list as it is at the moment of a message. Addresses and MACs are invented."""
from __future__ import annotations

import pytest
from test_decision_table import D, DST, NOW, SRC, WARN, ByHost, Fw
from test_decision_and_clock_cases import owner_ms, severe

from swirlagent import incidents, reports
from swirlagent.pipeline import Pipeline
from swirlagent.signals import Poll


@pytest.fixture(autouse=True)
def quiet(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))
    events: list = []
    from swirlagent import log
    monkeypatch.setattr(log, "event", lambda name, **k: events.append((name, k)))
    reports.reset()
    yield events
    reports.reset()


# --- the mode_get sample is dated at the call, not at the round's start --------------------------------------

def test_a_slow_round_with_a_steady_firewall_clock_makes_no_step(quiet):
    """Each round's reads take 3.5 s before the pipeline sees the poll; the firewall's clock equals the agent's.
    The `mode_get` sample is dated from the call, not from when the pipeline took the round (after the reads,
    +3-4 s): otherwise three such rounds would agree on a phantom step and a band."""
    mono = [1000.0]
    ms = owner_ms(ByHost(WARN))
    ch = Fw("defense", "brain:test", NOW - 5000)
    p = Pipeline(ms, book=incidents.Book(), save=False, clock=lambda: mono[0])
    for k in range(12):
        at = D + 30 * k
        started = mono[0]
        mono[0] += 3.5                                   # the round's reads (alerts, events, scans, counters)
        ch.clock = at + 3.5                              # the firewall's clock when `mode_get` answers: the same
        p.book.add([severe(SRC, at - 1, targets=("192.168.10.31",))], at)
        p.on_poll(ch, Poll(at - 30, ch.mode, {}, frozenset()), Poll(at, ch.mode, {}, frozenset(), started=started))
        mono[0] += 26.5
    assert "mode_get" in [c for c, _ in ch.calls]
    assert [n for n, _ in quiet if n == "firewall_clock_step"] == []
    assert p.fwclock.offset == 0 and p.book.steps == [] and p.book.big == [] and incidents.BANDS == []


def test_the_poller_marks_when_the_rounds_reads_began():
    from pipeline_fakes import Chan
    from swirlagent import monitor
    import time
    before = time.monotonic()
    cur = monitor.Poller().poll_once(Chan({}), "management", NOW)
    assert isinstance(cur.started, float) and before <= cur.started <= time.monotonic()


# --- a late verdict for the device the rule already re-isolated ----------------------------------------------

def _rule_isolated(running=True):
    from test_decision_table import MAC
    i = incidents.Incident("20251201-035", SRC, D, D)
    i.codes = {"ids.severe": 5}
    i.acted = [{"id": 69, "kind": "isolate_device", "target": MAC, "minutes": 30, "at": D, "by": "calibration",
                "released": not running, "reason": "x"}]
    return i


def test_a_late_verdict_for_the_device_the_incident_isolated_is_covered_not_unknown():
    """Static device (no lease), gone from the neighbour table, re-isolated by the rule (action running): the model's
    late isolate of its MAC is "already covered" (nothing for a person), not "not a device this incident saw"."""
    from test_decision_table import ISOLATE, MAC
    from swirlagent import defense
    i = _rule_isolated()
    [d] = defense.decide(i, ISOLATE, "defense", listed={"isolate_device", "block_ip"}, running={MAC})
    assert not d.go and d.why.startswith("already covered")
    assert defense.covered_or_spared({"kind": "isolate_device", "target": MAC, "why": d.why})
    # the action has run out: the device is still one this incident saw: the isolate goes ahead
    [d] = defense.decide(_rule_isolated(running=False), ISOLATE, "defense", listed={"isolate_device"}, running=set())
    assert d.go


def test_through_the_pipeline_no_urgent_asks_a_person_to_isolate_what_is_isolated():
    from test_decision_table import ISOLATE, MAC
    from pipeline_fakes import Scripted
    ms = owner_ms(Scripted(ISOLATE))
    ch = Fw("defense", "brain:test", NOW - 5000)
    ch.results["leases"] = {"leases": [], "untrusted": []}          # a static address: no lease, no neighbour row
    p = Pipeline(ms, book=incidents.Book(), save=False)
    p.book.add([severe(SRC, D - 5, targets=("192.168.10.31",))], D - 3)
    inc = next(iter(p.book.incidents.values()))
    inc.acted = [{"id": 69, "kind": "isolate_device", "target": MAC, "minutes": 30, "at": D - 20, "by": "calibration",
                  "released": False, "reason": "x"}]
    ch.recent = []
    from test_decision_and_clock_cases import rnd
    rnd(p, ch, D)
    texts = [n["title"] + " " + n["text"] for n in ch.told("notify")]
    assert not [t for t in texts if "a person should" in t and MAC in t], texts
    assert not [t for t in texts if "not a device this incident saw" in t], texts


# --- the text follows the protected list as it is at that moment -------------------------------------------

@pytest.mark.parametrize("entry", ["mac", "addr"])
@pytest.mark.parametrize("mode", ["defense", "monitoring"])
def test_a_host_taken_off_the_protected_list_during_the_call_is_never_called_protected(entry, mode):
    """The shape: protected (by MAC or address), it attacks, the entry is removed while the model looks. Nothing is
    done for its old evidence (it stays the protected host's), and no message calls it "a protected host" any more."""
    from test_decision_table import ISOLATE, MAC
    from pipeline_fakes import Scripted
    from swirlagent.calibration import Owner
    from test_decision_and_clock_cases import rnd

    class Removing(Scripted):
        def chat(self, *a, **k):
            ms.owner = Owner.from_config({"protected": [DST], "testers": []})
            ms.owner_since = D + 2
            return super().chat(*a, **k)
    ms = owner_ms(Removing(ISOLATE), protected=(DST, MAC if entry == "mac" else SRC))
    ch = Fw(mode, "brain:test", NOW - 5000)
    p = Pipeline(ms, book=incidents.Book(), save=False)
    p.book.add([severe(SRC, D - 5, targets=("192.168.10.31",))], D - 3)
    for t in (D, D + 30, D + 60):
        rnd(p, ch, t)
    assert ch.told("isolate_device") == []
    texts = [n["title"] + " " + n["text"] for n in ch.told("notify")] + [r["body"] for r in ch.told("report")]
    assert not [t for t in texts if "is a protected host" in t or "a protected host ([actions] protected)" in t], texts


# --- test isolation --------------------------------------------------------------------------------

def test_isolation_a_previous_tests_bands_are_gone_1():
    incidents.BANDS.append((0.0, 1e12))
    incidents.ARRIVED[1.0] = 1.0
    incidents.BIG.append(1.0)


def test_isolation_a_previous_tests_bands_are_gone_2():
    assert incidents.BANDS == [] and incidents.ARRIVED == {} and incidents.BIG == []
