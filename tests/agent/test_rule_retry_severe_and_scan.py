"""The fallback rule fires on a severe alert with a spread or with a scan. A refused attempt on an incident whose
breadth is a scan is dated and retried by that scan's evidence too, not only by a spread's."""
from __future__ import annotations

from test_decision_table import D, DST, MAC, NOW, SRC
from test_decision_and_clock_cases import owner_ms, rnd, severe
from test_rule_retry_latch import Ceiling, quiet  # noqa: F401  (fixture)

from swirlagent import incidents
from swirlagent.pipeline import Pipeline
from swirlagent.signals import Signal


def scan(at, n=200):
    return Signal("zeek.scan", SRC, 5, {"responders": 40, "ports": n, "max_responder_ports": n, "conns": 400,
                                        "failed": n + 180, "targets": [DST]}, at=at)


def refused_raise():
    ch = Ceiling("management", "brain:test", NOW - 5000)
    p = Pipeline(owner_ms(None), book=incidents.Book(), save=False)
    p.book.add([severe(SRC, D - 5, targets=(DST,), count=8), scan(D - 4)], D - 3)
    rnd(p, ch, D)
    assert ch.told("isolate_device") == []
    inc = next(iter(p.book.incidents.values()))
    assert inc.rule_pending is not None and inc.rule_pending["rule"] != "protected"
    return p, ch, inc


def test_the_pending_attempt_is_dated_by_the_scan_too():
    p, ch, inc = refused_raise()
    assert inc.rule_pending["at"] >= inc.code_at["zeek.scan"] + 1


def test_only_new_scan_evidence_after_the_cause_is_gone_retries_the_rule():
    p, ch, inc = refused_raise()
    ch.ceiling = "defense"
    for k in range(4):
        t = D + 60 + 20 * k
        p.book.add([scan(t - 2, 200 + 30 * k)], t - 1)         # no new severe alert, no spread: only the scan goes on
        rnd(p, ch, t)
    assert [a["mac"] for a in ch.told("isolate_device")] == [MAC]

