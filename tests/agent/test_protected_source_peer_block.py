"""A protected host that calls a command server, through the whole pipeline: the verdict's `block_ip` of the outside
address raises defense and is carried out when the model's level may close a path; the host itself is never touched;
below that level, and for an address the evidence does not show, nothing is raised. Addresses are invented."""
from __future__ import annotations

import pytest
from pipeline_fakes import Scripted
from test_decision_and_clock_cases import owner_ms, rnd, severe
from test_decision_table import D, MAC, NOW, SRC, Fw

from swirlagent import incidents, reports
from swirlagent.pipeline import Pipeline

PEER, STRANGER = "198.51.100.7", "203.0.113.9"


@pytest.fixture(autouse=True)
def quiet(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))
    from swirlagent import log
    monkeypatch.setattr(log, "event", lambda name, **k: None)
    reports.reset()
    yield
    reports.reset()


def verdict(*actions):
    return {"verdict": "real", "severity": "urgent", "summary": "It calls a command server.", "reasons": ["severe alerts"],
            "mode": "defense", "actions": list(actions)}


def block(target):
    return {"kind": "block_ip", "target": target, "minutes": 30, "reason": "a command server"}


def run(answer, level="full", mode="monitoring", protected=(SRC,)):
    ch = Fw(mode, "brain:test", NOW - 5000)
    p = Pipeline(owner_ms(Scripted(answer), protected=protected), book=incidents.Book(), save=False)
    p.model_state.level = level
    p.book.add([severe(SRC, D - 5, count=8)], D - 3)
    inc = next(iter(p.book.incidents.values()))
    inc.peers = [PEER]                      # what the firewall's evidence listed as the host's outside peer
    rnd(p, ch, D)
    return ch, inc


def raises(ch):
    return [a for t, a in ch.calls if t == "mode_set" and a["mode"] == "defense"]


def test_the_address_is_blocked_and_defense_raised_for_it_and_not_put_back():
    ch, inc = run(verdict(block(PEER)))
    assert [a["address"] for a in ch.told("block_ip")] == [PEER]
    assert len(raises(ch)) == 1 and ch.mode == "defense"
    assert ch.told("isolate_device") == []
    assert [a["kind"] for a in inc.acted] == ["block_ip"]


def test_the_owner_hears_of_it_as_urgent():
    ch, _ = run(verdict(block(PEER)))
    assert [n for n in ch.told("notify") if n["severity"] == "urgent"]


def test_in_defense_already_it_is_blocked_without_another_raise():
    ch, _ = run(verdict(block(PEER)), mode="defense")
    assert [a["address"] for a in ch.told("block_ip")] == [PEER] and raises(ch) == []


def test_by_its_mac_alone_the_host_is_protected_the_same_way():
    ch, _ = run(verdict(block(PEER)), protected=(MAC,))
    assert [a["address"] for a in ch.told("block_ip")] == [PEER]
    assert ch.told("isolate_device") == []


@pytest.mark.parametrize("answer", [
    verdict(block(STRANGER)),                                                          # no peer of the host
    verdict(block(SRC)),                                                               # the protected host itself
    verdict({"kind": "isolate_device", "target": MAC, "minutes": 30, "reason": "r"}),
    verdict({"kind": "block_pair", "target": SRC, "outside": PEER, "minutes": 30, "reason": "r"}),
])
def test_anything_else_of_a_protected_source_raises_nothing_and_does_nothing(answer):
    ch, inc = run(answer)
    assert raises(ch) == [] and ch.mode == "monitoring"
    assert ch.told("block_ip") == ch.told("isolate_device") == [] and inc.acted == []


def test_below_the_level_of_a_path_nothing_is_raised_and_the_report_says_why():
    ch, inc = run(verdict(block(PEER)), level="judges")
    assert raises(ch) == [] and ch.told("block_ip") == []
    ch, inc = run(verdict(block(PEER)), level="judges", mode="defense")
    assert ch.told("block_ip") == []
    assert any("closing one path needs full" in e["why"] for e in inc.not_done)


def test_the_host_itself_is_refused_beside_the_address_that_is_blocked():
    ch, inc = run(verdict(block(PEER), {"kind": "isolate_device", "target": MAC, "minutes": 30, "reason": "r"}))
    assert [a["address"] for a in ch.told("block_ip")] == [PEER] and ch.told("isolate_device") == []


def test_a_host_that_is_not_protected_gets_no_such_block():
    ch, inc = run(verdict(block(PEER)), protected=("192.168.10.131",))
    assert ch.told("block_ip") == []
