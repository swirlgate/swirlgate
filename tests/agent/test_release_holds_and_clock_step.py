"""What a person's release holds (the same device under another address or another kind of action) and the
agent's clock step (the firewall's side is in test_addon_summary.py and test_brain.py, the end-to-end cases in
test_contract_chain.py). Addresses and MACs are invented."""
from __future__ import annotations

import pytest
from pipeline_fakes import Scripted
from test_decision_table import D, ISOLATE, MAC, NOW, OTHER_MAC, SRC, ByHost, Fw
from test_decision_and_clock_cases import owner_ms, rnd, severe

from swirlagent import incidents, reports
from swirlagent.calibration import Owner
from swirlagent.pipeline import Pipeline
from swirlagent.signals import Poll, Signal

BLOCK = {"verdict": "real", "severity": "urgent", "summary": "It attacks.", "reasons": ["x"], "mode": "defense",
         "actions": [{"kind": "block_ip", "target": SRC, "minutes": 30, "reason": "x"}]}
V6 = "2001:db8::8c"


@pytest.fixture(autouse=True)
def quiet(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))
    from swirlagent import log
    events: list = []
    monkeypatch.setattr(log, "event", lambda name, **k: events.append((name, k)))
    reports.reset()
    yield events
    reports.reset()


def released(answer, kind, target, host=SRC, leases=None):
    """A device's incident whose action (`kind` `target`) a person released at D; a retry of its triage is due."""
    ms = owner_ms(ByHost(answer), protected=())
    ch = Fw("defense", "brain:test", NOW - 5000)
    if leases is not None:
        ch.results["leases"] = leases
    book = incidents.Book()
    p = Pipeline(ms, book=book, save=False)
    [inc] = book.add([severe(host, D - 100)], D - 90)
    inc.acted = [{"id": 103, "kind": kind, "target": target, "minutes": 30, "at": D - 80, "by": "model",
                  "released": False}]
    inc.triaged_score, inc.verdict = inc.score, {"no_model": True}
    inc.failures, inc.failed_at, inc.first_failed_at = 1, D - 400, D - 400
    ch.recent.append({"id": 103, "kind": kind, "target": target, "released_at": int(D), "released_by": "admin"})
    return p, ch, book


def acts(ch):
    return [(c, a.get("mac") or a.get("address")) for c, a in ch.calls if c in ("isolate_device", "block_ip")]


def test_a_released_block_holds_the_isolate_of_the_same_device():
    """A person released the block of the device's address; a later look wants its MAC isolated, on the same
    evidence: held."""
    p, ch, _ = released(ISOLATE, "block_ip", SRC)
    rnd(p, ch, D + 30)
    assert acts(ch) == []


def test_a_released_isolate_holds_the_block_of_its_address():
    p, ch, _ = released(BLOCK, "isolate_device", MAC)
    rnd(p, ch, D + 30)
    assert acts(ch) == []


def test_the_same_device_under_another_address_is_held_too():
    """The device's IPv6 address is another incident with no release of its own; its evidence from before the
    release does not isolate the MAC the person released."""
    p, ch, book = released(ISOLATE, "isolate_device", MAC)
    rnd(p, ch, D + 30)                                   # the release is learnt
    ch.results["leases"] = {"leases": [{"mac": MAC, "ip": V6, "hostname": "a"}], "untrusted": ["leases[].hostname"]}
    p.model_state.model = Scripted(ISOLATE)              # (whatever the packet: the model wants the MAC isolated)
    book.add([severe(V6, D - 50)], D + 40)               # its IPv6 address, evidence from before the release
    rnd(p, ch, D + 60)
    assert acts(ch) == []


def test_the_same_device_attacks_again_under_another_address():
    p, ch, book = released(ISOLATE, "isolate_device", MAC)
    rnd(p, ch, D + 30)
    ch.results["leases"] = {"leases": [{"mac": MAC, "ip": V6, "hostname": "a"}], "untrusted": ["leases[].hostname"]}
    p.model_state.model = Scripted(ISOLATE)
    book.add([severe(V6, D + 50)], D + 55)               # new evidence, after the release
    rnd(p, ch, D + 60)
    assert acts(ch) == [("isolate_device", MAC)]


def test_a_device_that_takes_the_released_address_later_does_not_inherit_the_release():
    """The released block was of 192.168.10.140 when it was the first device's; another device (another MAC) has
    the address now: its own attack is acted on."""
    p, ch, book = released(BLOCK, "block_ip", SRC)
    rnd(p, ch, D + 30)
    ch.results["leases"] = {"leases": [{"mac": OTHER_MAC, "ip": SRC, "hostname": "b"}],
                            "untrusted": ["leases[].hostname"]}
    for inc in book.incidents.values():
        inc.last_at = D - 2000                          # the first device's incident has closed
    # (its evidence from before the release: only the MAC tells it is another device, not newer evidence)
    book.add([severe(SRC, D - 50)], D + 55)
    p.model_state.model = Scripted(BLOCK)
    rnd(p, ch, D + 60)
    assert ("block_ip", SRC) in acts(ch)


def test_a_removed_testers_alert_from_before_the_removal_stays_its_during_a_clock_step():
    """The firewall's clock steps +60 s; the round that sees the tester removed still uses the old offset; its test
    alert stamped 30 s before the removal (firewall clock) is not new against the removal."""
    samples = iter([0.0, 0.0, 60.0, 60.0, 60.0, 60.0])
    ms = owner_ms(ByHost(ISOLATE), protected=(), testers=(SRC,))
    ch = Fw("defense", "brain:test", NOW - 5000)
    p = Pipeline(ms, book=incidents.Book(), save=False, fw_offset=lambda: next(samples, 60.0))
    rnd(p, ch, NOW - 60)
    rnd(p, ch, NOW - 30)
    ms.owner = Owner.from_config({"protected": [], "testers": []})      # removed in the round of the step
    p.book.add([severe(SRC, NOW + 60 - 30)], NOW, NOW + 60)             # firewall time: 30 s before the removal
    rnd(p, ch, NOW)
    rnd(p, ch, NOW + 30)
    inc = next(i for i in p.book.incidents.values() if i.host == SRC)
    assert inc.tester and ch.told("isolate_device") == []


def test_a_failed_mode_get_before_a_change_keeps_what_the_round_confirmed(quiet):
    """The firewall did not answer the `mode_get` before a raise: the change goes ahead on the last known mode, and what the round had confirmed (a defense the firewall ended) is not undone."""
    from swirlagent.channel import ChannelDown
    p = Pipeline(owner_ms(ByHost(ISOLATE)), book=incidents.Book(), save=False)
    ch = Fw("monitoring", "brain:test", NOW - 5000)
    gets = {"n": 0}
    orig = ch.call

    def flaky(tool, args=None):
        if tool == "mode_get":
            gets["n"] += 1
            if gets["n"] == 2:
                raise ChannelDown("no answer")
        return orig(tool, args)
    ch.call = flaky
    p.book.add([severe(SRC, NOW - 5)], NOW - 3)
    rnd(p, ch, NOW)
    assert gets["n"] >= 2 and p._confirmed is True
