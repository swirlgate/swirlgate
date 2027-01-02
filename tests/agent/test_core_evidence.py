"""The readers of "whose evidence" live in `swirlagent.evidence`; `defense` still answers to every name it had.

Also the table the first characterization lacked: `claim_of` and `other_device` for the firewall's note and the
incident's own isolate, and the time edge of the ruling (evidence dated no later than the other device's isolation
+ `EVIDENCE_MARGIN_S` + 1 is that device's).

Addresses and MACs are invented (documentation ranges, locally administered MACs).
"""
import ast
import subprocess
import sys
from pathlib import Path

import pytest
from pipeline_fakes import Chan, incident

from swirlagent import calibration, defense, device, evidence
from swirlagent.signals import Signal

ROOT = Path(__file__).resolve().parents[2]
HOST = "192.0.2.10"
MAC = "02:00:5e:00:53:10"
MAC2 = "02:00:5e:00:53:99"
NOW = 1_795_000_000.0

MOVED = ("claim_of", "other_device", "other_why", "other_entry", "other_record", "evidence_of", "EVIDENCE_MARGIN_S",
         "OTHER_DEVICE_WHY", "VERDICT_CODES")


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    monkeypatch.setattr(device, "_NOTED", {})
    monkeypatch.setattr(device, "_READ_AT", {})
    monkeypatch.setattr(device, "_UNANSWERED", {})
    monkeypatch.setattr(device, "_CONFLICT", {})


@pytest.mark.parametrize("name", MOVED)
def test_a_moved_name_is_the_same_object_in_defense(name):
    assert getattr(defense, name) is getattr(evidence, name)


def test_the_functions_are_defined_in_evidence():
    for name in MOVED:
        obj = getattr(defense, name)
        if callable(obj):
            assert obj.__module__ == "swirlagent.evidence", name


def test_the_codes_are_what_they_were():
    assert evidence.VERDICT_CODES == ("ids.severe", "zeek.scan", "ids.spread", "ids.many", "login.failures", "ban.local")
    assert defense.FALLBACK_CODES == ("ids.severe", "ids.spread") and defense.FALLBACK_CODES is calibration.FALLBACK_CODES
    assert (evidence.EVIDENCE_MARGIN_S, evidence.OTHER_DEVICE_WHY) == (5, "its evidence is from before ")


def test_the_reports_read_the_one_evidence_function():
    """The digest and the incident report ask `evidence_of` by its old name; neither defines or recomputes it."""
    from swirlagent import digest, incident_report
    for mod in (digest, incident_report):
        tree = ast.parse(Path(mod.__file__).read_text())
        assert not [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "evidence_of"]
        imported = [(n.module, a.name) for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) for a in n.names
                    if a.name == "evidence_of"]
        assert imported == [("defense", "evidence_of")], mod.__name__
    from swirlagent.defense import evidence_of
    assert evidence_of is evidence.evidence_of


@pytest.mark.parametrize("module", ["evidence", "device", "hold", "defense", "digest", "incident_report"])
def test_each_module_can_be_the_first_one_imported(module):
    out = subprocess.run([sys.executable, "-c", f"import swirlagent.{module}"], cwd=ROOT, capture_output=True, text=True)
    assert out.returncode == 0, out.stderr


# --- claim_of and other_device ----------------------------------------------------------------------------------

def firewall(noted=None, live=(), listed=("actions", "neighbours")):
    ch = Chan({"neighbours": {"neighbours": [], **({"isolated": noted} if noted else {})},
               "actions": {"live": list(live)}})
    ch.listed = [{"name": n} for n in listed]
    return ch


def inc_at(at=NOW, acted=()):
    _, i = incident(Signal("ids.severe", HOST, 5, {"targets": ["198.51.100.7"]}), host=HOST, now=at)
    i.acted = list(acted)
    i.code_at, i.code_unsure, i.evidence_at = {"ids.severe": at}, [], at
    return i


NOTE = {"action": 7, "mac": MAC2, "since": NOW + 100.0, "until": NOW + 900.0}
ROW = {"id": 7, "kind": "isolate_device", "target": MAC2, "created_at": NOW + 100.0}


@pytest.mark.parametrize("what, ch, tie, unknown_ok, claim", [
    ("the firewall's note, the ledger holds it", firewall(NOTE, [ROW]), MAC, False,
     {"action": 7, "mac": MAC2, "since": NOW + 100.0}),
    ("the note names the device on the address now", firewall(NOTE, [ROW]), MAC2, False, None),
    ("the note, but the ledger no longer holds it", firewall(NOTE, []), MAC, False, None),
    ("no note, no own isolate", firewall(None, [ROW]), MAC, False, None),
    ("no tie in this mode and not unknown_ok", firewall(NOTE, [ROW]), None, False, None),
    ("no tie in this mode, unknown_ok", firewall(NOTE, [ROW]), None, True,
     {"action": 7, "mac": MAC2, "since": NOW + 100.0}),
    ("a note and the neighbour table not listed", firewall(NOTE, [ROW], listed=("actions",)), MAC, False, None),
])
def test_claim_of_for_the_firewalls_note(what, ch, tie, unknown_ok, claim):
    assert evidence.claim_of(ch, inc_at(), tie, unknown_ok=unknown_ok) == claim


def test_claim_of_for_the_incidents_own_running_isolate():
    own = [{"kind": "isolate_device", "target": MAC2, "by": "model", "id": 7, "at": NOW, "minutes": 30, "released": False}]
    ch = firewall(None, [ROW])
    assert evidence.claim_of(ch, inc_at(acted=own), MAC) == {"action": 7, "mac": MAC2, "since": NOW + 100.0}
    assert evidence.claim_of(ch, inc_at(acted=own), MAC2) is None            # the tie is that device itself
    assert evidence.claim_of(firewall(None, []), inc_at(acted=own), MAC) is None     # no longer running


def test_the_newest_claim_wins():
    own = [{"kind": "isolate_device", "target": MAC, "by": "model", "id": 8, "at": NOW, "minutes": 30, "released": False}]
    live = [ROW, {"id": 8, "kind": "isolate_device", "target": MAC, "created_at": NOW + 200.0}]
    got = evidence.claim_of(firewall(NOTE, live), inc_at(acted=own), "02:00:5e:00:53:77")
    assert got == {"action": 8, "mac": MAC, "since": NOW + 200.0}


@pytest.mark.parametrize("started_after_evidence, ruled", [(100.0, True), (0.0, True), (-5.0, True), (-6.0, False),
                                                           (-7.0, False), (-100.0, False)])
def test_other_device_by_the_time_of_the_evidence(started_after_evidence, ruled):
    """The incident's evidence is dated NOW: another device's
    isolation that began no more than EVIDENCE_MARGIN_S seconds before it holds the evidence (the edge is `since + 5 +
    1`: evidence at that second or later is newer, and the device on the address is acted on)."""
    note = {**NOTE, "since": NOW + started_after_evidence}
    row = {**ROW, "created_at": NOW + started_after_evidence}
    got = evidence.other_device(firewall(note, [row]), inc_at(), MAC, codes=evidence.VERDICT_CODES)
    assert (got is not None) is ruled, got


# --- the mixed case: some of the evidence is the isolated device's, the rest came after it ----------------------------

def mixed(old_at=NOW + 50.0, new_at=NOW + 300.0):
    """ids.severe dated before the other device's isolation (NOW + 100) and ids.spread after it."""
    _, i = incident(Signal("ids.severe", HOST, 5, {"targets": ["198.51.100.7"]}, at=old_at),
                    Signal("ids.spread", HOST, 5, {"inside_targets": 10, "targets": []}, at=new_at), host=HOST,
                    now=NOW + 400)
    return i


def test_a_mixed_incident_is_no_ruling_but_has_a_split_record():
    i = mixed()
    ch = firewall(NOTE, [ROW])
    seen: dict = {}
    assert evidence.other_device(ch, i, MAC, codes=evidence.VERDICT_CODES, seen=seen) is None
    assert seen["claim"] == {"action": 7, "mac": MAC2, "since": NOW + 100.0}
    assert evidence.split_record(i, seen["claim"], MAC) == {
        "mac": MAC2, "action": 7, "since": NOW + 100.0, "now": MAC, "old": ["ids.severe"], "new": ["ids.spread"]}


def test_a_ruled_incident_has_no_split_and_an_unclaimed_one_has_no_claim():
    ch = firewall(NOTE, [ROW])
    seen: dict = {}
    assert evidence.other_device(ch, mixed(NOW + 50.0, NOW + 60.0), MAC, codes=evidence.VERDICT_CODES, seen=seen) is not None
    assert evidence.split_record(mixed(NOW + 50.0, NOW + 60.0), seen["claim"], MAC) is None     # all of it is A's
    seen = {}
    evidence.other_device(ch, mixed(NOW + 200.0, NOW + 300.0), MAC, codes=evidence.VERDICT_CODES, seen=seen)
    assert evidence.split_record(mixed(NOW + 200.0, NOW + 300.0), seen["claim"], MAC) is None   # all of it is newer
    seen = {}
    assert evidence.other_device(firewall(None, []), mixed(), MAC, seen=seen) is None and seen == {"claim": None}


def test_the_split_line_says_which_part_is_whose():
    i = mixed()
    i.split = evidence.split_record(i, {"action": 7, "mac": MAC2, "since": NOW + 100.0}, MAC)
    line = evidence.evidence_of(i)
    assert MAC2 in line and "(ids.severe)" in line and "(ids.spread)" in line and f"from {MAC}" in line
    assert f"never {MAC2} as the sender of the rest" in line and f"never {MAC} as the sender of the first" in line


def test_the_split_line_ends_when_the_first_part_is_no_longer_older_than_the_isolation():
    i = mixed()
    i.split = evidence.split_record(i, {"action": 7, "mac": MAC2, "since": NOW + 100.0}, MAC)
    i.code_at["ids.severe"] = NOW + 350.0               # the same rule again, after it: no longer A's alone
    assert evidence.evidence_of(i) is None


def test_the_ruling_comes_before_the_split_line():
    i = mixed(NOW + 50.0, NOW + 60.0)
    i.split = {"mac": MAC2, "action": 9, "since": NOW + 100.0, "now": MAC, "old": ["ids.severe"], "new": ["ids.spread"]}
    i.not_done = [{"kind": "isolate_device", "target": HOST, "minutes": 30, "why": "x",
                   "other": {"mac": MAC2, "action": 7, "since": NOW + 100.0, "now": MAC}}]
    assert "isolated by action 7" in evidence.evidence_of(i) and "Part of" not in evidence.evidence_of(i)


def test_no_split_no_line():
    assert evidence.evidence_of(mixed()) is None
