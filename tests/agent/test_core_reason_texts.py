"""The words of the agent's decision path, pinned word for word (a reference for changes to
`swirlagent/defense.py`, not a statement of what is right).

A not-done reason is a string, and predicates read it by prefix or by equality: `person_should`, `covered_or_spared`,
`mode_gated`, `undone_cause`, `refusal_kind`. Changing one word, or moving a constant, changes who is told. So:

1. every text constant, word for word;
2. one table: for every reason text, what each predicate says (the table a typed `kind` on the entry must reproduce);
3. the full lines of the messages to the person: the "NOT isolated ... a person should isolate it" headline, the "whose
   evidence" lines (`other_why`, `evidence_of`), the put-back sentences, the protected-source line, the held line;
4. the lines `act_on_verdict` returns and the order of the calls it makes on the firewall.

Where today's behaviour looks wrong it is pinned anyway.
Addresses and MACs are invented (documentation ranges, locally administered MACs).
"""
import time

import pytest
from pipeline_fakes import Chan, incident

from swirlagent import calibration, defense, device, verdicts
from swirlagent.signals import Signal

HOST = "192.0.2.10"
MAC = "02:00:5e:00:53:10"
MAC2 = "02:00:5e:00:53:99"
TARGET = "198.51.100.7"
NOW = 1_795_000_000.0
CLAIM = {"mac": MAC2, "action": 7, "since": NOW}


@pytest.fixture(autouse=True)
def _utc(monkeypatch):
    """`when_text` writes local time: the golden lines are read in UTC."""
    monkeypatch.setenv("TZ", "UTC")
    time.tzset()
    yield
    monkeypatch.undo()
    time.tzset()


@pytest.fixture(autouse=True)
def _clean_conflict(monkeypatch):
    monkeypatch.setattr(device, "_CONFLICT", {})


def inc(mac=True, host=HOST):
    facts = {"targets": [TARGET], **({"mac": MAC} if mac else {})}
    return incident(Signal("ids.severe", host, 5, facts), host=host)[1]


def entry(kind="isolate_device", target=MAC, why="x"):
    return {"kind": kind, "target": target, "minutes": 30, "why": why}


# --- the text constants ----------------------------------------------------------------------------------------

CONSTANTS = {
    (defense, "NOT_SEEN"): "not a device this incident saw",
    (defense, "COVERED"): "already covered by a running action",
    (defense, "PERSON_RELEASED"): "a person released it for this incident: not started again while it would have run",
    (defense, "HELD_WHY"): "held by the brain: ",
    (defense, "LIMIT_WHY"): "the firewall's hourly action limit was reached: no more actions this hour",
    (defense, "NOT_GRANTED_WHY"): "is not granted to the brain right now",
    (defense, "NO_MAC_WHY"): "its MAC is not known ",
    (defense, "NO_MAC_THEN"): "its MAC was not known when the brain tried",
    (defense, "OTHER_DEVICE_WHY"): "its evidence is from before ",
    (defense, "DEVICE_ISOLATED"): "its device {mac} is isolated: an inside device is isolated, not blocked as well",
    (defense, "REFUSED_BY"): "refused by the firewall ({})",
    (defense, "REFUSED_PREFIX"): "refused by the firewall (",
    (defense, "NOTIFY_ONLY_WHY"): 'the rule only notifies ([brain] fallback = "notify")',
    (defense, "NOT_DONE_TAIL"): "a person should isolate it",
    (defense, "OTHER_TAIL"): "a person should look at it",
    (defense, "PATH_TAIL"): "a person should block it, or isolate the device",
    (defense, "NOT_A_PATH"): "not a path of this incident: ",
    (defense, "PAIR_WITH_ISOLATE"): "already covered: the same verdict isolates its device, and one device gets one action",
    (defense, "OUTSIDE_SPARED"): {
        calibration.TESTER_WHY: "its outside end is a declared tester ([actions] testers): never a target",
        calibration.PROTECTED_WHY: "its outside end is a protected host ([actions] protected): never a target"},
    (defense, "PATH_SPARED_WHY"): {
        "protected": "one of its two ends is protected ([actions] protected, or an address the box itself needs), so the "
                     "firewall refused it",
        "tester": "one of its two ends is a declared tester ([actions] testers), so the firewall refused it"},
    (defense, "HELD_TAIL"): ": nothing more to do while it runs.",
    (defense, "CEILING_HELD"): "[brain] may_enter is ",
    (defense, "MAY_ENTER_REFUSED"): "the brain may not enter ",
    (defense, "MODEL_REASON"): "the model's verdict",
    (calibration, "TESTER_WHY"): "a declared tester ([actions] testers): the brain reports it and never acts against it",
    (calibration, "PROTECTED_WHY"): "a protected host ([actions] protected): never a target",
    (verdicts, "HELD"): "not raised: ",
    (verdicts, "LOWER_HELD"): "not lowered: ",
    (verdicts, "NO_MODEL_SET"): "no model is set",
    (verdicts, "NO_PROBE"): "the model did not answer (its last probe failed)",
    (verdicts, "NO_PROPOSAL"): "the brain's verdict proposed no action",
    (verdicts, "OVER_LIMIT"): "the hourly triage limit was reached",
}


@pytest.mark.parametrize("module, name", list(CONSTANTS), ids=[f"{m.__name__.split('.')[-1]}.{n}" for m, n in CONSTANTS])
def test_the_text_constant_word_for_word(module, name):
    assert getattr(module, name) == CONSTANTS[(module, name)]


def test_the_two_pairs_of_texts_that_are_built_from_one_another():
    assert defense.REFUSED_PREFIX == defense.REFUSED_BY.split("{")[0]
    assert defense.not_granted_why("isolate_device") == "isolate_device is not granted to the brain right now"


def test_the_gates_and_the_checks_texts():
    assert defense.CUT_NOTE.startswith("The firewall's alert read was cut when this was seen")
    assert defense.ACTIONS_PER_VERDICT == 3 and defense.MIN_MINUTES == 5 and defense.MAX_MINUTES == 240


# --- what each predicate says about each reason text -------------------------------------------------------------
# (the why, person_should, covered_or_spared, mode_gated, undone_cause with no MAC for the device, undone_cause with
# one, undone_cause with limit=True and no MAC)

OTHER_WHY = defense.other_why(CLAIM, None)
REASONS = [
    (defense.NOT_SEEN + " (its MAC is not in the signals, the host's lease or the neighbour table)",
     False, False, False, "no_mac", None, "no_mac"),
    (defense.COVERED, False, True, False, None, None, None),
    (defense.PERSON_RELEASED, False, True, False, None, None, None),
    (defense.HELD_WHY + "a person's decision", False, True, False, None, None, None),
    (defense.LIMIT_WHY, True, False, False, None, None, None),
    (defense.not_granted_why("isolate_device"), True, False, False, "not_granted", "not_granted", "not_granted"),
    (defense.NO_MAC_WHY + "for sure: two devices claim this address", True, False, False, "no_mac", "no_mac", "no_mac"),
    (defense.NO_MAC_THEN, False, False, False, None, None, None),
    (OTHER_WHY, True, False, False, "other_device", "other_device", "other_device"),
    ("the mode is monitoring, not defense", False, False, True, None, None, None),
    ("the mode is management, not defense", False, False, True, None, None, None),
    (defense.REFUSED_BY.format("limit"), True, False, False, None, None, "limit"),
    (defense.REFUSED_BY.format("tester"), False, True, False, None, None, None),
    (defense.REFUSED_BY.format("protected"), False, True, False, None, None, None),
    (defense.REFUSED_BY.format("engine"), True, False, False, "refused", "refused", "refused"),
    (defense.REFUSED_BY.format("group"), True, False, False, "refused", "refused", "refused"),
    (calibration.TESTER_WHY, False, True, False, None, None, None),
    (calibration.PROTECTED_WHY, False, True, False, None, None, None),
    (defense.NOTIFY_ONLY_WHY, True, False, False, None, None, None),
    (defense.DEVICE_ISOLATED.format(mac=MAC), False, True, False, None, None, None),
    (defense.PAIR_WITH_ISOLATE, False, True, False, None, None, None),
    *((why, False, True, False, None, None, None) for why in defense.OUTSIDE_SPARED.values()),
    (defense.NOT_A_PATH + "its inside end is not the address of the incident's host", False, False, False, None, None, None),
    ("something nobody wrote a predicate for", False, False, False, None, None, None),
    ("", False, False, False, None, None, None),
]


@pytest.mark.parametrize("row", REASONS, ids=[r[0][:48] or "empty" for r in REASONS])
def test_what_every_predicate_says_about_a_reason(row):
    why, should, spared, gated, cause_none, cause_mac, cause_limit = row
    e = entry(why=why)
    assert defense.person_should(e) is should
    assert defense.covered_or_spared(e) is spared
    assert defense.mode_gated(e) is gated
    assert defense.undone_cause([e]) == cause_none
    assert defense.undone_cause([e], MAC) == cause_mac
    assert defense.undone_cause([e], None, True) == cause_limit


def test_a_not_done_entry_without_a_why_or_a_kind_is_handled_by_every_predicate():
    for e in ({}, {"kind": "isolate_device"}, {"why": None}, {"why": 5}):
        assert not defense.person_should(e) and not defense.covered_or_spared(e) and not defense.mode_gated(e)
        assert defense.undone_cause([e]) is None


def test_the_cause_of_an_entry_that_is_not_an_isolate_is_none_and_the_first_cause_wins():
    assert defense.undone_cause([entry("block_ip", TARGET, defense.not_granted_why("block_ip"))]) is None
    first = [entry(why=defense.REFUSED_BY.format("engine")), entry(why=defense.not_granted_why("isolate_device"))]
    assert defense.undone_cause(first) == "refused"
    assert defense.undone_cause(first[::-1]) == "not_granted"


def test_the_not_seen_cause_depends_on_whether_the_device_has_a_mac():
    """Not a defect: a retry has something to wait for only while the host has no MAC (the tie may come). When the host's
    MAC is known, a MAC the model named that the incident never saw does not become the incident's by waiting, so
    there is no cause to latch; and it is nobody's job in both cases, which is what `person_should` says."""
    e = entry(why=defense.NOT_SEEN + " (x)")
    assert defense.undone_cause([e], None) == "no_mac" and defense.undone_cause([e], MAC) is None
    assert defense.person_should(e) is False


@pytest.mark.parametrize("text, kind", [
    ("action 5 already covers 02:00:5e:00:53:10", "covered"),
    ("ACTION 5 ALREADY COVERS x", "covered"),
    ("the target is a declared tester", "tester"),
    ("protected host", "protected"),
    ("the ceiling for the brain is 60", "lifetime"),
    ("max_action_minutes", "lifetime"),
    ("actions_per_hour reached", "limit"),
    ("only 20 places an hour", "limit"),
    ("the brain group does not grant it", "group"),
    ("no brain is paired", "group"),
    ("not in the running configuration", "group"),
    ("turned down", "refusals"),
    ("??", "engine"),
    ("", "engine"),
])
def test_the_firewalls_refusal_as_one_word(text, kind):
    assert defense.refusal_kind(text) == kind


@pytest.mark.parametrize("text, kind", [
    ("action 5 already covers it, a declared tester too", "covered"),
    ("declared tester and protected", "tester"),
    ("protected and ceiling", "protected"),
    ("ceiling and actions_per_hour", "lifetime"),
    ("actions_per_hour and does not grant", "limit"),
    ("does not grant and turned down", "group"),
])
def test_the_order_in_which_a_refusal_text_is_read(text, kind):
    """Not a defect: the firewall's refusals each carry one reason, and a text that names two is read for the first in
    this order, which puts the reasons that are a person's no (a tester, a protected host) before the limits a person
    can lift. The order is the contract; a text that mentions another reason in passing is not one the firewall writes."""
    assert defense.refusal_kind(text) == kind


# --- the lines for the person --------------------------------------------------------------------------------------------

@pytest.mark.parametrize("what, e, rule, alone, line", [
    ("a MAC that is not the incident's own: the address is left off", entry(target=MAC2, why="the mode is monitoring, not defense"), False, True,
     "NOT isolated 02:00:5e:00:53:99: the mode is monitoring, where the brain may not act — a person should isolate it"),
    ("the same for a rule: the address goes with it", entry(target=MAC2, why="the mode is monitoring, not defense"), True, True,
     "NOT isolated 02:00:5e:00:53:99 (address 192.0.2.10): the rule could not act: the mode is monitoring, where the "
     "brain may not act — a person should isolate it"),
    ("the incident's own MAC", entry(why="x"), False, True,
     "NOT isolated 02:00:5e:00:53:10 (address 192.0.2.10): x — a person should isolate it"),
    ("a block", entry("block_ip", TARGET, "x"), False, True, "NOT blocked 198.51.100.7: x — a person should isolate it"),
    ("an address as the target of an isolate", entry(target=HOST, why="x"), False, True,
     "NOT isolated 192.0.2.10: x — a person should isolate it"),
    ("a target that is neither", entry(target="evil name", why="x"), False, True,
     "NOT isolated a target the brain could not use: x — a person should isolate it"),
    ("the hourly limit, in the owner's words", entry(why=defense.LIMIT_WHY), False, True,
     "NOT isolated 02:00:5e:00:53:10 (address 192.0.2.10): the hourly action limit was reached — a person should isolate it"),
    ("a firewall refusal", entry(why=defense.REFUSED_BY.format("engine")), False, True,
     "NOT isolated 02:00:5e:00:53:10 (address 192.0.2.10): the firewall refused it (engine) — a person should isolate it"),
    ("not granted", entry(why=defense.not_granted_why("isolate_device")), False, True,
     "NOT isolated 02:00:5e:00:53:10 (address 192.0.2.10): isolate_device is not granted to the brain right now — a person should isolate it"),
    ("not seen", entry(target=MAC2, why=defense.NOT_SEEN + " (its MAC is not in the signals)"), False, True,
     "NOT isolated 02:00:5e:00:53:99: not a device this incident saw (its MAC is not in the signals) — a person should isolate it"),
    ("the evidence is another device's: a person should LOOK", entry(target=HOST, why=OTHER_WHY), False, True,
     f"NOT isolated 192.0.2.10: {OTHER_WHY} — a person should look at it"),
])
def test_the_not_isolated_headline_word_for_word(what, e, rule, alone, line):
    assert defense.undone_headline(inc(), e, rule, alone) == line


def test_the_headline_leaves_the_address_off_when_the_message_names_another_mac_too():
    e = entry(why="x")
    assert defense.undone_headline(inc(mac=False), e, False, True) == \
        "NOT isolated 02:00:5e:00:53:10 (address 192.0.2.10): x — a person should isolate it"
    assert defense.undone_headline(inc(mac=False), e, False, False) == "NOT isolated 02:00:5e:00:53:10: x — a person should isolate it"


@pytest.mark.parametrize("why", [defense.COVERED, defense.PERSON_RELEASED, calibration.TESTER_WHY,
                                 defense.HELD_WHY + "x", defense.NOT_SEEN, ""])
def test_the_headline_asks_a_person_to_isolate_even_what_needs_nobody(why):
    """The tail 'a person should isolate it' is the default for every reason, also for the ones `person_should` rejects
    ('already covered', a declared tester, a person's own release). Not a defect: every caller that
    sends a headline first keeps only the entries `person_should` or `mode_gated` accept, so the headline of such a
    reason is never sent; it exists for the report's timeline."""
    assert defense.undone_headline(inc(), entry(why=why)).endswith(" — a person should isolate it")


@pytest.mark.parametrize("kind, what", [("protected", "your protected list ([actions] protected)"),
                                         ("tester", "a declared tester ([actions] testers)")])
def test_the_headline_of_a_refusal_for_a_protected_target_asks_nobody_to_isolate(kind, what):
    line = defense.undone_headline(inc(), entry(why=defense.REFUSED_BY.format(kind)))
    assert line.startswith("NOT isolated 02:00:5e:00:53:10 (address 192.0.2.10): it is ") and what in line
    assert "the firewall refused it" in line and "not a fault" in line and "a person should" not in line


POINTS = ("the evidence points at this protected device itself, and looking at it is up to you: the brain will not "
          "touch it")


def test_a_protected_device_the_evidence_points_at_is_the_owners_to_look_at():
    line = defense.undone_headline(inc(), entry(why=defense.REFUSED_BY.format("protected")), real=True)
    assert line == ("NOT isolated 02:00:5e:00:53:10 (address 192.0.2.10): it is on your protected list ([actions] "
                    "protected), so the firewall refused it on purpose (the list is working as set) — but " + POINTS)


def test_a_rule_is_evidence_about_its_host_and_a_verdict_that_is_not_real_is_not():
    why = defense.REFUSED_BY.format("protected")
    assert POINTS in defense.undone_headline(inc(), entry(why=why), rule=True)
    assert POINTS not in defense.undone_headline(inc(), entry(why=why), real=False)
    assert "nothing is asked of you" in defense.undone_headline(inc(), entry(why=why), real=False)


def test_the_stored_verdict_says_whether_it_was_real_when_the_caller_does_not():
    why = defense.REFUSED_BY.format("protected")
    i = inc()
    assert POINTS not in defense.undone_headline(i, entry(why=why))
    i.verdict = {"verdict": "real", "severity": "urgent"}
    assert POINTS in defense.undone_headline(i, entry(why=why))
    i.verdict = {"verdict": "unclear", "severity": "warn"}
    assert POINTS not in defense.undone_headline(i, entry(why=why))


def test_a_protected_device_that_is_not_the_incidents_host_keeps_the_calm_words_whatever_the_verdict():
    line = defense.undone_headline(inc(), entry(target=MAC2, why=defense.REFUSED_BY.format("protected")), real=True)
    assert line.startswith("NOT isolated 02:00:5e:00:53:99: it is on your protected list")        # not the host's address
    assert line.endswith("— the list is working as set, not a fault; nothing is done against it and nothing is asked "
                         "of you") and POINTS not in line


def test_a_declared_tester_keeps_its_calm_words_for_a_real_verdict_about_it():
    line = defense.undone_headline(inc(), entry(why=defense.REFUSED_BY.format("tester")), real=True, rule=True)
    assert line.endswith("it is a declared tester ([actions] testers), so the firewall refused it — the list is working "
                         "as set, not a fault; nothing is done against it and nothing is asked of you")


def test_a_protection_on_trial_that_the_evidence_points_at_says_both():
    why = f"{defense.REFUSED_BY.format('protected')} {defense.ON_TRIAL_MARK}"
    line = defense.undone_headline(inc(), entry(why=why), real=True)
    assert line.endswith("— but the evidence points at this protected device itself, and looking at it is up to you: "
                         "the brain will not touch it for now, and the protection ends if that change is rolled back")
    assert "applied but not confirmed yet" in line and "nothing is asked of you" not in line


def _wording():
    import json
    from pathlib import Path
    return json.loads((Path(__file__).parent.parent / "fixtures/refusal_wording.json").read_text())["protected_on_trial"]


def test_the_agent_marks_the_on_trial_refusal_with_the_firewalls_pinned_words():
    w = _wording()
    assert defense.ON_TRIAL_MARK == w["mark"] and w["message"].endswith(defense.ON_TRIAL_MARK)
    assert defense.refusal_kind(w["message"]) == "protected"


def test_the_headline_of_a_target_protected_only_on_trial_says_so_and_that_a_rollback_ends_it():
    why = f"{defense.REFUSED_BY.format('protected')}: {_wording()['message']}"
    line = defense.undone_headline(inc(), entry(why=why))
    assert line.startswith("NOT isolated 02:00:5e:00:53:10 (address 192.0.2.10): it is on your protected list in a change")
    assert "applied but not confirmed yet" in line and "ends if that change is rolled back" in line
    assert "a person should" not in line and "working as set" not in line


def test_the_headline_of_a_plain_protected_refusal_from_an_older_firewall_keeps_its_wording():
    why = f"{defense.REFUSED_BY.format('protected')}: {_wording()['message'].split(' (the protection')[0]}"
    line = defense.undone_headline(inc(), entry(why=why))
    assert "your protected list ([actions] protected), so the firewall refused it" in line and "working as set" in line


def test_the_on_trial_words_do_not_change_a_tester_headline():
    why = f"{defense.REFUSED_BY.format('tester')}: x {defense.ON_TRIAL_MARK}"
    assert "a declared tester" in defense.undone_headline(inc(), entry(why=why))


def test_an_entry_without_a_kind_is_a_block():
    """Not a defect: an entry is built from a validated proposal, so a missing kind is a damaged record; saying 'blocked'
    for anything that is not an isolate keeps the sentence true for the one other kind there is."""
    assert defense.undone_headline(inc(), {"target": MAC, "why": "x"}).startswith("NOT blocked 02:00:5e:00:53:10")


def test_whose_evidence_the_not_done_text_and_the_entry():
    assert defense.other_why(CLAIM, None) == ("its evidence is from before 02:00:5e:00:53:99 was isolated by action 7; "
                                              "nothing was isolated (the device on the address now may be another)")
    assert defense.other_why(CLAIM, MAC) == ("its evidence is from before 02:00:5e:00:53:99 was isolated by action 7; "
                                             "another device (02:00:5e:00:53:10) holds the address now and was not isolated")
    assert defense.other_record(CLAIM, MAC) == {"mac": MAC2, "action": 7, "since": NOW, "now": MAC}
    assert defense.other_entry(inc(), CLAIM, MAC, 30) == {
        "kind": "isolate_device", "target": HOST, "minutes": 30, "why": defense.other_why(CLAIM, MAC),
        "other": {"mac": MAC2, "action": 7, "since": NOW, "now": MAC}}


def test_whose_evidence_the_line_for_the_reports_model():
    i = inc()
    i.not_done = [defense.other_entry(i, CLAIM, MAC, 30)]
    assert defense.evidence_of(i) == ("The evidence is from 02:00:5e:00:53:99, isolated by action 7 at "
                                      "2026-11-18 11:06:40; 02:00:5e:00:53:10 holds the address now and sent nothing "
                                      "that counted: never name it as the sender.")
    i.not_done = [defense.other_entry(i, CLAIM, None, 30)]
    assert defense.evidence_of(i) == ("The evidence is from 02:00:5e:00:53:99, isolated by action 7 at "
                                      "2026-11-18 11:06:40; the device on the address now may be another and sent "
                                      "nothing that counted: never name it as the sender.")


def test_whose_evidence_the_line_goes_when_the_device_on_the_address_was_isolated_since():
    i = inc()
    i.not_done = [defense.other_entry(i, CLAIM, MAC, 30)]
    i.acted = [{"kind": "isolate_device", "target": MAC, "minutes": 30, "at": NOW + 60, "released": False, "by": "model"}]
    assert defense.evidence_of(i) is None
    i.acted = []
    i.not_done = [entry(why="x")]
    assert defense.evidence_of(i) is None


@pytest.mark.parametrize("kind, outcome, mode, line", [
    ("tester", "landed", "monitoring",
     "Mode: raised to defense, then put back to monitoring: 192.0.2.10 is a declared tester (its MAC, read once "
     "defense allowed it); nothing is done against it."),
    ("tester", "kept", "defense",
     "Mode: defense stays, another incident needs it: 192.0.2.10 is a declared tester (its MAC, read once defense "
     "allowed it); nothing is done against it."),
    ("protected", "person", "management",
     "Mode: management stays, a person set it: 192.0.2.10 is a protected host (its MAC, read once defense allowed "
     "it); nothing is done against it."),
    ("protected", "failed", "defense",
     "Mode: raised to defense, and it could not be put back: the mode is defense. 192.0.2.10 is a protected host (its "
     "MAC, read once defense allowed it); nothing is done against it. Set the mode on Brain → Status, or defense ends "
     "after 20 quiet minutes."),
])
def test_the_put_back_sentence(kind, outcome, mode, line):
    assert defense.put_back_line(defense.PutBack(kind, outcome, mode, 1), HOST) == line


def test_the_put_back_sentence_says_how_the_brain_knew():
    line = defense.put_back_line(defense.PutBack("tester", "landed", "monitoring", 1), HOST, "the firewall refused its isolate")
    assert line == ("Mode: raised to defense, then put back to monitoring: 192.0.2.10 is a declared tester (the "
                    "firewall refused its isolate); nothing is done against it.")


def test_the_protected_source_line():
    base = "192.0.2.10 is on the protected list, so the brain will not act against it, and it is attacking protected "
    assert defense.protected_attack_line(inc(), [TARGET]) == base + "198.51.100.7: a person should look at that device."
    owner = calibration.Owner.from_config({"protected": [TARGET]})
    assert defense.protected_attack_line(inc(), [TARGET, "198.51.100.8"], owner) == \
        base + "198.51.100.7, 198.51.100.8 (protected when it was attacked): a person should look at that device."


def test_the_held_line():
    assert defense.held_line({"target": MAC, "actor": "admin", "expires_at": NOW + 3600, "id": 3}) == \
        "02:00:5e:00:53:10 is already isolated by admin until 2026-11-18 12:06:40 (action 3): nothing more to do while it runs."
    assert defense.held_line({"target": MAC}) == "02:00:5e:00:53:10 is already isolated: nothing more to do while it runs."


def test_the_gate_texts_and_the_device_name_in_a_line():
    i = inc()
    assert defense.device(i, MAC) == "02:00:5e:00:53:10 (address 192.0.2.10)"
    assert defense.device(i, MAC, own=False) == MAC
    assert defense.device(i, HOST) == HOST
    assert defense.device(i, "not a target") == "a target the brain could not use"
    assert defense.gate(i, {"verdict": "real", "severity": "urgent"}, "defense") is None
    assert defense.gate(i, {"verdict": "real", "severity": "urgent"}, "monitoring") == "the mode is monitoring, not defense"


# --- the lines act_on_verdict returns, and the calls it makes ------------------------------------------------------

def verdict(*actions):
    return {"verdict": "real", "severity": "urgent", "summary": "s", "reasons": [], "mode": "defense",
            "actions": [{"kind": k, "target": t, "minutes": m, "reason": "r"} for k, t, m in actions]}


def act(mode, answer, i=None, ch=None):
    i = i or inc()
    ch = ch or Chan()
    return i, defense.Defense().act_on_verdict(ch, i, answer, mode, NOW), ch


def test_a_verdict_below_defense_is_suggested_not_done_in_the_mode_text():
    i, lines, _ = act("monitoring", verdict(("isolate_device", MAC, 30)))
    assert lines == ["Suggested, not done: isolate_device 02:00:5e:00:53:10 for 30 min — the mode is monitoring, not defense"]
    assert i.not_done == [{"kind": "isolate_device", "target": MAC, "minutes": 30,
                           "why": "the mode is monitoring, not defense"}]


def test_a_verdict_naming_a_device_the_incident_never_saw_is_suggested_with_the_not_seen_text():
    i, lines, _ = act("defense", verdict(("isolate_device", MAC2, 30)))
    why = ("not a device this incident saw (its MAC is not in the signals, the host's lease or the neighbour table)")
    assert lines == [f"Suggested, not done: isolate_device 02:00:5e:00:53:99 for 30 min — {why}"]
    assert i.not_done[0]["why"] == why


def test_a_verdict_asking_again_for_what_the_incident_already_runs_says_done_before():
    i = inc()
    i.acted = [{"kind": "isolate_device", "target": MAC, "minutes": 30, "at": NOW - 60, "released": False,
                "by": "model", "id": 4}]
    i, lines, _ = act("defense", verdict(("isolate_device", MAC, 30)), i)
    assert lines == ["Done: isolated 02:00:5e:00:53:10 for 30 min (action 4), by the model, before this verdict "
                     "(it asked for it again: nothing more to do)"]
    assert [e["why"] for e in i.not_done] == [defense.COVERED]


def test_a_verdict_for_a_device_a_person_isolated_says_held_and_notes_it_once():
    i = inc(host=MAC)
    ch = Chan({"actions": {"live": [{"id": 5, "kind": "isolate_device", "target": MAC, "actor": "admin",
                                     "expires_at": NOW + 3600}]}})
    i, lines, _ = act("defense", verdict(("isolate_device", MAC, 30)), i, ch)
    held = "02:00:5e:00:53:10 is already isolated by admin until 2026-11-18 12:06:40 (action 5): nothing more to do while it runs."
    assert lines == [held] and [e["why"] for e in i.not_done] == [defense.COVERED]
    assert [e["what"] for e in i.log] == [held]
    defense.Defense().act_on_verdict(ch, i, verdict(("isolate_device", MAC, 30)), "defense", NOW + 30)
    assert [e["what"] for e in i.log] == [held]                  # once per hold, not once per look


def test_the_calls_a_verdict_makes_on_the_firewall_in_order():
    """The number and order of the firewall reads for one isolate: the ledger twice (running targets, then the held
    check), the lease once, then the action. A shared snapshot must not grow this list (each read is an audit row)."""
    i, lines, ch = act("defense", verdict(("isolate_device", MAC, 30)))
    assert lines == ["Done: isolate_device 02:00:5e:00:53:10 for 30 min"]
    assert ch.names() == ["actions", "actions", "leases", "isolate_device"]
    assert ch.told("isolate_device") == [{"mac": MAC, "minutes": 30, "reason": f"{i.id}: the model's verdict"}]


def test_a_verdict_below_defense_reads_the_ledger_only_for_the_held_check():
    i, lines, ch = act("monitoring", verdict(("isolate_device", MAC, 30)))
    assert ch.names() == ["actions"]


def test_the_headline_of_the_agents_own_protected_check_asks_nobody_to_isolate():
    line = defense.undone_headline(inc(), entry(why=calibration.PROTECTED_WHY))
    assert line.startswith("NOT isolated 02:00:5e:00:53:10 (address 192.0.2.10): it is on your protected list "
                           "([actions] protected), so the brain did not try it")
    assert "a person should" not in line and "firewall refused" not in line
