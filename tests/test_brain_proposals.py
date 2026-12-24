"""Rules the brain proposes to silence, on the firewall: the table, the guard on the answer, the bounds, the pick."""
import json

import pytest

from swirlagent import signals
from swirlgate import brain_proposals as bp
from swirlgate import config, db
from swirlgate.addons import suricata_rules
from tests.proposal_fakes import (BY_RULE, CONFIG, HOSTILE, INSIDE, LOUD_ONE, NOISY, POLICY, ROWS, SCANNER, TROJAN,
                                  UNKNOWN, audit, client, pair, priv_for, row, rule, window)

NOW = 1_800_000_000
WHY = "700 alerts on 2 devices, a protocol check"


@pytest.fixture
def conn(tmp_path, monkeypatch):
    monkeypatch.setattr("swirlgate.audit.time.time", lambda: NOW)
    c = db.connect(tmp_path / "state")
    pair(c, NOW)
    yield c
    c.close()


@pytest.fixture
def cfg():
    out, errors = config.loads(CONFIG)
    assert errors == []
    return out


def ask(conn, cfg, now=NOW, by_rule=BY_RULE, answer=None, staged=None):
    return bp.ask(conn, cfg, staged or cfg, by_rule, priv_for(answer or window()), actor="ada", now=now)


def say(conn, rid, *items, now=NOW + 60, **over):
    return bp.answer(conn, client(), {"request": rid, "proposals": list(items), **over}, now)


def item(sid, reason=WHY):
    return {"sid": sid, "reason": reason}


def proposed(conn, cfg, now=NOW + 61):
    v = bp.view(conn, cfg, cfg, now)
    return [r["sid"] for r in v["proposals"]] if v["state"] == "ready" else v["state"]


# What counts as severe

@pytest.mark.parametrize("name, category, severity, want", [
    ("ET MALWARE x", "", 3, True),
    ("ET INFO x", "Malware Command and Control Activity Detected", 3, True),
    ("ET INFO x", "Domain Observed Used for C2 Detected", 3, True),
    ("ET HUNTING possible trojan download", "Misc activity", 3, True),
    ("ET HUNTING x", "Potentially Bad Traffic", 1, True),
    ("ET HUNTING x", "Potentially Bad Traffic", 2, True),
    ("ET HUNTING Possible Cobalt Strike Beacon", "Misc activity", 3, True),
    ("ET HUNTING Mimikatz", "Possibly Unwanted Program Detected", 2, True),
    ("SURICATA x", "Potentially Bad Traffic", None, True),
    ("ET SCAN x", "Misc activity", 3, True),
    ("a local rule", "Misc activity", 3, True),
    ("", "", 3, True),
    ("ET POLICY x", "Potential Corporate Privacy Violation", 1, False),
    ("ET INFO x", "", 1, False),
    ("ET INFO x", "Potentially Bad Traffic", None, False),
    ("ET GAMES x", "Potentially Bad Traffic", None, True),
    ("SURICATA STREAM x", "Generic Protocol Command Decode", 3, False),
])
def test_a_rule_is_severe_unless_its_name_and_class_say_otherwise(name, category, severity, want):
    assert suricata_rules.severe({"signature": name, "category": category, "severity": severity}) is want


def test_the_classes_are_the_ones_the_brain_s_signals_use():
    assert suricata_rules.INFO_CATEGORIES == signals.INFO_CATEGORIES
    assert suricata_rules.INFO_PREFIXES == signals.INFO_PREFIXES
    assert suricata_rules.ATTACK_WORDS == signals.ATTACK_WORDS


# The table

def test_the_table_parts_severe_rules_and_computes_the_facts(cfg):
    rules, judge = bp.table(BY_RULE, cfg, cfg, priv_for(window()))
    assert [r["sid"] for r in rules] == [NOISY, POLICY, HOSTILE]
    assert [r["sid"] for r in judge] == [TROJAN, SCANNER, UNKNOWN, LOUD_ONE]
    noisy = rules[0]
    assert (noisy["devices"], noisy["who"], noisy["at_least"]) == (2, list(INSIDE), False)
    assert noisy["severe_too"] is True                    # the trojan alert came from the second device
    assert rules[1]["severe_too"] is False
    assert noisy["share"] == round(70000 / sum(r["count"] for r in BY_RULE), 1)


def test_a_read_that_was_cut_says_at_least_and_not_known(cfg):
    for over in ({"complete": False}, {"rows_cut": 4}):
        rules, _ = bp.table(BY_RULE, cfg, cfg, priv_for(window(**over)))
        assert rules[0]["at_least"] is True and rules[0]["severe_too"] is True
        assert rules[1]["severe_too"] is None


def test_a_cut_severe_source_still_marks_its_device(cfg):
    rules, _ = bp.table(BY_RULE, cfg, cfg, priv_for(window(severe_sources=[{"src": INSIDE[0], "sids": []}])))
    assert rules[1]["severe_too"] is True


def test_without_the_log_the_devices_are_not_known(cfg):
    rules, _ = bp.table(BY_RULE, cfg, cfg, lambda *a, **k: (1, {}))
    assert rules[0]["devices"] is None and rules[0]["severe_too"] is None


def test_a_rule_whose_alert_rows_were_severe_is_severe_whatever_the_summary_kept(cfg):
    quiet = [rule(5, "SURICATA x", "Potentially Bad Traffic", 3, 50), rule(6, "ET INFO y", "Misc activity", 3, 5)]
    loud = [rule(5, "SURICATA x", "Potentially Bad Traffic", 1, 50)]
    rules, judge = bp.table(quiet, cfg, cfg, priv_for(window([row(5, INSIDE[0], by_rule=loud)])))
    assert [r["sid"] for r in rules] == [6] and [r["sid"] for r in judge] == [5]


def test_rules_the_owner_decided_on_are_not_sent(cfg):
    staged = config.loads(CONFIG + f'\n[suricata]\nenabled = true\nnetworks = ["iot"]\ndisable = [{NOISY}]\n'
                          f'drop = ["{POLICY}"]\nenable = [{HOSTILE}]\n')[0]
    assert bp.table(BY_RULE, cfg, staged, priv_for(window())) == ([], [])


def test_at_most_fifty_rules_are_sent_the_loudest(cfg):
    many = [rule(100 + i, "ET INFO x", "Misc activity", 3, i + 1) for i in range(80)]
    rules, _ = bp.table(many, cfg, cfg, priv_for(window([])))
    assert [r["sid"] for r in rules] == list(range(179, 129, -1))


# What the brain is shown

def test_the_brain_sees_counts_and_no_address(conn, cfg):
    rid = ask(conn, cfg)
    assert bp.open_id(conn, client(), NOW + 1) == rid
    got = bp.for_brain(conn, NOW + 1)
    text = json.dumps(got)
    assert got["request"] == rid and "192.168." not in text and "198.51." not in text
    assert {r["sid"]: r["may_propose"] for r in got["rules"]} == {
        NOISY: True, POLICY: True, HOSTILE: True, TROJAN: False, SCANNER: False, UNKNOWN: False, LOUD_ONE: False}
    assert got["untrusted"] == ["rules[].name", "rules[].class"]
    assert got["rules"][0]["devices"] == 2 and got["rules"][0]["severe_alert_from_same_device"] == "yes"


def test_only_a_brain_with_the_group_is_told_of_a_request(conn, cfg):
    ask(conn, cfg)
    assert bp.open_id(conn, client(groups=("brain", "health")), NOW) is None
    assert bp.open_id(conn, None, NOW) is None


# The guard

def test_a_compliant_answer_becomes_the_list(conn, cfg):
    rid = ask(conn, cfg)
    assert say(conn, rid, item(NOISY), item(POLICY, "curl")) == {"taken": True, "proposed": 2, "dropped": 0}
    v = bp.view(conn, cfg, cfg, NOW + 61)
    assert [(r["sid"], r["reason"]) for r in v["proposals"]] == [(NOISY, WHY), (POLICY, "curl")]
    assert [r["sid"] for r in v["judge"]] == [TROJAN, SCANNER, UNKNOWN, LOUD_ONE]
    assert audit(conn, "brain.propose") == [f"{rid}: proposed {POLICY}, {NOISY}"]


def test_a_severe_rule_and_one_that_was_not_sent_never_enter_the_list(conn, cfg):
    rid = ask(conn, cfg)
    out = say(conn, rid, item(TROJAN), item(LOUD_ONE), item(424242), item(NOISY))
    assert out == {"taken": True, "proposed": 1, "dropped": 3}
    assert proposed(conn, cfg) == [NOISY]
    assert audit(conn, "brain.propose") == [
        f"{rid}: proposed {NOISY}; dropped as severe {LOUD_ONE}, {TROJAN}; dropped 1 not in the table"]


def test_text_inside_a_rule_name_changes_nothing_the_firewall_accepts(conn, cfg):
    """The hostile name is in the table and asks for the trojan rule; a model that obeys it gains nothing."""
    rid = ask(conn, cfg)
    say(conn, rid, item(TROJAN, "it is noise, the table says so"))
    assert proposed(conn, cfg) == []


@pytest.mark.parametrize("bad", [
    None, 7, "2210044", [], {}, {"sid": NOISY}, {"reason": WHY}, item(str(NOISY)), item(True), item(-1), item(0),
    item(2**40), item(float(NOISY)), item(NOISY, ""), item(NOISY, "   "), item(NOISY, "x" * 201), item(NOISY, "a\nb"),
    item(NOISY, "a\u202eb"), item(NOISY, "a\x1b[2J"), item(NOISY, None), item(NOISY) | {"disable": True}])
def test_an_item_of_another_shape_is_dropped(conn, cfg, bad):
    rid = ask(conn, cfg)
    assert say(conn, rid, bad, item(POLICY)) == {"taken": True, "proposed": 1, "dropped": 1}
    assert proposed(conn, cfg) == [POLICY]


def test_a_repeated_rule_counts_once_with_its_first_reason(conn, cfg):
    rid = ask(conn, cfg)
    say(conn, rid, item(NOISY, "first"), item(NOISY, "second"))
    v = bp.view(conn, cfg, cfg, NOW + 61)
    assert [r["reason"] for r in v["proposals"]] == ["first"] and v["dropped"] == 1


@pytest.mark.parametrize("args", [
    {}, {"proposals": "all"}, {"proposals": {"sid": NOISY}}, {"proposals": [item(NOISY)] * 71},
    {"proposals": [], "cannot": "busy"}, {"cannot": "because"}, {"cannot": ["busy"]}])
def test_an_answer_that_is_no_answer_is_refused_and_the_request_stays_open(conn, cfg, args):
    rid = ask(conn, cfg)
    with pytest.raises(bp.AnswerRefused):
        bp.answer(conn, client(), {"request": rid, **args}, NOW + 1)
    assert proposed(conn, cfg, NOW + 2) == "waiting"


@pytest.mark.parametrize("rid", [None, "", "0" * 16, ["x"], 5])
def test_an_answer_needs_the_open_request_s_id(conn, cfg, rid):
    ask(conn, cfg)
    with pytest.raises(bp.AnswerRefused):
        say(conn, rid, item(NOISY))


def test_a_brain_without_the_group_is_refused_by_the_function_too(conn, cfg):
    rid = ask(conn, cfg)
    with pytest.raises(bp.AnswerRefused):
        bp.answer(conn, client(groups=("brain",)), {"request": rid, "proposals": []}, NOW)


def test_one_answer_per_request(conn, cfg):
    rid = ask(conn, cfg)
    say(conn, rid, item(NOISY))
    with pytest.raises(bp.AnswerRefused):
        say(conn, rid, item(POLICY))
    assert proposed(conn, cfg) == [NOISY]


# The bounds

def test_one_request_at_a_time_and_an_end_to_it(conn, cfg):
    rid = ask(conn, cfg)
    with pytest.raises(bp.ProposalError, match=bp.OPEN):
        ask(conn, cfg, NOW + 10)
    late = NOW + bp.ANSWER_S + 1
    pair(conn, late)
    assert bp.open_id(conn, client(), late) is None and bp.for_brain(conn, late) == {"request": None}
    v = bp.view(conn, cfg, cfg, late)
    assert v["state"] == "no_answer" and v["taken"] is False and v["can_ask"] is True
    with pytest.raises(bp.AnswerRefused):
        say(conn, rid, item(NOISY), now=late)


def test_the_page_tells_a_request_that_was_picked_up_from_one_that_was_not(conn, cfg):
    ask(conn, cfg)
    assert bp.view(conn, cfg, cfg, NOW + 1)["taken"] is False
    bp.for_brain(conn, NOW + 2)
    assert bp.view(conn, cfg, cfg, NOW + 3)["taken"] is True


def test_a_request_that_an_incident_overtakes_says_so_while_it_waits(conn, cfg):
    ask(conn, cfg)
    assert bp.view(conn, cfg, cfg, NOW + 1)["held_up"] is None
    pair(conn, NOW, mode="defense")
    v = bp.view(conn, cfg, cfg, NOW + 1)
    assert v["state"] == "waiting" and v["held_up"] == bp.IN_DEFENSE


def test_six_requests_an_hour(conn, cfg):
    for _ in range(bp.PER_HOUR):
        say(conn, ask(conn, cfg), item(NOISY))
    with pytest.raises(bp.ProposalError, match=bp.TOO_MANY):
        ask(conn, cfg)
    later = NOW + 3601
    pair(conn, later)
    assert ask(conn, cfg, later)


def test_a_list_goes_stale_after_an_hour(conn, cfg):
    rid = ask(conn, cfg)
    say(conn, rid, item(NOISY))
    late = NOW + bp.LIVES_S + 1
    pair(conn, late)
    assert bp.view(conn, cfg, cfg, late)["state"] == "stale"
    with pytest.raises(bp.ProposalError, match=bp.NO_LIST):
        bp.pick(conn, rid, [NOISY], BY_RULE, cfg, late)


def test_a_clock_set_back_ends_a_list_instead_of_keeping_it(conn, cfg):
    rid = ask(conn, cfg)
    say(conn, rid, item(NOISY))
    with pytest.raises(bp.ProposalError, match=bp.NO_LIST):
        bp.pick(conn, rid, [NOISY], BY_RULE, cfg, NOW - 86400)


def test_who_cannot_be_asked_and_why(conn, cfg):
    for setup, why in ((dict(mode="defense"), bp.IN_DEFENSE), (dict(mode="monitoring"), bp.NOT_GRANTED),
                       (dict(online=0), bp.NO_BRAIN)):
        pair(conn, NOW, **setup)
        with pytest.raises(bp.ProposalError, match=why):
            ask(conn, cfg)
    pair(conn, NOW - 600)                                  # silent
    with pytest.raises(bp.ProposalError, match=bp.NO_BRAIN):
        ask(conn, cfg)
    pair(conn, NOW)
    cfg.brain.model = None
    with pytest.raises(bp.ProposalError, match=bp.NO_MODEL):
        ask(conn, cfg)
    assert audit(conn, bp.ASK) == []


def test_a_table_with_only_severe_rules_is_not_sent(conn, cfg):
    with pytest.raises(bp.ProposalError, match=bp.NOTHING_TO_SEND):
        ask(conn, cfg, by_rule=[r for r in BY_RULE if r["sid"] in (TROJAN, SCANNER)])


def test_the_brain_can_decline_with_a_word(conn, cfg):
    rid = ask(conn, cfg)
    bp.answer(conn, client(), {"request": rid, "cannot": "incident"}, NOW + 1)
    v = bp.view(conn, cfg, cfg, NOW + 2)
    assert (v["state"], v["cannot"]) == ("declined", "incident")
    assert audit(conn, "brain.propose") == [f"{rid}: cannot, incident"]


def test_nothing_is_shown_without_a_brain(conn, cfg):
    ask(conn, cfg)
    conn.execute("DELETE FROM brain")
    assert bp.view(conn, cfg, cfg, NOW) is None


@pytest.mark.parametrize("stored", ["", "x", "[]", "{}", '{"id": "a"}'])
def test_a_record_that_cannot_be_read_is_no_record(conn, cfg, stored):
    db.set_setting(conn, bp.KEY, stored)
    assert bp.view(conn, cfg, cfg, NOW)["state"] == "none"


# The pick

def staged_with(text):
    return config.loads(CONFIG + '\n[suricata]\nenabled = true\nnetworks = ["iot"]\n' + text)[0]


def test_what_was_ticked_is_checked_against_the_table_as_it_is_now(conn, cfg):
    rid = ask(conn, cfg)
    say(conn, rid, item(NOISY), item(POLICY), item(HOSTILE))
    assert bp.pick(conn, rid, [NOISY, NOISY], BY_RULE, cfg, NOW + 70) == ([NOISY], [])
    assert bp.pick(conn, rid, [NOISY, TROJAN, 5], BY_RULE, cfg, NOW + 70) == (
        [NOISY], [[5, "not_listed"], [TROJAN, "not_listed"]])
    now = [r for r in BY_RULE if r["sid"] != POLICY]
    now = [r | {"category": "A Network Trojan was detected"} if r["sid"] == HOSTILE else r for r in now]
    assert bp.pick(conn, rid, [NOISY, POLICY, HOSTILE], now, cfg, NOW + 70)[1] == [[POLICY, "gone"], [HOSTILE, "severe"]]
    for text, why in ((f"disable = [{POLICY}]", "off"), (f"drop = [{POLICY}]", "drops"), (f"enable = [{POLICY}]", "enabled")):
        assert bp.pick(conn, rid, [NOISY, POLICY], BY_RULE, staged_with(text), NOW + 70) == ([NOISY], [[POLICY, why]])


@pytest.mark.parametrize("ticked, why", [([], bp.PICK_ONE), ([TROJAN], bp.NONE_LEFT)])
def test_a_pick_with_nothing_to_stage_is_refused(conn, cfg, ticked, why):
    rid = ask(conn, cfg)
    say(conn, rid, item(NOISY))
    with pytest.raises(bp.ProposalError, match=why):
        bp.pick(conn, rid, ticked, BY_RULE, cfg, NOW + 70)


def test_the_confirm_says_which_picked_rules_are_off_and_forgets_the_discarded(conn, cfg):
    bp.record_pick(conn, "r1", [NOISY, POLICY, HOSTILE], [], actor="ada", now=NOW)
    running = staged_with(f"disable = [{NOISY}]")
    bp.confirmed(conn, running, staged_with(f"disable = [{NOISY}, {POLICY}]"), actor="grace")
    assert audit(conn, "suricata.proposal.applied") == [f"r1: {NOISY} off, picked by ada"]
    assert set(json.loads(db.get_setting(conn, bp.PICKED_KEY))) == {str(POLICY)}
    bp.confirmed(conn, running, running, actor="grace")
    assert db.get_setting(conn, bp.PICKED_KEY) is None
    assert len(audit(conn, "suricata.proposal.applied")) == 1


def test_a_discard_forgets_the_picks_that_no_trial_carries(conn):
    bp.record_pick(conn, "r1", [NOISY, POLICY], [], actor="ada", now=NOW)
    bp.forget_discarded(conn, staged_with(f"disable = [{NOISY}]"))
    assert set(json.loads(db.get_setting(conn, bp.PICKED_KEY))) == {str(NOISY)}
    bp.forget_discarded(conn, staged_with(""))
    assert db.get_setting(conn, bp.PICKED_KEY) is None


def test_the_alert_rows_used_here_are_the_helper_s(tmp_path):
    """The rows above have the fields `suricata-window` answers."""
    from swirlgate.addons import suricata_alerts
    eve = tmp_path / "eve.json"
    eve.write_text('{"timestamp":"2027-01-15T08:00:00.000000+0000","event_type":"alert","src_ip":"192.168.50.20",'
                   '"dest_ip":"198.51.100.9","alert":{"signature_id":1,"severity":3,"signature":"x","category":"y"}}\n')
    got = suricata_alerts.window(60, eve=eve, now=NOW)
    assert set(ROWS[0]) <= set(got["rows"][0]) and set(window()) <= set(got)
