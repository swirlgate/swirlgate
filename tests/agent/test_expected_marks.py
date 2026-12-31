"""The firewall's `expected` in an `alerts` answer: which rules of an inside host do not count towards ids.many, what a
firewall without the key or with an odd one changes (nothing), and that the packet hands the marks on."""
import copy

import pytest

from swirlagent import loop, signals

HOST, OTHER = "192.168.7.20", "192.168.7.21"
WEAK, STRONG = "Misc activity", "A Network Trojan was detected"


def answer(sids, expected=None, weak=True, last=1000, severity=3, host=HOST):
    rows = [{"sid": s, "count": 1, "severity": severity, "top_src": [{"address": host, "count": 1}],
             "top_dst": [{"address": "203.0.113.9", "count": 1}], "signature": "x", "category": WEAK if weak else STRONG}
            for s in sids]
    out = {"available": True, "by_sid": rows,
           "sources": [{"src": host, "inside": True, "dsts": 1, "inside_dsts": 0, "sids": list(sids), "sid_count": len(sids),
                        "last_at": last, "inside_dst_list": []}]}
    if expected is not None:
        out["expected"] = expected
    return {"minutes": 1, "suricata": out}


def run(*answers, state=None):
    state = state or signals.SignalState()
    out, prev = [], None
    for i, a in enumerate(answers):
        cur = signals.Poll(1000.0 + 30 * i, "management", {"alerts": a})
        out.append(signals.evaluate(prev, cur, state))
        prev = cur
    return out


FIVE = [11, 12, 13, 14, 15]


def test_expected_rules_do_not_count():
    assert [s.code for s in run(answer(FIVE))[0]] == ["ids.many"]
    assert run(answer(FIVE, [{"address": HOST, "sids": FIVE}])) == [[]]
    assert run(answer(FIVE, [{"address": HOST, "sids": [15]}])) == [[]]
    [[s]] = run(answer([*FIVE, 16], [{"address": HOST, "sids": [16]}]))
    assert s.facts == {"sids": FIVE, "distinct_sids": 5}


def test_a_rule_the_agent_does_not_call_weak_counts_whatever_the_firewall_says():
    listed = [{"address": HOST, "sids": FIVE, "other_last_at": 400}]
    [[s]] = run(answer(FIVE, listed, weak=False))
    assert s.code == "ids.many" and s.at == 1000.0
    a = answer(FIVE, listed)
    a["suricata"]["by_sid"].pop()                   # a rule past the answer's cap: its class is not known
    a["suricata"]["by_sid"] += answer([21, 22, 23, 24], weak=False)["suricata"]["by_sid"]
    a["suricata"]["sources"][0]["sids"] += [21, 22, 23, 24]
    [[s]] = run(a)
    assert s.facts["sids"] == [15, 21, 22, 23, 24] and s.at == 1000.0


def test_severe_and_spread_do_not_read_the_list():
    a = answer(FIVE, [{"address": HOST, "sids": FIVE}], weak=False, severity=1)
    a["suricata"]["sources"][0] |= {"inside_dsts": 12, "severe": [{"sid": 11, "count": 1, "inside_dst_list": [OTHER]}]}
    b = copy.deepcopy(a)
    del b["suricata"]["expected"]
    assert run(a) == run(b) and {s.code for s in run(a)[0]} == {"ids.severe", "ids.many", "ids.spread"}


def test_another_hosts_entry_changes_nothing():
    assert run(answer(FIVE, [{"address": OTHER, "sids": FIVE}])) == run(answer(FIVE))


def test_a_rule_counts_for_as_long_as_a_read_that_did_not_expect_it_is_in_the_window():
    """A new entry works fully once the reads from before it have left the ten minutes."""
    told = answer(FIVE, [{"address": HOST, "sids": FIVE}])
    first, second = run(answer(FIVE), told)
    assert [s.code for s in second] == ["ids.many"] and not second[0].fresh
    state = signals.SignalState()
    signals.evaluate(None, signals.Poll(1000.0, "management", {"alerts": answer(FIVE)}), state)
    assert signals.evaluate(None, signals.Poll(1700.0, "management", {"alerts": told}), state) == []


def test_a_flow_that_goes_on_does_not_renew_the_signal():
    listed = [{"address": HOST, "sids": [16], "other_last_at": 700}]
    [[s]] = run(answer([*FIVE, 16], listed, last=990))
    assert s.at == 700.0


@pytest.mark.parametrize("odd", [None, "x", {}, [], [5], [{"address": HOST}], [{"address": "x", "sids": FIVE}],
                                 [{"address": HOST, "sids": "x"}], [{"address": HOST, "sids": [True, None, "11"]}]])
def test_an_odd_list_is_no_list(odd):
    a = answer(FIVE)
    a["suricata"]["expected"] = odd
    assert run(a) == run(answer(FIVE))


def test_the_prompt_says_what_the_mark_means():
    text = loop.system_prompt("triage")
    assert "`expected: true`" in text and "no evidence against the host" in text and "judged as always" in text
