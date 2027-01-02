"""The counts behind ids.many, ids.spread, brain.refused and dns.burst are settings: the defaults are what every box
used, a lower or higher box gets its own, and evidence read below a threshold is never news when it is lowered."""
from __future__ import annotations

import copy
import json
from pathlib import Path

from pipeline_fakes import sources

from swirlagent import incidents, signals
from swirlagent.signals import Poll, SignalState, Thresholds, evaluate

FIX = Path(__file__).parent / "fixtures"
HOST = "192.168.10.5"
ATTACKER = "198.51.100.7"
SOURCE = "192.168.10.9"


def fx(name):
    return json.loads((FIX / f"signals_{name}.json").read_text())


def poll(at, **results):
    base = {"alerts": fx("alerts"), "events": fx("events"), "uplink": fx("uplink"), "doctor": fx("doctor"),
            "dns_queries": fx("dns")}
    base.update(results)
    return Poll(at, "monitoring", copy.deepcopy(base))


def row(sid, src, dst, severity=2):
    return {"sid": sid, "count": 1, "severity": severity, "top_src": [{"address": a, "count": 1} for a in src],
            "top_dst": [{"address": a, "count": 1} for a in dst], "signature": "ET TEST", "category": "x"}


def alerts(*rows):
    a = fx("alerts")
    a["minutes"] = 10
    a["suricata"]["by_sid"] = list(rows)
    a["suricata"]["sources"] = sources(rows)
    return a


def many(sids):
    return alerts(*[row(s, [ATTACKER], [HOST]) for s in sids])


def spread(n):
    return alerts(*[row(100 + i, [SOURCE], [f"192.168.10.{20 + i}"]) for i in range(n)])


def ev(i, action="brain.refused", detail="a token from 192.0.2.1"):
    return {"id": i, "time": 1795000000 + i, "actor": "x", "action": action, "detail": detail}


def events(*rows):
    return {"events": list(rows), "last_id": rows[-1]["id"], "truncated": False, "untrusted": ["events[].detail"]}


def dns(queries, minutes=5):
    return {"minutes": minutes, "queries": queries, "clients": [{"client": HOST, "queries": queries, "top": []}]}


def state(**th):
    st = SignalState()
    st.th = Thresholds(**th)
    return st


def code(sigs, name):
    return [s for s in sigs if s.code == name]


def steady(st, count=10, rounds=20):
    for i in range(rounds):
        evaluate(None, poll(i * 300, dns_queries=dns(count)), st)
    return rounds * 300


# --- the defaults and what the agent accepts ---------------------------------------------------------------

def test_the_defaults_are_the_numbers_every_box_had():
    th = Thresholds()
    assert (th.alert_rules, th.alert_targets, th.brain_refusals, th.dns_queries_per_round) == (5, 10, 3, 500)
    assert (signals.IDS_MANY_SIDS, signals.IDS_SPREAD_HOSTS, signals.REFUSED_COUNT, signals.DNS_MIN_QUERIES) \
        == (5, 10, 3, 500)


def test_from_config_takes_the_new_keys_and_keeps_defaults_for_what_it_cannot_use():
    got = Thresholds.from_config({"alert_rules": 4, "alert_targets": 0, "brain_refusals": "3",
                                  "dns_queries_per_round": True})
    assert got == Thresholds(alert_rules=4)
    assert Thresholds.from_config({"alert_targets": 7, "dns_queries_per_round": 900}) == \
        Thresholds(alert_targets=7, dns_queries_per_round=900)


# --- ids.many ---------------------------------------------------------------------------------------------

def test_a_lower_box_sees_fewer_rules_and_a_higher_one_needs_more():
    four = poll(30, alerts=many((1, 2, 3, 4)))
    assert code(evaluate(None, four, SignalState()), "ids.many") == []
    [s] = code(evaluate(None, poll(30, alerts=many((1, 2, 3, 4))), state(alert_rules=4)), "ids.many")
    assert (s.host, s.weight, s.facts["distinct_sids"]) == (HOST, 3, 4)
    five = many((1, 2, 3, 4, 5))
    assert len(code(evaluate(None, poll(30, alerts=five), SignalState()), "ids.many")) == 1
    assert code(evaluate(None, poll(30, alerts=five), state(alert_rules=6)), "ids.many") == []


def test_rules_read_below_a_lowered_threshold_open_no_incident_until_something_new_arrives():
    st, book = SignalState(), incidents.Book()
    assert code(evaluate(None, poll(0, alerts=many((1, 2, 3, 4))), st), "ids.many") == []
    st.th = Thresholds(alert_rules=4)
    [s] = code(evaluate(None, poll(30, alerts=many((1, 2, 3, 4))), st), "ids.many")
    assert s.fresh is False and book.add([s], 30) == [] and book.incidents == {}
    [s] = code(evaluate(None, poll(60, alerts=many((1, 2, 3, 4, 5))), st), "ids.many")
    assert s.fresh is True
    book.add([s], 60)
    assert len(book.incidents) == 1


def test_a_host_already_over_the_threshold_stays_fresh_while_it_is_in_the_newest_read():
    st = SignalState()
    evaluate(None, poll(0, alerts=many((1, 2, 3, 4, 5))), st)
    [s] = code(evaluate(None, poll(30, alerts=many((1, 2, 3, 4, 5))), st), "ids.many")
    assert s.fresh is True


# --- ids.spread -------------------------------------------------------------------------------------------

def test_a_lower_box_sees_fewer_targets_and_a_higher_one_needs_more():
    assert code(evaluate(None, poll(30, alerts=spread(6)), SignalState()), "ids.spread") == []
    [s] = code(evaluate(None, poll(30, alerts=spread(6)), state(alert_targets=6)), "ids.spread")
    assert (s.host, s.weight, s.facts["inside_targets"]) == (SOURCE, 5, 6)
    assert len(code(evaluate(None, poll(30, alerts=spread(10)), SignalState()), "ids.spread")) == 1
    assert code(evaluate(None, poll(30, alerts=spread(10)), state(alert_targets=11)), "ids.spread") == []


def test_targets_read_below_a_lowered_threshold_open_no_incident_until_one_more_is_reached():
    st, book = SignalState(), incidents.Book()
    assert code(evaluate(None, poll(0, alerts=spread(6)), st), "ids.spread") == []
    st.th = Thresholds(alert_targets=6)
    [s] = code(evaluate(None, poll(30, alerts=spread(6)), st), "ids.spread")
    assert s.fresh is False and book.add([s], 30) == [] and book.incidents == {}
    [s] = code(evaluate(None, poll(60, alerts=spread(7)), st), "ids.spread")
    assert s.fresh is True
    book.add([s], 60)
    assert len(book.incidents) == 1


def test_a_firewall_count_of_targets_is_judged_by_the_new_number_too():
    def counted(n):
        a = alerts()
        a["suricata"]["sources"] = [{"src": SOURCE, "inside": True, "inside_dsts": n, "dsts": n, "sids": [],
                                     "sid_count": 0, "inside_dst_list": [f"192.168.10.{20 + i}" for i in range(min(n, 16))]}]
        return a
    st = SignalState()
    assert code(evaluate(None, poll(0, alerts=counted(40)), st), "ids.spread")[0].facts["inside_targets"] == 40
    assert code(evaluate(None, poll(30, alerts=counted(40)), state(alert_targets=50)), "ids.spread") == []


# --- brain.refused ----------------------------------------------------------------------------------------

def test_a_higher_box_needs_more_refusals_and_a_lower_agent_setting_sees_fewer():
    rows = events(ev(1), ev(2), ev(3))
    assert len(code(evaluate(None, poll(0, events=rows), SignalState()), "brain.refused")) == 1
    assert code(evaluate(None, poll(0, events=rows), state(brain_refusals=4)), "brain.refused") == []
    [s] = code(evaluate(None, poll(0, events=events(ev(1), ev(2))), state(brain_refusals=2)), "brain.refused")
    assert (s.host, s.weight, s.facts["count"]) == ("box", 3, 2)


def test_refusals_read_below_a_lowered_threshold_open_no_incident_until_the_next_one():
    st, book = SignalState(), incidents.Book()
    assert code(evaluate(None, poll(0, events=events(ev(1), ev(2))), st), "brain.refused") == []
    st.th = Thresholds(brain_refusals=2)
    [s] = code(evaluate(None, poll(30, events=events(ev(1), ev(2))), st), "brain.refused")
    assert s.fresh is False and book.add([s], 30) == [] and book.incidents == {}
    [s] = code(evaluate(None, poll(60, events=events(ev(3))), st), "brain.refused")
    assert s.fresh is True and s.facts["count"] == 3
    book.add([s], 60)
    assert len(book.incidents) == 1


# --- dns.burst --------------------------------------------------------------------------------------------

def test_the_query_floor_is_the_one_set_and_the_tenfold_rule_still_applies():
    for th, queries, fires in ((Thresholds(), 499, False), (Thresholds(), 500, True),
                               (Thresholds(dns_queries_per_round=200), 199, False),
                               (Thresholds(dns_queries_per_round=200), 200, True),
                               (Thresholds(dns_queries_per_round=900), 800, False)):
        st = SignalState()
        t = steady(st)                                              # 2 queries a minute: 10 in a round
        st.th = th
        got = code(evaluate(None, poll(t, dns_queries=dns(queries)), st), "dns.burst")
        assert bool(got) is fires, (th, queries)
    for queries, fires in ((999, False), (1000, True)):               # a round of 100 a minute: ten times is 1000
        st = SignalState()
        t = steady(st, count=100)
        st.th = Thresholds(dns_queries_per_round=200)
        assert bool(code(evaluate(None, poll(t, dns_queries=dns(queries)), st), "dns.burst")) is fires


def test_a_round_read_under_the_old_floor_is_not_read_again_when_it_is_lowered():
    st = SignalState()
    t = steady(st)
    assert code(evaluate(None, poll(t, dns_queries=dns(300)), st), "dns.burst") == []
    st.th = Thresholds(dns_queries_per_round=200)
    assert code(evaluate(None, poll(t + 300, dns_queries=dns(30)), st), "dns.burst") == []
