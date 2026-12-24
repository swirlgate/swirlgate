"""A rule of a weak class (informational, policy) is no severe alert on its priority alone for the cut notice and
for the catch-up's "is there news" check either, as it is not for the incidents. Addresses are invented."""
import time

from swirlagent import cutnotice, digest, incidents, signals
from agent_fakes import FakeTools
from swirlagent.channel import ToolRefused
from tests.test_rule_class_weight import ADMIN, ATTACK, HOST, POLICY, POLICY_RULE, found, severe

INSIDE = "192.168.40.136"


def row(sid, sev, src, category, signature="ET TEST x"):
    return {"sid": sid, "severity": sev, "count": 3, "category": category, "signature": signature,
            "top_src": [{"address": src, "count": 3}], "top_dst": []}


def alerts(*rows):
    return {"minutes": 10, "suricata": {"available": True, "by_sid": list(rows)},
            "crowdsec": {"available": True, "newest": []}, "zeek": {"available": True}}


def test_the_cut_notice_does_not_name_a_host_for_a_weak_severity_1_rule():
    weak = {"by_sid": [row(2014939, 1, INSIDE, POLICY, "ET POLICY DNS Query for a Tor onion name")]}
    real = {"by_sid": [row(2019232, 1, INSIDE, ADMIN)]}
    assert cutnotice.hosts_seen(weak) == ([], 0)
    assert cutnotice.hosts_seen(real) == ([INSIDE], 0)


def test_the_cut_notice_does_not_name_a_source_whose_only_severe_rule_is_weak():
    srcs = [{"src": INSIDE, "inside": True, "severe": [{"sid": 2014939}]},
            {"src": "192.168.40.137", "inside": True, "severe": [{"sid": 2014939}, {"sid": 2019232}]}]
    suri = {"by_sid": [row(2014939, 1, "198.51.100.7", POLICY), row(2019232, 1, "198.51.100.7", ADMIN)],
            "sources": srcs}
    assert cutnotice.hosts_seen(suri)[0] == ["192.168.40.137"]


def test_a_firewall_that_sends_no_class_leaves_the_rows_severe():
    bare = {"by_sid": [{"sid": 5, "severity": 1, "count": 1, "top_src": [{"address": INSIDE, "count": 1}],
                        "top_dst": []}]}
    assert cutnotice.hosts_seen(bare)[0] == [INSIDE]


def news(*rows, told=()):
    ch = FakeTools({"alerts": alerts(*rows), "scans": ToolRefused("no")})
    return digest.away_news(ch, time.time() - 600, time.time(), list(told))


def test_the_away_news_ignores_a_weak_class_at_severity_1_and_counts_an_attack_class():
    assert news(row(2014939, 1, INSIDE, POLICY, "ET POLICY x")) is False
    assert news(row(2014940, 2, INSIDE, "", "ET INFO x")) is False
    assert news(row(2019232, 1, INSIDE, ADMIN)) is True
    assert news(row(2019232, 2, INSIDE, "c")) is True                 # a class the brain does not know still weighs
    assert news(row(2014939, 1, INSIDE, POLICY), row(2019232, 1, "192.168.40.140", ADMIN)) is True


def test_the_away_news_agrees_with_the_incidents_on_the_same_rows(tmp_path):
    """The same weak alert opens no incident and is no news; the same attack does both."""
    sigs, now = found(tmp_path, [POLICY_RULE])
    assert severe(sigs) == [] and incidents.Book().add(sigs, now) == []
    assert news(row(2014939, 1, HOST, POLICY, "ET POLICY DNS Query for a Tor onion name")) is False


def test_a_weak_alert_still_moves_the_hosts_last_severe_time(tmp_path):
    """Pinned as is, a limit: the firewall's per-source `severe_last_at` is the newest severity-1 alert of any class,
    so a weak rule's alert from a host that also sends a real severe rule at a steady rate counts as new severe evidence
    for that host (the signal's time is the weak alert's). Only the firewall can tell the classes apart there."""
    now = time.time()
    import json
    from tests.test_rule_class_weight import read
    eve = tmp_path / "eve.json"
    eve.write_text("")
    state = signals.SignalState()
    first = read(eve, now - 10)
    eve.write_text(ATTACK(now - 30) + "\n")
    second = read(eve, now - 5)
    eve.write_text(ATTACK(now - 30) + "\n" + POLICY_RULE(now - 2) + "\n")
    third = read(eve, now)
    p1 = signals.Poll(now - 10, "management", {"alerts": first})
    p2 = signals.Poll(now - 5, "management", {"alerts": second})
    signals.evaluate(None, p1, state)
    assert [s.at for s in severe(signals.evaluate(p1, p2, state))] == [int(now - 30)]
    sigs = severe(signals.evaluate(p2, signals.Poll(now, "management", {"alerts": third}), state))
    assert [s.host for s in sigs] == [HOST] and [s.facts["sids"] for s in sigs] == [[2019232]]
    assert sigs[0].at == int(now - 2)
    json.dumps(sigs[0].facts)
