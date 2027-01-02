"""A rule of an informational or policy class does not count as the severe signal on its priority number alone. Runs
eve.json -> the helper -> the MCP `alerts` tool -> the agent's signals -> its book, as the firewall hands it over; an
attack-class rule weighs as it always did. Addresses are invented."""
import json
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest

from swirlagent import incidents, signals
from swirlgate import mcp
from swirlgate.addons import suricata_alerts
from tests.conftest import EXAMPLE

HOST, OUT, VICTIM = "192.168.40.136", "203.0.113.9", "192.168.40.150"
POLICY = "Potential Corporate Privacy Violation"
ADMIN = "Attempted Administrator Privilege Gain"


def line(at, sid, sig, cat, src=HOST, dst=OUT, sev=1):
    return json.dumps({"timestamp": datetime.fromtimestamp(at, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f%z"),
                       "event_type": "alert", "src_ip": src, "dest_ip": dst, "proto": "UDP",
                       "alert": {"signature": sig, "signature_id": sid, "severity": sev, "category": cat,
                                 "action": "allowed"}}, separators=(",", ":"))


def read(eve: Path, now: float):
    def priv(verb, *args, input=None):
        if verb != "suricata-window":
            return 2, {}
        m, h = suricata_alerts.window_args(list(args))
        return 0, suricata_alerts.window(m, h, eve=eve, now=now)
    text = EXAMPLE.read_text()
    ctx = mcp.Context(running_text=lambda: text, priv=priv, sys_root=Path("/"))
    return next(t for t in mcp.TOOLS if t.name == "alerts").run(ctx, {"minutes": 1})


def found(tmp_path, lines, bare=False):
    """The signals of the second of two polls, the alerts arriving between them."""
    now = time.time()
    eve = tmp_path / "eve.json"
    eve.write_text("")
    state = signals.SignalState()
    first = read(eve, now - 10)
    eve.write_text("\n".join(l(now - 2) for l in lines) + "\n")
    second = read(eve, now)
    if bare:
        for r in (first, second):
            r["suricata"].pop("sources", None)
    prev = signals.Poll(now - 10, "management", {"alerts": first})
    signals.evaluate(None, prev, state)
    return signals.evaluate(prev, signals.Poll(now, "management", {"alerts": second}), state), now


def severe(sigs):
    return [s for s in sigs if s.code == "ids.severe"]


POLICY_RULE = lambda at: line(at, 2014939, "ET POLICY DNS Query for a Tor onion name", POLICY)    # noqa: E731
INFO_RULE = lambda at: line(at, 2014940, "ET INFO Observed external address lookup", "")          # noqa: E731
ATTACK = lambda at: line(at, 2019232, "ET EXPLOIT shell command in a header", ADMIN, dst=VICTIM)   # noqa: E731
UNKNOWN = lambda at: line(at, 2019233, "ET TEST some rule", "c")                                  # noqa: E731


@pytest.mark.parametrize("bare", [False, True], ids=["per-source view", "without it"])
@pytest.mark.parametrize("rule", [POLICY_RULE, INFO_RULE], ids=["policy class", "info prefix without a class"])
def test_an_informational_rule_at_severity_1_is_no_severe_signal_and_opens_nothing(tmp_path, rule, bare):
    sigs, now = found(tmp_path, [rule], bare)
    assert severe(sigs) == []
    assert incidents.Book().add(sigs, now) == []


@pytest.mark.parametrize("bare", [False, True], ids=["per-source view", "without it"])
@pytest.mark.parametrize("rule", [ATTACK, UNKNOWN], ids=["attack class", "unknown class"])
def test_an_attack_class_and_an_unknown_class_weigh_as_they_did(tmp_path, rule, bare):
    sigs, now = found(tmp_path, [rule], bare)
    [s] = severe(sigs)
    assert s.weight == 5 and s.host == HOST
    assert [i.score for i in incidents.Book().add(sigs, now)] == [5]


@pytest.mark.parametrize("bare", [False, True], ids=["per-source view", "without it"])
def test_the_weak_rule_beside_an_attack_rule_leaves_only_the_attack_in_the_signal(tmp_path, bare):
    sigs, _ = found(tmp_path, [POLICY_RULE, ATTACK], bare)
    [s] = severe(sigs)
    assert s.facts["sids"] == [2019232] and s.facts["count"] == 1


def test_an_info_name_does_not_hide_an_attack_class(tmp_path):
    sigs, _ = found(tmp_path, [lambda at: line(at, 2019234, "ET INFO looks harmless", ADMIN)])
    assert [s.facts["sids"] for s in severe(sigs)] == [[2019234]]


def test_a_category_with_an_attack_word_is_never_informational():
    for cat in ("A Network Trojan was detected", "Web Application Attack", "Detection of a Network Scan",
                "Successful Administrator Privilege Gain", "Attempted Denial of Service", "Misc Attack"):
        assert not signals.informational({"category": cat, "signature": "ET INFO x"}), cat


def test_the_weak_classes_are_recognised_in_either_spelling():
    for row in ({"category": POLICY}, {"category": "  misc   ACTIVITY "}, {"category": "Not Suspicious Traffic"},
                {"category": "", "signature": "ET POLICY x"}, {"signature": "ET INFO x"},
                {"category": "Potentially Bad Traffic", "signature": "ET INFO x"}):
        assert signals.informational(row), row
    for row in ({}, {"category": "x", "signature": "ET TEST"}, {"category": "Scan", "signature": "ET SCAN test"},
                {"category": "Potentially Bad Traffic", "signature": "ET MALWARE x"}, {"category": None},
                {"category": "Policy", "signature": "ET POLICY test"}):
        assert not signals.informational(row), row


def test_many_distinct_weak_rules_still_make_ids_many(tmp_path):
    """Only the severe signal changes: a host that sends five different rules of any class is as noisy as ever."""
    rules = [lambda at, i=i: line(at, 2014000 + i, "ET POLICY rule", POLICY) for i in range(5)]
    sigs, _ = found(tmp_path, rules)
    assert severe(sigs) == [] and [s.code for s in sigs if s.host == HOST] == ["ids.many"]


def test_the_recorded_alert_fixtures_keep_every_severe_signal():
    """Every severity-1 row of the agent's recorded `alerts` answers: its class is none of the weak ones, so it weighs as
    before."""
    root = Path(__file__).parent / "agent" / "fixtures"
    rows = []
    for path in root.rglob("*.json"):
        text = path.read_text()
        if "by_sid" not in text:
            continue
        data = json.loads(text)
        stack = [data]
        while stack:
            x = stack.pop()
            if isinstance(x, dict):
                if isinstance(x.get("by_sid"), list):
                    rows += [r for r in x["by_sid"] if isinstance(r, dict) and r.get("severity") == 1]
                stack += list(x.values())
            elif isinstance(x, list):
                stack += x
    assert rows and not [r for r in rows if signals.informational(r)]
