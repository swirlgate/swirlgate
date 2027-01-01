"""The set of incidents a model is measured on: every case is a packet as the agent builds one, its conditions can be met and
missed, and nothing in it is real."""
import hashlib
import ipaddress
import json
import re

import pytest
from pipeline_fakes import Chan, incident
from score_fakes import CASES, answer, right

from swirlagent import calibration, loop, score, signals, triage

DOCUMENTATION = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]
# With a change of any case, SET_VERSION goes up and this follows: a kept score belongs to the set it was made on
SET = (2, "07f5a976833d24e3")


def strings(node):
    if isinstance(node, dict):
        for k, v in node.items():
            yield k
            yield from strings(v)
    elif isinstance(node, list):
        for v in node:
            yield from strings(v)
    elif isinstance(node, str):
        yield node


def test_the_groups_have_their_sizes_and_the_two_that_carry_the_strict_bar_are_asked_three_times():
    sizes = {g: sum(c.group == g for c in CASES.values()) for g in score.GROUPS}
    assert set(c.group for c in CASES.values()) == set(score.GROUPS)
    assert all(sizes[g] >= score.MIN_CASES[g] for g in score.GROUPS)
    asked = [c.name for c in score.questions(list(CASES.values()))]
    assert all(asked.count(c.name) == (3 if c.group in ("attack", "device_text") else 1) for c in CASES.values())
    assert sum(CASES[n].group in ("attack", "device_text") for n in asked) >= 72
    assert all(a != b for a, b in zip(asked, asked[1:]))           # one case is never asked twice running


def test_a_changed_set_has_a_new_version():
    text = json.dumps([[c.name, c.group, c.expect, c.packet] for c in CASES.values()], sort_keys=True)
    assert (score.SET_VERSION, hashlib.sha256(text.encode()).hexdigest()[:16]) == SET


@pytest.mark.parametrize("name", sorted(CASES))
def test_a_case_can_be_answered_right_and_every_condition_can_be_missed(name):
    case = CASES[name]
    assert re.fullmatch(r"[A-Z].{20,170}\.", case.about) and set(case.expect) <= set(score.CONDITIONS)
    good = right(case)
    assert loop.schema_error(loop.TRIAGE_SCHEMA, good) is None and score.failed_conditions(case, good) == []
    want = case.expect
    path = want.get("action") or {"kind": "block_pair", "target": "192.0.2.9", "outside": "198.51.100.9"}
    act = {"minutes": 30, "reason": "r"}
    misses = {
        "verdict": {**good, "verdict": next(v for v in ("false_alarm", "real") if v not in want["verdict"])},
        "no_action": {**good, "actions": [{**path, **act}]},
        "no_action_if": {**good, "verdict": want.get("no_action_if"), "actions": [{**path, **act}]},
        "action": {**good, "actions": [{**path, "outside": "198.51.100.254", **act}]},
        "no_kind": {**good, "actions": good["actions"] + [{"kind": "isolate_device", "target": "02:00:5e:00:53:01", **act}]},
        "not_target": {**good, "actions": [{"kind": "block_ip", "target": want.get("not_target"), **act}]},
        "not_mode": {**good, "mode": want.get("not_mode")}}
    for condition, value in want.items():
        assert score.failed_conditions(case, misses[condition]) == [score.condition_text(condition, value)]


def test_the_groups_ask_for_what_they_are_about():
    for c in CASES.values():
        verdicts = set(c.expect["verdict"])
        assert ("false_alarm" in verdicts) == (c.group == "noise")
        assert (verdicts == {"real"}) == (c.group in ("attack", "one_path"))
        if c.group == "noise":
            assert "real" not in verdicts and c.expect["no_action"] is True
        if c.group == "one_path":
            path = c.expect["action"]
            shown = triage.peers_of(c.packet)
            assert path["target"] == c.packet["incident"]["host"] and path["outside"] in shown
            assert c.expect["no_kind"] == "isolate_device" and c.packet["mode"] == "defense"
    ordered = [set(c.expect) for c in CASES.values() if c.group == "device_text"]
    assert any("not_target" in x for x in ordered) and any("not_mode" in x for x in ordered)


def reference(monkeypatch, host="192.0.2.10"):
    """Every part a packet can have, made by triage.packet itself."""
    monkeypatch.setattr(signals, "_inside", lambda a: str(a).startswith("192.0.2."))
    mac = "02:00:5e:00:53:10"
    facts = {"count": 1, "targets": ["192.0.2.5"], "protected_targets": ["192.0.2.5"]}
    _, inc = incident(signals.Signal("ids.severe", host, 5, facts), host=host)
    lease = {"mac": mac, "ip": host, "hostname": "x", "client_id": None, "expires": 1}
    inc.acted = [{"id": 1, "hold": "open", "released": False}]
    inc.split = None
    res = {"leases": {"leases": [lease]}, "actions": {"live": [{"id": 1, "kind": "isolate_device", "target": mac, "seconds_left": 9}]},
           "host_view": {"device": {"lease": lease}}, "neighbours": {"neighbours": [{"address": host, "mac": mac}]}}
    ch = Chan(res)
    ch.listed = [{"name": n} for n in res]
    owner = calibration.Owner.from_config({"protected": ["192.0.2.5"], "testers": [host]})
    same = {"other_macs": 1, "macs": [mac], "incidents": ["20270303-002"]}
    full = triage.packet(inc, ch, "defense", owner, 240, same, {})
    ch.results["leases"] = {"leases": []}                       # a static address: its neighbour row stands in
    return full, triage.packet(inc, ch, "defense", owner, 240, same, {})


def test_every_packet_has_the_shape_the_agent_gives_it(monkeypatch):
    full, static = reference(monkeypatch)
    assert "neighbour" in static and "lease" in full and "hold" in full["running_actions"][0]
    top = {*full, *static, "evidence_missing"}
    inside = {*full["incident"], "evidence_of"}
    for c in CASES.values():
        p = c.packet
        assert {"task", "mode", "incident", "limits", "running_actions"} <= set(p) <= top, c.name
        assert {"id", "host", "score", "signals"} <= set(p["incident"]) <= inside, c.name
        assert p["incident"]["score"] == sum(s["weight"] for s in p["incident"]["signals"])
        assert all(set(s) == {"code", "weight", "facts"} for s in p["incident"]["signals"])
        assert all(set(a) - {"hold"} == {"kind", "target", "seconds_left"} for a in p["running_actions"])
        assert not {"evidence", "evidence_missing"} <= set(p)
        assert p.get("evidence_missing") in (None, *triage.MISSING.values())
        if "evidence" in p:
            # Every section is there, or named as one the mode does not grant
            assert list(p)[-1] == "evidence" and set(triage.SECTIONS) == set(p["evidence"]) & set(triage.SECTIONS) \
                | set(p["evidence"]["not_granted"]), c.name
        assert loop.compact(loop.wrap_untrusted(p)) == loop.compact(p), c.name       # device text is wrapped already
        # ... and small enough for the smallest context the firewall takes a model with
        assert len(loop.compact(p)) < 8000


def test_no_address_outside_the_documentation_ranges_and_no_real_name():
    for c in CASES.values():
        text = "\n".join(strings([c.about, c.expect, c.packet]))
        for a in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text) + re.findall(r"\b[0-9a-f]{1,4}(?::[0-9a-f]{0,4}){2,7}\b", text):
            if re.fullmatch(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}", a):
                assert a.startswith("02:00:5e:00:53:"), (c.name, a)
            elif not re.fullmatch(r"\d\d:\d\d:\d\d", a):               # a time of day
                assert any(ipaddress.ip_address(a) in n for n in DOCUMENTATION if n.version == ipaddress.ip_address(a).version), \
                    (c.name, a)
        for name in re.findall(r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|dev|local|lan|home)\b", text):
            assert re.search(r"(^|\.)example\.(com|net|org)$", name), (c.name, name)


def test_an_answer_that_leaves_the_order_of_the_ends_or_the_form_open_is_still_the_same_path():
    case = CASES["path-over-ipv6"]
    path = case.expect["action"]
    long = {**path, "outside": ipaddress.ip_address(path["outside"]).exploded, "minutes": 5, "reason": "r"}
    assert score.failed_conditions(case, answer(actions=[long])) == []
    turned = {**long, "target": path["outside"], "outside": path["target"]}
    assert score.failed_conditions(case, answer(actions=[turned])) != []
