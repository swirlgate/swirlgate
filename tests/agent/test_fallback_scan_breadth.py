"""The fallback rule counts a scan over the thresholds as breadth beside a severe alert, and acts on a scan alone.
Addresses are invented."""
import pytest
from pipeline_fakes import MS

from swirlagent import defense, incidents
from swirlagent.incidents import Book
from swirlagent.pipeline import Pipeline
from swirlagent.signals import Signal

NOW = 1_795_000_000.0
ATTACKER = "192.168.10.51"
MAC = "02:00:5e:00:53:51"


@pytest.fixture(autouse=True)
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))


def severe(host, **extra):
    return Signal("ids.severe", host, 5, {"sids": [2019232], "count": 3, **extra})


def scan(host=ATTACKER, **extra):
    return Signal("zeek.scan", host, 5, {"responders": 12, "ports": 12, "max_responder_ports": 1, "conns": 40, "failed": 38,
                                         "failed_pct": 95, "window_s": 600, "targets": ["192.168.10.70"], **extra})


def spread(host=ATTACKER):
    return Signal("ids.spread", host, 5, {"inside_targets": 10, "targets": ["192.168.10.70"]})


def inc_of(*sigs):
    book = Book()
    [i] = book.add(list(sigs), NOW)
    return i


def test_a_severe_alert_and_a_scan_are_enough_for_the_rule():
    assert defense.fallback_applies(inc_of(severe(ATTACKER), scan()))
    assert defense.breadth_of(inc_of(severe(ATTACKER), scan())) == "zeek.scan"


def test_the_old_pair_is_enough_as_before_and_names_the_spread():
    i = inc_of(severe(ATTACKER), spread(), scan())
    assert defense.fallback_applies(i) and defense.breadth_of(i) == "ids.spread"


MANY = Signal("ids.many", ATTACKER, 3, {"sids": [1], "distinct_sids": 5})


@pytest.mark.parametrize("sigs", [[severe(ATTACKER)], [spread()], [MANY], [severe(ATTACKER), MANY]],
                         ids=["severe alone", "spread alone", "many alone", "severe and many"])
def test_a_severe_alert_alone_or_breadth_without_a_scan_does_not_make_the_rule_act(sigs):
    assert not defense.fallback_applies(inc_of(*sigs))


@pytest.mark.parametrize("sigs", [[scan()], [spread(), scan()], [MANY, scan()]],
                         ids=["scan alone", "spread and scan", "many and scan"])
def test_a_scan_needs_no_severe_alert_and_the_rule_names_the_scan_only(sigs):
    i = inc_of(*sigs)
    assert defense.fallback_applies(i) and defense.scan_alone(i)
    assert defense.fallback_codes_of(i) == ("zeek.scan",) and defense.rule_name(i) == "zeek.scan"
    assert defense.rule_signals(i) == "A scan came from it (zeek.scan)"


def test_the_breadth_of_another_host_is_not_this_hosts():
    book = Book()
    book.add([severe(ATTACKER)], NOW)
    inc = next(iter(book.incidents.values()))
    inc.codes["zeek.scan"] = 5
    inc.signals = [severe(ATTACKER), scan("192.168.10.99")]
    assert not defense.fallback_applies(inc)
    inc.signals = [scan("192.168.10.99")]                           # nor is another host's scan this host's
    assert not defense.fallback_applies(inc)


def test_after_a_restart_the_codes_are_the_incidents_own():
    i = inc_of(severe(ATTACKER), scan())
    i.signals = []
    assert defense.fallback_applies(i)
    j = inc_of(scan())
    j.signals = []
    assert defense.fallback_applies(j) and defense.rule_name(j) == "zeek.scan"
    assert defense.rule_name(i) == "ids.severe+zeek.scan"


def test_a_box_and_the_noise_incident_never_get_the_rule():
    for host in ("box", incidents.NOISE_HOST):
        assert not defense.fallback_applies(inc_of(severe(host), scan(host)))


def test_the_rule_isolates_for_a_severe_alert_and_a_scan_and_says_what_it_saw():
    """No model verdict: the same steps as for the old pair, the notice naming the scan, not a spreading pattern."""
    from pipeline_fakes import Chan as C
    book = Book()
    [i] = book.add([severe(ATTACKER), scan()], NOW)
    ch = C({"leases": {"leases": [{"mac": MAC, "ip": ATTACKER, "hostname": "x"}], "untrusted": ["leases[].hostname"]},
            "actions": {"live": []}, "isolate_device": {"id": 11}})
    out = Pipeline(MS(None, True, "notify"), book=book, save=False)._one(ch, i, "management", NOW)
    [n] = [n for n in ch.told("notify") if n["severity"] == "urgent"]
    assert "(ids.severe, zeek.scan)" in n["text"] and "a scan came from it" in n["text"] and "spreading pattern" not in n["text"]
    assert i.fallback and out != "defense"
    ch2 = C({"leases": {"leases": [{"mac": MAC, "ip": ATTACKER, "hostname": "x"}], "untrusted": ["leases[].hostname"]},
             "actions": {"live": []}, "isolate_device": {"id": 11}})
    book2 = Book()
    [j] = book2.add([severe(ATTACKER), scan()], NOW)
    assert Pipeline(MS(None, True, "act"), book=book2, save=False)._one(ch2, j, "management", NOW) == "defense"
    assert ch2.told("isolate_device") == [{"mac": MAC, "minutes": 30, "reason": f"{j.id}: no model verdict; rule ids.severe+zeek.scan"}]


def test_a_scan_that_joins_later_makes_the_incident_due_again_for_the_rule():
    """`rule_seen["fallback"]` is read from `fallback_applies`: it flips when the scan joins."""
    p = Pipeline(MS(None, True, "act"), book=Book(), save=False)
    [i] = p.book.add([severe(ATTACKER)], NOW)
    assert p._rule_view(i)["fallback"] is False
    p.book.add([scan()], NOW + 30)
    assert p._rule_view(i)["fallback"] is True


def chan():
    from pipeline_fakes import Chan as C
    return C({"leases": {"leases": [{"mac": MAC, "ip": ATTACKER, "hostname": "x"}], "untrusted": ["leases[].hostname"]},
              "actions": {"live": []}, "isolate_device": {"id": 11}})


def test_the_rule_isolates_for_a_scan_alone_and_says_it_was_a_scan():
    """No model verdict and no IDS alert at all: the mode is raised, the device isolated, the words name the scan."""
    book, ch = Book(), chan()
    [i] = book.add([scan()], NOW)
    assert Pipeline(MS(None, True, "act"), book=book, save=False)._one(ch, i, "management", NOW) == "defense"
    assert ch.told("isolate_device") == [{"mac": MAC, "minutes": 30, "reason": f"{i.id}: no model verdict; rule zeek.scan"}]
    [n] = [n for n in ch.told("notify") if n["severity"] == "urgent"]
    assert "Rule zeek.scan for" in n["text"] and "A scan came from it (zeek.scan)" in n["text"]
    assert "severe" not in n["text"]


def test_with_notify_a_scan_alone_only_asks_a_person():
    book, ch = Book(), chan()
    [i] = book.add([scan()], NOW)
    assert Pipeline(MS(None, True, "notify"), book=book, save=False)._one(ch, i, "management", NOW) != "defense"
    assert ch.told("isolate_device") == [] and i.fallback
    [n] = [n for n in ch.told("notify") if n["severity"] == "urgent"]
    assert "rule zeek.scan" in n["title"] and "a person should isolate" in n["title"]


def test_a_scan_of_a_protected_host_is_the_protected_rules():
    """The rule for attacks on protected hosts keeps its own words and its stricter hold for a scan that reached one."""
    from swirlagent.calibration import Owner
    book, ch = Book(), chan()
    [i] = book.add([scan(targets=["192.168.10.70"])], NOW)
    ms = MS(None, True, "act")
    ms.owner = Owner.from_config({"protected": ["192.168.10.70"]})
    assert Pipeline(ms, book=book, save=False)._one(ch, i, "management", NOW) == "defense"
    [a] = ch.told("isolate_device")
    assert "an inside scan of a protected host" in a["reason"] and "zeek.scan" not in a["reason"]
    assert i.protected_rule and not i.fallback


# --- the five-minute hold for a scan alone ---------------------------------------------------------------------

def held_run(answer, protected=()):
    import test_rule_hold as h
    box = h.Box()
    seen = []
    model = h.Watched(answer, lambda: seen.append(box.held()))
    sweep = Signal("zeek.scan", h.HOST, 5, {"responders": 14, "ports": 3, "max_responder_ports": 3, "conns": 60, "failed": 57,
                                            "failed_pct": 95, "window_s": 600, "targets": ["192.0.2.40", h.DST]}, at=NOW - 3)
    return h, box, seen, h.Run(model, box, protected=protected).round(0, [sweep])


def test_a_scan_alone_is_held_for_five_minutes_before_the_model_is_asked():
    h, box, seen, r = held_run({"verdict": "real", "severity": "urgent", "summary": "It maps the network.",
                                "reasons": ["a sweep"], "mode": "stay", "actions": []})
    assert seen == [[(h.MAC, 300)]]                                 # held when the model was asked
    asked = box.told("isolate_device")
    assert asked == [{"mac": h.MAC, "minutes": 5, "reason": (
        f"{r.inc.id}: a five-minute hold by the rule (zeek.scan) while the model looks; its verdict decides how the hold "
        "ends")}]
    assert r.inc.fallback and box.held() == [(h.MAC, 30 * 60)]      # `real`: lengthened to the rule's minutes


def test_the_hold_of_a_scan_alone_is_released_when_the_model_calls_it_a_false_alarm():
    h, box, _, r = held_run({"verdict": "false_alarm", "severity": "info", "summary": "An inventory tool.",
                             "reasons": ["answered elsewhere"], "mode": "stay", "actions": []})
    assert box.held() == [] and [x["id"] for x in box.told("action_release")] == [11]
    assert r.inc.acted[0]["hold"] == "false_alarm"


def test_the_hold_of_a_scan_that_reached_a_protected_host_is_the_protected_rules_and_is_not_released():
    h, box, _, r = held_run({"verdict": "false_alarm", "severity": "info", "summary": "An inventory tool.",
                             "reasons": ["answered elsewhere"], "mode": "stay", "actions": []}, protected=["192.0.2.31"])
    assert "an inside scan of a protected host" in box.told("isolate_device")[0]["reason"]
    assert r.inc.protected_rule and not r.inc.fallback
    assert box.told("action_release") == [] and box.held() == [(h.MAC, 300)]
