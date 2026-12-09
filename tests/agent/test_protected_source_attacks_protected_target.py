"""A PROTECTED source attacking a PROTECTED target (severe alerts aimed at a protected
host) is told as an URGENT, once per incident, with one true cause (it is on the protected list: the brain will not act
against it) and a sentence asking a person to look at that device. Nothing is done to it; the mode rules are
unchanged (monitoring may be raised, never defense on its account). A protected source whose target is not protected
stays a warn; a tester stays silent. Real Pipeline; the decision table's firewall fake (test_decision_table.py)."""
from __future__ import annotations

import pytest
from pipeline_fakes import Scripted
from test_decision_table import D, DST, ISOLATE, MAC, NOW, SRC, Fw
from test_put_back_record import quiet  # noqa: F401  (the fixture)
from test_decision_and_clock_cases import owner_ms, rnd, severe

from swirlagent import incident_report, incidents
from swirlagent.calibration import Owner
from swirlagent.pipeline import Pipeline

LOOK = "is on the protected list, so the brain will not act against it"
NET = "192.168.10.128/28"                   # holds SRC (.140) and DST (.131), not .20


def run(listed, target, model, mode="monitoring", looks=4):
    ms = owner_ms(Scripted(ISOLATE) if model else None, protected=())
    ms.owner = Owner.from_config({"protected": [DST, listed], "testers": []})
    ch = Fw(mode, "brain:test", NOW - 5000)
    p = Pipeline(ms, book=incidents.Book(), save=False)
    for k in range(looks):
        t = D + 60 * k
        p.book.add([severe(SRC, t - 5, targets=(target,), count=8 + 10 * k)], t - 3)
        for inc in p.book.incidents.values():
            inc.triaged_score = None                          # a new look each time
        rnd(p, ch, t)
    about = [a for t, a in ch.calls if t == "notify" and (SRC in a["title"] + a["text"] or MAC in a["text"])]
    return ch, p, about


@pytest.mark.parametrize("model", [True, False], ids=["model", "no_model"])
@pytest.mark.parametrize("listed", [SRC, MAC, NET], ids=["address", "mac", "network"])
def test_a_protected_source_attacking_a_protected_target_is_one_urgent_to_look(quiet, model, listed):
    ch, p, about = run(listed, DST, model)
    urgent = [a for a in about if a["severity"] == "urgent"]
    assert len(urgent) == 1 and LOOK in urgent[0]["text"] and "a person should look at that device" in urgent[0]["text"]
    assert "the mode is" not in urgent[0]["text"]                   # one true cause, not the mode
    assert [t for t, a in ch.calls if t == "isolate_device"] == []
    assert not [a for t, a in ch.calls if t == "mode_set" and a["mode"] == "defense"]
    inc = next(iter(p.book.incidents.values()))
    reports = []
    incident_report.run(type("R", (), {"call": lambda s, t, a=None: reports.append((t, a)) or {}})(), None, inc, D + 600)
    assert [a["severity"] for t, a in reports if t == "report"] == ["warn"]


@pytest.mark.parametrize("model", [True, False], ids=["model", "no_model"])
def test_a_protected_source_whose_target_is_not_protected_stays_a_warn(quiet, model):
    ch, p, about = run(SRC, "192.168.10.20", model)
    assert not [a for a in about if a["severity"] == "urgent"]
    assert not [a for a in about if LOOK in a["text"]]


def test_a_tester_attacking_a_protected_target_stays_silent(quiet):
    ms = owner_ms(Scripted(ISOLATE), protected=())
    ms.owner = Owner.from_config({"protected": [DST], "testers": [SRC]})
    ch = Fw("monitoring", "brain:test", NOW - 5000)
    p = Pipeline(ms, book=incidents.Book(), save=False)
    p.book.add([severe(SRC, D - 5, targets=(DST,), count=8)], D - 3)
    rnd(p, ch, D)
    assert [a for t, a in ch.calls if t == "notify"] == []


# --- an attacker's incident is always told, also when its verdict names a listed device ----------

@pytest.mark.parametrize("targets, mode", [([MAC], "management"), ([MAC], "monitoring"),
                                          ([MAC, "192.168.10.150"], "management"),
                                          ([MAC, "192.168.10.150"], "monitoring")],
                         ids=["tester-mac", "tester-mac, attacker's MAC known", "tester-mac+attacker",
                              "tester-mac+attacker, MAC known"])
def test_a_held_verdict_naming_a_testers_mac_in_an_attackers_incident_is_told(quiet, targets, mode):
    """An attacker's incident is always told, the "tester-mac" case in MANAGEMENT too (the agent cannot tell it from
    the tester's own); and a tester the agent cannot tie is named as a declared tester, never "a person should do
    it" against it."""
    from test_decision_table import OTHER
    ms = owner_ms(Scripted({**ISOLATE, "actions": [{"kind": "isolate_device", "target": t, "minutes": 30,
                                                     "reason": "x"} for t in targets]}), protected=())
    ms.owner = Owner.from_config({"protected": [DST], "testers": [MAC]})
    ch = Fw(mode, "admin", D - 2)
    ch.frm = "defense"
    p = Pipeline(ms, book=incidents.Book(), save=False)
    p.book.add([severe(OTHER, D - 60, targets=("192.168.10.20",), count=8)], D - 58)
    for k in range(3):
        rnd(p, ch, D + 30 * k)
    told = [a for t, a in ch.calls if t == "notify"]
    assert len(told) == 1, told
    if OTHER in targets:
        assert "not carried out" in told[0]["title"] and OTHER in told[0]["title"]
    if mode == "management":                            # untied: the tester is named as such, never a person's job
        assert "a declared tester" in told[0]["text"] and f"isolate_device {MAC}" not in told[0]["title"] + told[0]["text"]


# --- a tester listed by MAC, its own incident untied (management, unmarked rows) --

@pytest.mark.parametrize("model_targets", [["MAC"], ["MAC", "SRC"]], ids=["its MAC", "its MAC and address"])
def test_a_testers_own_untied_incident_never_asks_to_isolate_the_tester(quiet, model_targets):
    """Management (no lease), rows the firewall did not mark, a person lowered the mode after the evidence, and the
    model names the tester's MAC: one warn naming it a declared tester, nothing asked of a person (not "not carried
    out: isolate_device <the tester's MAC> … a person should do it")."""
    from test_decision_table import SRC
    named = {"MAC": MAC, "SRC": SRC}
    ms = owner_ms(Scripted({**ISOLATE, "actions": [{"kind": "isolate_device", "target": named[t], "minutes": 30,
                                                     "reason": "x"} for t in model_targets]}), protected=())
    ms.owner = Owner.from_config({"protected": [DST], "testers": [MAC]})
    ch = Fw("management", "admin", D - 2)
    ch.frm = "defense"
    ch.results["leases"] = {"leases": [], "untrusted": []}
    p = Pipeline(ms, book=incidents.Book(), save=False)
    p.book.add([severe(SRC, D - 60, targets=("192.168.10.20",), count=8)], D - 58)
    for k in range(3):
        rnd(p, ch, D + 30 * k)
    told = [a for t, a in ch.calls if t == "notify"]
    assert len(told) == 1 and "a declared tester" in told[0]["text"], told
    assert f"isolate_device {MAC}" not in told[0]["title"] + told[0]["text"]          # never asked to isolate it


# --- the urgent only for severe IDS alerts at the protected target, or a real verdict of warn or more;
# otherwise the model's own severity (a warn at most for a protected source), the same cause line ---------------

def run_scan(verdict, severity, model=True, looks=3, kind="scan"):
    from swirlagent.signals import Signal
    ans = {**ISOLATE, "verdict": verdict, "severity": severity, "mode": "stay", "actions": []}
    ms = owner_ms(Scripted(ans) if model else None, protected=())
    ms.owner = Owner.from_config({"protected": [DST, SRC], "testers": []})
    ch = Fw("monitoring", "brain:test", NOW - 5000)
    p = Pipeline(ms, book=incidents.Book(), save=False)
    for k in range(looks):
        t = D + 60 * k
        sig = (Signal("zeek.scan", SRC, 5, {"responders": 40, "ports": 200, "max_responder_ports": 200, "conns": 400,
                                             "failed": 380, "targets": [DST]}, at=t - 5) if kind == "scan"
               else severe(SRC, t - 5, targets=(DST,), count=8 + 10 * k))
        p.book.add([sig], t - 3)
        for inc in p.book.incidents.values():
            inc.triaged_score = None
        rnd(p, ch, t)
    return [a for t, a in ch.calls if t == "notify" and SRC in a["title"] + a["text"]]


@pytest.mark.parametrize("verdict, severity", [("unclear", "info"), ("unclear", "warn"), ("unclear", "urgent"),
                                               ("real", "info")])
def test_a_scan_only_with_an_unclear_or_info_verdict_is_not_urgent(quiet, verdict, severity):
    about = run_scan(verdict, severity)
    assert not [a for a in about if a["severity"] == "urgent"], about
    for a in about:                                    # the title carries the severity actually sent; the cause line
        assert f"({a['severity']})" in a["title"] and LOOK in a["text"], a


def test_a_scan_only_without_a_model_is_a_warn(quiet):
    about = run_scan(None, None, model=False)
    assert about and not [a for a in about if a["severity"] == "urgent"]
    assert LOOK in about[0]["text"]


def test_severe_alerts_at_the_protected_target_without_a_model_are_one_urgent(quiet):
    about = run_scan(None, None, model=False, kind="severe")
    assert [a["severity"] for a in about].count("urgent") == 1


@pytest.mark.parametrize("severity", ["warn", "urgent"])
def test_a_real_verdict_of_warn_or_more_is_one_urgent_even_for_a_scan(quiet, severity):
    about = run_scan("real", severity)
    assert [a["severity"] for a in about].count("urgent") == 1 and "(urgent)" in about[0]["title"]


def test_a_target_taken_off_the_list_is_named_protected_when_it_was_attacked():
    """The alert's own firewall flag still matches a target taken off the list since."""
    from swirlagent import defense
    inc = type("I", (), {"host": SRC})()
    now = Owner.from_config({"protected": [SRC], "testers": []})
    line = defense.protected_attack_line(inc, [DST], now)
    assert f"attacking protected {DST} (protected when it was attacked):" in line
    still = Owner.from_config({"protected": [SRC, DST], "testers": []})
    assert f"attacking protected {DST}: a person" in defense.protected_attack_line(inc, [DST], still)
