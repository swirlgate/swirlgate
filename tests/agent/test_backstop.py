"""The rule for attacks on protected hosts acts when the model's verdict does not."""
import pytest
from pipeline_fakes import MS, Chan, Scripted

from swirlagent import backstop, incident_report, incidents
from swirlagent.calibration import Owner
from swirlagent.channel import ToolRefused
from swirlagent.pipeline import Pipeline
from swirlagent.signals import Signal

NOW = 1_795_000_000.0
SRC, DST = "192.168.10.140", "192.168.10.131"
MAC = "02:00:5e:00:53:8c"
LEASES = {"leases": [{"mac": MAC, "ip": SRC, "hostname": "pen-test-box"}], "untrusted": ["leases[].hostname"]}
REASON = "rule: severe IDS alerts at a protected host"


@pytest.fixture(autouse=True)
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))


def attack(host=SRC, targets=(DST,)):
    book = incidents.Book()
    [i] = book.add([Signal("ids.severe", host, 5, {"sids": [2100498], "count": 4, "targets": list(targets)})], NOW)
    return book, i


def verdict(v="real", severity="warn", actions=(), mode="stay"):
    return {"verdict": v, "severity": severity, "summary": "An inside host probed a protected host.",
            "reasons": ["severe signatures"], "mode": mode, "actions": list(actions)}


def run(answer, mode="monitoring", protected=(DST,), testers=(), host=SRC, **results):
    book, i = attack(host)
    ms = MS(Scripted(answer))
    ms.owner = Owner.from_config({"protected": list(protected), "testers": list(testers)})
    ch = Chan({"leases": LEASES, "actions": {"live": []}, "isolate_device": {"id": 21}, **results})
    after = Pipeline(ms, book=book, save=False)._one(ch, i, mode, NOW)
    return ch, i, after


def urgent(ch):
    return [n for n in ch.told("notify") if n["severity"] == "urgent"]


def test_real_without_an_action_raises_defense_and_isolates_for_thirty_minutes(capsys):
    ch, i, after = run(verdict("real"))
    assert after == "defense"
    assert [(a["mode"], a["reason"]) for a in ch.told("mode_set")] == [("defense", f"{i.id}: {REASON}")]
    assert ch.told("isolate_device") == [{"mac": MAC, "minutes": 30, "reason": f"{i.id}: {REASON}"}]
    assert i.acted[0]["by"] == "calibration" and i.defense
    assert "calibration_override" in capsys.readouterr().err
    [n] = urgent(ch)                                         # one notification, the verdict's, upgraded to urgent
    body = ch.told("report")[0]["body"]
    for text in (n["text"], body):
        assert "The rule for attacks on protected hosts acted" in text and "the model said real, warn, no action" in text
        assert f"Done: isolate_device {MAC} for 30 min (action 21)" in text and "Release it on the Actions page." in text
    assert ch.told("report")[0]["severity"] == "urgent"
    assert any("the rule for attacks on protected hosts acted; the model said real, warn" in e["what"] for e in i.log)


def test_unclear_isolates_too():
    ch, i, after = run(verdict("unclear", "info", mode="monitoring"))
    assert after == "defense" and len(ch.told("isolate_device")) == 1
    assert "the model said unclear, info, no action" in ch.told("report")[0]["body"]


def test_false_alarm_is_the_models_call_and_nothing_happens():
    ch, i, after = run(verdict("false_alarm", "info"))
    assert after == "monitoring" and ch.told("isolate_device") == [] and ch.told("mode_set") == []
    assert not i.acted and "protected hosts" not in ch.told("report")[0]["body"]


def test_a_tester_never_takes_the_rule():
    ch, i, _ = run(verdict("real"), testers=[MAC])
    assert ch.told("isolate_device") == [] and ch.told("mode_set") == []


def test_a_protected_host_as_the_source_never_takes_the_rule():
    ch, i, _ = run(verdict("real"), protected=[DST, SRC])
    assert ch.told("isolate_device") == [] and ch.told("mode_set") == []


def test_no_protected_target_no_rule():
    ch, i, _ = run(verdict("real"), protected=["192.168.10.200"])
    assert ch.told("isolate_device") == [] and not i.acted


def test_may_enter_below_defense_notifies_only():
    ch, i, after = run(verdict("real"), mode_set=ToolRefused("may_enter is monitoring: defense is not allowed."))
    assert after == "monitoring" and ch.told("isolate_device") == []
    [n] = urgent(ch)
    assert "It wanted defense and the firewall did not allow it" in n["text"]
    assert f"A person should isolate {SRC}" in n["text"]


def test_in_defense_the_mode_is_not_set_again():
    ch, i, after = run(verdict("real"), mode="defense")
    assert after == "defense" and ch.told("mode_set") == [] and len(ch.told("isolate_device")) == 1


def test_the_models_own_isolation_is_left_to_the_gate_and_not_doubled():
    act = {"kind": "isolate_device", "target": MAC, "minutes": 60, "reason": "attack"}
    ch, i, _ = run(verdict("real", "urgent", [act]), mode="defense")
    assert ch.told("isolate_device") == [{"mac": MAC, "minutes": 60, "reason": f"{i.id}: the model's verdict"}]  # prompt injection: a fixed reason, never the model's words
    assert i.acted[0]["by"] == "model"
    # from monitoring the verdict raises defense first and its own isolate is carried out at once
    ch, i, _ = run(verdict("real", "urgent", [act], mode="defense"), mode="monitoring")
    assert ch.told("isolate_device") == [{"mac": MAC, "minutes": 60, "reason": f"{i.id}: the model's verdict"}]  # prompt injection: a fixed reason, never the model's words
    assert [a["mode"] for a in ch.told("mode_set")] == ["defense"] and [a["by"] for a in i.acted] == ["model"]


def test_a_proposal_the_gate_turns_down_is_still_backed_by_the_rule():
    act = {"kind": "isolate_device", "target": MAC, "minutes": 60, "reason": "attack"}
    ch, i, _ = run(verdict("real", "warn", [act]), mode="defense")
    assert ch.told("isolate_device") == [{"mac": MAC, "minutes": 30, "reason": f"{i.id}: {REASON}"}]
    assert "no action the agent carries out" in ch.told("report")[0]["body"]


def test_already_isolated_is_not_started_again():
    ch, i, _ = run(verdict("real"), mode="defense",
                   actions={"live": [{"kind": "isolate_device", "target": MAC, "seconds_left": 900}]})
    assert ch.told("isolate_device") == [] and f"{MAC} is already isolated" in ch.told("report")[0]["body"]


def test_the_end_report_names_the_rule():
    ch, i, _ = run(verdict("real"))
    text = incident_report.render(incident_report.plain(i, NOW + 60), i, False)
    assert "by the rule for attacks on protected hosts (no model verdict, or one that did not act)" in text
    assert "the rule for attacks on protected hosts acted" in text


def test_the_targets_helper_is_pure():
    _, i = attack()
    owner = Owner.from_config({"protected": [DST]})
    assert backstop.targets(i, verdict("real"), "monitoring", owner, None) == [DST]
    assert backstop.targets(i, verdict("false_alarm"), "monitoring", owner, None) == []
    _, box = attack(host="box")
    assert backstop.targets(box, verdict("real"), "monitoring", owner, None) == []


# --- a static-address attacker, through the neighbour table ---------------------------------------------

def static_run(answer, testers=()):
    """SRC has no lease (a static address); the neighbour table gives its MAC."""
    no_lease = {"leases": [], "untrusted": ["leases[].hostname"]}
    table = {"neighbours": [{"address": SRC, "mac": MAC, "network": "home", "state": "reachable"}], "truncated": False}
    book, i = attack()
    ms = MS(Scripted(answer))
    ms.owner = Owner.from_config({"protected": [DST], "testers": list(testers)})
    ch = Chan({"leases": no_lease, "neighbours": table, "actions": {"live": []}, "isolate_device": {"id": 21}})
    ch.listed = ch.listed + [{"name": "neighbours", "description": "neighbours", "schema": {"type": "object"}}]
    return ch, i, Pipeline(ms, book=book, save=False)._one(ch, i, "monitoring", NOW)


def test_a_static_address_attacker_is_isolated_by_the_mac_from_the_neighbour_table():
    ch, i, after = static_run(verdict("real"))
    assert after == "defense" and {"address": SRC} in ch.told("neighbours")
    assert ch.told("isolate_device") == [{"mac": MAC, "minutes": 30, "reason": f"{i.id}: {REASON}"}]
    assert i.acted[0]["by"] == "calibration"


def test_a_static_address_tester_named_by_its_mac_is_spared_through_the_neighbour_table():
    ch, i, _ = static_run(verdict("real"), testers=[MAC])
    assert ch.told("isolate_device") == [] and ch.told("mode_set") == []


# --- the same rule when the model gives no verdict ----

NV_REASON = "rule: severe IDS alerts at a protected host; no model verdict"


def scan(host=SRC, targets=(DST,)):
    book = incidents.Book()
    [i] = book.add([Signal("zeek.scan", host, 5, {"responders": 1, "ports": 200, "targets": list(targets)})], NOW)
    return book, i


def down(book, i, mode="monitoring", protected=(DST,), testers=(), fallback="act", model=None, ok=True, **results):
    """The model gives no verdict: none set (model None), down (ok False), or a failing task."""
    ms = MS(model, ok, fallback)
    ms.owner = Owner.from_config({"protected": list(protected), "testers": list(testers)})
    ch = Chan({"leases": LEASES, "actions": {"live": []}, "isolate_device": {"id": 31}, **results})
    p = Pipeline(ms, book=book, save=False)
    return p, ch, p._one(ch, i, mode, NOW)


@pytest.mark.parametrize("make, reason", [(attack, NV_REASON),
                                          (scan, "rule: an inside scan of a protected host; no model verdict")])
@pytest.mark.parametrize("model, ok", [(None, True), (Scripted(), False)])
def test_no_verdict_an_attack_on_a_protected_host_raises_defense_and_isolates(make, reason, model, ok):
    book, i = make()
    _, ch, after = down(book, i, model=model, ok=ok)
    assert after == "defense"
    assert [(a["mode"], a["reason"]) for a in ch.told("mode_set")] == [("defense", f"{i.id}: {reason}")]
    assert ch.told("isolate_device") == [{"mac": MAC, "minutes": 30, "reason": f"{i.id}: {reason}"}]
    assert i.acted[0]["by"] == "calibration" and i.protected_rule and i.defense and not i.fallback
    [n] = urgent(ch)
    # the title names the MAC the isolate used, as the text does
    assert n["title"] == f"Incident {i.id}: the protected-host rule isolated {MAC} (address {SRC})"
    assert "No model looked at this:" in n["text"] and f"protected {DST}" in n["text"]
    assert "Release it on the Actions page." in n["text"]
    warn = [x for x in ch.told("notify") if x["severity"] == "warn" and "no model verdict" in x["title"]]
    assert warn and f"Aimed at protected {DST}." in warn[0]["text"]              # the no-verdict notice names it


def test_no_verdict_a_tester_is_spared():
    book, i = attack()
    _, ch, after = down(book, i, testers=[MAC])
    assert ch.told("isolate_device") == [] and urgent(ch) == [] and not i.protected_rule


def test_no_verdict_a_protected_source_is_spared():
    """Nothing is done against a protected source; its attack on a protected
    host is told as ONE urgent that asks a person to look at it."""
    book, i = attack()
    _, ch, _ = down(book, i, protected=[DST, SRC])
    assert ch.told("isolate_device") == []
    [n] = urgent(ch)
    assert "is on the protected list, so the brain will not act against it" in n["text"]


def test_no_verdict_may_enter_below_defense_notifies_that_a_person_should_isolate():
    book, i = attack()
    _, ch, after = down(book, i, mode_set=ToolRefused("may_enter is monitoring: defense is not allowed."))
    assert after == "monitoring" and ch.told("isolate_device") == []
    [n] = urgent(ch)
    assert "It wanted defense and the firewall did not allow it" in n["text"]
    assert f"A person should isolate {SRC} (MAC {MAC})" in n["text"]


def test_no_verdict_fallback_notify_only_notifies():
    book, i = attack()
    _, ch, after = down(book, i, fallback="notify")
    assert ch.told("isolate_device") == [] and "defense" not in [a["mode"] for a in ch.told("mode_set")]
    [n] = urgent(ch)
    assert n["title"] == f"Incident {i.id}: protected-host rule, no model verdict: a person should isolate {SRC}"
    assert f"A person should isolate {SRC} (MAC {MAC}) on the Actions page" in n["text"]
    assert "The rule for attacks on protected hosts" in n["text"] and not i.defense


def test_no_verdict_the_rule_acts_once_per_incident_and_a_later_model_neither_repeats_nor_undoes_it():
    book, i = attack()
    p, ch, _ = down(book, i, model=Scripted(), ok=False)
    rounds_at = [NOW + incidents.RETRY_FAILED_S * k for k in (1, 2)]
    for t in rounds_at:                                              # retries while the model is still down
        book.add([Signal("ids.severe", SRC, 5, {"sids": [2100498], "count": 4, "targets": [DST]})], t)
        for inc in book.add([], t):
            p._one(ch, inc, "defense", t)
    assert len(ch.told("isolate_device")) == 1 and len(urgent(ch)) == 1
    p.model_state.model, p.model_state.model_ok = Scripted(verdict("false_alarm", "info")), True
    ch2 = Chan({"leases": LEASES, "actions": {"live": [{"id": 31, "kind": "isolate_device", "target": MAC,
                                                         "seconds_left": 900}]}, "action_release": {}})
    t = NOW + 3 * incidents.RETRY_FAILED_S
    book.add([Signal("ids.severe", SRC, 5, {"sids": [2100498], "count": 4, "targets": [DST]})], t)
    for inc in book.add([], t):
        p._one(ch2, inc, "defense", t)
    assert ch2.told("action_release") == [] and ch2.told("isolate_device") == []    # a false alarm does not undo it
    p.model_state.model = Scripted(verdict("real"))
    book, j = attack()
    j.protected_rule = True                                          # the rule already acted for this incident
    ch3 = Chan({"leases": LEASES, "actions": {"live": []}, "isolate_device": {"id": 32}})
    p.book = book
    p._one(ch3, j, "defense", NOW)
    assert ch3.told("isolate_device") == []                          # not taken a second time with a verdict


def test_the_rule_with_a_verdict_then_none_acts_once():
    """With a verdict first, then a failed re-triage: no second act, no second notice."""
    book, i = attack()
    ms = MS(Scripted(verdict("real")), True, "act")
    ms.owner = Owner.from_config({"protected": [DST]})
    p = Pipeline(ms, book=book, save=False)
    ch = Chan({"leases": LEASES, "actions": {"live": []}, "isolate_device": {"id": 41}})
    p._one(ch, i, "monitoring", NOW)
    assert len(ch.told("isolate_device")) == 1 and i.protected_rule
    ms.model_ok = False
    ch2 = Chan({"leases": LEASES, "actions": {"live": []}, "isolate_device": {"id": 42}})
    p._one(ch2, i, "defense", NOW + 3600)                            # the isolate has run out by then
    assert ch2.told("isolate_device") == [] and urgent(ch2) == []


def test_no_verdict_over_the_hourly_limit_takes_the_rule_too():
    from swirlagent import triage
    book, i = attack()
    ms = MS(Scripted(verdict("real")), True, "act")
    ms.owner = Owner.from_config({"protected": [DST]})
    g = triage.Guard()
    for k in range(triage.RUNS_PER_HOUR):
        g.allow(NOW - 10)
    ch = Chan({"leases": LEASES, "actions": {"live": []}, "isolate_device": {"id": 33}})
    Pipeline(ms, book=book, guard=g, save=False)._one(ch, i, "monitoring", NOW)
    assert len(ch.told("isolate_device")) == 1
    assert "the hourly triage limit was reached" in urgent(ch)[0]["text"]


def test_no_verdict_severe_and_spread_takes_the_fallback_not_both_rules():
    book = incidents.Book()
    [i] = book.add([Signal("ids.severe", SRC, 5, {"sids": [1], "count": 1, "targets": [DST]}),
                    Signal("ids.spread", SRC, 5, {"inside_targets": 10, "targets": [DST]})], NOW)
    _, ch, _ = down(book, i)
    assert len(ch.told("isolate_device")) == 1 and len(urgent(ch)) == 1
    assert ch.told("isolate_device")[0]["reason"].endswith("no model verdict; rule ids.severe+ids.spread")
    assert i.fallback and not i.protected_rule


def test_the_protected_rule_first_then_spread_joins_the_fallback_does_not_act_again():
    """Severe at a protected host takes the protected-host rule; ids.spread joins later: the
    fallback rule (no verdict, or as insurance on a lenient verdict) neither acts nor notifies a second time."""
    book, i = attack()
    p, ch, _ = down(book, i, model=Scripted(), ok=False)
    assert i.protected_rule and len(ch.told("isolate_device")) == 1 and len(urgent(ch)) == 1
    t = NOW + incidents.RETRY_FAILED_S
    book.add([Signal("ids.spread", SRC, 5, {"inside_targets": 10, "targets": [DST]})], t)
    ch2 = Chan({"leases": LEASES, "actions": {"live": [{"id": 31, "kind": "isolate_device", "target": MAC,
                                                        "seconds_left": 1500}]}, "isolate_device": {"id": 32}})
    for inc in book.add([], t):
        p._one(ch2, inc, "defense", t)                               # no verdict again
    p.model_state.model, p.model_state.model_ok = Scripted(verdict("real")), True
    for inc in book.add([], t + incidents.RETRY_FAILED_S):
        p._one(ch2, inc, "defense", t + incidents.RETRY_FAILED_S)   # a lenient verdict
    assert ch2.told("isolate_device") == [] and urgent(ch2) == [] and not i.fallback


# --- the rules do not wait behind a hung model call ---------------------------------------------

class Hung(Scripted):
    """A model whose call hangs until `release` is set (a model server stopped by a signal)."""

    def __init__(self, answer):
        super().__init__(answer)
        import threading
        self.started, self.release = threading.Event(), threading.Event()

    def chat(self, messages, tools, **kw):
        self.started.set()
        self.release.wait(10)
        return super().chat(messages, tools, **kw)


OTHER, OTHER_MAC = "192.168.10.150", "02:00:5e:00:53:96"


def watched(monkeypatch, wait_s=1000.0):
    """A pipeline whose model hangs on incident A (OTHER) while the watch's poll brings B's attack on a protected host."""
    import time as _time

    from swirlagent import pipeline as pl
    monkeypatch.setattr(pl, "WATCH_EVERY", 0.02)
    monkeypatch.setattr(pl, "RULE_WAIT_S", wait_s)
    book = incidents.Book()
    [a] = book.add([Signal("ids.spread", OTHER, 5, {"inside_targets": 10})], NOW)
    model = Hung(verdict("unclear"))
    ms = MS(model, True, "act")
    ms.owner = Owner.from_config({"protected": [DST]})
    p = Pipeline(ms, book=book, save=False)
    polls = []

    def watch(channel):
        polls.append(_time.monotonic())
        return None, type("P", (), {"at": NOW + 15, "mode": "monitoring"})()
    p.watch = watch
    attack_b = [Signal("ids.severe", SRC, 5, {"sids": [2019232], "count": 48, "targets": [DST]})]
    calls = {"n": 0}

    def evaluate(prev, cur, state):
        calls["n"] += 1
        return attack_b if calls["n"] == 1 else []
    monkeypatch.setattr(pl.signals, "evaluate", evaluate)
    leases = {"leases": [{"mac": MAC, "ip": SRC, "hostname": "x"}, {"mac": OTHER_MAC, "ip": OTHER, "hostname": "y"}],
              "untrusted": ["leases[].hostname"]}
    ch = Chan({"leases": leases, "actions": {"live": []}, "isolate_device": {"id": 51}})
    return p, a, model, ch, book


def test_a_new_attack_gets_its_rule_while_another_incidents_call_hangs(monkeypatch):
    """The hung call belongs to an earlier incident; the new attack's rule does not wait for it to end."""
    import threading
    p, a, model, ch, book = watched(monkeypatch)
    done = []
    t = threading.Thread(target=lambda: done.append(p._one(ch, a, "monitoring", NOW)), daemon=True)
    t.start()
    assert model.started.wait(5)
    for _ in range(200):                                     # the rule acts while A's call still hangs
        if ch.told("isolate_device"):
            break
        threading.Event().wait(0.02)
    assert ch.told("isolate_device") == [{"mac": MAC, "minutes": 30,
                                          "reason": f"{book.incidents[next(i for i in book.incidents if i != a.id)].id}"
                                                    f": rule: severe IDS alerts at a protected host; no model verdict"}]
    assert t.is_alive() and not done                         # A's own verdict is still awaited
    b = next(i for i in book.incidents.values() if i.host == SRC)
    assert b.protected_rule and b.needs_triage(NOW + 20)     # the model still looks at B in the next round
    assert any("busy with incident" in n["text"] for n in urgent(ch))
    model.release.set()
    t.join(5)
    assert done and not a.protected_rule                     # A had no protected target: no rule for it
    assert len(ch.told("isolate_device")) == 1


def test_the_incident_under_triage_waits_for_its_own_verdict_up_to_the_rule_wait(monkeypatch):
    import threading
    p, a, model, ch, book = watched(monkeypatch, wait_s=1000.0)
    a.signals.append(Signal("ids.severe", OTHER, 5, {"sids": [1], "count": 1, "targets": [DST]}))
    a.codes["ids.severe"] = 5
    t = threading.Thread(target=lambda: p._one(ch, a, "monitoring", NOW), daemon=True)
    t.start()
    assert model.started.wait(5)
    threading.Event().wait(0.3)
    assert all(x["mac"] != OTHER_MAC for x in ch.told("isolate_device"))    # its own call is not over RULE_WAIT_S
    model.release.set()
    t.join(5)


def test_without_a_watch_the_call_is_waited_for():
    book, i = attack()
    ms = MS(Scripted(verdict("real")), True, "act")
    ms.owner = Owner.from_config({"protected": [DST]})
    p = Pipeline(ms, book=book, save=False)
    assert p.watch is None
    ch = Chan({"leases": LEASES, "actions": {"live": []}, "isolate_device": {"id": 61}})
    p._one(ch, i, "monitoring", NOW)
    assert len(ch.told("isolate_device")) == 1


def test_past_the_rule_wait_the_incident_under_triage_gets_its_rule(monkeypatch):
    import threading
    p, a, model, ch, book = watched(monkeypatch, wait_s=0.0)
    a.signals.append(Signal("ids.severe", OTHER, 5, {"sids": [1], "count": 1, "targets": [DST]}))
    a.codes["ids.severe"] = 5
    t = threading.Thread(target=lambda: p._one(ch, a, "monitoring", NOW), daemon=True)
    t.start()
    assert model.started.wait(5)
    for _ in range(200):
        if any(x["mac"] == OTHER_MAC for x in ch.told("isolate_device")):
            break
        threading.Event().wait(0.02)
    assert any(x["mac"] == OTHER_MAC for x in ch.told("isolate_device")) and (a.fallback or a.protected_rule)
    assert any("had not answered after" in n["text"] for n in urgent(ch))
    model.release.set()
    t.join(5)
    assert sum(1 for x in ch.told("isolate_device") if x["mac"] == OTHER_MAC) == 1    # the verdict takes it no more


# --- the device's MAC under the default grants -------------------------------------------------

class ModeChan(Chan):
    """The firewall's grants by mode: `leases`/`neighbours` (the devices group) only once the mode is defense, as
    with the default management/monitoring grants of a shadow-mode or a management start."""

    def __init__(self, results, mode="management"):
        super().__init__(results)
        self.mode = mode

    def tools(self):
        hidden = () if self.mode == "defense" else ("leases", "neighbours")
        return [t for t in self.listed if t["name"] not in hidden]

    def call(self, tool, args=None):
        out = super().call(tool, args)
        if tool == "mode_set" and not isinstance(self.results.get("mode_set"), Exception):
            self.mode = args["mode"]
        return out


def test_the_rule_reads_the_mac_again_once_it_raised_defense():
    """The tie is read in management (no `leases`) and the rule raises defense: the MAC is read again then (the
    report must not say "not known (no lease, not in the neighbour table)" while the box has the lease)."""
    book, i = attack()
    ms = MS(None, True, "act")
    ms.owner = Owner.from_config({"protected": [DST]})
    ch = ModeChan({"leases": LEASES, "actions": {"live": []}, "isolate_device": {"id": 41}})
    after = Pipeline(ms, book=book, save=False)._one(ch, i, "management", NOW)
    assert after == "defense"
    assert ch.told("isolate_device") == [{"mac": MAC, "minutes": 30, "reason": f"{i.id}: {NV_REASON}"}]
    assert not any("not known" in n["text"] for n in ch.told("notify"))


def test_shadow_mode_every_urgent_asking_a_person_names_the_device_for_the_firewall():
    """In shadow mode the brain cannot read the lease: the firewall names the MAC (`device`, swirlgate/mcp.py)."""
    for model, answer in ((None, None), (Scripted(verdict("real")), None)):
        book, i = attack()
        ms = MS(model, True, "act")
        ms.owner = Owner.from_config({"protected": [DST]})
        ch = ModeChan({"leases": LEASES, "actions": {"live": []},
                       "mode_set": ToolRefused("the brain may not enter defense: on its own it may go up to monitoring")})
        Pipeline(ms, book=book, save=False)._one(ch, i, "management", NOW)
        asks = [n for n in urgent(ch) if "person should isolate" in n["text"]]
        assert asks and all(n.get("device") == SRC for n in asks), asks
        assert ch.told("isolate_device") == []


def test_the_reason_a_mac_is_not_known_is_told_truthfully():
    from swirlagent import defense
    assert "grants do not let it read" in defense.why_no_mac({"alerts", "notify"})
    assert defense.why_no_mac({"leases"}) == "(no lease, not in the neighbour table)"
