"""`fallback` both ways — the one case a rule acts when the model gives no verdict."""
import time

import pytest
from agent_fakes import heartbeat_answer
from pipeline_fakes import ANSWER, MS, Chan, Scripted, alerts, fx, spread

from swirlagent import daemon, defense, incidents, monitor
from swirlagent.channel import ToolRefused
from swirlagent.pipeline import Pipeline
from swirlagent.signals import Signal

NOW = 1_795_000_000.0
HOST = "192.0.2.10"
MAC = "02:00:5e:00:53:10"
LEASES = {"leases": [{"mac": MAC, "ip": HOST, "hostname": "laptop"}], "untrusted": ["leases[].hostname"]}
PROTECTED = "that target is protected: the firewall never lets the brain block or isolate it, and nothing was started"
REASON = "no model verdict; rule ids.severe+ids.spread"


@pytest.fixture(autouse=True)
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))


def severe_and_spread(book=None, host=HOST, at=NOW):
    book = book if book is not None else incidents.Book()
    due = book.add([Signal("ids.severe", host, 5, {"sids": [2000001], "count": 1}),
                    Signal("ids.spread", host, 5, {"inside_targets": 10, "targets": ["192.0.2.30"]})], at)
    return book, due[0]


def chan(**results):
    return Chan({"leases": LEASES, "actions": {"live": []}, "isolate_device": {"id": 11}, **results})


def pipe(book, model=None, ok=True, fallback="act"):
    return Pipeline(MS(model, ok, fallback), book=book, save=False)


def urgent(ch):
    return [n for n in ch.told("notify") if n["severity"] == "urgent"]


def modes(ch):
    return [(a["mode"], a["reason"]) for a in ch.told("mode_set")]


# --- act (the default) ------------------------------------------------------------------------------------

@pytest.mark.parametrize("fallback", ["act", None])
def test_the_default_raises_defense_isolates_for_thirty_minutes_and_notifies_once(fallback):
    book, i = severe_and_spread()
    ch = chan()
    assert pipe(book, fallback=fallback)._one(ch, i, "management", NOW) == "defense"
    assert modes(ch) == [("defense", REASON)]
    assert ch.told("isolate_device") == [{"mac": MAC, "minutes": 30, "reason": f"{i.id}: {REASON}"}]
    [n] = urgent(ch)
    assert "No model looked at this" in n["text"] and f"isolated {MAC} for 30 minutes" in n["text"]
    assert "Release it on the Actions page." in n["text"] and HOST in n["title"]
    assert n["about"] == {"action": 11}                     # the firewall's own budget, checked against action 11
    assert i.acted[0]["by"] == "rule" and i.fallback and i.defense
    assert "no model verdict" in ch.told("report")[0]["body"]               # the report goes out too


@pytest.mark.parametrize("model, ok", [(Scripted(), False), (Scripted({"verdict": "maybe"}), True)])
def test_a_model_that_is_down_or_a_failed_task_takes_the_rule_too(model, ok):
    book, i = severe_and_spread()
    ch = chan()
    pipe(book, model, ok)._one(ch, i, "monitoring", NOW)
    assert ch.names().count("isolate_device") == 1


def test_already_in_defense_the_mode_is_not_set_again():
    book, i = severe_and_spread()
    ch = chan()
    pipe(book)._one(ch, i, "defense", NOW)
    assert modes(ch) == [] and ch.names().count("isolate_device") == 1


def test_may_enter_below_defense_ends_it_with_the_notification():
    book, i = severe_and_spread()
    ch = chan(mode_set=ToolRefused("the brain may not enter defense: on its own it may go up to monitoring "
                                   "([brain] may_enter); an admin can set it"))
    assert pipe(book)._one(ch, i, "monitoring", NOW) == "monitoring"
    assert "isolate_device" not in ch.names()
    [n] = urgent(ch)
    assert "may not enter defense" in n["text"] and f"A person should isolate {HOST}" in n["text"]
    assert "No model looked at this" in n["text"]
    assert n["device"] == HOST                       # the firewall names its MAC for the owner


def test_an_unknown_mac_isolates_nothing_and_says_so():
    book, i = severe_and_spread()
    ch = chan(leases={"leases": [], "untrusted": []})
    pipe(book)._one(ch, i, "management", NOW)
    assert "isolate_device" not in ch.names() and modes(ch)[0][0] == "defense"
    [n] = urgent(ch)
    assert f"the MAC of {HOST} is not known" in n["text"]


def test_isolate_device_not_granted_isolates_nothing():
    book, i = severe_and_spread()
    ch = Chan({"leases": LEASES}, listed=("alerts", "leases", "mode_set", "report", "notify"))
    pipe(book)._one(ch, i, "defense", NOW)
    assert "isolate_device" not in ch.names() and "isolate_device is not granted" in urgent(ch)[0]["text"]


def test_a_protected_host_is_refused_and_reported():
    book, i = severe_and_spread()
    ch = chan(isolate_device=ToolRefused(PROTECTED))
    pipe(book)._one(ch, i, "management", NOW)
    assert ch.names().count("isolate_device") == 1
    [n] = urgent(ch)
    assert "refused by the firewall (protected)" in n["text"] and "Release it" not in n["text"]
    assert i.acted == [] and i.not_done[0]["why"] == "refused by the firewall (protected)"


def test_a_host_that_is_already_isolated_is_not_isolated_again():
    book, i = severe_and_spread()
    ch = chan(actions={"live": [{"id": 3, "kind": "isolate", "target": MAC, "seconds_left": 900}]})
    pipe(book)._one(ch, i, "defense", NOW)
    assert "isolate_device" not in ch.names() and "already isolated" in urgent(ch)[0]["text"]


def test_after_the_hourly_limit_the_rule_still_asks_so_the_firewall_names_the_device():
    """The agent does not stop itself after a limit refusal: the firewall's refusal is cheap, and it is what names
    the device to the owner."""
    book, i = severe_and_spread()
    p = pipe(book)
    p.defense.stop_until = NOW + 600
    ch = chan()
    p._one(ch, i, "defense", NOW)
    assert "isolate_device" in ch.names()


def test_at_most_one_fallback_per_incident():
    book, i = severe_and_spread()
    p = pipe(book)
    ch = chan()
    p._one(ch, i, "management", NOW)
    p._one(ch, i, "defense", NOW + 60)
    assert ch.names().count("isolate_device") == 1 and len(urgent(ch)) == 1


# --- a failed triage is tried again --------------------------------------------------------------------

def rounds(p, ch, times, mode="monitoring"):
    """The pipeline's own per-round step with no new signal: every incident the book says is due, triaged."""
    for t in times:
        for inc in p.book.add([], t):
            mode = p._one(ch, inc, mode, t)
    return mode


def test_a_failed_triage_is_retried_after_five_minutes_three_times_and_the_rule_acts_once():
    book, i = severe_and_spread()
    model = Scripted({"verdict": "maybe"})                        # every triage fails
    p, ch = pipe(book, model), chan()
    s = incidents.RETRY_FAILED_S
    rounds(p, ch, [NOW, NOW + 30, NOW + s - 1, NOW + s, NOW + s + 30, NOW + 2 * s, NOW + 3 * s, NOW + 3 * s + 30])
    reports = [r for r in ch.told("report") if r["kind"] == "incident"]
    assert len(reports) == 1 + incidents.RETRY_MAX and i.failures == 1 + incidents.RETRY_MAX
    assert ch.names().count("isolate_device") == 1 and len(urgent(ch)) == 1       # the rule: once per incident
    assert len([n for n in ch.told("notify") if "no model verdict" in n["title"]]) == 1   # one notice, four reports
    calls = model.calls
    book.add([Signal("ids.spread", HOST, 5, {"inside_targets": 10})], NOW + 3 * s)          # the same attack again
    rounds(p, ch, [NOW + 4 * s, NOW + 5 * s - 60])                 # still open, retries spent: quiet
    assert len(book.incidents) == 1
    assert model.calls == calls and len(ch.told("report")) == len(reports)


def test_a_retry_that_gets_a_verdict_stops_the_retries():
    book, i = severe_and_spread()
    p, ch = pipe(book, Scripted({"verdict": "maybe"})), chan()
    rounds(p, ch, [NOW])
    p.model_state.model = Scripted({**ANSWER, "mode": "stay", "severity": "info"})
    rounds(p, ch, [NOW + incidents.RETRY_FAILED_S])
    assert i.verdict["verdict"] == "real" and p.model_state.model.calls == 1
    rounds(p, ch, [NOW + 2 * incidents.RETRY_FAILED_S, NOW + 3 * incidents.RETRY_FAILED_S])
    assert p.model_state.model.calls == 1


def test_with_no_model_configured_nothing_is_retried_the_rule_is_the_answer():
    book, i = severe_and_spread()
    p, ch = pipe(book), chan()
    s = incidents.RETRY_FAILED_S
    rounds(p, ch, [NOW, NOW + s, NOW + 2 * s, NOW + 3 * s])
    assert len(ch.told("report")) == 1 and ch.names().count("isolate_device") == 1 and i.failures == 0
    assert len([n for n in ch.told("notify") if "no model verdict" in n["title"]]) == 1


def test_a_down_model_is_retried_and_its_notice_is_not_sent_again_after_a_restart(tmp_path):
    book, i = severe_and_spread()
    p, ch = pipe(book, Scripted(), ok=False), chan()
    rounds(p, ch, [NOW])
    book.save(tmp_path / "i.json")
    p2, ch2 = pipe(incidents.Book.load(tmp_path / "i.json"), Scripted(), ok=False), chan()
    rounds(p2, ch2, [NOW + incidents.RETRY_FAILED_S])
    assert not [n for n in ch2.told("notify") if "no model verdict" in n["title"]]
    # a retry that made no model call (the probe says it is down) is not counted and has nothing new to report
    assert ch2.told("report") == [] and p2.book.incidents[i.id].failures == 1


def test_retries_while_the_probe_fails_are_not_spent_and_end_after_an_hour():
    """Retries made while the probe fails are not spent: a model back within 15 minutes still has its retries."""
    book, i = severe_and_spread()
    p, ch = pipe(book, Scripted(), ok=False), chan()
    s = incidents.RETRY_FAILED_S
    for k in range(0, 13):                                  # an hour of retries while the model is down
        book.add([Signal("ids.severe", HOST, 5, {"sids": [1], "count": 1})], NOW + k * s)   # it keeps going
        rounds(p, ch, [NOW + k * s])
    assert i.failures == 1 and i.first_failed_at == pytest.approx(NOW, abs=5)
    assert len(ch.told("report")) == 1                      # the first one only
    book.add([Signal("ids.severe", HOST, 5, {"sids": [1], "count": 1})], NOW + 13 * s)
    assert i.failed_at == NOW + 12 * s                      # every uncounted round was a retry, 5 minutes apart
    assert not i.retry_due(NOW + 13 * s)                    # 65 minutes after the first failure: no more retries


def test_failed_at_is_when_the_failure_was_seen(monkeypatch):
    """A 180 s hang does not shorten the 5 minutes to the retry."""
    from swirlagent import loop, triage
    t = [1000.0]

    def hangs(*a, **k):
        t[0] += 180
        return loop.Outcome(False, "model: the model did not answer in time")
    monkeypatch.setattr(triage, "run", hangs)
    book, i = severe_and_spread()
    p, ch = pipe(book, Scripted(), True), chan()
    p.clock = lambda: t[0]
    p._round = (NOW, t[0])
    p._one(ch, i, "monitoring", NOW)
    assert i.failed_at == NOW + 180
    assert not i.retry_due(NOW + incidents.RETRY_FAILED_S) and i.retry_due(NOW + 180 + incidents.RETRY_FAILED_S)


# --- the rule and a static-address host -----------------------------------------------------------------

def test_the_rule_isolates_a_static_address_host_by_the_mac_from_the_neighbour_table():
    book, i = severe_and_spread()
    ch = chan(leases={"leases": [], "untrusted": []},
              neighbours={"neighbours": [{"address": HOST, "mac": MAC, "network": "home", "state": "reachable"}],
                          "truncated": False})
    ch.listed = ch.listed + [{"name": "neighbours", "description": "neighbours", "schema": {"type": "object"}}]
    pipe(book)._one(ch, i, "management", NOW)
    assert ch.told("neighbours") == [{"address": HOST}]
    assert ch.told("isolate_device") == [{"mac": MAC, "minutes": 30, "reason": f"{i.id}: {REASON}"}]
    [n] = urgent(ch)
    assert f"isolated {MAC} for 30 minutes" in n["text"] and i.acted[0]["by"] == "rule"


@pytest.mark.parametrize("sigs", [
    [Signal("ids.spread", HOST, 5, {})],
    [Signal("ids.severe", HOST, 5, {})],
])
def test_only_severe_and_spread_together_take_the_rule(sigs):
    book = incidents.Book()
    i = book.add(sigs, NOW)[0]
    ch = chan()
    pipe(book)._one(ch, i, "management", NOW)
    assert not {"isolate_device", "leases"} & set(ch.names()) and urgent(ch) == []
    assert ("defense", REASON) not in modes(ch)


def test_noise_and_the_box_never_take_the_rule():
    for host in (incidents.NOISE_HOST, "box"):
        book = incidents.Book()
        i = book.add([Signal("ids.severe", host, 5, {}), Signal("ids.spread", host, 5, {})], NOW)[0]
        ch = chan()
        pipe(book)._one(ch, i, "management", NOW)
        assert urgent(ch) == [] and "isolate_device" not in ch.names()


# --- notify -----------------------------------------------------------------------------------------------

def test_notify_does_nothing_but_notify():
    book, i = severe_and_spread()
    ch = chan()
    assert pipe(book, fallback="notify")._one(ch, i, "management", NOW) == "monitoring"   # the raise, no more
    assert modes(ch) == [("monitoring", f"{i.id}: no model verdict, score 10")]
    assert "isolate_device" not in ch.names()
    [n] = urgent(ch)
    assert f"a person should isolate {HOST} (MAC {MAC}) on the Actions page" in n["text"]   # the MAC too
    assert "No model looked at this: no model is set." in n["text"]
    assert n["about"] == {"isolate": MAC}                   # once an hour per host, outside the shared 20
    assert i.acted == []
    assert i.fallback and not i.defense                 # no defense ran, no defense end report


def test_a_refused_raise_is_not_a_defense_incident():
    book, i = severe_and_spread()
    ch = chan(mode_set=ToolRefused("the brain may not enter defense"))
    pipe(book)._one(ch, i, "monitoring", NOW)
    # the latch is an effect in force: a raise refused by the ceiling leaves it clear and the attempt
    # pending (the rule acts again on newer evidence once the ceiling allows defense)
    assert not i.fallback and not i.defense and i.rule_pending["cause"] == "ceiling"


@pytest.mark.parametrize("why, said", [
    ("model: the model answered HTTP 503: no backend is running", "the model refused (HTTP 503)"),
    ("model: the model did not answer in time", "the model ran out of time"),
    ("time", "the model ran out of time"),
    ("model: cannot reach the model (ConnectionRefusedError)", "the model did not answer (it could not be reached)"),
    ("invalid answer: answer.verdict: one of real, false_alarm, unclear", "the model gave no usable answer")])
def test_the_fallback_says_what_happened(why, said, monkeypatch):
    """An immediate 503 is not 'no verdict in time'."""
    from swirlagent import loop, triage
    monkeypatch.setattr(triage, "run", lambda *a, **k: loop.Outcome(False, why))
    book, i = severe_and_spread()
    ch = chan()
    pipe(book, Scripted(), True)._one(ch, i, "management", NOW)
    [n] = urgent(ch)
    assert f"No model looked at this: {said}." in n["text"]
    assert said in ch.told("report")[0]["body"]


def test_a_model_down_at_the_probe_says_so():
    book, i = severe_and_spread()
    ch = chan()
    pipe(book, Scripted(), False, fallback="notify")._one(ch, i, "management", NOW)
    assert "No model looked at this: the model did not answer (its last probe failed)." in urgent(ch)[0]["text"]


# --- a model that answers late ----------------------------------------------------------------------------

def test_a_late_model_neither_repeats_nor_undoes_the_rules_action():
    book, i = severe_and_spread()
    p = pipe(book)
    ch = chan()
    p._one(ch, i, "management", NOW)                                        # the rule acts
    late = {**ANSWER, "mode": "monitoring",
            "actions": [{"kind": "isolate_device", "target": MAC, "minutes": 30, "reason": "it scans"}]}
    p.model_state = MS(Scripted(late))
    ch2 = chan()
    assert p._one(ch2, i, "defense", NOW + 120) == "defense"
    assert "isolate_device" not in ch2.names() and "mode_set" not in ch2.names()
    # said as done ("Done: … by the rule, before this verdict"), never as a suggestion
    assert f"Done: isolated {MAC} for 30 min" in ch2.told("report")[0]["body"]
    assert "before this verdict" in ch2.told("report")[0]["body"]
    p.model_state = MS(Scripted({**late, "verdict": "false_alarm", "actions": []}))
    ch3 = chan()
    p._one(ch3, i, "defense", NOW + 240)
    assert "action_release" not in ch3.names() and i.acted[0]["released"] is False


# --- offline: the rule never runs ---------------------------------------------------------

def run_daemon(tmp_path, answer, seconds=120):
    """The daemon with the real monitor job and a pipeline without a model, whose book already holds a matching
    incident (ids.severe + ids.spread for one inside host); the firewall's alerts show the same host again."""
    src = "192.168.10.9"
    book = incidents.Book()
    held = book.add([Signal("ids.severe", src, 5, {"sids": [100]}), Signal("ids.spread", src, 5, {"inside_targets": 10})],
                    NOW)[0]
    ms = MS(None, fallback="act")
    p = Pipeline(ms, book=book, save=False)
    ch = Chan({"heartbeat": answer, "alerts": alerts(spread(src, severe=True), minutes=1), "events": fx("events"),
               "uplink": fx("uplink"), "doctor": fx("doctor"), "actions": {"live": []}, "isolate_device": {"id": 5},
               "leases": {"leases": [{"mac": MAC, "ip": src, "hostname": "laptop"}], "untrusted": ["leases[].hostname"]}})
    clock = [0.0]
    d = None

    def wait(s):
        time.sleep(0.01)                                # let the background job's thread move
        clock[0] += max(s, 0.5)
        if clock[0] > seconds:
            d.stop()

    job = monitor.monitor_job(ms, lambda: d.state.get("mode"), wall=lambda: NOW + clock[0], hook=p.on_poll)
    d = daemon.Daemon(ch, jobs=[job], state_path=tmp_path / "state.json", clock=lambda: clock[0],
                      wall=lambda: NOW + clock[0], wait=wait, signals=False)
    d.run()
    for thread, _ in list(d._bg.values()):
        thread.join(5)
    return ch, held


def test_an_offline_agent_never_takes_the_fallback_path_even_with_a_matching_incident(tmp_path):
    ch, held = run_daemon(tmp_path, heartbeat_answer("offline", offline_at="2026-11-27T06:00:00Z"))
    assert set(ch.names()) == {"heartbeat"}
    assert held.fallback is False and held.triaged_score is None and held.acted == []


def test_the_same_agent_online_does_take_it(tmp_path):
    """The contrast that keeps the offline test honest: online, the same set-up raises defense and isolates."""
    ch, held = run_daemon(tmp_path, heartbeat_answer("online"))
    assert ("defense", REASON) in modes(ch)
    assert ch.told("isolate_device")[0]["mac"] == MAC and held.fallback is True


# --- the rule as insurance when the verdict takes no action ---

LENIENT = {"verdict": "real", "severity": "warn", "summary": "Exploit attempts at many inside hosts.",
           "reasons": ["none of the targets is protected"], "mode": "stay", "actions": []}
INS = "rule ids.severe+ids.spread; the verdict took no action"


def test_a_lenient_verdict_on_severe_and_spread_gets_the_fallback_rule():
    book, i = severe_and_spread()
    ch = chan()
    assert pipe(book, Scripted(LENIENT))._one(ch, i, "monitoring", NOW) == "defense"
    assert modes(ch) == [("defense", INS)]
    assert ch.told("isolate_device") == [{"mac": MAC, "minutes": 30, "reason": f"{i.id}: {INS}"}]
    [n] = urgent(ch)
    assert n["title"] == f"Incident {i.id}: the rule ids.severe+ids.spread acted on {HOST}"
    assert n["text"].startswith("The rule acted; the model said real, warn, no action.")
    body = ch.told("report")[0]["body"]
    assert "The rule ids.severe+ids.spread acted; the model said real, warn, no action." in body
    assert i.fallback and i.acted[0]["by"] == "rule"


@pytest.mark.parametrize("answer", [{**LENIENT, "verdict": "false_alarm", "severity": "info"},
                                    {**LENIENT, "severity": "urgent", "mode": "defense",
                                     "actions": [{"kind": "isolate_device", "target": MAC, "minutes": 30,
                                                  "reason": "spread"}]}])
def test_a_false_alarm_or_the_models_own_isolation_is_left_alone(answer):
    book, i = severe_and_spread()
    ch = chan()
    pipe(book, Scripted(answer))._one(ch, i, "monitoring", NOW)
    assert not i.fallback and not [a for a in i.acted if a["by"] == "rule"]
    assert INS not in str(ch.told("mode_set"))
    # the model's own isolate is the model's (carried out at once after its own raise), never the rule's
    assert [a["by"] for a in i.acted] == ([] if answer["verdict"] == "false_alarm" else ["model"])


def test_the_insurance_is_not_undone_by_the_verdicts_own_lower_mode():
    """A lenient verdict asking for monitoring must not lower the defense the rule raised."""
    book, i = severe_and_spread()
    ch = chan()
    assert pipe(book, Scripted({**LENIENT, "mode": "monitoring"}))._one(ch, i, "defense", NOW) == "defense"
    book, i = severe_and_spread()
    ch = chan()
    assert pipe(book, Scripted({**LENIENT, "mode": "management"}))._one(ch, i, "monitoring", NOW) == "defense"
    assert [a["mode"] for a in ch.told("mode_set")] == ["defense"]


def test_a_protected_source_takes_no_fallback_rule():
    from swirlagent.calibration import Owner
    book, i = severe_and_spread()
    p = pipe(book)
    p.model_state.owner = Owner.from_config({"protected": [HOST]})
    ch = chan()
    p._one(ch, i, "monitoring", NOW)
    assert "defense" not in [a["mode"] for a in ch.told("mode_set")] and urgent(ch) == [] and not i.fallback


def test_a_lenient_verdict_with_fallback_notify_only_notifies():
    book, i = severe_and_spread()
    ch = chan()
    assert pipe(book, Scripted(LENIENT), fallback="notify")._one(ch, i, "monitoring", NOW) == "monitoring"
    assert "isolate_device" not in ch.names() and modes(ch) == []
    [n] = urgent(ch)
    assert n["title"] == f"Incident {i.id}: rule ids.severe+ids.spread, the model said real: a person should isolate {HOST}"
    assert f"a person should isolate {HOST} (MAC {MAC}) on the Actions page" in n["text"]


def test_a_lenient_verdict_for_a_tester_takes_no_rule():
    from swirlagent.calibration import Owner
    book, i = severe_and_spread()
    p = pipe(book, Scripted(LENIENT))
    p.model_state.owner = Owner.from_config({"testers": [HOST]})
    ch = chan()
    p._one(ch, i, "monitoring", NOW)
    assert "isolate_device" not in ch.names() and urgent(ch) == [] and not i.fallback


def test_a_lenient_verdict_when_may_enter_is_below_defense():
    book, i = severe_and_spread()
    ch = chan(mode_set=ToolRefused("the brain may not enter defense"))
    assert pipe(book, Scripted(LENIENT))._one(ch, i, "monitoring", NOW) == "monitoring"
    [n] = urgent(ch)
    # the fallback's refused raise leads with "NOT isolated …" like the protected-host
    # rule's (its NOT-done record); the model's words follow
    assert n["text"].startswith("NOT isolated ") and "The model said real, warn, no action." in n["text"]
    assert "A person should isolate" in n["text"]
    assert "isolate_device" not in ch.names()


def test_the_insurance_acts_once_and_a_later_lenient_verdict_does_not_repeat_it():
    book, i = severe_and_spread()
    p = pipe(book, Scripted(LENIENT))
    ch = chan()
    p._one(ch, i, "monitoring", NOW)
    ch2 = chan(actions={"live": [{"id": 11, "kind": "isolate_device", "target": MAC, "seconds_left": 1700}]})
    book.add([Signal("ids.many", HOST, 3, {"sids": [1, 2, 3, 4, 5], "distinct_sids": 5})], NOW + 60)
    p._one(ch2, i, "defense", NOW + 60)
    assert "isolate_device" not in ch2.names() and urgent(ch2) == []
