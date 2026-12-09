"""The owner is told what was NOT done, first, in a budget lower-value traffic cannot fill."""
import pytest
from pipeline_fakes import ANSWER, Chan, Scripted, incident

from swirlagent import defense, reports, verdicts
from swirlagent.channel import ToolRefused
from swirlagent.signals import Signal

NOW = 1_795_000_000.0
HOST = "192.0.2.10"
MAC = "02:00:5e:00:53:10"
LEASES = {"leases": [{"mac": MAC, "ip": HOST, "hostname": "laptop"}], "static_hosts": [], "untrusted": ["leases[].hostname"]}
LIMIT = ("the brain may start 2 actions an hour ([brain] actions_per_hour) and has started 2: the next is possible "
         "in 59 min")


@pytest.fixture(autouse=True)
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))
    reports.reset()


def inc():
    _, i = incident(Signal("ids.spread", HOST, 5, {"inside_targets": 10, "targets": ["192.0.2.20"]}), host=HOST)
    return i


def long_answer(**over):
    return {**ANSWER, "mode": "stay", "summary": "s" * 390, "reasons": ["r" * 190] * 5,
            "actions": [{"kind": "isolate_device", "target": MAC, "minutes": 30, "reason": "probing"}], **over}


def run(ch, i, ans, mode="defense", d=None):
    d = d or defense.Defense()
    d.undone = []
    lines = d.act_on_verdict(ch, i, ans, mode, NOW)
    verdicts.with_verdict(ch, i, ans, mode, lines,
                          undone=[e for e in d.undone if defense.person_should(e) or defense.mode_gated(e)])
    return d


def test_a_refused_isolation_is_the_title_and_the_first_line_and_goes_in_the_isolate_budget():
    i = inc()
    ch = Chan({"leases": LEASES, "actions": {"live": [], "recent": []}, "isolate_device": ToolRefused(LIMIT)})
    run(ch, i, long_answer())
    [n] = ch.told("notify")
    head = f"NOT isolated {MAC} (address {HOST}): the firewall refused it (limit) — a person should isolate it"
    assert n["title"].startswith(f"Incident {i.id}: NOT isolated {MAC}")
    assert n["text"].startswith(head) and len(n["text"]) <= verdicts.NOTIFY_TEXT_MAX
    assert n["severity"] == "urgent" and n["about"] == {"isolate": MAC}


def test_past_the_limit_the_agent_still_asks_and_says_not_isolated():
    i, d = inc(), defense.Defense()
    d.stop_until = NOW + 600
    ch = Chan({"leases": LEASES, "actions": {"live": [], "recent": []}, "isolate_device": ToolRefused(LIMIT)})
    run(ch, i, long_answer(), d=d)
    assert len(ch.told("isolate_device")) == 1
    [n] = ch.told("notify")
    assert "NOT isolated" in n["title"] and "(limit)" in n["text"].split("\n")[0]


@pytest.mark.parametrize("why", ["that target is protected: the firewall never lets the brain block or isolate it",
                                 "that target is a declared tester ([actions] testers): the firewall never lets the "
                                 "brain block or isolate it"])
def test_a_protected_or_tester_refusal_is_no_call_to_a_person(why):
    i = inc()
    ch = Chan({"leases": LEASES, "actions": {"live": [], "recent": []}, "isolate_device": ToolRefused(why)})
    run(ch, i, long_answer())
    [n] = ch.told("notify")
    assert "NOT isolated" not in n["title"] and "about" not in n


def test_a_mode_gate_is_no_call_to_a_person_either():
    """The first verdict came in monitoring: the second look under defense acts, so nothing is 'NOT isolated' yet."""
    i, ch = inc(), Chan({"leases": LEASES})
    run(ch, i, long_answer(mode="defense"), mode="monitoring")
    assert all("NOT isolated" not in n["title"] for n in ch.told("notify"))


def test_a_host_already_told_this_hour_is_not_told_again_without_about():
    """After the firewall's one-per-device-an-hour dedupe refuses a "NOT isolated" urgent (shadow mode), the agent
    does not send the same urgent again without `about`: the dedupe stands and the verdict is in the report."""
    i = inc()
    ch = Chan({"leases": LEASES, "actions": {"live": [], "recent": []}, "isolate_device": ToolRefused(LIMIT)})
    calls = []

    def notify(tool, args=None):
        calls.append(dict(args))
        if len(calls) == 1:
            raise ToolRefused(f"about.isolate: {MAC} has had such a message in the last hour")
        return {"queued": True}
    real = ch.call
    ch.call = lambda tool, args=None: notify(tool, args) if tool == "notify" else real(tool, args)
    run(ch, i, long_answer())
    assert len(calls) == 1 and "about" in calls[0]
    assert calls[0]["title"].startswith(f"Incident {i.id}: NOT isolated")
    assert any(t == "report" for t, _ in ch.calls)


def test_a_done_action_comes_before_the_models_words():
    i = inc()
    ch = Chan({"leases": LEASES, "actions": {"live": [], "recent": []}, "isolate_device": {"id": 8}})
    run(ch, i, long_answer())
    [n] = ch.told("notify")
    assert n["text"].startswith(f"Done: isolate_device {MAC} for 30 min (action 8)")


def test_the_kept_busy_notice_has_its_own_class():
    i, ch = inc(), Chan()
    verdicts.over_limit(ch, i, True)
    [n] = ch.told("notify")
    assert n["class"] == "busy" and n["title"] == "The brain is being kept busy"


def test_a_rule_that_could_not_act_says_not_isolated_first():
    _, i = incident(Signal("ids.severe", HOST, 5, {"targets": ["192.0.2.20"]}),
                    Signal("ids.spread", HOST, 5, {"inside_targets": 10}), host=HOST)
    ch = Chan({"leases": LEASES, "actions": {"live": [], "recent": []}, "isolate_device": ToolRefused(LIMIT)})
    d = defense.Defense()
    d.undone = []
    d.fallback(ch, i, "defense", "act", NOW)
    [n] = ch.told("notify")
    assert n["title"].startswith(f"Incident {i.id}: NOT isolated {MAC} (address {HOST}): the rule could not act")
    assert n["text"].startswith(f"NOT isolated {MAC} (address {HOST}): the rule could not act: the firewall refused it "
                                "(limit) — a person should isolate it") and n["about"] == {"isolate": MAC}


def test_a_rules_action_refused_by_the_cut_off_is_tried_again_once_it_has_passed():
    """The protected-host rule's isolation refused during the firewall's cut-off (refusals) is tried again once the
    cut-off has passed."""
    from swirlagent import backstop, calibration, incidents
    book = incidents.Book()
    [i] = book.add([Signal("zeek.scan", HOST, 5, {"targets": ["192.0.2.20"]})], NOW)
    owner = calibration.Owner.from_config({"protected": ["192.0.2.20"]})
    cutoff = ToolRefused("the firewall turned down 30 of the brain's requests in the last 10 minutes, this one among "
                         "them: it is not tried again for a while")
    ch = Chan({"leases": LEASES, "actions": {"live": [], "recent": []}, "isolate_device": cutoff})
    d = defense.Defense()
    backstop.run(d, ch, i, {**ANSWER, "severity": "warn", "actions": []}, "defense", NOW, owner)
    assert len(ch.told("isolate_device")) == 1 and i.id in d.retries
    ch.results["isolate_device"] = {"id": 12}
    i.last_at = NOW + 300                                           # the attack goes on
    assert d.retry_rules(ch, book, NOW + 300) is False and len(ch.told("isolate_device")) == 1   # not yet
    assert d.retry_rules(ch, book, NOW + defense.CUTOFF_WAIT_S) is True
    assert len(ch.told("isolate_device")) == 2 and i.acted[-1]["by"] == "calibration"
    assert "the rule tried again" in i.log[-1]["what"] and d.retries == {}


def test_a_rules_retry_is_dropped_when_the_incident_went_quiet():
    from swirlagent import incidents
    book = incidents.Book()
    [i] = book.add([Signal("zeek.scan", HOST, 5, {"targets": ["192.0.2.20"]})], NOW)
    d = defense.Defense()
    d.retries[i.id] = {"kind": "isolate_device", "target": MAC, "minutes": 30, "reason": "rule: x", "by": "rule",
                       "at": NOW + 600, "tries": 1}
    ch = Chan({"leases": LEASES, "actions": {"live": [], "recent": []}})
    # (True, the book changed: the retries are kept with it, and this one is gone)
    assert d.retry_rules(ch, book, NOW + defense.const("QUIET_S") + 1) is True and ch.told("isolate_device") == []
    assert d.retries == {}


def test_the_brains_own_refusals_get_a_fixed_warning_and_no_model():
    """Brain.refused incidents are not triaged by the model (it would call them false alarms): the agent sends a fixed warning."""
    from pipeline_fakes import MS, Scripted
    from swirlagent import incidents
    from swirlagent.pipeline import Pipeline
    model = Scripted({**ANSWER, "verdict": "false_alarm", "severity": "info"})
    pl = Pipeline(MS(model), book=incidents.Book(), save=False)
    [i] = pl.book.add([Signal("brain.refused", "box", 3, {"count": 4, "what": {"mode_set": 3, "unknown": 1}})], NOW)
    ch = Chan()
    pl._one(ch, i, "monitoring", NOW)
    assert model.calls == 0
    [n] = ch.told("notify")
    assert n["severity"] == "warn" and n["title"].startswith("The firewall refused the brain 4 times in 10 minutes")
    assert "mode_set ×3, unknown ×1" in n["text"] and "a person should look" in n["title"]
    assert ch.told("report")[0]["incident"] == i.id
    pl._one(ch, i, "monitoring", NOW + 60)
    assert len(ch.told("notify")) == 1                                  # once per incident


def test_other_signals_about_the_box_are_still_triaged_and_the_warning_goes_regardless():
    from pipeline_fakes import MS, Scripted
    from swirlagent import incidents
    from swirlagent.pipeline import Pipeline
    model = Scripted({**ANSWER, "verdict": "false_alarm", "severity": "info"})
    pl = Pipeline(MS(model), book=incidents.Book(), save=False)
    [i] = pl.book.add([Signal("brain.refused", "box", 3, {"count": 3}), Signal("login.failures", "box", 3, {"count": 10})],
                      NOW)
    ch = Chan()
    pl._one(ch, i, "monitoring", NOW)
    assert model.calls == 1 and ch.told("notify")[0]["title"].startswith("The firewall refused the brain 3 times")


def test_a_client_id_seen_on_other_macs_is_a_fixed_note_in_the_packet_and_the_report():
    """Rotated identities that ask DHCP with the same client id are linked by the agent in a fixed note (the model would not link them)."""
    from pipeline_fakes import MS, Scripted
    from swirlagent import incidents
    from swirlagent.pipeline import Pipeline
    cid = "ff:56:50:4d:98:00:02:00:00:ab:11:aa:bb"
    macs = ["46:db:20:eb:c0:11", "4a:8a:d1:4c:5e:10", "f2:75:86:73:10:65"]
    model = Scripted({**ANSWER, "severity": "warn", "mode": "stay"})
    pl = Pipeline(MS(model), book=incidents.Book(), save=False)
    seen = []
    for n, mac in enumerate(macs):
        host = f"192.0.2.{100 + n}"
        ch = Chan({"leases": {"leases": [{"mac": mac, "ip": host, "hostname": "tv", "client_id": cid}],
                              "static_hosts": [], "untrusted": ["leases[].hostname", "leases[].client_id"]},
                   "actions": {"live": [], "recent": []}})
        [i] = pl.book.add([Signal("zeek.scan", host, 5, {"targets": ["192.0.2.20"]})], NOW + n * 60)
        pl._one(ch, i, "monitoring", NOW + n * 60)
        seen.append((i, ch))
    assert "same_dhcp_client_on_other_macs" in str(model.last[0])     # the agent's fact (the id itself stays fenced)
    report = seen[2][1].told("report")[0]["body"]
    assert "client id was seen on 2 other MACs" in report and seen[0][0].id in report
    assert "other MACs" not in seen[0][1].told("report")[0]["body"]


SHADOW = ToolRefused('mode_set: the owner lets the brain go no higher than monitoring ([brain] may_enter)')


@pytest.mark.parametrize("asked, mode_set", [("defense", SHADOW), ("stay", {"ok": True})])
def test_in_shadow_mode_the_message_leads_with_not_isolated_and_survives_the_cut(asked, mode_set):
    """The title and the first line say what was not done (so the 1000-character cut cannot hide it), and the model's
    words are marked."""
    i = inc()
    ch = Chan({"leases": LEASES, "mode_set": mode_set})
    run(ch, i, long_answer(mode=asked, summary="Real in-network scanning by a host that is not a declared tester; "
                                               "isolate it. " + "s" * 300), mode="monitoring")
    urgent = [n for n in ch.told("notify") if n["severity"] == "urgent"]
    assert len(urgent) == 1
    n = urgent[0]
    head = (f"NOT isolated {MAC} (address {HOST}): the mode is monitoring, where the brain may not act — a person "
            "should isolate it")
    assert n["title"].startswith(f"Incident {i.id}: NOT isolated {MAC}")
    assert n["text"].startswith(head) and len(n["text"]) <= verdicts.NOTIFY_TEXT_MAX
    # the fact lines (here "Suggested, not done") come before the model's marked words
    assert any("The brain's assessment (a suggestion" in ln for ln in n["text"].split("\n")[1:])
    assert n["about"] == {"isolate": MAC}
    assert not ch.told("isolate_device")


def test_an_unclear_verdict_held_by_the_mode_is_no_call_to_a_person():
    i = inc()
    ch = Chan({"leases": LEASES, "mode_set": SHADOW})
    run(ch, i, long_answer(verdict="unclear", severity="warn", mode="monitoring"), mode="monitoring")
    assert all("NOT isolated" not in n["title"] for n in ch.told("notify"))


def test_a_dhcpcd_client_id_is_compared_by_its_duid_not_its_mac_derived_iaid():
    """Dhcpcd's RFC 4361 id is ff:<IAID from the MAC>:<DUID>: it is compared by its DUID, since each rotated MAC gives a new IAID."""
    from pipeline_fakes import MS, Scripted
    from swirlagent import incidents
    from swirlagent.pipeline import Pipeline, client_key
    duid = "00:01:00:01:30:d7:f9:af:02:00:5e:00:53:01"
    macs = ["02:00:5e:10:20:31", "02:00:5e:10:20:32", "02:00:5e:10:20:33"]
    cids = [f"ff:{m[6:].replace(':', ':')[:11]}:{duid}" for m in macs]      # ff:<IAID = MAC bytes 2-5>:<DUID>
    assert len(set(cids)) == 3 and len({client_key(c) for c in cids}) == 1
    model = Scripted({**ANSWER, "severity": "warn", "mode": "stay"})
    pl = Pipeline(MS(model), book=incidents.Book(), save=False)
    last = None
    for n, (mac, cid) in enumerate(zip(macs, cids)):
        host = f"192.0.2.{110 + n}"
        ch = Chan({"leases": {"leases": [{"mac": mac, "ip": host, "hostname": "scanner", "client_id": cid}],
                              "static_hosts": [], "untrusted": ["leases[].hostname", "leases[].client_id"]},
                   "actions": {"live": [], "recent": []}})
        [i] = pl.book.add([Signal("zeek.scan", host, 5, {"targets": ["192.0.2.20"]})], NOW + n * 60)
        pl._one(ch, i, "monitoring", NOW + n * 60)
        last = ch
    assert "client id was seen on 2 other MACs" in last.told("report")[0]["body"]


def test_client_keys():
    from swirlagent.pipeline import client_key
    assert client_key("01:02:00:5e:10:20:31") == "01:02:00:5e:10:20:31"      # type 1 + the MAC: never matches another
    assert client_key("FF:5E:10:20:31:00:02:00:00:AB:11") == "duid 00:02:00:00:ab:11"
    assert client_key("my-laptop") == "my-laptop" and client_key("") is None and client_key(None) is None
    assert client_key("ff:01:02") == "ff:01:02"                               # too short for an IAID and a DUID


def test_a_rules_action_refused_again_and_again_stops_after_rule_retries():
    """A rule's action refused every time is tried RULE_RETRIES times more, then no more in that hour; a success in
    between ends it. While the attack goes on, the next hour gets one more attempt (and a new count); once it
    stops, nothing more."""
    from swirlagent import backstop, calibration, incidents
    book = incidents.Book()
    [i] = book.add([Signal("zeek.scan", HOST, 5, {"targets": ["192.0.2.20"]})], NOW)
    owner = calibration.Owner.from_config({"protected": ["192.0.2.20"]})
    cutoff = ToolRefused("the firewall turned down 30 of the brain's requests in the last 10 minutes, this one among "
                         "them: it is not tried again for a while")
    ch = Chan({"leases": LEASES, "actions": {"live": [], "recent": []}, "isolate_device": cutoff})
    d = defense.Defense()
    backstop.run(d, ch, i, {**ANSWER, "severity": "warn", "actions": []}, "defense", NOW, owner)
    t = NOW
    for k in range(3):                                              # up to NOW + 30 min: the hour's retries
        t += defense.CUTOFF_WAIT_S
        i.last_at = t                                               # the attack goes on
        d.retry_rules(ch, book, t)
    assert len(ch.told("isolate_device")) == 1 + defense.RULE_RETRIES
    assert d.retries[i.id]["at"] == NOW + defense.LIMIT_STOP_S      # the next attempt: when the next hour begins
    d.retry_rules(ch, book, NOW + defense.LIMIT_STOP_S)             # nothing after the last refusal: it stopped
    assert len(ch.told("isolate_device")) == 1 + defense.RULE_RETRIES and d.retries == {}


def test_a_success_ends_the_retries():
    from swirlagent import backstop, calibration, incidents
    book = incidents.Book()
    [i] = book.add([Signal("zeek.scan", HOST, 5, {"targets": ["192.0.2.20"]})], NOW)
    owner = calibration.Owner.from_config({"protected": ["192.0.2.20"]})
    cutoff = ToolRefused("the firewall turned down 30 of the brain's requests in the last 10 minutes, this one among "
                         "them: it is not tried again for a while")
    ch = Chan({"leases": LEASES, "actions": {"live": [], "recent": []}, "isolate_device": cutoff})
    d = defense.Defense()
    backstop.run(d, ch, i, {**ANSWER, "severity": "warn", "actions": []}, "defense", NOW, owner)
    i.last_at = NOW + defense.CUTOFF_WAIT_S
    d.retry_rules(ch, book, NOW + defense.CUTOFF_WAIT_S)               # refused again: tries 2
    assert d.retries[i.id]["tries"] == 2
    ch.results["isolate_device"] = {"id": 12}
    i.last_at = NOW + 2 * defense.CUTOFF_WAIT_S
    assert d.retry_rules(ch, book, NOW + 2 * defense.CUTOFF_WAIT_S) is True
    assert d.retries == {} and i.acted[-1]["by"] == "calibration"
