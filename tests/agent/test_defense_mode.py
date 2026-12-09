"""Entering, renewing and leaving defense on a fake clock; nothing released on leaving; the false-alarm
release."""
import pytest
from pipeline_fakes import ANSWER, MS, Chan, Scripted, alerts, incident, poll, spread

from swirlagent import defense, incidents
from swirlagent.pipeline import Pipeline
from swirlagent.signals import Signal

NOW = 1_795_000_000.0
HOST = "192.0.2.10"
MAC = "02:00:5e:00:53:10"


@pytest.fixture(autouse=True)
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))
    monkeypatch.delenv("SWIRLAGENT_TEST", raising=False)
    for name in defense.DEFAULTS:
        monkeypatch.delenv(f"SWIRLAGENT_TEST_{name}", raising=False)


def modes(ch):
    return [(a["mode"], a["reason"]) for a in ch.told("mode_set")]


def strong(book, host=HOST, at=NOW):
    """An incident at score 5 for `host`, its last signal at `at`."""
    return book.add([Signal("ids.spread", host, 5, {"inside_targets": 10})], at)[0]


def pipe(model=None, book=None):
    return Pipeline(MS(model), book=book if book is not None else incidents.Book(), save=False)


# --- entering ---------------------------------------------------------------------------------------------

def test_entering_defense_triages_every_open_incident_at_five_once_more_under_defense():
    p = pipe(Scripted({**ANSWER, "mode": "stay"}))
    a = strong(p.book)
    p.book.add([Signal("ids.many", "192.0.2.11", 3, {})], NOW)                 # score 3: not again
    p.book.add([Signal("ids.spread", "192.0.2.12", 5, {})], NOW - 3600)        # closed: not again
    p.defense.last_mode = "monitoring"
    ch = Chan()
    assert p._defense_round(ch, "defense", NOW) == "defense"
    assert p.model_state.model.calls == 1 and '"mode":"defense"' in p.model_state.model.last[0][1]["text"]
    assert [r["incident"] for r in ch.told("report")] == [a.id] and a.defense
    p._defense_round(ch, "defense", NOW + 10)
    assert p.model_state.model.calls == 1                                       # once per entering


def test_an_incident_already_judged_in_defense_this_round_is_not_asked_twice():
    """The firewall says defense (an admin set it) and the round's new incident was triaged under it already."""
    p = pipe(Scripted({**ANSWER, "mode": "stay"}))
    p.defense.last_mode = "monitoring"
    ch = Chan()
    p.on_poll(ch, poll(NOW - 30, "defense"), poll(NOW, "defense", alerts(spread("192.168.10.9"))))
    assert p.model_state.model.calls == 1 and p.defense.last_mode == "defense"


def test_without_a_model_entering_triages_nothing():
    p = pipe(None)
    strong(p.book)
    p.defense.last_mode = "monitoring"
    ch = Chan()
    p._defense_round(ch, "defense", NOW)
    assert ch.calls == []


def test_a_verdict_that_raises_defense_carries_out_its_own_actions_at_once():
    """One round: triage in monitoring asks for defense with an isolate_device; the mode is raised before the
    actions are checked, so its isolate_device is carried out now. No second look for it."""
    src = "192.168.10.9"
    leases = {"leases": [{"mac": MAC, "ip": src, "hostname": "laptop"}], "untrusted": ["leases[].hostname"]}
    act = [{"kind": "isolate_device", "target": MAC, "minutes": 30, "reason": "it scans the network"}]
    p = pipe(Scripted({**ANSWER, "mode": "defense", "actions": act}))
    ch = Chan({"leases": leases, "actions": {"live": []}, "isolate_device": {"id": 4}})
    p.on_poll(ch, poll(NOW - 30, "monitoring"), poll(NOW, "monitoring", alerts(spread(src))))
    assert p.model_state.model.calls == 1
    assert [m for m, _ in modes(ch)] == ["defense"] and ch.names().count("isolate_device") == 1
    assert ch.names().index("mode_set") < ch.names().index("isolate_device")
    assert ch.told("isolate_device")[0]["mac"] == MAC and p.defense.last_mode == "defense"


# --- staying ----------------------------------------------------------------------------------------------

def test_defense_is_renewed_every_fifteen_minutes_while_an_incident_is_active():
    p = pipe()
    a = strong(p.book)
    p.defense.last_mode = "monitoring"
    ch = Chan()
    p._defense_round(ch, "defense", NOW)
    p._defense_round(ch, "defense", NOW + 899)
    assert modes(ch) == []
    p._defense_round(ch, "defense", NOW + 900)
    assert modes(ch) == [("defense", f"incident {a.id} still active")]
    p.book.add([Signal("ids.spread", HOST, 5, {})], NOW + 900)                  # a new signal keeps it active
    p._defense_round(ch, "defense", NOW + 1799)
    p._defense_round(ch, "defense", NOW + 1800)
    p._defense_round(ch, "defense", NOW + 2100)                                 # 1200 s after the last signal
    assert modes(ch) == [("defense", f"incident {a.id} still active")] * 2



def test_a_renewal_does_not_raise_defense_again_after_a_person_lowered_it():
    """The round's poll said defense, but a person set monitoring since: mode_get says so, no mode_set."""
    p = pipe()
    strong(p.book)
    p.defense.last_mode = "monitoring"
    ch = Chan()
    p._defense_round(ch, "defense", NOW)
    ch.results["mode_get"] = {"mode": "monitoring", "by": "admin"}
    assert p._defense_round(ch, "defense", NOW + 900) == "monitoring"
    assert modes(ch) == [] and p.defense.last_mode == "monitoring"
    ch.results["mode_get"] = {"mode": "defense"}                                 # it is raised again later
    p.book.add([Signal("ids.spread", HOST, 5, {})], NOW + 960)
    p._defense_round(ch, "defense", NOW + 960)
    p._defense_round(ch, "defense", NOW + 960 + 900)
    assert [m for m, _ in modes(ch)] == ["defense"]

def test_twenty_minutes_without_a_new_signal_goes_back_to_monitoring():
    p = pipe()
    strong(p.book)
    p.defense.last_mode = "monitoring"
    ch = Chan()
    p._defense_round(ch, "defense", NOW)
    assert p._defense_round(ch, "defense", NOW + 1199) == "defense"
    assert [m for m, _ in modes(ch)] == ["defense"]                             # still active at 900 s: renewed
    assert p._defense_round(ch, "defense", NOW + 1201) == "monitoring"
    assert modes(ch)[1:] == [("monitoring", "quiet for 20 minutes")] and p.defense.last_mode == "monitoring"


def test_a_defense_with_no_incident_at_all_is_left_after_twenty_minutes():
    p = pipe()
    p.defense.last_mode = "management"                 # an admin set it
    ch = Chan()
    p._defense_round(ch, "defense", NOW)
    assert p._defense_round(ch, "defense", NOW + 1200) == "monitoring"


def test_a_refused_leave_is_tried_again_on_the_next_round():
    from swirlagent.channel import ToolRefused
    p = pipe()
    p.defense.last_mode = "monitoring"
    p._defense_round(Chan(), "defense", NOW)
    assert p._defense_round(Chan({"mode_set": ToolRefused("busy")}), "defense", NOW + 1200) == "defense"
    assert p._defense_round(Chan(), "defense", NOW + 1210) == "monitoring"


def test_leaving_defense_releases_nothing():
    p = pipe()
    a = strong(p.book)
    a.did({"id": 8, "kind": "isolate_device", "target": MAC, "minutes": 240, "at": NOW, "by": "model", "released": False})
    p.defense.last_mode = "monitoring"
    ch = Chan()
    p._defense_round(ch, "defense", NOW)
    assert p._defense_round(ch, "defense", NOW + 1201) == "monitoring"
    assert "action_release" not in ch.names() and a.acted[0]["released"] is False


def test_the_clock_constants_take_test_values_only_with_swirlagent_test(monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_TEST_QUIET_S", "60")
    assert defense.const("QUIET_S") == 1200
    monkeypatch.setenv("SWIRLAGENT_TEST", "1")
    assert defense.const("QUIET_S") == 60
    for bad in ("0", "-5", "soon"):
        monkeypatch.setenv("SWIRLAGENT_TEST_QUIET_S", bad)
        assert defense.const("QUIET_S") == 1200
    monkeypatch.setenv("SWIRLAGENT_TEST_QUIET_S", "60")
    p = pipe()
    p.defense.last_mode = "monitoring"
    p._defense_round(Chan(), "defense", NOW)
    ch = Chan()
    p._defense_round(ch, "defense", NOW + 60)
    assert modes(ch) == [("monitoring", "quiet for 1 minutes")]


# --- the false-alarm release ------------------------------------------------------------------------------

def acted(book_inc, *entries):
    for aid, by, at in entries:
        book_inc.did({"id": aid, "kind": "isolate_device", "target": MAC, "minutes": 30, "at": at, "by": by,
                      "released": False})


def test_a_later_false_alarm_releases_what_the_model_started_and_says_so():
    _, i = incident(Signal("ids.spread", HOST, 5, {}), host=HOST)
    acted(i, (8, "model", NOW))
    ch = Chan()
    lines = defense.Defense().act_on_verdict(ch, i, {**ANSWER, "verdict": "false_alarm", "severity": "info"}, "defense",
                                             NOW + 300)
    assert ch.told("action_release") == [{"id": 8, "reason": f"{i.id}: a later look found a false alarm"}]
    [n] = ch.told("notify")
    assert n["severity"] == "warn" and n["text"].startswith("released: it was a false alarm")
    assert i.acted[0]["released"] is True and lines == [f"Released: isolate_device {MAC} (action 8) — it was a false alarm"]


def test_a_false_alarm_does_not_release_a_rules_action_nor_one_that_is_over():
    _, i = incident(Signal("ids.spread", HOST, 5, {}), host=HOST)
    acted(i, (9, "rule", NOW), (10, "model", NOW - 3600))
    ch = Chan()
    defense.Defense().act_on_verdict(ch, i, {**ANSWER, "verdict": "false_alarm"}, "defense", NOW + 60)
    assert ch.calls == []


def test_without_action_release_listed_it_is_reported_not_called():
    _, i = incident(Signal("ids.spread", HOST, 5, {}), host=HOST)
    acted(i, (8, "model", NOW))
    ch = Chan(listed=("alerts",))
    lines = defense.Defense().act_on_verdict(ch, i, {**ANSWER, "verdict": "false_alarm"}, "monitoring", NOW + 60)
    assert ch.calls == [] and lines[0].startswith("Not released:") and i.acted[0]["released"] is False


def test_a_real_verdict_releases_nothing():
    _, i = incident(Signal("ids.spread", HOST, 5, {}), host=HOST)
    acted(i, (8, "model", NOW))
    ch = Chan()
    defense.Defense().act_on_verdict(ch, i, {**ANSWER}, "defense", NOW + 60)
    assert "action_release" not in ch.names()


# --- a restart is not news ---------------------------------------------------------------

SRC = "192.168.10.9"
LEASES = {"leases": [{"mac": MAC, "ip": SRC, "hostname": "laptop"}], "untrusted": ["leases[].hostname"]}
ACT = [{"kind": "isolate_device", "target": MAC, "minutes": 30, "reason": "it scans the network"}]


def attacked(tmp_path):
    """A first agent life: the attack raises defense and its verdict isolates (at once), the book is
    saved to disk."""
    p = Pipeline(MS(Scripted({**ANSWER, "mode": "defense", "actions": ACT})))
    ch = Chan({"leases": LEASES, "actions": {"live": []}, "isolate_device": {"id": 4}})
    p.on_poll(ch, poll(NOW - 30, "monitoring"), poll(NOW, "monitoring", alerts(spread(SRC))))
    assert p.model_state.model.calls == 1 and ch.told("notify") and p.defense.last_mode == "defense"
    assert len(ch.told("isolate_device")) == 1
    assert (tmp_path / "incidents.json").exists()
    return p


def restarted(answer=None):
    """A new agent life on the same state directory: a new Pipeline (it loads the book), a new model and channel."""
    p = Pipeline(MS(Scripted(answer or {**ANSWER, "mode": "defense", "actions": ACT})))
    ch = Chan({"leases": LEASES, "actions": {"live": [{"target": MAC}]}, "isolate_device": {"id": 5}})
    return p, ch


def test_a_restart_in_defense_triages_nothing_and_notifies_nothing(tmp_path):
    attacked(tmp_path)
    p, ch = restarted()
    # the first round of the new life: no previous poll, the same alerts still in the window
    p.on_poll(ch, None, poll(NOW + 20, "defense", alerts(spread(SRC))))
    assert p.model_state.model.calls == 0
    assert ch.told("notify") == [] and ch.told("report") == [] and ch.told("isolate_device") == []
    assert p.defense.last_mode == "defense" and p.defense.entered_at == NOW         # the clock went on, not restarted
    # renewals continue on the first life's clock: 15 minutes after it entered, not after the restart
    p.on_poll(ch, poll(NOW + 20, "defense"), poll(NOW + 890, "defense", alerts(spread(SRC))))
    assert modes(ch) == []
    p.on_poll(ch, poll(NOW + 890, "defense"), poll(NOW + 900, "defense", alerts(spread(SRC))))
    assert [m for m, _ in modes(ch)] == ["defense"] and p.model_state.model.calls == 0


def test_a_record_older_than_a_renewal_is_a_fresh_start_but_the_judged_incident_is_not_asked_again(tmp_path,
                                                                                                monkeypatch):
    attacked(tmp_path)
    monkeypatch.setenv("SWIRLAGENT_TEST", "1")
    monkeypatch.setenv("SWIRLAGENT_TEST_RENEW_S", "120")         # the agent was down longer than a renewal period
    p, ch = restarted()
    p.on_poll(ch, None, poll(NOW + 300, "defense", alerts(spread(SRC))))
    assert p.defense.entered_at == NOW + 300                                         # a fresh clock
    assert p.model_state.model.calls == 0 and ch.told("notify") == []                # the incident: no new evidence


def test_after_a_restart_new_evidence_is_triaged_as_ever(tmp_path):
    attacked(tmp_path)
    p, ch = restarted({**ANSWER, "mode": "stay"})
    rows = alerts(spread(SRC, severe=True))                                          # ids.severe joins: the score grows
    p.on_poll(ch, None, poll(NOW + 20, "defense", rows))
    assert p.model_state.model.calls == 1 and ch.told("report")


def test_a_restart_out_of_defense_restores_nothing(tmp_path):
    attacked(tmp_path)
    p, ch = restarted()
    p.on_poll(ch, None, poll(NOW + 20, "monitoring", alerts(spread(SRC))))           # a person lowered it meanwhile
    assert p.defense.entered_at is None and p.model_state.model.calls == 0


def test_entering_defense_again_later_skips_an_incident_judged_in_defense_at_its_score():
    p = pipe(Scripted({**ANSWER, "mode": "stay"}))
    a = strong(p.book)
    p.defense.last_mode = "monitoring"
    ch = Chan()
    p.on_poll(ch, poll(NOW - 10, "defense"), poll(NOW, "defense"))
    assert p.model_state.model.calls == 1 and a.defense_score == a.score
    p.defense.last_mode = "monitoring"                                               # left, and entered again
    p.on_poll(ch, poll(NOW, "defense"), poll(NOW + 30, "defense"))
    assert p.model_state.model.calls == 1


def test_the_defense_record_and_the_mark_survive_the_store(tmp_path):
    book = incidents.Book()
    a = strong(book)
    a.defense_score = 5
    book.defense = {"mode": "defense", "entered_at": NOW, "renewed_at": NOW + 900, "at": NOW + 910}
    book.save(tmp_path / "i.json")
    back = incidents.Book.load(tmp_path / "i.json")
    assert back.defense == book.defense and back.incidents[a.id].defense_score == 5
    import json
    for bad in ({"mode": "nonsense", "at": 1}, {"mode": "defense"}, "x", {"mode": "defense", "at": True}):
        data = book.as_dict()
        data["defense"] = bad
        (tmp_path / "i.json").write_text(json.dumps(data))
        back = incidents.Book.load(tmp_path / "i.json")
        assert back.defense == {} and a.id in back.incidents


def test_the_pipeline_hands_the_daemons_refused_periods_to_the_signals():
    p = Pipeline(MS(None), book=incidents.Book(), save=False, own_refused=lambda: [[NOW - 60, None]])
    p.on_poll(Chan(), None, poll(NOW, "monitoring"))
    assert p.state.own_refused == [(NOW - 60, None)]


# --- an older book, read in the middle of a defense ----------------------------------------

OLD_ROW_KEYS = ("id", "host", "opened_at", "last_at", "codes", "score", "triaged_score", "verdict", "acted",
                "not_done", "log", "defense", "fallback", "reported", "failures", "failed_at", "told")


def as_older_book(tmp_path):
    """Rewrite incidents.json the way an older Book.as_dict wrote it: no book-level `defense` record, no
    `first_failed_at`, `protected_rule` or `defense_score` per incident, no `person` in an acted entry."""
    import json
    path = tmp_path / "incidents.json"
    data = json.loads(path.read_text())
    old = {"version": 1, "seq": data["seq"], "incidents": [
        {k: ({**r, "acted": [{k2: v2 for k2, v2 in a.items() if k2 != "person"} for a in r["acted"]]}[k])
         for k in OLD_ROW_KEYS} for r in data["incidents"]]}
    path.write_text(json.dumps(old))
    return old


def test_an_older_book_in_defense_triages_nothing_and_notifies_nothing(tmp_path):
    attacked(tmp_path)
    old = as_older_book(tmp_path)
    assert "defense" not in old and all("defense_score" not in r for r in old["incidents"])
    p, ch = restarted()
    ch.results["mode_get"] = {"mode": "defense", "since": "2026-11-18T11:01:40Z"}     # NOW - 300 s, the firewall's
    events = []
    import swirlagent.log as agent_log
    real, agent_log.event = agent_log.event, lambda name, **kw: events.append((name, kw))
    try:
        p.on_poll(ch, None, poll(NOW + 20, "defense", alerts(spread(SRC))))
    finally:
        agent_log.event = real
    assert p.model_state.model.calls == 0
    assert ch.told("notify") == [] and ch.told("report") == [] and ch.told("isolate_device") == []
    assert p.defense.last_mode == "defense" and p.defense.entered_at == p.defense.renewed_at == NOW - 300
    [(_, kw)] = [e for e in events if e[0] == "defense_resumed"]
    assert kw["source"] == "firewall" and kw["looked_at"] == 1 and kw["entered_at"] == int(NOW - 300)
    [inc] = p.book.incidents.values()
    assert inc.defense_score == inc.score and p.book.defense["mode"] == "defense"
    # saved: the next restart is the ordinary one
    back = incidents.Book.load(tmp_path / "incidents.json")
    assert back.defense["entered_at"] == NOW - 300 and next(iter(back.incidents.values())).defense_score == inc.score


def test_an_older_book_renews_on_the_firewalls_clock(tmp_path):
    """The firewall's `since` is when defense began or was last renewed: the next renewal is a period after it."""
    attacked(tmp_path)
    as_older_book(tmp_path)
    p, ch = restarted()
    ch.results["mode_get"] = {"mode": "defense", "since": "2026-11-18T11:01:40Z"}     # NOW - 300
    p.on_poll(ch, None, poll(NOW + 20, "defense", alerts(spread(SRC))))
    p.on_poll(ch, poll(NOW + 20, "defense"), poll(NOW + 590, "defense", alerts(spread(SRC))))
    assert modes(ch) == []
    p.on_poll(ch, poll(NOW + 590, "defense"), poll(NOW + 600, "defense", alerts(spread(SRC))))
    assert [m for m, _ in modes(ch)] == ["defense"] and p.model_state.model.calls == 0


def test_an_older_book_without_mode_get_starts_the_clock_now_and_still_asks_nothing(tmp_path):
    from swirlagent.channel import ChannelDown
    attacked(tmp_path)
    as_older_book(tmp_path)
    p, ch = restarted()
    ch.results["mode_get"] = ChannelDown("gone")
    p.on_poll(ch, None, poll(NOW + 20, "defense", alerts(spread(SRC))))
    assert p.defense.entered_at == NOW + 20 and p.model_state.model.calls == 0 and ch.told("notify") == []


def test_an_older_book_looks_again_at_an_incident_whose_score_grew(tmp_path):
    """Grown since its triage (ids.severe joined while the agent was down): new evidence, triaged as usual."""
    attacked(tmp_path)
    as_older_book(tmp_path)
    p, ch = restarted({**ANSWER, "mode": "stay"})
    ch.results["mode_get"] = {"mode": "defense", "since": "2026-11-18T11:01:40Z"}
    p.on_poll(ch, None, poll(NOW + 20, "defense", alerts(spread(SRC, severe=True))))
    assert p.model_state.model.calls == 1 and ch.told("report")


def test_an_older_book_out_of_defense_seeds_nothing(tmp_path):
    attacked(tmp_path)
    as_older_book(tmp_path)
    p, ch = restarted()
    p.on_poll(ch, None, poll(NOW + 20, "monitoring", alerts(spread(SRC))))
    assert p.defense.entered_at is None and p.model_state.model.calls == 0
    # one mode_get, the start's look for final reports a restart may have cut off (not the seeding's)
    assert ch.names().count("mode_get") == 1


def test_an_older_book_loads_with_every_later_field_at_its_missing_value(tmp_path):
    """Every field added to incidents.json, read from a file an older agent wrote."""
    attacked(tmp_path)
    old = as_older_book(tmp_path)
    old["incidents"][0].update(failures=2, failed_at=NOW + 5)
    (tmp_path / "incidents.json").write_text(__import__("json").dumps(old))
    book = incidents.Book.load(tmp_path / "incidents.json")
    [inc] = book.incidents.values()
    assert book.defense == {}                                   # seeded from the firewall (above)
    assert inc.defense_score is None                            # marked by the seed
    assert inc.protected_rule is False                          # the rule also checks acted[].by == "rule"
    assert inc.first_failed_at == NOW + 5                       # the last failure stands in for the first
    assert inc.acted and all("person" not in a for a in inc.acted)      # read as False (a.get)
    assert defense.released_by_person(inc, NOW + 30) == set()


def iso(ts):
    import time as _t
    return _t.strftime("%Y-%m-%dT%H:%M:%SZ", _t.gmtime(ts))


def test_no_renewal_when_the_firewalls_defense_clock_outlasts_the_quiet_leave():
    """No renewal with nothing new ("still active" would be said about a quiet incident): a renewal is needed only
    when the firewall's defense would end before this side leaves on quiet."""
    p = pipe()
    a = strong(p.book)
    p.defense.last_mode = "monitoring"
    ch = Chan({"mode_get": {"mode": "defense", "defense_ends_at": iso(NOW + 3600)}})
    p._defense_round(ch, "defense", NOW)
    p._defense_round(ch, "defense", NOW + 900)
    assert modes(ch) == []                                      # ends at +60 min, quiet leave at +20: not needed
    assert p._defense_round(ch, "defense", NOW + 1201) == "monitoring"
    # attacks that go on: the clock would run out before the quiet leave, so it is renewed
    p2 = pipe()
    b = strong(p2.book)
    p2.defense.last_mode = "monitoring"
    ch2 = Chan({"mode_get": {"mode": "defense", "defense_ends_at": iso(NOW + 1000)}})
    p2._defense_round(ch2, "defense", NOW)
    p2.book.add([Signal("ids.spread", HOST, 5, {})], NOW + 890)
    p2._defense_round(ch2, "defense", NOW + 900)
    assert modes(ch2) == [("defense", f"incident {b.id} still active")]
