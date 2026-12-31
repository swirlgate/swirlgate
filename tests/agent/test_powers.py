"""What a verdict may do at each level of the model: where the rules hold a device, where an action is started, where a path
is closed and where something is released. Addresses and MACs are invented."""
import pytest
from pipeline_fakes import Chan, incident
from test_pair_verdicts import ASKED, HOST as PATH_HOST, PAIR, PATH, WORDS, answer, body, firewall, look
from test_rule_hold import DST, HOST, ISOLATE, MAC, NOW, Box, Run, Watched, attacking, spreading, verdict

from swirlagent import defense, powers, reports, ruleshold

START_WHY = "the model's level is explains, and starting an action needs judges: Brain → Model, [brain.model] powers"
PAIR_WHY = "the model's level is judges, and closing one path needs full: Brain → Model, [brain.model] powers"
RELEASE_WHY = "the model's level is explains, and ending an action early needs judges: Brain → Model, [brain.model] powers"
LENGTHEN_WHY = "the model's level is explains, and lengthening a hold needs judges: Brain → Model, [brain.model] powers"


@pytest.fixture(autouse=True)
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))
    reports.reset()
    yield
    reports.reset()


def at(level, *a, **kw):
    r = Run(*a, **kw)
    r.p.model_state.level = level
    return r


# --- the one question -------------------------------------------------------------------------------------------------------------

def test_the_reasons_name_the_level_and_where_to_change_it():
    assert powers.why_not("explains", powers.START) == START_WHY and powers.why_not("judges", powers.PAIR) == PAIR_WHY
    assert powers.why_not("explains", powers.RELEASE) == RELEASE_WHY and powers.why_not("explains", powers.LENGTHEN) == LENGTHEN_WHY
    assert [[x for x in powers.NEEDS if powers.why_not(level, x)] for level in powers.LEVELS] == [
        [powers.START, powers.LENGTHEN, powers.RELEASE, powers.PAIR], [powers.PAIR], []]


def test_a_model_nobody_measured_judges_and_the_owners_word_wins():
    assert powers.level_of("measured", None) == powers.level_of(None, "x") == "judges"
    assert powers.level_of("measured", "full") == "full" and powers.level_of("explains", "full") == "explains"


@pytest.mark.parametrize("why", [START_WHY, PAIR_WHY])
def test_what_the_level_held_back_is_no_refusal_no_cover_and_nothing_a_mode_would_lift(why):
    entry = {"kind": "isolate_device", "target": MAC, "minutes": 30, "why": why}
    assert powers.held(entry) and not defense.person_should(entry) and not defense.mode_gated(entry)
    assert not defense.covered_or_spared(entry) and defense.undone_cause([entry]) is None and defense.spared_kind(entry) is None


# --- judges: everything but the path ----------------------------------------------------------------------------------------------

def judged(*actions, mode="defense", asks="stay"):
    ch = firewall()
    _, inc = look(ch, answer(*actions, mode=asks), mode)
    return ch, inc


def test_a_path_is_recorded_and_told_not_closed():
    ch, inc = judged(PAIR)
    assert ch.told("block_pair") == [] and inc.acted == []
    assert inc.not_done == [{"kind": "block_pair", "target": PATH, "minutes": 30, "why": PAIR_WHY}]
    assert f"Suggested, not done: {ASKED} — {PAIR_WHY}" in body(ch)
    [m] = [m for m in ch.told("notify") if m["severity"] == "urgent"]
    assert m["text"].startswith(f"NOT blocked {WORDS}: {PAIR_WHY} — a person should block it, or isolate the device")


def test_a_path_the_verdict_raises_the_mode_for_is_not_asked_about_a_second_time():
    ch, inc = judged({**PAIR}, mode="monitoring", asks="defense")
    assert ch.told("mode_set") and ch.names().count("host_view") == 1 and [e["why"] for e in inc.not_done] == [PAIR_WHY]


def test_the_other_actions_go_as_they_did():
    ch, inc = judged({"kind": "isolate_device", "target": "02:00:00:00:00:09", "minutes": 30, "reason": "x"}, PAIR)
    assert len(ch.told("isolate_device")) == 1 and ch.told("block_pair") == []
    assert [e["why"] for e in inc.not_done] == [defense.PAIR_WITH_ISOLATE]
    assert not [m for m in ch.told("notify") if "NOT blocked" in m["title"]]


def test_a_path_closed_at_full_is_opened_again_by_a_false_alarm_at_judges_and_not_at_explains():
    for level, released in (("judges", True), ("explains", False)):
        _, inc = incident(host=PATH_HOST)
        inc.did({"id": 7, "kind": "block_pair", "target": PATH, "minutes": 30, "at": NOW, "by": "model", "released": False})
        ch, dfn = firewall(), defense.Defense()
        dfn.level = lambda level=level: level
        lines = dfn.act_on_verdict(ch, inc, answer(verdict="false_alarm", severity="info"), "defense", NOW + 60)
        assert bool(ch.told("action_release")) is released
        assert released or lines == [f"Not released: block {WORDS} (action 7) — {RELEASE_WHY}"]


@pytest.mark.parametrize("kind, target, by, level, again", [
    ("block_pair", PATH, "model", "full", True), ("block_pair", PATH, "model", "judges", False),
    ("isolate_device", MAC, "model", "judges", True), ("isolate_device", MAC, "model", "explains", False),
    ("isolate_device", MAC, "rule", "explains", True)])
def test_an_action_the_firewall_put_off_is_tried_again_only_when_the_level_still_allows_it(kind, target, by, level, again):
    ch = firewall()
    book, inc = incident(host=PATH_HOST)
    dfn = defense.Defense()
    dfn.level = lambda: level
    dfn.retries[inc.id] = {"kind": kind, "target": target, "minutes": 30, "reason": "x", "by": by, "at": NOW, "tries": 1,
                           "refused_at": NOW - 60, "since": NOW - 60}
    inc.last_at = NOW
    dfn.retry_rules(ch, book, NOW + 1)
    assert bool(ch.told(kind)) is again and dfn.retries == {}


# --- explains: the rules decide alone -----------------------------------------------------------------------------------------------

@pytest.mark.parametrize("v", ["real", "unclear"])
def test_the_hold_is_the_rules_whatever_the_verdict_and_the_rule_lengthens_it(v):
    r = at("explains", Watched(verdict(v, actions=[ISOLATE] if v == "real" else [])))
    r.round(0, spreading())
    assert r.box.told("action_extend") == [] and r.box.held() == [(MAC, 300)] and len(r.box.told("isolate_device")) == 1
    assert f"The rule decides how it ends, as without a verdict: {LENGTHEN_WHY}." in r.body()
    assert "The model's words: " in r.body() and r.notes() == []        # the firewall's message told of the hold
    r.round(250)
    [args] = r.box.told("action_extend")
    assert args["minutes"] == 30 and args["reason"].endswith("rule ids.severe+ids.spread; the verdict took no action")


def test_a_false_alarm_releases_nothing_and_the_owner_is_told_the_level():
    r = at("explains", Watched(verdict("false_alarm", "info")))
    r.round(0, spreading())
    assert r.box.told("action_release") == [] and r.box.held() == [(MAC, 300)]
    [note] = r.notes()
    assert note["severity"] == "info" and f"is not released ({RELEASE_WHY}): it ends by itself in about 5 min" in note["text"]
    assert f"It is not released ({RELEASE_WHY})" in r.body()
    r.round(250).round(310)
    assert r.box.told("action_extend") == [] and r.box.held() == []                    # it runs out


@pytest.mark.parametrize("level", ["judges", "full"])
def test_at_the_other_levels_the_hold_ends_as_the_base_has_it(level):
    r = at(level, Watched(verdict("false_alarm", "info")))
    r.round(0, spreading())
    assert len(r.box.told("action_release")) == 1 and r.box.held() == []
    r = at(level, Watched(verdict("real", actions=[ISOLATE])))
    r.round(0, spreading())
    assert r.box.told("action_extend")[0]["minutes"] == 60


def test_an_attack_on_a_protected_host_is_the_rules_too():
    r = at("explains", Watched(verdict("unclear", "warn")), protected=[DST])
    r.round(0, attacking())
    assert r.box.told("action_extend") == []
    r.round(250)
    assert r.box.told("action_extend")[0]["reason"].endswith("rule: severe IDS alerts at a protected host; the verdict took no action")


@pytest.mark.parametrize("v", ["real", "unclear", "false_alarm"])
@pytest.mark.parametrize("signals, protected", [(spreading, []), (attacking, [DST])], ids=["spreading", "protected"])
def test_where_no_rule_can_hold_the_rule_acts_after_the_verdict_as_it_would_without_one(v, signals, protected):
    """An older firewall cannot lengthen an action. The verdict's own isolation is not the rule's and does not stand in for it."""
    r = at("explains", Watched(verdict(v, actions=[ISOLATE] if v == "real" else [])), Box(extends=False), protected=protected)
    r.round(0, signals())
    [args] = r.box.told("isolate_device")
    assert args["minutes"] == 30 and "rule" in args["reason"] and [a["by"] for a in r.inc.acted if a["by"] == "model"] == []
    assert len(r.notes("urgent")) == 1                                                 # the rule's own message, no second one
    assert "The rules decide alone: the model's level is explains, so its verdict is only shown" in r.body()


def test_no_rule_applies_and_the_verdict_starts_nothing_and_changes_no_mode():
    from swirlagent.signals import Signal
    r = at("explains", Watched(verdict("real", actions=[ISOLATE], mode="defense")), Box("monitoring"))
    r.round(0, [Signal("ids.spread", HOST, 5, {"inside_targets": 10, "mac": MAC}, at=NOW - 3)])
    assert r.box.mode == "monitoring" and r.inc.acted == [] and r.box.told("mode_set") == []
    [note] = r.notes("urgent")
    assert note["text"].startswith(f"NOT isolated {MAC} (address {HOST}): {START_WHY} — a person should isolate it")
    assert f"— {START_WHY}" in r.body()


def test_the_closer_look_a_missing_verdict_gives_is_there_too():
    from swirlagent.signals import Signal
    r = at("explains", Watched(verdict("real", "warn", mode="stay")), Box("management"))
    r.round(0, [Signal("ids.spread", HOST, 5, {"inside_targets": 10}, at=NOW - 3)])
    assert r.box.mode == "monitoring"


def test_only_notifying_stays_only_notifying():
    r = at("explains", Watched(verdict("real", actions=[ISOLATE])), fallback="notify")
    r.round(0, spreading())
    assert r.box.told("isolate_device") == [] and len(r.notes("urgent")) == 1


def test_a_level_that_changed_since_the_hold_began_counts_at_the_verdict():
    _, inc = incident(host=HOST)
    inc.triaged_score = inc.score
    inc.did({"id": 3, "kind": "isolate_device", "target": MAC, "minutes": 5, "at": NOW, "by": "rule", "released": False, "hold": "open"})
    dfn, levels = defense.Defense(), iter(["explains", "judges"])
    dfn.level = lambda: next(levels)
    ch = Chan({"actions": {"live": []}})
    say = verdict("false_alarm", "info")
    ruleshold.settle(dfn, ch, inc, say, "defense", NOW + 10, None)
    assert ch.told("action_release") == [] and inc.acted[0]["hold"] == "false_alarm"
