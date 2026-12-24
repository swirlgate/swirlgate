"""Verdicts that name the attacker by its address. Addresses and MACs are invented (documentation-style private
test values, locally administered MACs).

In management or monitoring the model sees no lease MAC, so it names the attacker by its address. The agent
carries out an isolate named by the incident's own address on the one MAC the lease or the neighbour table ties to
it. A verdict whose own isolate is still left undone after it raised the mode gets its second look at once, and
only one message goes out for the two looks (no false "NOT isolated" urgent before the second look isolates).

Shadow mode, an attack on a protected host, the model hung: the rule's "NOT isolated" urgent at once, then the
late verdict's second one. One per incident unless something new happened.

A `counters` refusal is kept only under the mode it was given in (a person's lowering between the round's mode
and the reply must not leave a stale refusal)."""
import pytest
from pipeline_fakes import Scripted
from test_person_mode_change_holds import (DST, MAC, NOW, SRC, URGENT, Firewall, owner_ms, quiet_poll,  # noqa: F401
                                    severe, state, urgent)

from swirlagent import incidents
from swirlagent.pipeline import Pipeline
from swirlagent.signals import Signal

OTHER_MAC = "02:00:5e:00:53:99"
BY_ADDRESS = {**URGENT, "actions": [{"kind": "isolate_device", "target": SRC, "minutes": 30, "reason": "it attacks"}]}
BY_MAC = {**URGENT, "actions": [{"kind": "isolate_device", "target": MAC, "minutes": 30, "reason": "it attacks"}]}
NOT_ITS = {**URGENT, "actions": [{"kind": "isolate_device", "target": OTHER_MAC, "minutes": 30, "reason": "x"}]}


class Looks(Scripted):
    """One triage answer per look, the last one repeated (an exception is raised)."""

    def __init__(self, *answers):
        super().__init__(answers[0])
        self.looks = list(answers)

    def chat(self, messages, tools, **k):
        if (messages[1]["text"] if len(messages) > 1 else "").startswith("Task: triage"):
            self.answer = self.looks.pop(0) if len(self.looks) > 1 else self.looks[0]
        return super().chat(messages, tools, **k)


def spread(at):
    return Signal("ids.spread", SRC, 5, {"inside_targets": 12, "targets": [DST]}, at=at)


def round_of(mode, model, *, by="admin", since=NOW - 600, results=None, setup=None):
    book = incidents.Book()
    [inc] = book.add([spread(NOW - 30)], NOW - 30)
    ch = Firewall(mode, by=by, since=since, results=results)
    p = Pipeline(owner_ms(model, protected=()), book=book, save=False)
    if setup:
        setup(p)
    p.on_poll(ch, quiet_poll(NOW - 10, mode), quiet_poll(NOW, mode))
    return ch, inc, model


def not_isolated(ch):
    return [n for n in urgent(ch) if "NOT isolated" in n["title"] or n["text"].startswith("NOT isolated")]



@pytest.mark.parametrize("mode", ["management", "monitoring"])
def test_an_address_only_verdict_raises_the_mode_and_isolates_in_the_same_step(mode):
    """The model names the address in every call: the mode is raised and the attacker isolated in the same step."""
    ch, inc, model = round_of(mode, Scripted(BY_ADDRESS))
    assert [a["mode"] for a in ch.told("mode_set")] == ["defense"]
    assert [x["mac"] for x in ch.told("isolate_device")] == [MAC]
    assert ch.names().index("mode_set") < ch.names().index("isolate_device")
    assert model.tasks.count("triage") == 1                                 # one model call, no second look needed
    assert not_isolated(ch) == [] and len(urgent(ch)) == 1


def test_after_a_persons_lowering_a_new_attack_by_address_is_isolated():
    """Defense held by the agent, the admin lowered it to monitoring, then attack 2."""
    def held(p):
        p.defense.last_mode, p.defense.entered_at, p.defense.renewed_at = "defense", NOW - 900, NOW - 900
    ch, inc, _ = round_of("monitoring", Scripted(BY_ADDRESS), since=NOW - 60, setup=held)
    assert [a["mode"] for a in ch.told("mode_set")][:1] == ["defense"]
    assert [x["mac"] for x in ch.told("isolate_device")] == [MAC]
    assert not_isolated(ch) == []


def test_the_address_is_tied_by_the_neighbour_table_when_there_is_no_lease():
    neigh = {"neighbours": [{"address": SRC, "mac": MAC, "network": "home", "state": "reachable"}]}
    ch, _, _ = round_of("management", Scripted(BY_ADDRESS),
                        results={"leases": {"leases": [], "untrusted": []}, "neighbours": neigh})
    assert [x["mac"] for x in ch.told("isolate_device")] == [MAC]
    assert not_isolated(ch) == []


@pytest.mark.parametrize("first", [BY_ADDRESS, NOT_ITS], ids=["address", "a-mac-it-did-not-see"])
def test_a_model_that_names_the_mac_only_on_the_second_look_sends_no_false_not_isolated(first):
    """The address is tied at once; a target the agent cannot tie gets its second look at once, and the one message
    says what was done (no "NOT isolated" for the first verdict's refused isolate)."""
    ch, inc, model = round_of("management", Looks(first, BY_MAC))
    assert [x["mac"] for x in ch.told("isolate_device")] == [MAC]
    assert not_isolated(ch) == []
    [n] = urgent(ch)
    assert "Mode changed: management -> defense." in n["text"]
    assert [a["mode"] for a in ch.told("mode_set")] == ["defense"]
    assert model.tasks.count("triage") == (1 if first is BY_ADDRESS else 2)  # no third look from _defense_round


def test_when_the_second_look_gives_no_verdict_the_first_verdicts_message_still_goes():
    ch, inc, model = round_of("management", Looks(NOT_ITS, RuntimeError("model gone")))
    assert ch.told("isolate_device") == []
    [n] = not_isolated(ch)                                                  # what it wanted, not done: said once
    assert f"NOT isolated {SRC}" in n["title"] and OTHER_MAC not in n["title"]     # about the incident's own host
    assert OTHER_MAC in n["text"]                                           # the model's own target, as a suggestion
    assert model.tasks.count("triage") == 2                                 # and no third look from _defense_round


def test_an_address_nothing_ties_to_a_mac_is_one_not_isolated_message_after_both_looks():
    ch, inc, model = round_of("management", Scripted(BY_ADDRESS),
                              results={"leases": {"leases": [], "untrusted": []},
                                       "neighbours": {"neighbours": [], "truncated": False, "probed": True}})
    assert ch.told("isolate_device") == []
    assert len(not_isolated(ch)) == 1
    assert model.tasks.count("triage") == 2




class Deduping(Firewall):
    """The firewall's own once-an-hour dedupe of `about.isolate` (swirlgate/mcp.py), keyed by the target as given."""

    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.keys = set()

    def call(self, tool, args=None):
        about = (args or {}).get("about") if tool == "notify" else None
        if isinstance(about, dict) and "isolate" in about:
            if about["isolate"] in self.keys:
                self.calls.append(("notify.refused", args))
                from swirlagent.channel import ToolRefused
                raise ToolRefused(f"about.isolate: {about['isolate']} has had such a message in the last hour")
            self.keys.add(about["isolate"])
        return super().call(tool, args)


SHADOW_VERDICT = {**URGENT, "actions": [{"kind": "isolate_device", "target": SRC, "minutes": 30, "reason": "x"}]}


def shadow_round(mode, ch_class=Firewall, answer=SHADOW_VERDICT):
    """May_enter = the mode (shadow), an attack on a protected host; the rule acts at once before the model's
    verdict, which comes late."""
    book = incidents.Book()
    [inc] = book.add([severe(at=NOW - 20)], NOW - 20)
    ch = ch_class(mode, by="swirlgate", since=NOW - 3600, may_enter=mode)
    p = Pipeline(owner_ms(Scripted(answer)), book=book, save=False)
    p.on_poll(ch, quiet_poll(NOW - 10, mode), quiet_poll(NOW, mode))
    return ch, inc, p


@pytest.mark.parametrize("mode", ["management", "monitoring"])
@pytest.mark.parametrize("ch_class", [Firewall, Deduping], ids=["no-dedupe", "firewall-dedupe"])
def test_shadow_mode_one_not_isolated_urgent_per_incident(mode, ch_class):
    ch, inc, _ = shadow_round(mode, ch_class)
    assert ch.told("isolate_device") == []
    assert len(not_isolated(ch)) == 1                                       # the rule's, then the verdict's
    assert any(r["incident"] == inc.id and r["kind"] == "incident" for r in ch.told("report"))   # the verdict kept


def test_the_verdict_naming_the_mac_the_rule_named_by_address_is_the_same_device():
    """monitoring grants the leases: the rule's message is about the MAC, the verdict's about the address."""
    ch, inc, _ = shadow_round("monitoring", answer={**SHADOW_VERDICT, "actions": [
        {"kind": "isolate_device", "target": MAC, "minutes": 30, "reason": "x"}]})
    assert len(not_isolated(ch)) == 1


def test_something_new_after_the_first_urgent_is_told_again():
    ch, inc, p = shadow_round("management")
    assert len(not_isolated(ch)) == 1
    p.book.add([severe(at=NOW + 60)], NOW + 60)                             # the attacker again, later
    inc.triaged_score = None
    p.on_poll(ch, quiet_poll(NOW + 50, "management"), quiet_poll(NOW + 70, "management"))
    assert len(not_isolated(ch)) == 2


def test_the_record_is_kept_in_the_book(tmp_path):
    ch, inc, p = shadow_round("management")
    path = tmp_path / "incidents.json"
    p.book.save(path)
    again = incidents.Book.load(path).incidents[inc.id]
    assert any(k.startswith(f"{SRC}|") for k in again.isolate_told) and again.isolate_told_ev == inc.evidence_at


def test_another_reason_a_person_can_act_on_is_told_even_for_the_same_device():
    """The first urgent said the mode held it; a later one says the firewall refused it (the hourly limit):
    something new, sent."""
    from swirlagent import defense
    book = incidents.Book()
    [inc] = book.add([severe(at=NOW - 20)], NOW - 20)
    held = {"kind": "isolate_device", "target": SRC, "minutes": 30, "why": "the mode is management, not defense"}
    defense.not_isolated_told(inc, [held], also=[MAC])
    assert defense.not_isolated_repeat(inc, [held])
    assert defense.not_isolated_repeat(inc, [{**held, "target": MAC, "why": "the mode is monitoring, not defense"}])
    limit = {**held, "target": MAC, "why": defense.LIMIT_WHY}
    assert not defense.not_isolated_repeat(inc, [limit])
    assert not defense.not_isolated_repeat(inc, [{**held, "target": OTHER_MAC}])


# --- the counters refusal under a stale mode ----------------------------------------------

def test_a_refusal_in_another_mode_than_the_rounds_is_never_kept_for_the_rounds_mode():
    """The round's mode is the last heartbeat's. A person lowers monitoring -> management while the round still says
    monitoring, and `counters` is refused as not granted in management: kept under "monitoring" the refusal would
    hold when the firewall is back in monitoring with the same stamp (counters unread for up to an hour)."""
    from test_refusals_kept_per_mode import Fw

    from swirlagent import monitor
    p, fw = monitor.Poller(), Fw()
    stamp = (True, "2026-11-30T08:00:00Z", "c1")
    fw.mode, fw.ungranted = "management", {"counters"}            # the firewall's mode now
    p.poll_once(fw, "monitoring", 0.0, stamp)                      # the round's (stale) mode
    fw.mode, fw.ungranted = "monitoring", set()                    # a person raised it again; no apply, same stamp
    poll = p.poll_once(fw, "monitoring", 30.0, stamp)
    assert fw.calls.count("counters") == 2 and "counters" in poll.results


def test_a_refusal_in_the_rounds_own_mode_is_still_kept_and_dropped_on_any_mode_change():
    from test_refusals_kept_per_mode import Fw

    from swirlagent import monitor
    p, fw = monitor.Poller(), Fw()
    stamp = (True, "2026-11-30T08:00:00Z", "c1")
    fw.mode, fw.ungranted = "monitoring", {"counters"}
    p.poll_once(fw, "monitoring", 0.0, stamp)
    p.poll_once(fw, "monitoring", 30.0, stamp)
    assert fw.calls.count("counters") == 1                          # kept
    fw.mode, fw.ungranted = "defense", set()
    p.poll_once(fw, "defense", 40.0, stamp)                         # the mode changed between rounds: asked
    assert fw.calls.count("counters") == 2
    # the mode changed between the request and the reply: asked in defense, refused as management's
    fw.mode, fw.ungranted = "management", {"counters"}
    p.poll_once(fw, "defense", 50.0, stamp)
    fw.mode, fw.ungranted = "defense", set()
    p.poll_once(fw, "defense", 60.0, stamp)
    assert fw.calls.count("counters") == 4
