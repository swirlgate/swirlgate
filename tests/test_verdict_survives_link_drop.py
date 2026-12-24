"""A model verdict is stored before it is carried out, so a link to the firewall that drops while its actions or its
message go out must not end the incident's look: what the verdict asked for is done, or said as not done, once the link
is back, without asking the model again. The firewall is the real one (its ledger, its notify, its limits); the link is
cut by a wrapper around the channel at a chosen call, before the firewall sees it or after it answered."""
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent / "agent"))

from test_decision_and_clock_cases import rnd, severe  # noqa: E402
from test_decision_table import D, ISOLATE, MAC, SRC  # noqa: E402
from test_hold_end_to_end import TARGET, rig  # noqa: E402

from swirlagent import incidents  # noqa: E402
from swirlagent.signals import Signal  # noqa: E402
from swirlagent.channel import ChannelDown  # noqa: E402
from tests.test_brain_act import conn, sent  # noqa: E402,F401  (fixtures)
from tests.test_not_isolated_offered_again import state  # noqa: E402,F401  (fixture)

PEER = "203.0.113.7"
TWO = {**ISOLATE, "actions": [{"kind": "isolate_device", "target": MAC, "minutes": 30, "reason": "x"},
                              {"kind": "block_ip", "target": PEER, "minutes": 30, "reason": "x"}]}


class Link:
    """The channel's link: `cut(tool, nth, after)` drops it at the nth call of `tool` (after=True: the firewall did
    the call and its answer was lost); while it is down every call raises ChannelDown."""

    def __init__(self, ch):
        self.ch, self.real, self.down, self.plan, self.count, self.tried = ch, ch.call, False, None, {}, []
        ch.call = self.call

    def cut(self, tool, nth=1, after=False):
        self.plan = (tool, nth, after)

    def up(self):
        self.down = False

    def call(self, tool, args=None):
        self.count[tool] = self.count.get(tool, 0) + 1
        if self.down:
            raise ChannelDown("gone")
        if self.plan and self.plan[:2] == (tool, self.count[tool]):
            self.down, after = True, self.plan[2]
            self.plan = None
            if after:
                self.real(tool, args)
            raise ChannelDown("gone")
        return self.real(tool, args)


def look(p, ch, t):
    try:
        rnd(p, ch, D + t)
    except ChannelDown:
        return False
    return True


def setup(conn, tmp_path, monkeypatch, answer=ISOLATE):
    cfg, clock, engine, ctx, ch, p = rig(conn, tmp_path, monkeypatch, "defense", "defense", answer)
    link = ch.link = Link(ch)
    clock.now = D
    p.book.add([severe(SRC, D - 5, targets=(TARGET, PEER), count=8)], D - 3)
    return clock, ch, p, link


def triages(p):
    return p.model_state.model.tasks.count("triage")


def live(ch):
    return [a for a in ch.link.real("actions")["live"] if a["kind"] == "isolate_device"]


def brain_msgs(sent):
    return [m for m in sent.msgs if "[brain]" in m[2]]


def rounds_after_link_returns(clock, ch, p, link, start=30, n=8):
    link.up()
    for i in range(n):
        clock.now = D + start + 30 * i
        assert look(p, ch, start + 30 * i)


def test_the_link_drops_before_the_first_action(conn, sent, tmp_path, monkeypatch):
    clock, ch, p, link = setup(conn, tmp_path, monkeypatch)
    link.cut("isolate_device")
    assert not look(p, ch, 0)
    inc = next(iter(p.book.incidents.values()))
    assert inc.verdict_owed is not None and inc.acted == []
    rounds_after_link_returns(clock, ch, p, link)
    assert triages(p) == 1
    assert len(live(ch)) == 1 and [a["by"] for a in inc.acted] == ["model"]
    assert inc.verdict_owed is None
    assert len([m for m in brain_msgs(sent) if "Done" in m[3]]) == 1, [m[2:] for m in sent.msgs]


def test_the_link_drops_between_two_actions(conn, sent, tmp_path, monkeypatch):
    clock, ch, p, link = setup(conn, tmp_path, monkeypatch, TWO)
    link.cut("block_ip")
    assert not look(p, ch, 0)
    inc = next(iter(p.book.incidents.values()))
    assert [a["kind"] for a in inc.acted] == ["isolate_device"] and inc.verdict_owed is not None
    rounds_after_link_returns(clock, ch, p, link)
    assert triages(p) == 1
    assert [a["kind"] for a in inc.acted] == ["isolate_device", "block_ip"]
    assert [t for t, _ in ch.calls if t == "isolate_device"] == ["isolate_device"]       # not asked for twice
    assert len(live(ch)) == 1 and inc.verdict_owed is None
    assert len([m for m in brain_msgs(sent) if "Done" in m[3]]) == 1


def test_the_link_drops_after_the_actions_before_the_message(conn, sent, tmp_path, monkeypatch):
    clock, ch, p, link = setup(conn, tmp_path, monkeypatch)
    link.cut("notify")
    assert not look(p, ch, 0)
    inc = next(iter(p.book.incidents.values()))
    assert len(inc.acted) == 1 and not brain_msgs(sent)
    rounds_after_link_returns(clock, ch, p, link)
    assert triages(p) == 1
    assert len(live(ch)) == 1 and len([t for t, _ in ch.calls if t == "isolate_device"]) == 1
    told = [m for m in brain_msgs(sent) if "Done" in m[3]]
    assert len(told) == 1 and inc.verdict_owed is None


def test_an_action_the_firewall_did_whose_answer_was_lost_is_not_issued_twice(conn, sent, tmp_path, monkeypatch):
    clock, ch, p, link = setup(conn, tmp_path, monkeypatch)
    link.cut("isolate_device", after=True)
    assert not look(p, ch, 0)
    inc = next(iter(p.book.incidents.values()))
    assert inc.acted == [] and len(live(ch)) == 1               # the firewall did it; the agent never heard
    rounds_after_link_returns(clock, ch, p, link)
    assert [t for t, _ in ch.calls if t == "isolate_device"] == ["isolate_device"]
    assert len(live(ch)) == 1 and triages(p) == 1
    assert len(inc.acted) == 1 and inc.acted[0]["by"] == "model" and inc.acted[0]["id"] is not None
    texts = " ".join(m[2] + m[3] for m in brain_msgs(sent))
    assert f"Done: isolated {MAC}" in texts and "NOT" not in texts and "is already isolated" not in texts


def test_a_verdict_too_old_when_the_link_returns_is_told_as_not_done_with_its_reason(conn, sent, tmp_path, monkeypatch):
    clock, ch, p, link = setup(conn, tmp_path, monkeypatch)
    link.cut("isolate_device")
    assert not look(p, ch, 0)
    for t in (60, 300, 600):                                    # the link stays down
        clock.now = D + t
        assert not look(p, ch, t)
    late = 60 * 20
    clock.now = D + late
    link.up()
    assert look(p, ch, late) and look(p, ch, late + 30)
    inc = next(iter(p.book.incidents.values()))
    assert live(ch) == [] and inc.acted == [] and inc.verdict_owed is None
    assert triages(p) == 1
    told = [m for m in brain_msgs(sent) if "NOT isolated" in m[2]]
    assert len(told) == 1 and "the link to the firewall dropped" in told[0][2] + told[0][3]
    assert any("dropped" in n["why"] for n in inc.not_done)


def test_a_person_who_lowered_the_mode_while_the_link_was_down_holds_the_verdict(conn, sent, tmp_path, monkeypatch):
    clock, ch, p, link = setup(conn, tmp_path, monkeypatch)
    link.cut("isolate_device")
    assert not look(p, ch, 0)
    ch.set_by("monitoring", "admin", D + 20)
    rounds_after_link_returns(clock, ch, p, link)
    inc = next(iter(p.book.incidents.values()))
    assert live(ch) == [] and inc.acted == [] and inc.verdict_owed is None and triages(p) == 1
    assert len([m for m in brain_msgs(sent) if m[1] == "warn"]) == 1 and not [m for m in sent.msgs if m[1] == "urgent"
                                                                              and "[brain]" in m[2]]


def test_the_owed_verdict_survives_a_restart(conn, sent, tmp_path, monkeypatch):
    clock, ch, p, link = setup(conn, tmp_path, monkeypatch)
    link.cut("isolate_device")
    assert not look(p, ch, 0)
    inc = next(iter(p.book.incidents.values()))
    path = tmp_path / "book.json"
    p.book.save(path)
    back = incidents.Book.load(path)
    assert next(iter(back.incidents.values())).verdict_owed == inc.verdict_owed
    p.book = back                                               # the agent restarted: the new one carries it out
    rounds_after_link_returns(clock, ch, p, link)
    assert len(live(ch)) == 1 and triages(p) == 1


def test_a_book_written_without_the_record_loads_and_a_malformed_record_is_dropped(conn, sent, tmp_path, monkeypatch):
    clock, ch, p, link = setup(conn, tmp_path, monkeypatch)
    path = tmp_path / "book.json"
    p.book.save(path)
    data = json.loads(path.read_text())
    assert all(r["verdict_owed"] is None for r in data["incidents"])
    for r in data["incidents"]:
        del r["verdict_owed"]
    path.write_text(json.dumps(data))
    assert [i.verdict_owed for i in incidents.Book.load(path).incidents.values()] == [None]
    assert incidents.owed_of(None) is None
    assert incidents.owed_of({"answer": {"verdict": "real"}, "at": 1.0, "n": 0}) is None
    assert incidents.owed_of({"answer": {k: ISOLATE[k] for k in ("verdict", "severity", "summary", "mode")},
                              "at": "x", "n": 0}) is None


# --- a rule's look, with no verdict ---------------------------------------------------------------------------------

def setup_rule(conn, tmp_path, monkeypatch, mode, protected):
    """No model: the fallback rule (severe alerts and a spread) or the rule for attacks on a protected host acts."""
    cfg, clock, engine, ctx, ch, p = rig(conn, tmp_path, monkeypatch, mode, "defense", None)
    link = ch.link = Link(ch)
    clock.now = D
    sigs = [severe(SRC, D - 5, targets=(TARGET,), count=8)] if protected else [
        severe(SRC, D - 5, targets=("192.168.10.20",), count=8), Signal("ids.spread", SRC, 5, {"inside_targets": 12},
                                                                          at=D - 4)]
    p.book.add(sigs, D - 3)
    return clock, ch, p, link


CUTS = [(mode, tool, after) for mode in ("management", "defense")
        for tool, after in (("mode_set", False), ("isolate_device", False), ("isolate_device", True), ("notify", False))
        if not (mode == "defense" and tool == "mode_set")]       # a rule in defense raises nothing


@pytest.mark.parametrize("protected", [False, True], ids=["fallback_rule", "protected_host_rule"])
@pytest.mark.parametrize("mode, tool, after", CUTS, ids=[f"{m}-{t}{'-answer_lost' if a else ''}" for m, t, a in CUTS])
def test_a_rule_cut_short_by_the_link_acts_and_says_so_when_it_returns(conn, sent, tmp_path, monkeypatch, mode, tool,
                                                                       after, protected):
    clock, ch, p, link = setup_rule(conn, tmp_path, monkeypatch, mode, protected)
    link.cut(tool, after=after)
    assert not look(p, ch, 0)
    rounds_after_link_returns(clock, ch, p, link)
    inc = next(iter(p.book.incidents.values()))
    assert len(live(ch)) == 1 and len(inc.acted) == 1 and inc.acted[0]["by"] in ("rule", "calibration")
    assert [t for t, _ in ch.calls if t == "isolate_device"].count("isolate_device") == 1
    assert inc.verdict_owed is None
    told = [m for m in brain_msgs(sent) if "NOT" not in m[2] and (MAC in m[2] + m[3] or "acted" in m[2] + m[3]
                                                                   or "isolat" in m[2] + m[3])]
    assert told, [m[2] for m in sent.msgs]


def test_a_rule_cut_short_and_too_old_when_the_link_returns_is_told_as_not_done(conn, sent, tmp_path, monkeypatch):
    clock, ch, p, link = setup_rule(conn, tmp_path, monkeypatch, "management", False)
    link.cut("mode_set")
    assert not look(p, ch, 0)
    for t in (60, 300, 600):
        clock.now = D + t
        assert not look(p, ch, t)
    late = 60 * 20
    clock.now = D + late
    link.up()
    assert look(p, ch, late) and look(p, ch, late + 30)
    inc = next(iter(p.book.incidents.values()))
    assert live(ch) == [] and inc.acted == [] and inc.verdict_owed is None
    told = [m for m in brain_msgs(sent) if "NOT isolated" in m[2]]
    assert len(told) == 1 and "the link to the firewall dropped" in told[0][2] + told[0][3]


def test_a_rule_that_never_started_is_not_marked_as_looked_at_by_the_drop(conn, sent, tmp_path, monkeypatch):
    clock, ch, p, link = setup_rule(conn, tmp_path, monkeypatch, "defense", False)
    link.cut("isolate_device")
    assert not look(p, ch, 0)
    inc = next(iter(p.book.incidents.values()))
    assert inc.verdict_owed is not None and inc.verdict_owed["answer"] is None
    assert incidents.owed_of(inc.verdict_owed) == inc.verdict_owed
