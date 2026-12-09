"""One retry slot per incident (a rule's retry wins it; `stopped` waits);
a wrong MAC for a host whose MAC is known is no passing cause; the causes' texts as constants. Addresses and
MACs are invented."""
from __future__ import annotations

import pytest
from pipeline_fakes import Scripted
from test_decision_table import D, DST, ISOLATE, MAC, NOW, SRC, Fw
from test_decision_and_clock_cases import owner_ms, rnd, severe

from swirlagent import defense, incidents, reports
from swirlagent.calibration import Owner
from swirlagent.channel import ToolRefused
from swirlagent.pipeline import Pipeline

LIMIT = ("the brain may start 1 actions an hour ([brain] actions_per_hour) and has started 1: "
         "the next is possible in 2 min")
FAKE = "02:00:5e:00:53:ff"
HALLU = {**ISOLATE, "actions": [{"kind": "isolate_device", "target": FAKE, "minutes": 30, "reason": "x"}]}
NONE = {**ISOLATE, "actions": []}


@pytest.fixture(autouse=True)
def quiet(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))
    from swirlagent import log
    events: list = []
    monkeypatch.setattr(log, "event", lambda name, **k: events.append((name, k)))
    reports.reset()
    yield events
    reports.reset()


class Box(Fw):
    refuse = 0                  # isolates to refuse (limit)
    nolease = False

    def call(self, tool, args=None):
        if tool == "isolate_device" and self.refuse:
            self.refuse -= 1
            self.calls.append((tool, args))
            raise ToolRefused(LIMIT)
        if tool in ("leases", "neighbours") and self.nolease:
            self.calls.append((tool, args))
            return {"leases": [], "untrusted": []} if tool == "leases" else {"neighbours": []}
        return super().call(tool, args)


def attack(p, ch, t, k):
    p.book.add([severe(SRC, t - 2, targets=(DST,), count=12 + k)], t - 1)
    rnd(p, ch, t)


def done(p):
    return sum(len([a for a in i.acted if a.get("id")]) for i in p.book.incidents.values())



def test_a_spent_model_marker_does_not_keep_the_rules_retry_out():
    """The model's cap is spent (a marker, tries 4); then the protected-host RULE's isolate is refused for the limit:
    a rule retry is stored, and it isolates when the limit frees."""
    model = Scripted(ISOLATE)
    ch = Box("defense", "brain:test", NOW - 5000)
    ch.refuse = 99
    p = Pipeline(owner_ms(model, protected=()), book=incidents.Book(), save=False)
    p.book.add([severe(SRC, D - 5, targets=(DST,), count=8)], D - 3)
    rnd(p, ch, D)
    for k in range(1, 12):
        if k % 3 == 0:
            for i in p.book.incidents.values():
                i.triaged_score = None
        attack(p, ch, D + 30 * k, k)
    inc = next(iter(p.book.incidents.values()))
    # its hour's count is spent (it waits for the next hour instead of a marker kept for good)
    assert p.defense.retries[inc.id]["tries"] > defense.RULE_RETRIES
    p.model_state.owner = Owner.from_config({"protected": [DST], "testers": []})    # the rule acts now
    model.answer = NONE
    ch.refuse = 1                                       # the rule's isolate refused once (limit), then accepted
    for k in range(12, 24):
        attack(p, ch, D + 30 * k, k)
    assert p.defense.retries.get(inc.id) is None or p.defense.retries[inc.id]["by"] != "model"
    assert done(p) == 1


@pytest.mark.parametrize("moved", [False, True])
def test_a_pending_rule_retry_survives_the_models_refusal_and_runs(moved):
    """A rule retry is pending; the model's verdict for the same device is refused for the limit (it neither replaces
    the rule's entry nor is superseded into it); a later look; the rule's retry isolates once the limit frees. `moved`:
    the model's refusal moved stop_until past the rule retry's due time: it waits, it is not dropped."""
    model = Scripted(NONE)
    ch = Box("defense", "brain:test", NOW - 5000)
    ch.refuse = 1
    p = Pipeline(owner_ms(model), book=incidents.Book(), save=False)
    p.book.add([severe(SRC, D - 5, targets=(DST,), count=8)], D - 3)
    rnd(p, ch, D)
    inc = next(iter(p.book.incidents.values()))
    assert p.defense.retries[inc.id]["by"] != "model"
    model.answer, ch.refuse, inc.triaged_score = ISOLATE, 1, None
    rnd(p, ch, D + 30)                                  # the verdict's isolate refused (limit)
    assert p.defense.retries[inc.id]["by"] != "model"
    if moved:
        p.defense.stop_until = D + 200                  # (as a later refusal's "next is possible in N" would)
    model.answer, inc.triaged_score = NONE, None
    rnd(p, ch, D + 60)                                  # a later look
    for k in range(3, 12):
        rnd(p, ch, D + 30 * k)
    assert done(p) == 1


# --- one slot per incident: what one entry still hides (pinned) ----------------------

OTHER_ADDR = "192.168.10.20"                            # an address the incident names (a target in its facts)
TWO = {**ISOLATE, "actions": [{"kind": "isolate_device", "target": MAC, "minutes": 30, "reason": "x"},
                              {"kind": "block_ip", "target": OTHER_ADDR, "minutes": 30, "reason": "x"}]}


def _targets(ch):
    return [(t, a.get("mac") or a.get("address")) for t, a in ch.calls if t in ("isolate_device", "block_ip")]


class Box2(Box):
    """The limit refuses the first `refuse` actions of either kind."""

    def call(self, tool, args=None):
        if tool in ("isolate_device", "block_ip") and self.refuse:
            self.refuse -= 1
            self.calls.append((tool, args))
            raise ToolRefused(LIMIT)
        return super().call(tool, args)


class Until(Fw):
    """The hourly limit refuses every action until +2 minutes (`D + 120`), then accepts."""

    def call(self, tool, args=None):
        if tool in ("isolate_device", "block_ip") and self.clock < D + 120:
            self.calls.append((tool, args))
            raise ToolRefused(LIMIT)
        return super().call(tool, args)


def _two(actions, protected):
    model = Scripted({**ISOLATE, "actions": actions})
    ch = Until("defense", "brain:test", NOW - 5000)
    p = Pipeline(owner_ms(model, protected=(DST,) if protected else ()), book=incidents.Book(), save=False)
    p.book.add([severe(SRC, D - 5, targets=(DST, OTHER_ADDR), count=8)], D - 3)
    rnd(p, ch, D)
    got = None
    for k in range(1, 21):                              # ten minutes, the same codes (no new look)
        t = D + 30 * k
        p.book.add([severe(SRC, t - 2, targets=(DST, OTHER_ADDR), count=8 + k)], t - 1)
        rnd(p, ch, t)
        inc = next(iter(p.book.incidents.values()))
        if got is None and any(a["kind"] == "isolate_device" and a.get("id") for a in inc.acted):
            got = 30 * k
    inc = next(iter(p.book.incidents.values()))
    return model, ch, p, inc, got


ISO = {"kind": "isolate_device", "target": MAC, "minutes": 30, "reason": "x"}
BLK = {"kind": "block_ip", "target": OTHER_ADDR, "minutes": 30, "reason": "x"}


@pytest.mark.parametrize("protected", [False, True])
def test_two_actions_both_refused_the_isolate_keeps_the_slot(protected, quiet):
    """One verdict wants the device isolated (listed first) and
    another address blocked; the limit refuses both until +2 minutes; the same codes go on for 10 minutes: the device
    is isolated when the limit frees, one retry set (the isolate's), the block is the one lost."""
    model, ch, p, inc, got = _two([ISO, BLK], protected)
    assert got is not None and 120 <= got <= 150
    assert [k["kind"] for e, k in quiet if e == "rule_retry_set"] == ["isolate_device"]
    assert not any(a["kind"] == "block_ip" and a.get("id") for a in inc.acted)
    assert model.calls == 1


def test_the_block_first_then_the_isolate_the_isolate_takes_the_slot():
    model, ch, p, inc, got = _two([BLK, ISO], False)
    assert got is not None and 120 <= got <= 150


def test_a_spent_isolate_marker_is_not_replaced_by_a_refused_block():
    d = defense.Defense()
    inc = incidents.Incident("20251118-001", SRC, NOW, NOW)
    d.retries[inc.id] = {"kind": "isolate_device", "target": MAC, "minutes": 30, "reason": "x", "by": "model",
                         "at": NOW, "tries": 4, "refused_at": NOW, "spent": True}
    marker = dict(d.retries[inc.id])

    class C:
        def call(self, tool, args=None):
            raise ToolRefused(LIMIT)
    d._execute(C(), inc, defense.Decision(defense.Proposal("block_ip", OTHER_ADDR, 30, "x")), NOW + 10, by="model")
    assert d.retries[inc.id] == marker


def test_a_rule_retry_and_the_models_retry_for_another_target_in_one_incident():
    """Pinned: the protected-host rule's isolate of SRC is refused (limit, a rule retry pending); the model's verdict
    also wants another address blocked, refused too: the model's refusal does not take the rule's slot, so the block is
    not retried; the rule's isolate of SRC runs when the limit frees (the attacker is isolated)."""
    model = Scripted(NONE)
    ch = Box2("defense", "brain:test", NOW - 5000)
    ch.refuse = 1
    p = Pipeline(owner_ms(model), book=incidents.Book(), save=False)
    p.book.add([severe(SRC, D - 5, targets=(DST, OTHER_ADDR), count=8)], D - 3)
    rnd(p, ch, D)
    inc = next(iter(p.book.incidents.values()))
    assert p.defense.retries[inc.id]["by"] != "model"
    model.answer = {**ISOLATE, "actions": [{"kind": "block_ip", "target": OTHER_ADDR, "minutes": 30, "reason": "x"}]}
    ch.refuse, inc.triaged_score = 1, None
    rnd(p, ch, D + 30)                                  # the verdict's block refused (limit)
    for k in range(2, 21):
        p.book.add([severe(SRC, D + 30 * k - 2, targets=(DST, OTHER_ADDR), count=8)], D + 30 * k - 1)
        rnd(p, ch, D + 30 * k)
    done = _targets(ch)[2:]
    assert ("isolate_device", MAC) in done and ("block_ip", OTHER_ADDR) not in done


# --- a wrong MAC for a host whose MAC is known is the model's error, not a passing cause ----------------------

def _hallucinated(nolease):
    model = Scripted(HALLU)
    ch = Box("defense", "brain:test", NOW - 5000)
    ch.nolease = nolease
    p = Pipeline(owner_ms(model, protected=()), book=incidents.Book(), save=False)
    p.book.add([severe(SRC, D - 5, targets=(DST,), count=8)], D - 3)
    rnd(p, ch, D)
    for k in range(1, 61):                              # 30 minutes of the same codes
        attack(p, ch, D + 30 * k, k)
    return model, ch, p, next(iter(p.book.incidents.values()))


def test_a_leased_host_and_a_wrong_mac_every_look_is_one_look_in_30_minutes(quiet):
    model, ch, p, inc = _hallucinated(False)
    assert model.calls == 1 and inc.verdict_pending is None
    assert [e for e, k in quiet if e == "verdict_retry"] == []


def test_a_host_really_unknown_is_still_no_mac_pending():
    model, ch, p, inc = _hallucinated(True)
    assert inc.verdict_pending is not None and inc.verdict_pending["cause"] == "no_mac"


# --- the causes' texts: the writer and the reader share one constant ------------------------------------------------

def test_the_not_granted_text_the_check_writes_is_the_one_the_cause_reads():
    why = defense._check(defense.Proposal("isolate_device", MAC, 30, "x"), set(), set(), set(), set(), 0)
    assert why == defense.not_granted_why("isolate_device") and why.endswith(defense.NOT_GRANTED_WHY)
    assert defense.undone_cause([{"kind": "isolate_device", "why": why}]) == "not_granted"


def test_the_refused_text_execute_writes_is_the_one_the_cause_reads():
    class C:
        def call(self, tool, args=None):
            raise ToolRefused("the engine is busy")
    d = defense.Decision(defense.Proposal("isolate_device", MAC, 30, "x"))
    inc = incidents.Incident("20251118-001", SRC, NOW, NOW)
    defense.Defense()._execute(C(), inc, d, NOW, by="model")
    assert d.short == defense.REFUSED_BY.format("engine") and d.short.startswith(defense.REFUSED_PREFIX)
    assert defense.undone_cause([{"kind": "isolate_device", "why": d.short}]) == "refused"


# --- the rule's "NOT isolated <address>" after the verdict isolated by MAC ------

def _second_address_verdict_chain(answer, leased=False):
    """In defense, protected DST: a second address of a device (no lease, no neighbour row: no tie) attacks DST; the
    alert's facts name the device's MAC (as a verdict may). The verdict answers `answer`; then the protected-host rule
    (backstop.run) runs after it in the same look."""
    from swirlagent.signals import Signal
    host = "192.168.10.152"
    model = Scripted(answer)
    ch = Box("defense", "brain:test", NOW - 5000)
    ch.nolease = not leased
    p = Pipeline(owner_ms(model), book=incidents.Book(), save=False)
    sig = Signal("ids.severe", host, 5, {"sids": [2019232], "count": 8, "targets": [DST], "mac": MAC}, at=D - 5)
    p.book.add([sig], D - 3)
    rnd(p, ch, D)
    for k in range(1, 6):
        rnd(p, ch, D + 30 * k)
    inc = next(iter(p.book.incidents.values()))
    urgents = [a for t, a in ch.calls if t == "notify" and a.get("severity") == "urgent"]
    polls = [t for t, a in ch.calls[ch.calls.index(next(c for c in ch.calls if c[0] == "isolate_device")) + 1:]
             if t in ("leases", "neighbours")] if any(c[0] == "isolate_device" for c in ch.calls) else []
    return ch, p, inc, urgents, polls


def test_the_verdict_isolated_the_device_no_contradicting_not_isolated_urgent(quiet):
    ch, p, inc, urgents, polls = _second_address_verdict_chain(ISOLATE)
    assert [a["mac"] for t, a in ch.calls if t == "isolate_device"] == [MAC] and done(p) == 1
    assert not [u for u in urgents if "NOT isolated" in u["title"]]
    assert inc.rule_pending is None
    assert polls == []                                  # no no_mac polling afterwards


def test_the_verdict_did_nothing_the_owner_is_still_told():
    ch, p, inc, urgents, polls = _second_address_verdict_chain(NONE)
    assert ch.told("isolate_device") == []
    assert [u for u in urgents if "NOT isolated" in u["title"]]


def test_a_pending_no_mac_is_settled_once_the_incidents_isolate_is_in_force(quiet):
    """A rule attempt left `no_mac` pending; then an isolate of this incident is in force (the verdict's, by MAC): the
    pending attempt is settled (journal rule_pending_settled), so `_cause_lifted("no_mac")` stops asking."""
    ch, p, inc, urgents, polls = _second_address_verdict_chain(NONE)
    assert inc.rule_pending is not None and inc.rule_pending["cause"] == "no_mac"
    inc.acted.append({"id": 9, "kind": "isolate_device", "target": MAC, "minutes": 30, "at": D + 170, "by": "model",
                      "released": False})
    for k in range(6, 12):
        p.book.add([__import__("swirlagent.signals", fromlist=["Signal"]).Signal(
            "ids.severe", "192.168.10.152", 5, {"sids": [2019232], "count": 8 + k, "targets": [DST]}, at=D + 30 * k - 2)],
            D + 30 * k - 1)
        rnd(p, ch, D + 30 * k)
    assert inc.rule_pending is None and [e for e, k in quiet if e == "rule_pending_settled"]


@pytest.mark.parametrize("err", ["refused", "down"])
def test_a_failed_neighbour_lookup_writes_why(err, quiet):
    """A `neighbours` call that fails (the root helper did not answer, the channel dropped) is not
    "not in the neighbour table": one journal line with the reason, distinct from an empty answer."""
    from swirlagent.channel import ChannelDown

    class C:
        def tools(self):
            return [{"name": "neighbours"}]

        def call(self, tool, args=None):
            raise ToolRefused("the root helper did not answer") if err == "refused" else ChannelDown("gone")
    assert defense.neighbour_macs(C(), "192.168.10.74") == set()
    [(name, k)] = [(e, k) for e, k in quiet if e == "neighbour_lookup_failed"]
    assert k["why"] == err and k["address"] == "192.168.10.74"


def test_an_empty_answer_writes_no_failure_line(quiet):
    class C:
        def tools(self):
            return [{"name": "neighbours"}]

        def call(self, tool, args=None):
            return {"neighbours": []}
    assert defense.neighbour_macs(C(), "192.168.10.74") == set()
    assert [e for e, k in quiet if e == "neighbour_lookup_failed"] == []
