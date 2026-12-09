"""A model's retried action belongs to the verdict that proposed it; the
same for verdicts; retries under a brain wall-clock jump. Addresses and MACs are invented."""
from __future__ import annotations

import pytest
from pipeline_fakes import Scripted
from test_decision_table import D, DST, ISOLATE, MAC, NOW, SRC, WARN, Fw
from test_decision_and_clock_cases import owner_ms, rnd, severe

from swirlagent import defense, incidents, reports
from swirlagent.calibration import Owner
from swirlagent.channel import ToolRefused
from swirlagent.pipeline import Pipeline

FALSE = {"verdict": "false_alarm", "severity": "info", "summary": "Noise.", "reasons": ["x"], "mode": "stay",
         "actions": []}


@pytest.fixture(autouse=True)
def quiet(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))
    from swirlagent import log
    events: list = []
    monkeypatch.setattr(log, "event", lambda name, **k: events.append((name, k)))
    reports.reset()
    yield events
    reports.reset()


class Limited(Fw):
    """The firewall's hourly limit refuses the next `refusals` isolates ("the next is possible in `wait`")."""
    refusals = 1
    wait = "2 min"

    def call(self, tool, args=None):
        if tool == "isolate_device" and self.refusals:
            self.refusals -= 1
            self.calls.append((tool, args))
            raise ToolRefused("the brain may start 1 actions an hour ([brain] actions_per_hour) and has started 1: "
                              f"the next is possible in {self.wait}")
        return super().call(tool, args)


def _refused(wait="2 min", refusals=1, model=None):
    """A model verdict (no protected host: the verdict alone decides) wants SRC isolated; the limit refuses."""
    model = model or Scripted(ISOLATE)
    ms = owner_ms(model, protected=())
    ch = Limited("defense", "brain:test", NOW - 5000)
    ch.wait, ch.refusals = wait, refusals
    p = Pipeline(ms, book=incidents.Book(), save=False)
    p.book.add([severe(SRC, D - 5, targets=("192.168.10.20",), count=8)], D - 3)
    rnd(p, ch, D)
    inc = next(iter(p.book.incidents.values()))
    assert len(ch.told("isolate_device")) == 1 and p.defense.retries[inc.id]["by"] == "model"
    return ms, model, ch, p, inc


def _done(ch):
    return len(ch.told("isolate_device")) - 1          # isolates after the refused one



def test_control_no_later_look_the_retry_isolates_at_its_time():
    ms, model, ch, p, inc = _refused()
    for k in range(1, 9):
        rnd(p, ch, D + 30 * k)
    assert _done(ch) == 1


@pytest.mark.parametrize("later", [FALSE, WARN], ids=["false_alarm", "real_warn_no_action"])
def test_a_later_look_supersedes_the_models_retry(later, quiet):
    ms, model, ch, p, inc = _refused()
    model.answer = later
    inc.triaged_score = None                            # a later look (as a grown score would make it)
    for k in range(1, 9):
        rnd(p, ch, D + 30 * k)
    assert _done(ch) == 0
    assert [k["why"] for e, k in quiet if e == "rule_retry_dropped"] == ["superseded"]


def test_a_models_retry_older_than_15_minutes_is_dropped_as_stale(quiet):
    """A stale verdict (older than 15 minutes) is never carried out: it is asked again, one new look when the
    incident is open (here it closed by then: its window passed with no new evidence)."""
    ms, model, ch, p, inc = _refused(wait="20 min")
    for k in range(1, 50):
        rnd(p, ch, D + 30 * k)
    # the stale retry leaves only a spent record (never run; it keeps its count)
    assert _done(ch) == 0 and all(r.get("spent") for r in p.defense.retries.values())
    assert [k["why"] for e, k in quiet if e == "rule_retry_dropped"] == ["stale"]
    assert [e for e, k in quiet if e == "verdict_relook_after_stale"] == []


def test_a_stale_models_retry_of_an_open_incident_gets_one_new_look(quiet):
    """The incident goes on (new evidence): the stale model retry is not carried out; the verdict is
    asked again (verdict_relook_after_stale), and the new verdict's action is what runs."""
    ms, model, ch, p, inc = _refused(wait="20 min")
    looks = model.calls
    for k in range(1, 50):
        t = D + 30 * k
        p.book.add([severe(SRC, t - 2, targets=("192.168.10.20",), count=8)], t - 1)
        rnd(p, ch, t)
    assert [e for e, k in quiet if e == "verdict_relook_after_stale"] == ["verdict_relook_after_stale"]
    assert model.calls == looks + 1 and _done(ch) == 1


def test_a_rules_retry_with_a_20_minute_wait_still_runs():
    ch = Limited("defense", "brain:test", NOW - 5000)
    ch.wait = "20 min"
    p = Pipeline(owner_ms(None), book=incidents.Book(), save=False)
    for k in range(0, 50):
        t = D + 30 * k
        p.book.add([severe(SRC, t - 5, targets=(DST,), count=8 + k)], t - 3)
        rnd(p, ch, t)
    assert _done(ch) == 1


@pytest.mark.parametrize("wait", ["2 min", "45 s"])
def test_tries_carry_across_looks_so_retries_are_capped(quiet, wait):
    """Looks every 5 minutes, the limit exhausted all the time: at most RULE_RETRIES retries per kind and target
    (each new look's refusal of the same action carries the count)."""
    ms, model, ch, p, inc = _refused(wait=wait, refusals=10 ** 6)
    for k in range(1, 121):
        if k % 10 == 0:
            inc.triaged_score = None                    # a new look every 5 minutes, the same verdict
        rnd(p, ch, D + 30 * k)
    retried = [k for e, k in quiet if e == "rule_retry"] + \
        [n for n in inc.log if "tried again" in n["what"]]
    tried = [n for n in inc.log if "tried again" in n["what"]]
    assert len(tried) <= defense.RULE_RETRIES, (len(tried), retried[:3])


def test_a_release_between_the_refusal_and_the_retry_is_not_undone():
    """A person releases the device (an earlier action of it) after the model's refusal
    and before its retry: the retry goes through the permit and does not isolate it again."""
    ms, model, ch, p, inc = _refused()
    inc.acted.append({"id": 77, "kind": "isolate_device", "target": MAC, "minutes": 30, "at": D - 60, "by": "model",
                      "released": False})
    ch.recent.append({"id": 77, "kind": "isolate_device", "target": MAC, "released_at": int(D + 30),
                      "released_by": "admin"})
    for k in range(1, 9):
        rnd(p, ch, D + 30 * k)
    assert _done(ch) == 0


def test_a_tester_declared_meanwhile_is_not_isolated():
    ms, model, ch, p, inc = _refused()
    ms.owner = Owner.from_config({"protected": [], "testers": [SRC]})
    for k in range(1, 9):
        rnd(p, ch, D + 30 * k)
    assert _done(ch) == 0


# --- the same for verdicts --------------------------------------------------------

BLOCK = {"verdict": "real", "severity": "urgent", "summary": "It attacks.", "reasons": ["x"], "mode": "stay",
         "actions": [{"kind": "block_ip", "target": "203.0.113.7", "minutes": 30, "reason": "x"}]}


class Box(Fw):
    """The cause of a verdict's isolate ending with nothing done, until `lifted`."""
    outcome, lifted = "ok", False

    def tools(self):
        out = super().tools()
        if self.outcome == "not_granted" and not self.lifted:
            out = [t for t in out if t["name"] != "isolate_device"]
        return out

    def call(self, tool, args=None):
        o, up = self.outcome, self.lifted
        if tool == "isolate_device" and not up and o in ("not_granted", "refused"):
            self.calls.append((tool, args))
            raise ToolRefused("tool 'isolate_device' is not granted" if o == "not_granted" else "the engine is busy")
        if tool in ("leases", "neighbours") and o == "no_mac" and not up:
            self.calls.append((tool, args))
            return {"leases": [], "untrusted": []} if tool == "leases" else {"neighbours": []}
        return super().call(tool, args)


def _family(outcome, lift_at, minutes, answer=ISOLATE, owner=None, mode="defense"):
    """A model verdict (no protected host) wants SRC isolated; the same codes every 30 s for `minutes`; the cause
    lifts at `lift_at` seconds. Returns (box, model, mark, the round the isolate ran or None, lines before the lift)."""
    model = Scripted(answer)
    ms = owner_ms(model, protected=())
    if owner is not None:
        ms.owner = owner
    ch = Box(mode, "brain:test", NOW - 5000)
    ch.outcome = outcome
    p = Pipeline(ms, book=incidents.Book(), save=False)
    p.book.add([severe(SRC, D - 5, targets=("192.168.10.20",), count=8)], D - 3)
    rnd(p, ch, D)
    looks0 = model.calls
    got = None
    before = None
    for k in range(int(minutes * 2)):
        t = D + 30 * (k + 1)
        if t - D >= lift_at and not ch.lifted:
            ch.lifted = True
            before = (model.calls - looks0, len(ch.calls))
        p.book.add([severe(SRC, t - 2, targets=("192.168.10.20",), count=8)], t - 1)
        rnd(p, ch, t)
        if got is None and [a for c, a in ch.calls if c == "isolate_device" and a]:
            if any(i.acted for i in p.book.incidents.values()):
                got = t - D
    return ch, model, looks0, got, before


def _urgents(ch):
    return [a for c, a in ch.calls if c == "notify" and a.get("severity") == "urgent"]


@pytest.mark.parametrize("outcome", ["not_granted", "no_mac"])
def test_held_while_the_cause_stands_then_one_new_look_and_the_action(outcome, quiet):
    ch, model, looks0, got, before = _family(outcome, lift_at=25 * 60, minutes=28)
    assert before[0] == 0                                # no new look for 25 minutes of the same codes
    assert len(_urgents(ch)) <= 2 and got is not None and got <= 25 * 60 + 60
    assert model.calls - looks0 == 1                     # one new look after the lift
    assert [k["cause"] for e, k in quiet if e == "verdict_retry"] == [outcome]
    assert len([e for e, k in quiet if e == "rule_still_pending"]) <= 1


def test_refused_looks_again_at_most_hourly(quiet):
    ch, model, looks0, got, before = _family("refused", lift_at=5 * 60, minutes=70)
    assert before[0] == 0
    assert model.calls - looks0 == 1 and got is not None and 3600 <= got <= 3600 + 60
    assert [k["cause"] for e, k in quiet if e == "verdict_retry"] == ["refused"]


def test_by_design_a_tester_or_protected_source_is_never_looked_at_again():
    for owner in (Owner.from_config({"protected": [], "testers": [SRC]}),
                  Owner.from_config({"protected": [SRC], "testers": []})):
        ch, model, looks0, got, before = _family("not_granted", lift_at=300, minutes=10, owner=owner)
        assert got is None and model.calls == looks0


def test_by_design_a_false_alarm_followed_by_the_same_codes_is_not_looked_at_again():
    ch, model, looks0, got, before = _family("ok", lift_at=300, minutes=10, answer=FALSE)
    assert got is None and model.calls == looks0


def test_by_design_a_block_only_verdict_that_stays_in_management_is_not_looked_at_again():
    ch, model, looks0, got, before = _family("ok", lift_at=300, minutes=10, answer=BLOCK, mode="management")
    assert model.calls == looks0


def test_refused_standing_an_hour_one_urgent_and_one_quiet_new_look(quiet):
    """The storm bound (no urgent per hour after the first): the hourly new look that is refused again
    for the same cause sends no second urgent (journal verdict_still_not_done)."""
    ch, model, looks0, got, before = _family("refused", lift_at=10 ** 9, minutes=65)
    assert got is None and model.calls - looks0 == 1 and len(_urgents(ch)) == 1
    assert [e for e, k in quiet if e == "verdict_still_not_done"] == ["verdict_still_not_done"]


# --- retries under a brain wall-clock jump --------------------------------------------------------

@pytest.mark.parametrize("jump, ran", [(0, (90, 150)), (600, (0, 60)), (-600, (690, 750)), (-3 * 3600, None),
                                       (-86400 * 365, None)])
def test_clock_a_kept_retry_after_the_brains_clock_jumps(jump, ran, quiet):
    ms, model, ch, p, inc = _refused()
    got = None
    for k in range(1, 241):
        t = D + jump + 30 * k
        p.book.add([severe(SRC, t - 2, targets=("192.168.10.20",), count=8 + k)], t - 1)
        rnd(p, ch, t)
        if got is None and _done(ch) == 1:
            got = 30 * k
    if ran is None:
        assert got is None and p.book.retries == {}
        assert [k["why"] for e, k in quiet if e == "rule_retry_dropped"] == ["clock"]
    else:
        assert got is not None and ran[0] <= got <= ran[1], got


def test_clock_the_store_is_bounded_in_memory(quiet):
    d = defense.Defense()
    d.retries = {}
    for k in range(70):
        e = ToolRefused("the brain may start 1 actions an hour ([brain] actions_per_hour) and has started 1: "
                        "the next is possible in 2 min")

        class C:
            def call(self, tool, args=None, _e=e):
                raise _e
        inc = incidents.Incident(f"20251118-{k:03d}", f"192.168.10.{k + 10}", NOW, NOW)
        d._execute(C(), inc, defense.Decision(defense.Proposal("isolate_device", f"02:00:5e:00:54:{k:02x}", 30,
                                                                  "x")), NOW + k, by="model")
    assert len(d.retries) == 64
    assert len([e for e, k in quiet if e == "rule_retry_dropped"]) == 6


def test_a_stale_relook_refused_for_the_limit_again_sends_no_second_urgent(quiet):
    """The look a stale model retry gives (verdict_relook_after_stale) ends with its isolate
    refused for the hourly limit again: no second urgent, journal verdict_still_not_done cause=limit."""
    ms, model, ch, p, inc = _refused(wait="20 min", refusals=10 ** 6)
    urgents = len([a for t, a in ch.calls if t == "notify" and a.get("severity") == "urgent"])
    for k in range(1, 50):
        t = D + 30 * k
        p.book.add([severe(SRC, t - 2, targets=("192.168.10.20",), count=8)], t - 1)
        rnd(p, ch, t)
    assert [e for e, k in quiet if e == "verdict_relook_after_stale"]
    assert len([a for t, a in ch.calls if t == "notify" and a.get("severity") == "urgent"]) == urgents
    assert [k["cause"] for e, k in quiet if e == "verdict_still_not_done"] == ["limit"]
