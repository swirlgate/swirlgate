"""The put-back record (pipeline `_Told`). The real Pipeline, `_Told`, `_judge`, `with_verdict`, the
rules. Addresses and MACs are invented (test_decision_table's).

- the record belongs to ONE mode_set call (a second raise of one handling never reads the first one's);
- it says what became of the raise: put back ("landed"), kept for another incident, or not put back ("failed");
- the mode the raise came from is the firewall's word (`from`), never a stale guess;
- the lasting mark names the device (its MAC), or the address only when the address itself is listed;
- the rule's message is a warn only for a put-back of its own raise that landed."""
from __future__ import annotations

import pytest
from pipeline_fakes import Scripted
from test_decision_table import D, DST, ISOLATE, MAC, NOW, OTHER, OTHER_MAC, SRC, Fw
from test_decision_and_clock_cases import owner_ms, rnd, severe

from swirlagent import backstop, defense, incidents, log, reports, verdicts
from swirlagent.calibration import Owner
from swirlagent.channel import ToolRefused
from swirlagent.incidents import Incident
from swirlagent.pipeline import Pipeline, _Told
from swirlagent.signals import Poll, Signal

NOACT = {"verdict": "real", "severity": "urgent", "summary": "It guesses passwords.", "reasons": ["logins"],
         "mode": "defense", "actions": []}
TESTER = Owner.from_config({"protected": [DST], "testers": [MAC]})
PROTECTED = Owner.from_config({"protected": [DST, MAC], "testers": []})
BY_ADDRESS = Owner.from_config({"protected": [DST], "testers": [SRC]})


@pytest.fixture(autouse=True)
def quiet(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path / "agent"))
    (tmp_path / "agent").mkdir()
    events: list = []
    monkeypatch.setattr(log, "event", lambda name, **k: events.append((name, k)))
    reports.reset()
    yield events
    reports.reset()


class NoLower(Fw):
    """The firewall takes the raise and refuses a lowering (a person holds the mode, say)."""

    def call(self, tool, args=None):
        if tool == "mode_set" and args.get("mode") in ("management", "monitoring"):
            self.calls.append((tool, args))
            raise ToolRefused("an admin holds this mode")
        return super().call(tool, args)


class From(Fw):
    """A firewall whose mode_set answer says the mode it changed from."""

    def call(self, tool, args=None):
        old = self.mode
        out = super().call(tool, args)
        return {**out, "changed": args["mode"] != old, "from": old} if tool == "mode_set" else out


def handling(owner, ch=None, start="management"):
    """One incident of SRC's failed logins, its handling's channel (`_Told`), the round's view of the mode."""
    ms = owner_ms(None, protected=())
    ms.owner = owner
    p = Pipeline(ms, book=incidents.Book(), save=False)
    p._mode_info = {"mode": start}
    p._round = (D, D)
    ch = ch or Fw(start, "brain:test", NOW - 5000)
    inc = Incident("20251203-001", SRC, D - 10, D - 10)
    inc.signals = [Signal("login.failures", SRC, 3, {"count": 12, "addresses": 1})]
    inc.codes = {"login.failures": 3}
    p.book.incidents[inc.id] = inc
    return ch, p, inc, _Told(ch, p, inc)


def another_needs_defense(p):
    o = Incident("20251203-002", OTHER, D - 20, D - 1)
    o.signals = [Signal("ids.severe", OTHER, 5, {"sids": [1], "count": 9, "targets": [DST]}, at=D - 2)]
    o.codes, o.defense = {"ids.severe": 5}, True
    p.book.incidents[o.id] = o


def sets(ch):
    return [a["mode"] for t, a in ch.calls if t == "mode_set"]


def notes(ch):
    return [a for t, a in ch.calls if t == "notify"]


def raise_(told):
    return told.call("mode_set", {"mode": "defense", "reason": "x"})


# --- one record per call ----------------------------------------------------------------------------------------

def test_a_second_raise_for_a_host_still_spared_is_put_back_again(quiet):
    """Still a tester: the second raise is judged as the first and put back again; the record is the second call's."""
    ch, p, inc, told = handling(TESTER)
    raise_(told)
    first = told.put_back
    assert ch.mode == "management" and first.outcome == "landed"
    raise_(told)
    assert ch.mode == "management" and sets(ch) == ["defense", "management", "defense", "management"]
    assert told.put_back.outcome == "landed" and told.put_back.seq == first.seq + 1


def test_the_mark_no_longer_holds_the_second_raise_stands_and_is_told_so(quiet):
    """Within the handling a person raises to monitoring (the leases can be read) and the address now ties to another
    device: the incident is no tester's any more; the verdict's raise stands, and its message says so and
    asks a person to isolate — never "put back" from the first call's record. (In management the mark holds while no
    tie can be read, so this needs a mode with the leases.)"""
    ch, p, inc, told = handling(TESTER)
    raise_(told)
    assert ch.mode == "management" and inc.fw_spared == {"why": "tester", "target": MAC}
    ch.set_by("monitoring", "admin", D + 5)
    ch.results["leases"] = {"leases": [{"mac": OTHER_MAC, "ip": SRC, "hostname": "b"}]}
    p._judge(ch, inc)
    assert not inc.tester
    verdicts.with_verdict(told, inc, NOACT, "monitoring", [], implied=SRC)
    assert ch.mode == "defense" and told.put_back is None
    urgent = [a for a in notes(ch) if a["severity"] == "urgent"]
    assert len(urgent) == 1 and "put back" not in urgent[0]["text"] and "a person should isolate" in urgent[0]["text"]


def test_a_lowering_or_a_raise_to_monitoring_carries_no_record(quiet):
    ch, p, inc, told = handling(TESTER)
    raise_(told)
    assert told.put_back is not None
    told.call("mode_set", {"mode": "monitoring", "reason": "x"})
    assert told.put_back is None


# --- landed / kept / failed ----------------------------------------------------------------------------------

@pytest.mark.parametrize("owner", [TESTER, PROTECTED], ids=["tester", "protected"])
def test_kept_for_another_incident_says_defense_stays(quiet, owner):
    ch, p, inc, told = handling(owner)
    another_needs_defense(p)
    verdicts.with_verdict(told, inc, NOACT, "management", [], implied=SRC)
    assert ch.mode == "defense" and told.put_back.outcome == "kept"
    assert inc.log[-1]["what"].endswith("defense stays, another incident needs it")
    if owner is TESTER:
        assert notes(ch) == []
    else:
        (n,) = notes(ch)
        assert n["severity"] == "warn" and "defense stays, another incident needs it" in n["text"]
        assert "put back" not in n["text"] and "a person should isolate" not in n["text"]


@pytest.mark.parametrize("owner", [TESTER, PROTECTED], ids=["tester", "protected"])
def test_failed_says_it_could_not_be_put_back(quiet, owner):
    """The lowering is refused: the mode stays defense, the line and the note say so. A protected source's urgent stays
    an urgent (a warn would understate it: defense stands on its account, nothing done, a person may lower it)."""
    ch, p, inc, told = handling(owner, NoLower("management", "brain:test", NOW - 5000))
    verdicts.with_verdict(told, inc, NOACT, "management", [], implied=SRC)
    assert ch.mode == "defense" and told.put_back.outcome == "failed"
    assert "could not be put back" in inc.log[-1]["what"] and "back to" not in inc.log[-1]["what"]
    if owner is TESTER:
        assert notes(ch) == []
    else:
        (n,) = notes(ch)
        assert n["severity"] == "urgent" and "could not be put back" in n["text"] and "put back to" not in n["text"]
        assert "a person should isolate" not in n["text"]


def test_landed_note_names_the_mode_it_went_back_to(quiet):
    ch, p, inc, told = handling(TESTER)
    raise_(told)
    assert inc.log[-1]["what"].endswith("the raise was put back to management")


def test_failed_no_second_raise_by_the_rule(quiet):
    ch, p, inc, told = handling(TESTER, NoLower("management", "brain:test", NOW - 5000))
    raise_(told)
    assert told.put_back.outcome == "failed" and sets(ch) == ["defense", "management"]
    mode, lines = backstop._act(p.defense, told, inc, "management", D, None, "rule: x")
    assert sets(ch) == ["defense", "management"] and mode == "management"
    assert lines and "nothing was done" in lines[0]


def test_protected_failed_end_to_end_is_told_true(quiet):
    """The real flow: management, a verdict with no action, a protected source by MAC, the lowering refused."""
    ms = owner_ms(Scripted(NOACT), protected=())
    ms.owner = PROTECTED
    ch = NoLower("management", "brain:test", NOW - 5000)
    p = Pipeline(ms, book=incidents.Book(), save=False)
    prev = Poll(D - 30, ch.mode, {"events": {"events": []}}, frozenset())
    p.on_poll(ch, Poll(D - 60, ch.mode, {}, frozenset()), prev)
    rows = [{"id": i, "action": "login.fail", "actor": "sshd", "detail": SRC, "time": int(D - 60 + i)}
            for i in range(1, 13)]
    for k in range(3):
        ch.clock = D + 30 * k
        cur = Poll(D + 30 * k, ch.mode, {"events": {"events": rows if k == 0 else []}}, frozenset())
        p.on_poll(ch, prev, cur)
        prev = cur
    assert ch.mode == "defense"
    texts = [a["title"] + " " + a["text"] for a in notes(ch)]
    assert texts and all("put back to" not in t and "a person should isolate" not in t for t in texts)
    assert any("could not be put back" in t for t in texts)


# --- the mode the raise came from -------------------------------------------------------------------------------

def test_a_person_lowered_inside_the_round_the_recheck_is_not_skipped(quiet):
    """This handling's earlier raise was kept for another incident (its own last mode: defense); a person then lowers
    to management and the other incident ends; a new raise must be judged and put back to the person's management —
    the stale "defense" of this handling skipped it."""
    ch, p, inc, told = handling(TESTER, From("management", "brain:test", NOW - 5000))
    another_needs_defense(p)
    raise_(told)
    assert told.put_back.outcome == "kept"
    ch.set_by("management", "admin", D + 5)
    del p.book.incidents["20251203-002"]
    raise_(told)
    assert ch.mode == "management" and told.put_back.outcome == "landed"


def test_a_person_raised_to_monitoring_inside_the_round_is_not_undercut(quiet):
    ch, p, inc, told = handling(TESTER, From("management", "brain:test", NOW - 5000))
    ch.set_by("monitoring", "admin", D + 5)                  # the round's mode_get said management
    raise_(told)
    assert ch.mode == "monitoring" and told.put_back.mode == "monitoring"


def test_an_older_firewall_without_from_the_mode_gets_from_is_used(quiet):
    ch, p, inc, told = handling(TESTER)
    ch.set_by("monitoring", "admin", D + 5)
    raise_(told)
    assert ch.mode == "monitoring" and told.put_back.mode == "monitoring"


# --- the lasting mark names the device ----------------------------------------------------------------------------

class OneLeaseRead(Fw):
    """The lease table answers once (the judgement), then the read fails (a race, a dropped answer)."""

    def call(self, tool, args=None):
        if tool in ("leases", "neighbours"):
            self.reads = getattr(self, "reads", 0) + 1
            if self.reads > 1:
                self.calls.append((tool, args))
                raise ToolRefused("not now")
        return super().call(tool, args)


def test_no_mac_read_no_lasting_mark_by_address(quiet):
    """Listed by MAC, the second tie read fails: the raise is put back, but no mark that names the address (a later
    device there would inherit it)."""
    ch, p, inc, told = handling(TESTER, OneLeaseRead("management", "brain:test", NOW - 5000))
    raise_(told)
    assert ch.mode == "management" and inc.fw_spared is None
    assert defense.spared_holds(inc, OTHER_MAC) is None


def test_a_tester_by_address_with_no_lease_keeps_its_mark(quiet):
    ch, p, inc, told = handling(BY_ADDRESS)
    ch.results["leases"] = {"leases": []}
    raise_(told)
    assert ch.mode == "management" and inc.fw_spared == {"why": "tester", "target": SRC}


# --- the rule's message ------------------------------------------------------------------------------------------

def test_the_rules_message_for_a_protected_source_is_a_warn_only_when_the_put_back_landed(quiet):
    def run(ch):
        ms = owner_ms(None, protected=(DST,))
        ms.owner = PROTECTED
        p = Pipeline(ms, book=incidents.Book(), save=False)
        p.book.add([severe(SRC, D - 5, targets=(DST,), count=8)], D - 3)
        for k in range(3):
            rnd(p, ch, D + 30 * k)
        return [a for a in notes(ch) if SRC in a["title"] + a["text"] or MAC in a["title"] + a["text"]]
    landed = run(Fw("management", "brain:test", NOW - 5000))
    failed = run(NoLower("management", "brain:test", NOW - 5000))
    assert [n["severity"] for n in landed] == ["warn"]
    assert [n["severity"] for n in failed] == ["urgent"] and "could not be put back" in failed[0]["text"]
