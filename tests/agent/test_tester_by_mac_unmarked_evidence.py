"""A tester or protected host listed by MAC, management (no leases), evidence the firewall did not mark
(failed logins with no mark, rows first read before the declaration, ban.local, any unmarked code),
and a raise of defense that no action of the agent's own held: the verdict proposing no action (with_verdict raised
it), a rule's raise. Once in defense the ties can be read: the incident is judged again (pipeline `_Told`), marked as
the firewall's refusal marks it, and the raise is put back. The real Pipeline and signals. Addresses and MACs are
invented."""
from __future__ import annotations

import pytest
from pipeline_fakes import Scripted
from test_decision_table import D, DST, ISOLATE, MAC, NOW, OTHER, SRC, Fw
from test_decision_and_clock_cases import owner_ms, rnd, severe

from swirlagent import incidents, log, reports
from swirlagent.calibration import Owner
from swirlagent.channel import ChannelDown, ToolRefused
from swirlagent.incidents import Incident
from swirlagent.pipeline import Pipeline, _Told
from swirlagent.signals import Poll, Signal

NOACT = {**ISOLATE, "actions": []}
TESTER = Owner.from_config({"protected": [DST], "testers": [MAC]})
PROTECTED = Owner.from_config({"protected": [DST, MAC], "testers": []})
NOBODY = Owner.from_config({"protected": [DST], "testers": []})


@pytest.fixture(autouse=True)
def quiet(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path / "agent"))
    (tmp_path / "agent").mkdir()
    events: list = []
    monkeypatch.setattr(log, "event", lambda name, **k: events.append((name, k)))
    reports.reset()
    yield events
    reports.reset()


class During(Scripted):
    """The owner's apply reaches the agent while the model answers."""

    def __init__(self, answer, ms=None, owner=None):
        super().__init__(answer)
        self.ms, self.owner = ms, owner

    def chat(self, *a, **k):
        if self.ms is not None:
            self.ms.owner = self.owner
        return super().chat(*a, **k)


def rows(ids, mark=None, t0=D - 60):
    return [{"id": i, "action": "login.fail", "actor": "sshd", "detail": SRC, "time": int(t0 + i),
             **({mark: True} if mark else {})} for i in ids]


def alerts(banned):
    return {"suricata": {"available": True, "sources": []},
            "crowdsec": {"available": True, "running": True,
                         "newest": [{"value": SRC, "origin": "crowdsec", "created_at": "2026-12-02T10:00:00Z"}]
                         if banned else []}}


def run(owner, *, model=NOACT, ch=None, evs=None, ban=False, during=None, rounds=6):
    """Polls every 30 s through the real Pipeline; `evs(k)`: the events rows of poll k."""
    ms = owner_ms(None, protected=())
    ms.owner = owner
    ms.model = During(model, ms if during else None, during) if model is not None else None
    ch = ch or Fw("management", "brain:test", NOW - 5000)
    p = Pipeline(ms, book=incidents.Book(), save=False)
    prev = Poll(D - 30, ch.mode, {"alerts": alerts(False), "events": {"events": []}}, frozenset())
    p.on_poll(ch, Poll(D - 60, ch.mode, {}, frozenset()), prev)
    for k in range(rounds):
        at = D + 30 * k
        ch.clock = at
        cur = Poll(at, ch.mode, {"alerts": alerts(ban), "events": {"events": evs(k) if evs else []}}, frozenset())
        p.on_poll(ch, prev, cur)
        prev = cur
    return ch, p


def sets(ch):
    return [a["mode"] for t, a in ch.calls if t == "mode_set"]


def notes(ch, severity=None):
    return [a for t, a in ch.calls if t == "notify" and (severity is None or a.get("severity") == severity)]


def isolates(ch):
    return [a for t, a in ch.calls if t == "isolate_device"]


def first(k):
    return rows(range(1, 13)) if k == 0 else []


# --- the verdict proposes no action ---------------------------------------------------------------------------------

def test_a_tester_unmarked_rows_no_action_verdict_raise_put_back_nothing_sent(quiet):
    ch, p = run(TESTER, evs=first)
    assert sets(ch) == ["defense", "management"] and ch.mode == "management"
    assert notes(ch) == [] and isolates(ch) == []
    spared = [k for e, k in quiet if e == "spared_by_agent"]
    assert len(spared) == 1 and set(spared[0]) == {"incident", "why"} and spared[0]["why"] == "tester"
    inc = next(iter(p.book.incidents.values()))
    assert inc.fw_spared == {"why": "tester", "target": MAC}


def test_a_protected_source_unmarked_rows_put_back_then_monitoring_told_as_a_warn(quiet):
    ch, p = run(PROTECTED, evs=first)
    assert sets(ch) == ["defense", "management", "monitoring"] and ch.mode == "monitoring"
    assert notes(ch, "urgent") == [] and len(notes(ch, "warn")) == 1 and isolates(ch) == []
    text = notes(ch, "warn")[0]["text"]
    assert "a person should isolate" not in text
    assert text.startswith("NOT isolated ") and "looking at it is up to you" in text
    assert "put back to monitoring" in text


def test_via_ban_local_and_unmarked_rows(quiet):
    """CrowdSec bans the tester's laptop after its failed logins (rows with no mark)."""
    ch, p = run(TESTER, evs=first, ban=True)
    inc = next(iter(p.book.incidents.values()))
    assert "ban.local" in inc.codes
    assert sets(ch) == ["defense", "management"] and notes(ch) == [] and isolates(ch) == []


def test_ban_local_alone_never_reaches_a_verdict(quiet):
    """ban.local weighs 2, under the triage score: no model look, no raise (a ban alone does not reach the rule;
    with failed logins the firewall marks the rows)."""
    ch, p = run(TESTER, ban=True)
    assert p.model_state.model.calls == 0 and sets(ch) == [] and notes(ch) == []


def test_a_marked_window_is_unchanged_nothing_raised(quiet):
    ch, p = run(TESTER, evs=lambda k: rows(range(1, 13), "tester") if k == 0 else [])
    assert sets(ch) == [] and notes(ch) == [] and isolates(ch) == []
    assert not [e for e, k in quiet if e == "spared_by_agent"]


def test_a_mixed_window_the_tester_declared_during_the_model_call(quiet):
    """Rows first read before the declaration (a firewall that marks at read time: unmarked), more rows marked
    after it; the declaration reaches the agent during the model call."""
    def evs(k):
        return rows(range(1, 13)) if k == 0 else rows(range(13, 15), "tester", t0=D) if k == 1 else []
    ch, p = run(NOBODY, evs=evs, during=TESTER)
    assert sets(ch) == ["defense", "management"] and notes(ch) == [] and isolates(ch) == []


def test_control_a_non_tester_no_action_verdict_is_unchanged(quiet):
    ch, p = run(NOBODY, evs=first)
    assert sets(ch) == ["defense"] and ch.mode == "defense"
    urgent = notes(ch, "urgent")
    assert len(urgent) == 1 and "a person should isolate" in urgent[0]["text"]
    assert not [e for e, k in quiet if e == "spared_by_agent"]


def test_a_tester_added_after_the_raise_keeps_the_raise(quiet):
    """The brain raised before it learnt the tester: the raise stays (documented); nothing more is sent."""
    def evs(k):
        if k == 1:
            p.model_state.owner = TESTER
        return first(k)
    ch = Fw("management", "brain:test", NOW - 5000)
    ms = owner_ms(Scripted(NOACT), protected=())
    ms.owner = NOBODY
    p = Pipeline(ms, book=incidents.Book(), save=False)
    prev = Poll(D - 30, ch.mode, {"events": {"events": []}}, frozenset())
    p.on_poll(ch, Poll(D - 60, ch.mode, {}, frozenset()), prev)
    for k in range(6):
        ch.clock = D + 30 * k
        cur = Poll(D + 30 * k, ch.mode, {"events": {"events": evs(k)}}, frozenset())
        p.on_poll(ch, prev, cur)
        prev = cur
    assert sets(ch) == ["defense"] and len(notes(ch, "urgent")) == 1


# --- a rule's raise ----------------------------------------------------------------------------------------------

@pytest.mark.parametrize("model", [None, RuntimeError("the model is down")], ids=["no_model", "model_fails"])
def test_the_protected_host_rule_raise_for_a_tester_is_put_back(quiet, model):
    """Unmarked severe alerts (a firewall that does not mark) of the tester at a protected host: the rule raises;
    the agent reads the tie in defense: put back, nothing isolated, no message."""
    ms = owner_ms(Scripted(model) if model is not None else None, protected=(DST,))
    ms.owner = TESTER
    ch = Fw("management", "brain:test", NOW - 5000)
    p = Pipeline(ms, book=incidents.Book(), save=False)
    p.book.add([severe(SRC, D - 5, targets=(DST,), count=8)], D - 3)
    for k in range(4):
        rnd(p, ch, D + 30 * k)
    assert sets(ch) == ["defense", "management"] and isolates(ch) == [] and notes(ch) == []


def test_the_protected_host_rule_raise_for_a_protected_source(quiet):
    ms = owner_ms(None, protected=(DST,))
    ms.owner = PROTECTED
    ch = Fw("management", "brain:test", NOW - 5000)
    p = Pipeline(ms, book=incidents.Book(), save=False)
    p.book.add([severe(SRC, D - 5, targets=(DST,), count=8)], D - 3)
    for k in range(4):
        rnd(p, ch, D + 30 * k)
    assert sets(ch) == ["defense", "management", "monitoring"] and isolates(ch) == []
    assert all("a person should" not in a["text"] for a in notes(ch))


# --- another incident, a failed read -------------------------------------------------------------------------------

def _told(p, ch, inc):
    p.book.incidents[inc.id] = inc
    p._mode_info = {"mode": "management"}           # the round's view: management
    p._round = (D, D)
    return _Told(ch, p, inc)


def _tester_inc():
    inc = Incident("20251202-777", SRC, D - 10, D - 10)
    inc.signals = [Signal("login.failures", SRC, 3, {"count": 12, "addresses": 1})]
    inc.codes = {"login.failures": 3}
    return inc


@pytest.mark.parametrize("other", [False, True])
def test_another_open_incident_that_still_counts_keeps_defense(quiet, other):
    ms = owner_ms(None, protected=())
    ms.owner = TESTER
    p = Pipeline(ms, book=incidents.Book(), save=False)
    ch = Fw("management", "brain:test", NOW - 5000)
    if other:
        o = Incident("20251202-776", OTHER, D - 20, D - 1)
        o.signals = [Signal("ids.severe", OTHER, 5, {"sids": [1], "count": 9, "targets": [DST]}, at=D - 2)]
        o.codes, o.defense = {"ids.severe": 5}, True
        p.book.incidents[o.id] = o
    inc = _tester_inc()
    told = _told(p, ch, inc)
    told.call("mode_set", {"mode": "defense", "reason": "x"})
    assert inc.fw_spared == {"why": "tester", "target": MAC}
    assert sets(ch) == (["defense"] if other else ["defense", "management"])
    assert told.put_back[:3] == (("tester", "kept", "defense") if other else ("tester", "landed", "management"))


@pytest.mark.parametrize("error", [ChannelDown("down"), ToolRefused("no")], ids=["down", "refused"])
def test_a_failed_read_after_the_raise_changes_nothing_one_attempt(quiet, error):
    class Failing(Fw):
        def call(self, tool, args=None):
            if tool in ("leases", "neighbours"):
                self.calls.append((tool, args))
                raise error
            return super().call(tool, args)
    ms = owner_ms(None, protected=())
    ms.owner = TESTER
    p = Pipeline(ms, book=incidents.Book(), save=False)
    ch = Failing("management", "brain:test", NOW - 5000)
    inc = _tester_inc()
    told = _told(p, ch, inc)
    told.call("mode_set", {"mode": "defense", "reason": "x"})
    assert sets(ch) == ["defense"] and inc.fw_spared is None and told.put_back is None
    reads = [t for t, a in ch.calls if t in ("leases", "neighbours")]
    assert 1 <= len(reads) <= 3                     # one judgement: a lease read and at most a neighbour read or two
    told.call("mode_set", {"mode": "defense", "reason": "x"})       # from defense: no second judgement
    assert [t for t, a in ch.calls if t in ("leases", "neighbours")] == reads
