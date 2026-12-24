"""The failed-login and brain.refused signals are counted from audit rows kept for a window. The SAME rows seen
again in every poll are not new evidence at the reading poll, so a person's release or lowering a few seconds after
the batch is not overridden later. Through the real chain (poller, signals, book, pipeline) with the firewall's own
audit-row shape. Addresses and MACs are invented."""
from __future__ import annotations

import pytest
from firewall_chain import MAC, SRC, T0, Agent, Control, Firewall
from pipeline_fakes import Scripted

from swirlagent import incidents, reports

ISOLATE = {"verdict": "real", "severity": "urgent", "summary": "It guesses passwords.", "reasons": ["logins"],
           "mode": "defense", "actions": [{"kind": "isolate_device", "target": MAC, "minutes": 30, "reason": "x"}]}


@pytest.fixture(autouse=True)
def quiet(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path / "agent"))
    (tmp_path / "agent").mkdir()
    from swirlagent import log
    events: list = []
    monkeypatch.setattr(log, "event", lambda name, **k: events.append((name, k)))
    reports.reset()
    yield events
    reports.reset()


class Audit(Control):
    """The firewall's `events` tool: audit rows {id, time, action, actor, detail} since a mark."""

    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.rows = []

    def row(self, t_fw, action, detail, actor="sshd"):
        self.rows.append({"id": 1000 + len(self.rows), "time": int(t_fw), "action": action, "actor": actor,
                          "detail": detail})

    def call(self, tool, args=None):
        if tool == "events":
            self.calls.append((tool, args))
            since = (args or {}).get("since_id")
            rows = [r for r in self.rows if since is None or r["id"] > since]
            return {"events": rows, "last_id": self.rows[-1]["id"] if self.rows else 0}
        return super().call(tool, args)


def _agent(tmp_path, model=True, mode="defense", skew=0.0):
    fw = Firewall(tmp_path)
    a = Agent(fw, model=Scripted(ISOLATE) if model else None, mode=mode, skew=skew)
    a.ch.__class__ = Audit
    a.ch.rows = []
    a.round(T0)                                         # the first round sets the events mark only
    return fw, a


def _logins(a, t_fw, n=12):
    a.ch.row(t_fw, "login.fail", f"{SRC} ×{n}")


def _urgents(a, mark=0):
    return [x for t, x in a.ch.calls[mark:] if t == "notify" and x.get("severity") == "urgent"]


@pytest.mark.parametrize("skew", [0.0, 2.0, -2.0])
def test_a_release_inside_the_window_is_not_overridden_by_the_same_rows(tmp_path, quiet, skew):
    """Model on: with the model off, failed logins alone isolate nothing (their weight is under the rule's), so there
    is no release to override (see
    test_model_off_the_same_rows_act_on_nothing_and_are_told_once)."""
    fw, a = _agent(tmp_path, skew=skew)
    _logins(a, T0 + 10 + skew)
    a.round(T0 + 30)
    assert a.ch.isolated() == [MAC]
    a.ch.release(501, T0 + 33 + skew)                    # a person releases 3 s later
    mark = len(a.ch.calls)
    for k in range(1, 11):                               # the rows stay in the 300 s window: 10 more polls
        a.round(T0 + 30 + 30 * k)
    assert a.ch.isolated(mark) == [] and _urgents(a, mark) == []
    assert not [e for e, k in quiet if e == "rearmed_after_release"]


@pytest.mark.parametrize("model", [True, False])
def test_a_persons_lowering_is_not_lifted_by_the_same_rows(tmp_path, quiet, model):
    fw, a = _agent(tmp_path, model=model, mode="monitoring")
    _logins(a, T0 + 10)
    a.round(T0 + 30)
    a.ch.set_by("management", "admin", T0 + 33)          # a person lowers 3 s after the batch
    mark = len(a.ch.calls)
    for k in range(1, 11):
        a.round(T0 + 30 + 30 * k)
    assert [x for t, x in a.ch.calls[mark:] if t == "mode_set"] == []
    assert not [e for e, k in quiet if e == "person_hold_lifted" or e == "rearmed_after_person"]


def _refusals(a, t_fw, n=3):
    for k in range(n):
        a.ch.row(t_fw + k, "mcp.refused.isolate_device", "tool 'isolate_device' needs the group 'isolate'",
                 actor="brain:test")


@pytest.mark.parametrize("model", [True, False])
def test_brain_refused_a_lowering_is_not_lifted_by_the_same_rows(tmp_path, quiet, model):
    fw, a = _agent(tmp_path, model=model, mode="monitoring")
    _refusals(a, T0 + 10)
    a.round(T0 + 30)
    inc = a.incident("box")
    assert inc is not None
    a.ch.set_by("management", "admin", T0 + 33)
    mark = len(a.ch.calls)
    for k in range(1, 21):                               # REFUSED_WINDOW 600 s
        a.round(T0 + 30 + 30 * k)
    assert [x for t, x in a.ch.calls[mark:] if t == "mode_set"] == []
    assert [x for t, x in a.ch.calls[mark:] if t == "notify"] == []


def test_brain_refused_the_same_rows_are_no_new_evidence(tmp_path):
    """The same refusal rows, counted again in every poll of their 600 s window, are told once and move neither the
    incident's last signal nor its evidence (they kept it open and fresh for the whole window)."""
    fw, a = _agent(tmp_path, model=False, mode="monitoring")
    _refusals(a, T0 + 10)
    a.round(T0 + 30)
    inc = a.incident("box")
    first = (inc.last_at, dict(inc.code_seen), dict(inc.code_read))
    for k in range(1, 21):
        a.round(T0 + 30 + 30 * k)
    assert len([x for t, x in a.ch.calls if t == "notify"]) == 1
    assert (inc.last_at, dict(inc.code_seen), dict(inc.code_read)) == first


def test_new_failed_logins_after_the_release_re_arm_and_isolate(tmp_path, quiet):
    fw, a = _agent(tmp_path)
    _logins(a, T0 + 10)
    a.round(T0 + 30)
    a.ch.release(501, T0 + 33)
    a.round(T0 + 60)
    mark = len(a.ch.calls)
    _logins(a, T0 + 75)                                  # new failed logins after the release
    a.round(T0 + 90)
    a.round(T0 + 120)
    assert a.ch.isolated(mark) == [MAC]
    assert [e for e, k in quiet if e == "rearmed_after_release"]


def test_an_agent_restart_inside_the_window_overrides_nothing(tmp_path, quiet):
    fw, a = _agent(tmp_path)
    _logins(a, T0 + 10)
    a.round(T0 + 30)
    a.ch.release(501, T0 + 33)
    a.round(T0 + 60)
    path = tmp_path / "book.json"
    a.book.save(path)
    b = Agent(fw, model=Scripted(ISOLATE), mode="defense")      # the agent restarts: its poller and state are new
    b.ch = a.ch
    b.book = incidents.Book.load(path)
    from swirlagent.pipeline import Pipeline
    b.p = Pipeline(b.ms, book=b.book, save=False, fw_offset=b._sample)
    mark = len(a.ch.calls)
    for k in range(3, 11):
        b.round(T0 + 30 * k)
    assert a.ch.isolated(mark) == [] and _urgents(a, mark) == []


def test_model_off_the_same_rows_act_on_nothing_and_are_told_once(tmp_path, quiet):
    fw, a = _agent(tmp_path, model=False)
    _logins(a, T0 + 10)
    for k in range(0, 11):
        a.round(T0 + 30 + 30 * k)
    assert a.ch.isolated() == []
    assert [x for t, x in a.ch.calls if t == "mode_set" and x.get("mode") != "monitoring"] == []   # no raise
    assert len([x for t, x in a.ch.calls if t == "notify"]) <= 1
