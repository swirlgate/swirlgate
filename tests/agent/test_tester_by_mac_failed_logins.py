"""A tester (or protected host) declared by MAC, management (no leases), failed logins from it. The firewall
marks testers on alert and scan sources only, so the agent cannot tie the address to the MAC before the verdict;
after the verdict raised defense the agent's own check marks the incident and the raise is put back (it does not
stay, with an urgent). Through the real chain (poller, signals, book, pipeline). Addresses and MACs are invented."""
from __future__ import annotations

import pytest
from firewall_chain import DST, MAC, SRC, T0, Agent, Firewall
from pipeline_fakes import Scripted
from test_repeated_audit_rows_are_not_new_evidence import ISOLATE, Audit, _logins, quiet  # noqa: F401  (the fixture)

from swirlagent.calibration import Owner

BLOCK_DST = {**ISOLATE, "actions": [{"kind": "isolate_device", "target": MAC, "minutes": 30, "reason": "x"},
                                    {"kind": "block_ip", "target": DST, "minutes": 30, "reason": "x"}]}


class During(Scripted):
    """A model whose call lasts while the owner applies a list change (the agent learns it at the next heartbeat)."""

    def __init__(self, answer, agent=None, owner=None):
        super().__init__(answer)
        self.agent, self.owner = agent, owner

    def chat(self, *a, **k):
        if self.agent is not None and self.owner is not None:
            self.agent.ms.owner = self.owner
        return super().chat(*a, **k)


def _run(tmp_path, owner, *, during=False, model=True, answer=ISOLATE):
    fw = Firewall(tmp_path)
    start = Owner.from_config({"protected": [DST], "testers": []}) if during else owner
    a = Agent(fw, model=None, mode="management", owner=start)
    if model:
        a.ms.model = During(answer, a, owner if during else None)
    a.ch.__class__ = Audit
    a.ch.rows = []
    a.round(T0)
    _logins(a, T0 + 10)
    for k in range(1, 6):
        a.round(T0 + 30 * k)
    sets = [x["mode"] for t, x in a.ch.calls if t == "mode_set"]
    urgent = [x for t, x in a.ch.calls if t == "notify" and x.get("severity") == "urgent"]
    return a, sets, urgent


TESTER_MAC = Owner.from_config({"protected": [DST], "testers": [MAC]})
PROTECTED_MAC = Owner.from_config({"protected": [DST, MAC], "testers": []})


@pytest.mark.parametrize("during", [False, True])
def test_a_tester_by_mac_in_management_raise_is_put_back_and_no_urgent(tmp_path, quiet, during):
    a, sets, urgent = _run(tmp_path, TESTER_MAC, during=during)
    assert sets == ["defense", "management"] and urgent == [] and a.ch.mode == "management"
    assert a.ch.isolated() == []
    assert ("spared_by_agent", {"incident": a.incident().id, "why": "tester"}) in quiet


@pytest.mark.parametrize("during", [False, True])
def test_a_protected_source_by_mac_in_management_never_stays_in_defense(tmp_path, quiet, during):
    """A protected source is told as for any incident, monitoring may be raised, never defense, no
    action: the momentary defense raise is put back, then the verdict's monitoring and a warn."""
    a, sets, urgent = _run(tmp_path, PROTECTED_MAC, during=during)
    assert sets == ["defense", "management", "monitoring"] and urgent == []
    assert a.ch.isolated() == []
    assert a.incident().fw_spared == {"why": "protected", "target": MAC}


@pytest.mark.parametrize("owner", [TESTER_MAC, PROTECTED_MAC], ids=["tester", "protected"])
def test_model_off_nothing_is_raised(tmp_path, quiet, owner):
    """With the model off, failed logins alone raise nothing (their weight is under the rule's): a control."""
    a, sets, urgent = _run(tmp_path, owner, model=False)
    assert sets == [] and urgent == [] and a.ch.isolated() == []


def test_control_a_tester_by_address_is_spared_before_any_raise(tmp_path, quiet):
    a, sets, urgent = _run(tmp_path, Owner.from_config({"protected": [DST], "testers": [SRC]}))
    assert sets == [] and urgent == [] and a.ch.isolated() == []


def test_a_protected_host_that_is_only_a_blocks_target_marks_nothing(tmp_path, quiet):
    """The verdict isolates the source and blocks a protected host (DST): the block is held, the incident is not
    marked, the source is isolated and the raise stays."""
    a, sets, urgent = _run(tmp_path, Owner.from_config({"protected": [DST], "testers": []}), answer=BLOCK_DST)
    assert a.incident().fw_spared is None
    assert a.ch.isolated() == [MAC] and sets[:1] == ["defense"] and "management" not in sets
    assert not [e for e, k in quiet if e == "spared_by_agent"]


# --- the firewall marks the rows ---------------------------------------------------

def _marked(a, key):
    for r in a.ch.rows:
        r[key] = True


@pytest.mark.parametrize("during", [False, True])
@pytest.mark.parametrize("model", [True, False])
def test_marked_rows_of_a_tester_raise_nothing_at_all(tmp_path, quiet, during, model):
    """The firewall marks the tester's login.fail rows (it reads its own leases): no raise, no message, nothing done.
    An older agent ignores the field (it reads id, time, action and detail only): then the agent's own hold above."""
    fw = Firewall(tmp_path)
    start = Owner.from_config({"protected": [DST], "testers": []}) if during else TESTER_MAC
    a = Agent(fw, model=None, mode="management", owner=start)
    if model:
        a.ms.model = During(ISOLATE, a, TESTER_MAC if during else None)
    a.ch.__class__ = Audit
    a.ch.rows = []
    a.round(T0)
    _logins(a, T0 + 10)
    _marked(a, "tester")
    for k in range(1, 6):
        a.round(T0 + 30 * k)
    assert [x for t, x in a.ch.calls if t in ("mode_set", "notify", "isolate_device")] == []


def test_marked_rows_of_a_protected_source_never_raise_defense(tmp_path, quiet):
    fw = Firewall(tmp_path)
    a = Agent(fw, model=None, mode="management", owner=PROTECTED_MAC)
    a.ms.model = During(ISOLATE)
    a.ch.__class__ = Audit
    a.ch.rows = []
    a.round(T0)
    _logins(a, T0 + 10)
    _marked(a, "protected")
    for k in range(1, 6):
        a.round(T0 + 30 * k)
    assert "defense" not in [x["mode"] for t, x in a.ch.calls if t == "mode_set"] and a.ch.isolated() == []


def test_a_window_with_an_unmarked_row_is_not_a_testers(tmp_path, quiet):
    """Only a window whose every row the firewall marked: one unmarked row (another reading, a firewall that does not
    mark) leaves the agent's own hold to decide, as without marks."""
    fw = Firewall(tmp_path)
    a = Agent(fw, model=None, mode="management", owner=TESTER_MAC)
    a.ms.model = During(ISOLATE)
    a.ch.__class__ = Audit
    a.ch.rows = []
    a.round(T0)
    _logins(a, T0 + 10)
    _marked(a, "tester")
    a.ch.row(T0 + 11, "login.fail", SRC)               # unmarked
    for k in range(1, 6):
        a.round(T0 + 30 * k)
    assert [x["mode"] for t, x in a.ch.calls if t == "mode_set"] == ["defense", "management"]
