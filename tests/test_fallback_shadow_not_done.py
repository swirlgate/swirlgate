"""In a shadow mode the fallback rule (ids.severe + ids.spread, no protected target) tells the owner "… wanted
defense and did not raise it … a person should isolate". It keeps a NOT-done record, so after the owner's isolation
and release a new attack is told again, as on the protected-host rule's and the verdict's paths. End to end: the real
Pipeline; the firewall's real notify, isolate_device, limit, NOT-done notice and ledger. Management and monitoring, a
leased and a static address, the model off and on (a verdict that proposes no action: the rule's insurance)."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent / "agent"))

from pipeline_fakes import Scripted  # noqa: E402
from test_decision_table import D, ISOLATE, MAC, SRC  # noqa: E402
from test_decision_and_clock_cases import owner_ms, rnd, severe  # noqa: E402

from swirlagent import incidents  # noqa: E402
from swirlagent.pipeline import Pipeline  # noqa: E402
from swirlagent.signals import Signal  # noqa: E402
from swirlgate import actions  # noqa: E402
from tests.test_brain_act import conn, limited, run_tool, sent  # noqa: E402,F401  (fixtures)
from tests.test_isolated_device_shadow_end_to_end import shadow  # noqa: E402
from tests.test_not_isolated_offered_again import state  # noqa: E402,F401  (fixture)

TARGET = "192.168.10.20"                                       # not protected: the fallback rule, not the protected one


def fallback_box(conn, tmp_path, monkeypatch, mode, tie, model):  # noqa: F811
    cfg, clock, engine, ctx, ch, p = shadow(conn, tmp_path, monkeypatch, mode, tie, False)
    answer = {**ISOLATE, "actions": []}                       # real, urgent, no action: the rule's insurance
    p = Pipeline(owner_ms(Scripted(answer) if model else None, protected=()), book=incidents.Book(), save=False)
    return cfg, clock, engine, ctx, ch, p


def attack(p, ch, clock, t, n=8):
    p.book.add([severe(SRC, D + t - 5, targets=(TARGET,), count=n),
                Signal("ids.spread", SRC, 5, {"inside_targets": 12}, at=D + t - 5)], D + t - 3)
    for inc in p.book.incidents.values():
        inc.triaged_score = None
    clock.now = max(clock.now, D + t)
    rnd(p, ch, D + t)


def told(sent, k=0):
    """What tells the owner the device runs free or that a person should isolate it."""
    return [m for m in sent.msgs[k:] if (MAC in m[2] + m[3] or SRC in m[2] + m[3])
            and ("NOT isolated" in m[2] + m[3] or "should isolate" in m[2] + m[3])]


CASES = [(m, tie, model) for m in ("management", "monitoring") for tie in ("lease", "static") for model in (False, True)]
IDS = [f"{m}-{tie}-{'model' if model else 'no_model'}" for m, tie, model in CASES]


@pytest.mark.parametrize("mode, tie, model", CASES, ids=IDS)
def test_the_fallback_is_told_once_and_leads_with_not_isolated(conn, sent, tmp_path, monkeypatch, mode, tie, model):  # noqa: F811
    cfg, clock, engine, ctx, ch, p = fallback_box(conn, tmp_path, monkeypatch, mode, tie, model)
    attack(p, ch, clock, 0)
    first = told(sent)
    assert len(first) == 1 and "NOT isolated" in first[0][2], first
    inc = next(iter(p.book.incidents.values()))
    assert [e for e in inc.not_done if e.get("why", "").endswith("not defense")], inc.not_done


@pytest.mark.parametrize("mode, tie, model", CASES, ids=IDS)
@pytest.mark.parametrize("held_kind", ["isolate"])          # a block holds nothing: test_isolated_device_shadow_end_to_end
def test_held_by_the_owner_nothing(conn, sent, tmp_path, monkeypatch, mode, tie, model, held_kind):  # noqa: F811
    cfg, clock, engine, ctx, ch, p = fallback_box(conn, tmp_path, monkeypatch, mode, tie, model)
    attack(p, ch, clock, 0)
    clock.now += 120
    kind, target = (actions.ISOLATE, MAC) if held_kind == "isolate" else (actions.BLOCK, SRC)
    actions.add(conn, cfg, kind, target, 1440, actor="admin", reason="by hand", run=engine.nft, now=clock.now)
    k = len(sent.msgs)
    for t in range(300, 4300, 300):                           # over an hour, the same incident
        attack(p, ch, clock, t, 8 + t // 30)
    assert told(sent, k) == []


@pytest.mark.parametrize("mode, tie, model", CASES, ids=IDS)
@pytest.mark.parametrize("end", ["release", "expiry", "released_at_once"])
def test_held_then_freed_once(conn, sent, tmp_path, monkeypatch, mode, tie, model, end):  # noqa: F811
    cfg, clock, engine, ctx, ch, p = fallback_box(conn, tmp_path, monkeypatch, mode, tie, model)
    attack(p, ch, clock, 0)
    clock.now += 120
    a = actions.add(conn, cfg, actions.ISOLATE, MAC, 10, actor="admin", reason="by hand", run=engine.nft,
                    now=clock.now)
    if end == "released_at_once":
        clock.now += 20
        actions.release(conn, a.id, actor="admin", run=engine.nft, now=clock.now)
    k = len(sent.msgs)
    if end != "released_at_once":
        attack(p, ch, clock, 400, 20)
        assert told(sent, k) == []
        if end == "release":
            actions.release(conn, a.id, actor="admin", run=engine.nft, now=clock.now + 30)
    for i, t in enumerate((900, 930, 960, 1500, 2100)):        # it attacks again, the same incident
        attack(p, ch, clock, t, 30 + i)
    assert len(told(sent, k)) == 1, told(sent, k)


@pytest.mark.parametrize("mode, tie, model", CASES, ids=IDS)
def test_no_action_in_between_once_an_hour(conn, sent, tmp_path, monkeypatch, mode, tie, model):  # noqa: F811
    cfg, clock, engine, ctx, ch, p = fallback_box(conn, tmp_path, monkeypatch, mode, tie, model)
    hours = []
    for h in range(3):                                        # a steady attacker for three hours
        k = len(sent.msgs)
        for t in range(h * 3600, (h + 1) * 3600, 60):
            attack(p, ch, clock, t, 8 + t // 30)
        hours.append(len(told(sent, k)))
    assert hours[0] == 1 and max(hours) <= 1, hours
