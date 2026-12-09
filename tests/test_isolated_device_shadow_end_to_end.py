"""End to end: the real Pipeline; the firewall's real notify, isolate_device, block_ip and NOT-done notice; the agent
reads the real actions ledger. Shadow mode (may_enter management or monitoring): the owner gets "NOT isolated X …, a
person should isolate it", isolates X by hand for 24 h and does not release it; the device keeps sending at +12 min
(the same incident), +40 and +67 min (new incidents). While the ledger shows the isolation running nothing is said,
whoever started it; the owner is told again once the action ENDS (release or expiry) and the device attacks again. A
block of the device's address does not silence the message. In defense mode the brain does not try to isolate a device
a person already holds, and says who holds it."""
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent / "agent"))

from pipeline_fakes import Scripted  # noqa: E402
from test_decision_table import D, ISOLATE, MAC, NOW, SRC  # noqa: E402
from test_decision_and_clock_cases import owner_ms, rnd, severe  # noqa: E402

from swirlagent import incidents, reports  # noqa: E402
from swirlagent.pipeline import Pipeline  # noqa: E402
from swirlagent.signals import Signal  # noqa: E402
from swirlgate import actions, mcp  # noqa: E402
from tests.test_brain_act import conn, limited, run_tool, sent  # noqa: E402,F401  (fixtures)
from tests.test_not_isolated_offered_again import RealFw, about_x, state  # noqa: E402,F401  (fixture)

TARGET = "192.168.10.20"


def shadow(conn, tmp_path, monkeypatch, mode, tie, model, limit=20):  # noqa: F811
    cfg, clock, engine, ctx = limited(conn, limit)
    clock.now = D - 10                                        # one clock: the agent's and the firewall's (wall time)
    monkeypatch.setattr(time, "time", clock)
    root = tmp_path / "root"
    (root / "var/lib/swirlgate").mkdir(parents=True)
    leases = f"{int(clock.now) + 86400} {MAC} {SRC} x *\n" if tie == "lease" else ""
    (root / "var/lib/swirlgate/dnsmasq.leases").write_text(leases)
    ctx.sys_root = root
    if tie == "static":                                       # the neighbour table alone ties SRC to MAC
        inside = next(n.device for n in ctx.running().networks if not (n.proto in ("dhcp", "pppoe") or n.gateway))
        real = mcp._helper
        monkeypatch.setattr(mcp, "_helper", lambda c, v, *a: {"neighbours": [
            {"dev": inside, "address": SRC, "mac": MAC, "state": "reachable"}]} if v == "neighbours" else real(c, v, *a))
    ch = RealFw(mode, "brain:test", NOW - 5000)
    ch.ceiling, ch.ctx, ch.conn_ = mode, ctx, conn
    ch.leases_known = False                                   # the brain in management reads no leases
    answer = {**ISOLATE, "actions": [{"kind": "isolate_device", "target": SRC, "minutes": 30, "reason": "x"}]}
    # without a model the rule for attacks on protected hosts is what names the device
    p = Pipeline(owner_ms(Scripted(answer) if model else None, protected=() if model else (TARGET,)),
                 book=incidents.Book(), save=False)
    return cfg, clock, engine, ctx, ch, p


def again(p, ch, clock, c0, t, new=False):
    if new:                                                   # a new incident: the old one closed
        for inc in list(p.book.incidents.values()):
            inc.closed = True
    p.book.add([severe(SRC, D + t - 5, targets=(TARGET,), count=40),
                Signal("ids.spread", SRC, 5, {"inside_targets": 12}, at=D + t - 5)], D + t - 3)
    for inc in p.book.incidents.values():
        inc.triaged_score = None
    clock.now = max(clock.now, D + t)
    rnd(p, ch, D + t)


def untrue(sent, k):
    """What would tell the owner the device runs free or that a person should act on it."""
    return [m for m in sent.msgs[k:] if "NOT isolated" in m[2] + m[3] or "should isolate" in m[2] + m[3]
            or "a person should" in m[2] + m[3]]


def first(p, ch, sent):
    p.book.add([severe(SRC, D - 5, targets=(TARGET,), count=8)], D - 3)
    rnd(p, ch, D)
    return about_x(sent)


CASES = [(m, tie, model) for m in ("management", "monitoring") for tie in ("lease", "static") for model in (True, False)]
IDS = [f"{m}-{tie}-{'model' if model else 'no_model'}" for m, tie, model in CASES]


@pytest.mark.parametrize("mode, tie, model", CASES, ids=IDS)
@pytest.mark.parametrize("held_kind", ["isolate"])          # a block holds nothing
def test_the_owners_own_isolation_running_nothing_at_12_40_67_min(conn, sent, tmp_path, monkeypatch,  # noqa: F811
                                                                     mode, tie, model, held_kind):
    cfg, clock, engine, ctx, ch, p = shadow(conn, tmp_path, monkeypatch, mode, tie, model)
    c0 = clock.now
    told = first(p, ch, sent)
    assert any("NOT isolated" in m[2] for m in told), told
    clock.now += 120
    kind, target = (actions.ISOLATE, MAC) if held_kind == "isolate" else (actions.BLOCK, SRC)
    actions.add(conn, cfg, kind, target, 1440, actor="admin", reason="by hand, for good", run=engine.nft, now=clock.now)
    k = len(sent.msgs)
    for t, new in ((720, False), (2400, True), (4000, True)):
        again(p, ch, clock, c0, t, new)
        assert untrue(sent, k) == [], t                      # no "NOT isolated …" while the isolation runs


@pytest.mark.parametrize("mode, tie, model", CASES, ids=IDS)
@pytest.mark.parametrize("end", ["release", "expiry", "released_soon"])
def test_once_the_action_ends_the_next_attack_is_told_once(conn, sent, tmp_path, monkeypatch, mode, tie,  # noqa: F811
                                                              model, end):
    cfg, clock, engine, ctx, ch, p = shadow(conn, tmp_path, monkeypatch, mode, tie, model)
    c0 = clock.now
    assert first(p, ch, sent)
    clock.now += 120
    a = actions.add(conn, cfg, actions.ISOLATE, MAC, 10, actor="admin", reason="by hand", run=engine.nft,
                    now=clock.now)
    if end == "released_soon":                                       # released 20 s later
        clock.now += 20
        actions.release(conn, a.id, actor="admin", run=engine.nft, now=clock.now)
    k = len(sent.msgs)
    if end != "released_soon":
        again(p, ch, clock, c0, 400)                          # held: nothing
        assert about_x(sent, k) == []
        if end == "release":
            actions.release(conn, a.id, actor="admin", run=engine.nft, now=clock.now + 30)
    for t in (900, 930, 960):                                 # it attacks again, the same incident
        again(p, ch, clock, c0, t)
    got = [m for m in about_x(sent, k) if "NOT isolated" in m[2]]
    assert len(got) == 1, got


@pytest.mark.parametrize("model", [True, False], ids=["model", "no_model"])
def test_defense_does_not_try_to_isolate_a_device_a_person_holds(conn, sent, tmp_path, monkeypatch, model):  # noqa: F811
    cfg, clock, engine, ctx, ch, p = shadow(conn, tmp_path, monkeypatch, "defense", "lease", model, limit=1)
    ch.leases_known = True
    ch.ceiling = "defense"
    a = actions.add(conn, cfg, actions.ISOLATE, MAC, 1440, actor="admin", reason="by hand", run=engine.nft,
                    now=clock.now)
    first(p, ch, sent)
    assert not [c for c in ch.calls if c[0] in ("isolate_device", "block_ip")]          # no refusal, no limit use
    assert not [m for m in sent.msgs if "NOT isolated" in m[2] or "should isolate" in m[3]]
    inc = next(iter(p.book.incidents.values()))
    said = " ".join(e["what"] for e in inc.log) + " ".join(m[3] for m in sent.msgs)
    assert "isolated by admin" in said and f"(action {a.id})" in said, said


@pytest.mark.parametrize("mode, tie, model", CASES, ids=IDS)
def test_the_owners_block_does_not_silence(conn, sent, tmp_path, monkeypatch, mode, tie, model):  # noqa: F811
    """A person blocks the device's ADDRESS for 24 h after "NOT isolated": the device still
    reaches its own network, so it is still NOT isolated: told again within the bound (once an hour per device),
    with the line that its address is blocked; never "nothing more to do"."""
    cfg, clock, engine, ctx, ch, p = shadow(conn, tmp_path, monkeypatch, mode, tie, model)
    c0 = clock.now
    assert first(p, ch, sent)
    clock.now += 120
    actions.add(conn, cfg, actions.BLOCK, SRC, 1440, actor="admin", reason="by hand", run=engine.nft, now=clock.now)
    k = len(sent.msgs)
    for t, new in ((720, False), (2400, True), (4000, True)):
        again(p, ch, clock, c0, t, new)
    got = untrue(sent, k)
    assert 1 <= len(got) <= 2, [m[2][:80] for m in got]
    assert all("is blocked by admin" in m[3] and "nothing more to do" not in m[3] for m in got), got
