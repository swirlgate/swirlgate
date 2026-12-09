"""Actions_per_hour 1, the hour used up. X attacks the protected host: the rule's
isolate is refused for the limit, ONE "NOT isolated X … a person should isolate it". The person isolates X by the CLI
and releases it; X attacks again within the hour, the same incident. The incident's message already counts as told
and the retry is 50 minutes away, so the agent offers its message again for the newer evidence, once per change of
the device in the firewall's ledger, and the firewall decides. End to end: the
real Pipeline; the firewall's real notify, isolate_device, limit and NOT-done notice, and its actions ledger."""
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent / "agent"))

from pipeline_fakes import Scripted  # noqa: E402
from test_decision_table import D, DST, ISOLATE, MAC, NOW, SRC, Fw  # noqa: E402
from test_decision_and_clock_cases import owner_ms, rnd, severe  # noqa: E402

from swirlagent import incidents, log, reports  # noqa: E402
from swirlagent.channel import ToolRefused  # noqa: E402
from swirlagent.pipeline import Pipeline  # noqa: E402
from swirlgate import actions, mcp  # noqa: E402
from tests.test_brain_act import conn, limited, run_tool, sent  # noqa: E402,F401  (fixtures)


class RealFw(Fw):
    """The agent's firewall fake; notify, isolate_device, block_ip and actions are the real firewall's."""
    ctx = conn_ = None
    leases_known = True

    def call(self, tool, args=None):
        if tool in ("notify", "isolate_device", "block_ip"):
            self.calls.append((tool, args))
            try:
                return run_tool(tool, self.ctx, **(args or {}))
            except mcp.ToolError as e:
                raise ToolRefused(str(e)) from None
        if tool == "actions":
            self.calls.append((tool, args))
            now = time.time()
            return {"live": [a.as_dict(now) for a in actions.live(self.conn_, now)],
                    "recent": [a.as_dict(now) for a in actions.recent(self.conn_, 50, now)]}
        if tool in ("leases", "neighbours") and not self.leases_known:
            self.calls.append((tool, args))
            return {"leases": []} if tool == "leases" else {"neighbours": []}
        return super().call(tool, args)


@pytest.fixture(autouse=True)
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path / "agent"))
    (tmp_path / "agent").mkdir()
    events: list = []
    monkeypatch.setattr(log, "event", lambda name, **k: events.append((name, k)))
    reports.reset()
    yield events
    reports.reset()


def box(conn, tmp_path, monkeypatch, mode="defense", model=None, leases_known=True):  # noqa: F811
    """actions_per_hour 1, used up by another action 10 minutes ago; one clock for the agent and the firewall."""
    cfg, clock, engine, ctx = limited(conn, 1)
    clock.now = D - 600
    monkeypatch.setattr(time, "time", clock)
    root = tmp_path / "root"
    (root / "var/lib/swirlgate").mkdir(parents=True)
    (root / "var/lib/swirlgate/dnsmasq.leases").write_text(f"{int(D) + 86400} {MAC} {SRC} x *\n")
    ctx.sys_root = root
    run_tool("block_ip", ctx, address="203.0.113.1", reason="20251203-001: another attacker")   # the hour's one action
    ch = RealFw(mode, "brain:test", NOW - 5000)
    ch.ctx, ch.conn_, ch.leases_known = ctx, conn, leases_known
    p = Pipeline(owner_ms(model, protected=(DST,)), book=incidents.Book(), save=False)
    return cfg, clock, engine, ch, p


def attack(p, ch, clock, t, n):
    clock.now = t
    p.book.add([severe(SRC, t - 5, targets=(DST,), count=n)], t - 3)
    rnd(p, ch, t)


def about_x(sent, k=0):
    return [m for m in sent.msgs[k:] if MAC in m[2] + m[3] or SRC in m[2] + m[3]]


@pytest.mark.parametrize("model", [None, ISOLATE], ids=["no_model", "model"])
def test_the_persons_own_isolate_and_release_then_a_new_attack_is_told(conn, sent, tmp_path, monkeypatch,  # noqa: F811
                                                                       state, model):
    cfg, clock, engine, ch, p = box(conn, tmp_path, monkeypatch, model=Scripted(model) if model else None)
    attack(p, ch, clock, D, 8)
    first = about_x(sent)
    assert first                                              # ONE "NOT isolated X …" (the firewall's and/or the brain's)
    k = len(sent.msgs)
    clock.now = D + 400                                       # the person isolates X by the CLI, releases it 20 s later
    a = actions.add(conn, cfg, actions.ISOLATE, MAC, 30, actor="root", reason="CLI isolate", run=engine.nft,
                    now=clock.now)
    clock.now += 20
    actions.release(conn, a.id, actor="root", run=engine.nft, now=clock.now)
    for i, t in enumerate((D + 480, D + 510, D + 540)):     # X attacks again a minute later, the same incident
        attack(p, ch, clock, t, 30 + i)
    again = about_x(sent, k)
    assert len(again) == 1, again
    assert [k_ for e, k_ in state if e == "not_isolated_offered"]


def test_with_no_action_in_between_no_second_message_within_the_hour(conn, sent, tmp_path, monkeypatch,  # noqa: F811
                                                                      state):
    cfg, clock, engine, ch, p = box(conn, tmp_path, monkeypatch)
    attack(p, ch, clock, D, 8)
    k = len(sent.msgs)
    for i in range(1, 30):                                    # the attack goes on for 15 minutes
        attack(p, ch, clock, D + 30 * i, 8 + i)
    assert about_x(sent, k) == []
    assert not [e for e, k_ in state if e == "not_isolated_offered"]


def test_a_steady_attacker_for_three_hours_with_the_limit_full_is_told_once_an_hour(conn, sent, tmp_path,  # noqa: F811
                                                                                      monkeypatch, state):
    """The limit stays full (other attackers' actions every hour); no person acts: the owner hears about X once an hour
    (the firewall's rule), whatever the agent offers."""
    cfg, clock, engine, ch, p = box(conn, tmp_path, monkeypatch)
    per_hour = []
    for h in range(3):
        k = len(sent.msgs)
        for i in range(120):
            t = D + 3600 * h + 30 * i
            if i == 0 and h:                                  # another attacker takes the hour's one action again
                clock.now = t - 1
                try:
                    run_tool("block_ip", ch.ctx, address=f"203.0.113.{10 + h}", reason=f"2026120{h}-009: other")
                except mcp.ToolError:
                    pass
            attack(p, ch, clock, t, 8 + i)
        per_hour.append(len(about_x(sent, k)))
    # the bound is one an hour per device; an hour can have none (once a slot frees, the rule
    # isolates X, and nothing is NOT isolated)
    assert all(n <= 1 for n in per_hour) and per_hour[0] == 1, per_hour


@pytest.mark.parametrize("mode", ["monitoring", "management"])
def test_shadow_the_brain_knows_only_the_address_a_persons_isolate_and_release_is_told(conn, sent, tmp_path,  # noqa: F811
                                                                                          monkeypatch, state, mode):
    """may_enter below defense, the brain cannot tie the device (no lease for it here): its message names the address;
    the person isolates the MAC and releases it; the device attacks again: told (the firewall ties the names)."""
    cfg, clock, engine, ch, p = box(conn, tmp_path, monkeypatch, mode=mode, leases_known=False)
    ch.ceiling = mode
    attack(p, ch, clock, D, 8)
    assert about_x(sent)
    k = len(sent.msgs)
    clock.now = D + 400
    a = actions.add(conn, cfg, actions.ISOLATE, MAC, 30, actor="admin", reason="by hand", run=engine.nft, now=clock.now)
    clock.now += 20
    actions.release(conn, a.id, actor="admin", run=engine.nft, now=clock.now)
    for i, t in enumerate((D + 480, D + 510, D + 540)):
        attack(p, ch, clock, t, 30 + i)
    assert len(about_x(sent, k)) == 1


def test_a_protected_source_or_tester_incident_is_not_offered_again(conn, sent, tmp_path, monkeypatch, state):  # noqa: F811
    from swirlagent.calibration import Owner
    cfg, clock, engine, ch, p = box(conn, tmp_path, monkeypatch, model=Scripted(ISOLATE))
    p.model_state.owner = Owner.from_config({"protected": [DST], "testers": [SRC]})
    attack(p, ch, clock, D, 8)
    clock.now = D + 400
    a = actions.add(conn, cfg, actions.ISOLATE, MAC, 30, actor="root", reason="x", run=engine.nft, now=clock.now)
    clock.now += 20
    actions.release(conn, a.id, actor="root", run=engine.nft, now=clock.now)
    for i, t in enumerate((D + 480, D + 510)):
        attack(p, ch, clock, t, 30 + i)
    assert not [e for e, k_ in state if e == "not_isolated_offered"]

