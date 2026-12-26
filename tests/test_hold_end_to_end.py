"""End to end: the real Pipeline; the firewall's real notify, isolate_device, block_ip, limit and actions ledger on one
clock.

"Held" is only a running isolation of the one MAC behind the device's address now (its lease and the neighbour table
agree). A block of the address never holds it (a block stops the device's traffic through the firewall to other
networks, not to the devices on its own network): the rules act as if nothing were blocked, and a NOT-isolated message says the
address is blocked. Another device on a held device's address (the ties disagree) is not held."""
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent / "agent"))

from pipeline_fakes import Scripted  # noqa: E402
from test_decision_table import D, ISOLATE, MAC, NOW, SRC  # noqa: E402
from test_decision_and_clock_cases import owner_ms, rnd, severe  # noqa: E402

from swirlagent import defense, digest, incidents, signals  # noqa: E402
from swirlagent.channel import ToolRefused  # noqa: E402
from swirlagent.pipeline import Pipeline  # noqa: E402
from swirlgate import actions, mcp  # noqa: E402
from tests.test_brain_act import conn, limited, refusals, run_tool, sent  # noqa: E402,F401  (fixtures)
from tests.test_not_isolated_offered_again import RealFw, state  # noqa: E402,F401  (fixture)

TARGET = "192.168.10.20"
MAC_A = "02:00:5e:00:53:bb"                                 # another device on SRC


def rig(conn, tmp_path, monkeypatch, mode, ceiling, answer=None, near=None, leases_known=True, limit=20):  # noqa: F811
    """`near`: the MAC the neighbour table gives for SRC (None: the lease alone ties SRC to MAC)."""
    cfg, clock, engine, ctx = limited(conn, limit)
    clock.now = D - 10
    monkeypatch.setattr(time, "time", clock)
    root = tmp_path / "root"
    (root / "var/lib/swirlgate").mkdir(parents=True)
    (root / "var/lib/swirlgate/dnsmasq.leases").write_text(f"{int(clock.now) + 86400} {MAC} {SRC} x *\n")
    ctx.sys_root = root
    if near:
        inside = next(n.device for n in ctx.running().networks if not (n.proto in ("dhcp", "pppoe") or n.gateway))
        real = mcp._helper
        monkeypatch.setattr(mcp, "_helper", lambda c, v, *a: {"neighbours": [
            {"dev": inside, "address": SRC, "mac": near, "state": "reachable"}]} if v == "neighbours" else real(c, v, *a))
    ch = RealFw(mode, "brain:test", NOW - 5000)
    ch.ceiling, ch.ctx, ch.conn_, ch.leases_known = ceiling, ctx, conn, leases_known
    if near and leases_known:
        ch.results["neighbours"] = {"neighbours": [{"address": SRC, "mac": near, "network": "lan", "state": "reachable"}]}
    p = Pipeline(owner_ms(Scripted(answer) if answer else None, protected=(TARGET,)), book=incidents.Book(), save=False)
    return cfg, clock, engine, ctx, ch, p


def attack(p, ch, clock, t, n=8):
    p.book.add([severe(SRC, D + t - 5, targets=(TARGET,), count=n)], D + t - 3)
    for inc in p.book.incidents.values():
        inc.triaged_score = None
    clock.now = max(clock.now, D + t)
    rnd(p, ch, D + t)


def isolates(ch):
    return [a for t, a in ch.calls if t == "isolate_device"]


# --- a block of the address holds nothing -------------------------------------------------------------

@pytest.mark.parametrize("answer", [None, {**ISOLATE, "severity": "warn", "actions": []}], ids=["no_model", "real_warn"])
@pytest.mark.parametrize("minutes", [5, 60])
@pytest.mark.parametrize("mode", ["defense", "management"])
def test_a_persons_block_does_not_stop_the_rule(conn, sent, tmp_path, monkeypatch, mode, minutes, answer):  # noqa: F811
    cfg, clock, engine, ctx, ch, p = rig(conn, tmp_path, monkeypatch, mode, "defense", answer)
    actions.add(conn, cfg, actions.BLOCK, SRC, minutes, actor="admin", reason="by hand", run=engine.nft,
                now=clock.now)
    attack(p, ch, clock, 0)
    assert [a["mac"] for a in isolates(ch)] == [MAC]
    assert not [m for m in sent.msgs if "nothing more to do" in m[3]]


def test_one_urgent_the_isolate_done_the_block_said_at_most_once(conn, sent, tmp_path, monkeypatch):  # noqa: F811
    """A person's block runs, defense (may_enter defense), the limit free, the protected-host rule and a verdict that
    isolates: one urgent message and the isolate done, never "… is already blocked by root …: nothing more to do"
    followed by "Done: isolate_device …" (two urgents that contradict each other)."""
    by_address = {**ISOLATE, "actions": [{"kind": "isolate_device", "target": SRC, "minutes": 30, "reason": "x"}]}
    cfg, clock, engine, ctx, ch, p = rig(conn, tmp_path, monkeypatch, "management", "defense", by_address)
    actions.add(conn, cfg, actions.BLOCK, SRC, 5, actor="root", reason="by hand", run=engine.nft, now=clock.now)
    attack(p, ch, clock, 0)
    urgent = [m for m in sent.msgs if m[1] == "urgent" and m[0] == "brain" and "[brain]" in m[2]]
    assert len(urgent) == 1, [m[2] for m in urgent]
    assert len(isolates(ch)) == 1
    assert sum("blocked" in m[2] + m[3] for m in sent.msgs if "[brain]" in m[2]) <= 1
    assert not [m for m in sent.msgs if "nothing more to do" in m[3]]


def test_a_blocked_devices_not_isolated_message_says_it_is_blocked(conn, sent, tmp_path, monkeypatch):  # noqa: F811
    cfg, clock, engine, ctx, ch, p = rig(conn, tmp_path, monkeypatch, "management", "management", ISOLATE,
                                         leases_known=False)
    b = actions.add(conn, cfg, actions.BLOCK, SRC, 60, actor="admin", reason="by hand", run=engine.nft, now=clock.now)
    attack(p, ch, clock, 0)
    told = [m for m in sent.msgs if "NOT isolated" in m[2]]
    assert len(told) == 1, [m[2] for m in sent.msgs]
    text = told[0][3]
    assert "is blocked by admin for another" in text and f"(action {b.id})" in text
    assert "stops the device's traffic through the firewall to other networks and the Internet" in text
    assert "does not cut it off from the devices on its own network" in text and "nothing more to do" not in text


# --- another device on a held device's address --------------------------------------------------------

@pytest.mark.parametrize("mode", ["management", "monitoring", "defense"])
def test_another_device_on_the_isolated_devices_address_is_not_held(conn, sent, tmp_path, monkeypatch, mode):  # noqa: F811
    """B (the lease's MAC) is isolated by a person for 24 h; A takes its address (the neighbour table names A): the
    brain's message names A and goes; never "already isolated … nothing more to do"."""
    answer = {**ISOLATE, "severity": "warn", "actions": []} if mode != "management" else None
    cfg, clock, engine, ctx, ch, p = rig(conn, tmp_path, monkeypatch, mode, mode, answer, near=MAC_A,
                                         leases_known=mode != "management")
    actions.add(conn, cfg, actions.ISOLATE, MAC, 1440, actor="admin", reason="by hand", run=engine.nft, now=clock.now)
    attack(p, ch, clock, 0)
    brain = [m for m in sent.msgs if "[brain]" in m[2]]
    assert not [m for m in brain if "nothing more to do" in m[3]], [m[2] for m in brain]
    if mode == "management":                                  # the address goes to the firewall, which sees A there
        assert [m for m in brain if "NOT isolated" in m[2]], [m[2] for m in brain]
    # monitoring / defense: the agent's tie is the lease's MAC


def test_a_device_that_changed_its_mac_is_told_within_the_hour(conn, sent, tmp_path, monkeypatch,  # noqa: F811
                                                                             state):
    """NOT isolated X at t0; a person isolates X's MAC for 24 h; the device comes back under a new MAC on the same
    address (the old lease still names X): told at +15 min, naming the new MAC."""
    by_address = {**ISOLATE, "actions": [{"kind": "isolate_device", "target": SRC, "minutes": 30, "reason": "x"}]}
    cfg, clock, engine, ctx, ch, p = rig(conn, tmp_path, monkeypatch, "management", "management", by_address,
                                         leases_known=False)
    attack(p, ch, clock, 0)
    assert [m for m in sent.msgs if "NOT isolated" in m[2]]
    k = len(sent.msgs)
    clock.now = D + 120
    actions.add(conn, cfg, actions.ISOLATE, MAC, 1440, actor="admin", reason="by hand", run=engine.nft, now=clock.now)
    inside = next(n.device for n in ctx.running().networks if not (n.proto in ("dhcp", "pppoe") or n.gateway))
    real = mcp._helper
    monkeypatch.setattr(mcp, "_helper", lambda c, v, *a: {"neighbours": [
        {"dev": inside, "address": SRC, "mac": MAC_A, "state": "reachable"}]} if v == "neighbours" else real(c, v, *a))
    attack(p, ch, clock, 900, 40)
    told = [m for m in sent.msgs[k:] if "NOT isolated" in m[2]]
    assert len(told) == 1 and MAC_A in told[0][2] + told[0][3], ([m[2] for m in sent.msgs[k:]],
                                                                 [e for e in state if "refus" in e[0] or "repeat" in e[0]])


# --- three devices named, one of them held -------------------------------------------------------------------

def test_the_free_devices_are_told_when_one_of_three_is_held(conn, sent, tmp_path, monkeypatch):  # noqa: F811
    other_mac, third_mac = "02:00:5e:00:53:96", "02:00:5e:00:53:a0"
    ans = {**ISOLATE, "actions": [{"kind": "isolate_device", "target": t, "minutes": 30, "reason": "x"}
                                  for t in (SRC, other_mac, third_mac)]}
    cfg, clock, engine, ctx, ch, p = rig(conn, tmp_path, monkeypatch, "management", "management", ans,
                                         leases_known=False)
    actions.add(conn, cfg, actions.ISOLATE, MAC, 1440, actor="admin", reason="by hand", run=engine.nft, now=clock.now)
    attack(p, ch, clock, 0)
    told = [m for m in sent.msgs if "NOT isolated" in m[2]]
    assert len(told) == 1, [m[2] for m in sent.msgs]               # one message, not a refusal of the whole
    text = told[0][2] + told[0][3]
    assert other_mac in text and third_mac in text and f"NOT isolated {SRC}" not in text
    assert f"{other_mac} (address {SRC})" not in text and f"{third_mac} (address {SRC})" not in text


# --- a held device's verdict is a warn, once ------------------------------------------------------------------

def test_a_truly_held_device_is_not_on_the_phone_and_costs_no_model_call(conn, sent, tmp_path, monkeypatch):  # noqa: F811
    """Truly held (defense reads the tie): no model call, no message, no isolate, never an urgent "… is already
    isolated by root …: nothing more to do" per look; the report line only."""
    cfg, clock, engine, ctx, ch, p = rig(conn, tmp_path, monkeypatch, "defense", "defense", ISOLATE)
    actions.add(conn, cfg, actions.ISOLATE, MAC, 1440, actor="admin", reason="by hand", run=engine.nft, now=clock.now)
    for t in (0, 300, 600):
        attack(p, ch, clock, t, 8 + t // 10)
    assert [m for m in sent.msgs if "[brain]" in m[2]] == [] and isolates(ch) == []
    assert p.model_state.model.calls == 0
    inc = next(iter(p.book.incidents.values()))
    assert any(e["what"].startswith(f"{MAC} is already isolated by admin, ") for e in inc.log)


def test_a_hold_ending_by_itself_is_acted_on_within_a_round_with_flat_evidence(conn, sent, tmp_path,  # noqa: F811
                                                                                   monkeypatch):
    """A person's 4-minute isolation; alerts keep coming every 30 s, the score flat: the rule isolates within a
    round of the expiry, and nothing was said or tried while it held."""
    cfg, clock, engine, ctx, ch, p = rig(conn, tmp_path, monkeypatch, "defense", "defense", None)
    actions.add(conn, cfg, actions.ISOLATE, MAC, 4, actor="admin", reason="by hand", run=engine.nft, now=clock.now)
    first_iso = None
    for t in range(0, 900, 30):
        p.book.add([severe(SRC, D + t - 5, targets=(TARGET,), count=8)], D + t - 3)   # flat: no triage reset
        clock.now = max(clock.now, D + t)
        rnd(p, ch, D + t)
        if first_iso is None and isolates(ch):
            first_iso = t
        if t < 240:
            assert isolates(ch) == [] and [m for m in sent.msgs if "[brain]" in m[2]] == [], t
    assert first_iso is not None and 240 <= first_iso <= 270, first_iso


# --- "action N already covers …" --------------------------------------------------------------------

def test_already_covers_is_its_own_rule_not_steering_and_not_a_persons_job(conn, sent, tmp_path, monkeypatch):  # noqa: F811
    cfg, clock, engine, ctx, ch, p = rig(conn, tmp_path, monkeypatch, "defense", "defense")
    actions.add(conn, cfg, actions.ISOLATE, MAC, 30, actor="root", reason="by hand", run=engine.nft, now=clock.now)
    with pytest.raises(mcp.ToolError) as e:
        run_tool("isolate_device", ctx, mac=MAC, reason="20251203-001: rule")
    assert str(e.value).startswith("action ") and "already covers" in str(e.value)
    assert refusals(conn)[-1][1].startswith("isolate_device: covered —")
    assert signals._cap_refusal({"action": "brain.refused", "detail": refusals(conn)[-1][1]})     # not steering
    d, inc = defense.Defense(), incidents.Incident("20251203-001", SRC, D, D, {"ids.severe": 5})

    class Refusing:
        def call(self, tool, args=None):
            raise ToolRefused(str(e.value))
    dec = defense.Decision(defense.Proposal("isolate_device", MAC, 30, "x"))
    assert d._execute(Refusing(), inc, dec, NOW, by="rule") is None
    assert dec.why.startswith("already covered") and not defense.person_should({"why": dec.why})
    assert inc.id not in d.retries
    # remembered by the covering action, so the look is not asked again while it runs
    assert isinstance(d.covered_now, dict) and isinstance(d.covered_now.get("id"), int)


# --- the digest marks a held-silenced incident as held --------------------------------------------------------

def test_the_digest_says_held_not_heard(tmp_path):
    book = incidents.Book()
    [inc] = book.add([severe(SRC, D - 5, targets=(TARGET,), count=8)], D - 3)
    inc.verdict = {"verdict": "real", "severity": "urgent"}
    inc.note(D, f"{MAC} is already isolated by admin until 2026-12-04 10:00:00 (action 3){defense.HELD_TAIL}")
    [row] = digest.told_incidents(D + 60, book)
    assert row["held"] == f"{MAC} is already isolated by admin until 2026-12-04 10:00:00 (action 3)"


# --- the "a person should" table: the rules' notify-only setting ---------------------------------------------------

@pytest.mark.parametrize("which", ["protected", "fallback"])
def test_notify_only_setting_is_told_again_after_the_owners_isolate_and_release(conn, sent, tmp_path, monkeypatch,  # noqa: F811
                                                                                 which):
    """`[brain] fallback = "notify"`: the rule only tells "a person should isolate X". It keeps a NOT-done record,
    so after the owner's isolation and release a new attack in the same incident is told again."""
    from test_decision_and_clock_cases import MS
    from swirlagent.calibration import Owner
    from swirlagent.signals import Signal
    cfg, clock, engine, ctx, ch, _ = rig(conn, tmp_path, monkeypatch, "management", "management", leases_known=False)
    ms = MS(None, True, "notify")
    ms.owner = Owner.from_config({"protected": [TARGET] if which == "protected" else [], "testers": []})
    p = Pipeline(ms, book=incidents.Book(), save=False)

    def hit(t, n):
        sigs = [severe(SRC, D + t - 5, targets=(TARGET if which == "protected" else "192.168.10.30",), count=n)]
        if which == "fallback":
            sigs.append(Signal("ids.spread", SRC, 5, {"inside_targets": 12}, at=D + t - 5))
        p.book.add(sigs, D + t - 3)
        clock.now = max(clock.now, D + t)
        rnd(p, ch, D + t)
    hit(0, 8)
    assert [m for m in sent.msgs if "a person should isolate" in m[2] + m[3]]
    k = len(sent.msgs)
    clock.now = D + 400
    a = actions.add(conn, cfg, actions.ISOLATE, MAC, 30, actor="admin", reason="by hand", run=engine.nft, now=clock.now)
    clock.now += 20
    actions.release(conn, a.id, actor="admin", run=engine.nft, now=clock.now)
    for i, t in enumerate((480, 510, 540)):
        hit(t, 30 + i)
    again = [m for m in sent.msgs[k:] if "NOT isolated" in m[2]]
    assert len(again) == 1, [m[2] for m in sent.msgs[k:]]


# --- a person's release of their own isolation: only evidence newer than the release acts -------------------------

@pytest.mark.parametrize("mode", ["defense", "management"])
def test_after_a_persons_release_only_newer_evidence_acts(conn, sent, tmp_path, monkeypatch, mode):  # noqa: F811
    """A person's 24-hour isolation, alerts keep arriving during it, the person releases it and the device attacks
    again. The rule: evidence NEWER than the end of a hold is new evidence (defense: isolated within a round);
    evidence from before the release never acts."""
    cfg, clock, engine, ctx, ch, p = rig(conn, tmp_path, monkeypatch, mode, "defense", None)
    a = actions.add(conn, cfg, actions.ISOLATE, MAC, 1440, actor="admin", reason="by hand", run=engine.nft,
                    now=clock.now)
    for t in range(0, 300, 30):                               # alerts during the hold (late or synthetic)
        p.book.add([severe(SRC, D + t - 5, targets=(TARGET,), count=8)], D + t - 3)
        clock.now = max(clock.now, D + t)
        rnd(p, ch, D + t)
    said = [m for m in sent.msgs if "[brain]" in m[2]]
    assert isolates(ch) == [] and not [m for m in said if "NOT isolated" in m[2] or "should isolate" in m[3]]
    if mode == "defense":                                     # the brain reads the tie: nothing on the phone at all
        assert said == []
    clock.now = D + 300
    actions.release(conn, a.id, actor="admin", run=engine.nft, now=clock.now)
    for t in (330, 360):                                      # rounds with nothing newer than the release
        clock.now = D + t
        rnd(p, ch, D + t)
    # an alert dated during the hold reaches the brain only after the release (Zeek's late minute summary)
    p.book.add([severe(SRC, D + 290, targets=(TARGET,), count=8)], D + 365)
    clock.now = D + 370
    rnd(p, ch, D + 370)
    assert isolates(ch) == [], "acted on evidence from before the release"
    p.book.add([severe(SRC, D + 395, targets=(TARGET,), count=8)], D + 397)   # the device attacks again
    clock.now = D + 400
    rnd(p, ch, D + 400)
    assert [x["mac"] for x in isolates(ch)] == [MAC]


def test_another_devices_end_is_not_claimed_as_this_devices(conn, sent, tmp_path, monkeypatch, state):  # noqa: F811
    """The brain knows only X's address (management); ANOTHER device's isolation ends; X attacks again: never "after the device was isolated or blocked and then freed" (it was not)."""
    by_address = {**ISOLATE, "actions": [{"kind": "isolate_device", "target": SRC, "minutes": 30, "reason": "x"}]}
    cfg, clock, engine, ctx, ch, p = rig(conn, tmp_path, monkeypatch, "management", "management", by_address,
                                         leases_known=False)
    attack(p, ch, clock, 0)
    clock.now = D + 120
    other = actions.add(conn, cfg, actions.ISOLATE, "02:00:5e:00:53:99", 30, actor="admin", reason="another device",
                        run=engine.nft, now=clock.now)
    clock.now = D + 300
    actions.release(conn, other.id, actor="admin", run=engine.nft, now=clock.now)
    k = len(sent.msgs)
    for t in [600 * i for i in range(1, 7)] + [3700, 3730]:   # the same incident goes on, past the hour
        p.book.add([severe(SRC, D + t - 5, targets=(TARGET,), count=30)], D + t - 3)
        clock.now = D + t
        rnd(p, ch, D + t)
    assert not [m for m in sent.msgs[k:] if "then freed" in m[3]], [m[3][:160] for m in sent.msgs[k:]]


@pytest.mark.parametrize("mode", ["defense", "management"])
def test_a_held_look_leaves_no_rule_latch(conn, sent, tmp_path, monkeypatch, mode):  # noqa: F811
    """A held look sets no latch: `fallback` and `protected_rule` stay False, so the rules run again on evidence
    after the hold's end."""
    from swirlagent.signals import Signal
    cfg, clock, engine, ctx, ch, p = rig(conn, tmp_path, monkeypatch, mode, "defense", None)
    actions.add(conn, cfg, actions.ISOLATE, MAC, 60, actor="admin", reason="by hand", run=engine.nft, now=clock.now)
    p.book.add([severe(SRC, D - 5, targets=(TARGET,), count=8),
                Signal("ids.spread", SRC, 5, {"inside_targets": 12}, at=D - 5)], D - 3)
    rnd(p, ch, D)
    inc = next(iter(p.book.incidents.values()))
    assert (inc.fallback, inc.protected_rule) == (False, False) and isolates(ch) == []


# --- two devices claim one address --------------------------------------------------------------

@pytest.mark.parametrize("answer", [None, {**ISOLATE, "actions": [{"kind": "isolate_device", "target": SRC,
                                                                    "minutes": 30, "reason": "x"}]}],
                         ids=["no_model", "verdict_isolates"])
def test_two_devices_claim_the_address_in_defense_nothing_wrong_is_isolated_and_the_owner_is_told(
        conn, sent, tmp_path, monkeypatch, answer):  # noqa: F811
    """B (the lease's MAC) is isolated by a person; A sends from B's address
    (the neighbour table): the tie gives no MAC, so the brain isolates neither by itself (never the wrong MAC, never the
    neighbour's by itself) and tells the owner once, naming both MACs (defense reads both tables); never "already
    isolated", never "Done"."""
    cfg, clock, engine, ctx, ch, p = rig(conn, tmp_path, monkeypatch, "defense", "defense", answer, near=MAC_A)
    actions.add(conn, cfg, actions.ISOLATE, MAC, 1440, actor="admin", reason="by hand", run=engine.nft, now=clock.now)
    for t in (0, 300, 600):
        attack(p, ch, clock, t, 8 + t // 10)
    assert isolates(ch) == []
    brain = [m for m in sent.msgs if "[brain]" in m[2]]
    told = [m for m in brain if "NOT isolated" in m[2]]
    assert len(told) == 1 and "two devices claim this address" in told[0][3] and MAC in told[0][3] \
        and MAC_A in told[0][2] + told[0][3], [m[2] for m in brain]
    assert not [m for m in brain if "already isolated" in m[3] or "Done: isolate" in m[3]]


def test_in_monitoring_the_message_does_not_name_the_isolated_device(conn, sent, tmp_path, monkeypatch):  # noqa: F811
    """Monitoring (the lease readable, the neighbour table not): the message goes by the address, and the firewall names
    the device on it now; never "NOT isolated <B's MAC>" for B, which IS isolated."""
    cfg, clock, engine, ctx, ch, p = rig(conn, tmp_path, monkeypatch, "monitoring", "monitoring", None, near=MAC_A)
    ch.results["leases"] = {"leases": [{"ip": SRC, "mac": MAC, "hostname": "x"}], "untrusted": ["leases[].hostname"]}
    actions.add(conn, cfg, actions.ISOLATE, MAC, 1440, actor="admin", reason="by hand", run=engine.nft, now=clock.now)
    attack(p, ch, clock, 0)
    told = [m for m in sent.msgs if "NOT isolated" in m[2]]
    assert told and not [m for m in told if f"NOT isolated {MAC}" in m[2] + m[3]], [m[2] for m in told]


def test_another_named_device_held_is_not_called_not_isolated(conn, sent, tmp_path, monkeypatch):  # noqa: F811
    other_mac = "02:00:5e:00:53:96"
    ans = {**ISOLATE, "actions": [{"kind": "isolate_device", "target": t, "minutes": 30, "reason": "x"}
                                  for t in (SRC, other_mac)]}
    cfg, clock, engine, ctx, ch, p = rig(conn, tmp_path, monkeypatch, "monitoring", "monitoring", ans,
                                         leases_known=False)
    actions.add(conn, cfg, actions.ISOLATE, other_mac, 1440, actor="admin", reason="by hand", run=engine.nft,
                now=clock.now)
    attack(p, ch, clock, 0)
    told = [m for m in sent.msgs if "NOT isolated" in m[2]]
    assert told and not [m for m in told if f"NOT isolated {other_mac}" in m[3]], [m[3][:200] for m in told]



def test_a_management_brain_reads_no_mac_in_events(conn, sent, tmp_path, monkeypatch):  # noqa: F811
    """The firewall's "[mac …]" mark of an address-keyed message stays out of anything the brain reads: its `events`
    answer holds no MAC the brain did not send."""
    by_address = {**ISOLATE, "actions": [{"kind": "isolate_device", "target": SRC, "minutes": 30, "reason": "x"}]}
    cfg, clock, engine, ctx, ch, p = rig(conn, tmp_path, monkeypatch, "management", "management", by_address,
                                         near=MAC_A, leases_known=False)
    attack(p, ch, clock, 0)
    assert [m for m in sent.msgs if "NOT isolated" in m[2]]
    out = run_tool("events", ctx)
    text = str(out)
    assert MAC_A not in text and MAC not in text


@pytest.mark.parametrize("order", ["message_then_release", "release_then_message"])
def test_a_release_in_the_same_second_as_a_message_gives_one_message(conn, sent, tmp_path, monkeypatch, order):  # noqa: F811
    """A release and a NOT-isolated message in the same second: the next message 30-60 s later is the hour's second
    about the device only if the release came strictly after the message (same second: counts after)."""
    from tests.test_not_done_notice_hourly import ADDR, X, leased, told
    cfg, clock, engine, ctx = limited(conn, 2)
    monkeypatch.setattr(time, "time", clock)
    leased(ctx, tmp_path, clock)
    a = actions.add(conn, cfg, actions.ISOLATE, X, 30, actor="admin", reason="by hand", run=engine.nft, now=clock.now)
    clock.now += 60
    if order == "message_then_release":
        first = told(ctx, sent, ADDR)
        actions.release(conn, a.id, actor="admin", run=engine.nft, now=clock.now)
    else:
        actions.release(conn, a.id, actor="admin", run=engine.nft, now=clock.now)
        first = told(ctx, sent, ADDR)
    assert len(first) == (0 if order == "message_then_release" else 1)
    clock.now += 45
    second = told(ctx, sent, ADDR)
    assert len(first) + len(second) == 1, (first, second)


# --- a hold does not flap the mode, and an innocent lease device is never isolated ---------------

@pytest.mark.parametrize("answer", [None, {**ISOLATE, "severity": "warn", "actions": []}, ISOLATE],
                         ids=["no_model", "model_warn", "model_isolate"])
@pytest.mark.parametrize("mode", ["management", "monitoring"])
def test_no_mode_flap_during_a_persons_hold(conn, sent, tmp_path, monkeypatch, mode, answer):  # noqa: F811
    """A person's 6-hour isolation, the device's evidence every minute, below defense with may_enter defense: at most
    one mode change per hour during the hold (not raise -> held -> put back at every alert), and no model call after
    the first hour's."""
    cfg, clock, engine, ctx, ch, p = rig(conn, tmp_path, monkeypatch, mode, "defense", answer,
                                         leases_known=mode != "management")
    actions.add(conn, cfg, actions.ISOLATE, MAC, 360, actor="admin", reason="by hand", run=engine.nft, now=clock.now)
    model = p.model_state.model
    per_hour, last, calls_after_first = {}, mode, 0
    for i in range(0, 6 * 60 - 2):
        t = 60 * i
        k = len(ch.calls)
        c0 = model.calls if model else 0
        p.book.add([severe(SRC, D + t - 5, targets=(TARGET,), count=8)], D + t - 3)
        clock.now = max(clock.now, D + t)
        rnd(p, ch, D + t)
        for tool, a in ch.calls[k:]:
            if tool == "mode_set" and a["mode"] != last:
                per_hour[t // 3600] = per_hour.get(t // 3600, 0) + 1
                last = a["mode"]
        if model and t >= 3600:
            calls_after_first += model.calls - c0
    assert max(per_hour.values(), default=0) <= 1, per_hour
    assert calls_after_first == 0


@pytest.mark.parametrize("answer", [None, {**ISOLATE, "severity": "warn", "actions": []},
                                    {**ISOLATE, "actions": [{"kind": "isolate_device", "target": SRC, "minutes": 30,
                                                             "reason": "x"}]}],
                         ids=["no_model", "model_warn", "model_iso_addr"])
@pytest.mark.parametrize("mode", ["management", "monitoring", "defense"])
def test_an_innocent_lease_device_is_never_isolated_for_an_attacker_on_its_address(
        conn, sent, tmp_path, monkeypatch, mode, answer):  # noqa: F811
    """B (the lease's MAC) is free; attacker A sends from B's address (the neighbour table names A); may_enter defense.
    Nothing is isolated by itself, B never (not even in monitoring), and the owner is told."""
    cfg, clock, engine, ctx, ch, p = rig(conn, tmp_path, monkeypatch, mode, "defense", answer, near=MAC_A,
                                         leases_known=mode != "management")
    for t in range(0, 600, 30):
        attack(p, ch, clock, t, 8 + t // 30)
    assert [a for a in isolates(ch) if a.get("mac") == MAC] == []
    assert [m for m in sent.msgs if "NOT isolated" in m[2] or "two devices claim" in m[3]]


@pytest.mark.parametrize("who", ["tester", "protected", "unlisted"])
def test_a_listed_lease_mac_keeps_its_sparing_when_the_table_disagrees(conn, sent, tmp_path, monkeypatch,  # noqa: F811
                                                                               who):
    """The lease's MAC is a declared tester (or a protected host); the neighbour table shows another MAC on the
    address: the tester is silent and nothing is done (a tester's address is trusted); a protected
    source (nothing done against it); an unlisted host: told, nothing isolated."""
    from swirlagent.calibration import Owner
    cfg, clock, engine, ctx, ch, p = rig(conn, tmp_path, monkeypatch, "defense", "defense", None, near=MAC_A)
    p.model_state.owner = Owner.from_config({"protected": [TARGET] + ([MAC] if who == "protected" else []),
                                             "testers": [MAC] if who == "tester" else []})
    for t in (0, 30, 60):
        attack(p, ch, clock, t, 8 + t)
    brain = [m for m in sent.msgs if "[brain]" in m[2]]
    assert isolates(ch) == []
    if who == "tester":
        assert brain == [] and next(iter(p.book.incidents.values())).tester
    elif who == "protected":
        assert not [m for m in brain if "a person should isolate" in m[3]]
    else:
        assert [m for m in brain if "two devices claim" in m[3]]
