"""At the FIREWALL TOOL level: the real notify, limit,
NOT-done notice and ledger, and the agent's real notices.send (one clock for the ledger and the audit trail).

- a device a running action holds now (a person's isolation of its MAC, a block of its address) gets no "NOT
  isolated" message: the brain's is refused as a dedupe that notices.send never resends as a plain message, and the
  firewall's own NOT-done notice is not written. Only an action's END makes the device news again (actions.last_change).
- a static-address device (the neighbour table only): a block of its address counts for its MAC-keyed message.
- one NOT-isolated message an hour per DEVICE, whichever name (address or MAC) a later message uses.
- an unreadable running config never loses the message; no root-helper call under the notify lock."""
import re
import threading

import pytest

from swirlagent import notices, verdicts
from swirlgate import actions, mcp
from tests.test_brain_act import conn, run_tool, sent  # noqa: F401  (fixtures)
from tests.test_not_done_notice_hourly import ADDR, X, Ch, box, fill, leased, told  # noqa: F401  (fixtures)


# a BLOCK of the address does not hold the device: test_block_is_not_held below
@pytest.mark.parametrize("held_kind, held", [(actions.ISOLATE, X)], ids=["isolate MAC"])
@pytest.mark.parametrize("key", [ADDR, X], ids=["address-key", "mac-key"])
def test_a_device_held_now_by_a_person_is_never_told_not_isolated(box, conn, sent, tmp_path, key, held_kind,  # noqa: F811
                                                                  held):
    cfg, clock, engine, ctx = box
    leased(ctx, tmp_path, clock)
    assert len(told(ctx, sent, key)) == 1                     # "NOT isolated X …, a person should isolate it"
    clock.now += 120                                          # the person follows it: isolated for 24 h, never released
    actions.add(conn, cfg, held_kind, held, 1440, actor="admin", reason="by hand", run=engine.nft, now=clock.now)
    base, n = clock.now, len(sent.msgs)
    for t in (720, 2400, 4000):                               # +12, +40, +67 minutes: the device keeps sending
        clock.now = base + t
        assert told(ctx, sent, key) == [], t                  # held: no urgent "NOT isolated"
        fill(ctx)                                             # other attackers fill the hour's limit again
        with pytest.raises(mcp.ToolError):                    # the brain's own retry at the limit: no notice either
            run_tool("block_ip", ctx, address=ADDR, reason="20251203-003: rule (retry)")
    assert [m for m in sent.msgs[n:] if X in m[2] + m[3] or ADDR in m[2] + m[3]] == []


def test_the_refusal_is_a_dedupe_never_resent_as_a_plain_message(box, conn, sent, tmp_path):  # noqa: F811
    cfg, clock, engine, ctx = box
    leased(ctx, tmp_path, clock)
    actions.add(conn, cfg, actions.ISOLATE, X, 1440, actor="admin", reason="by hand", run=engine.nft, now=clock.now)
    with pytest.raises(mcp.ToolError) as e:
        run_tool("notify", ctx, severity="urgent", title=f"NOT isolated {ADDR}", about={"isolate": ADDR})
    # neither the MAC nor the person, only the firewall's action
    assert "has had" in str(e.value) and "the firewall's action" in str(e.value)
    assert "admin" not in str(e.value) and X not in str(e.value)
    n = len(sent.msgs)
    out = notices.send(Ch(ctx), {"severity": "urgent", "title": f"Incident 1: NOT isolated {ADDR}", "text": "…"},
                       "x", about={"isolate": ADDR}, plain_on_dup=True, device=ADDR)
    assert [m for m in sent.msgs[n:] if X in m[2] + m[3] or ADDR in m[2] + m[3]] == [] and out is not True


@pytest.mark.parametrize("how", ["release", "expiry"])
def test_the_end_of_the_persons_isolation_makes_it_news_once(box, conn, sent, tmp_path, how):  # noqa: F811
    cfg, clock, engine, ctx = box
    leased(ctx, tmp_path, clock)
    assert len(told(ctx, sent, ADDR)) == 1
    clock.now += 120
    a = actions.add(conn, cfg, actions.ISOLATE, X, 10, actor="admin", reason="by hand", run=engine.nft, now=clock.now)
    clock.now += 300
    assert told(ctx, sent, ADDR) == []                        # held
    if how == "release":
        actions.release(conn, a.id, actor="admin", run=engine.nft, now=clock.now)
    else:
        clock.now += 400                                      # its 10 minutes pass
    clock.now += 60
    assert len(told(ctx, sent, ADDR)) == 1                    # freed and attacking: told again
    clock.now += 60
    assert told(ctx, sent, X) == []                           # once (under its other name too)


def test_last_change_counts_ends_only(box, conn):  # noqa: F811
    cfg, clock, engine, ctx = box
    a = actions.add(conn, cfg, actions.ISOLATE, X, 10, actor="admin", reason="x", run=engine.nft, now=clock.now)
    assert actions.last_change(conn, {X}, clock.now + 5) == 0                    # its start is not a change
    assert actions.held_now(conn, {X, ADDR}, clock.now + 5).id == a.id
    actions.release(conn, a.id, actor="admin", run=engine.nft, now=clock.now + 30)
    assert actions.last_change(conn, {X}, clock.now + 60) == int(clock.now + 30)
    assert actions.held_now(conn, {X}, clock.now + 60) is None


def test_two_names_one_message_an_hour(box, conn, sent, tmp_path):  # noqa: F811
    cfg, clock, engine, ctx = box
    leased(ctx, tmp_path, clock)
    a = told(ctx, sent, ADDR)
    clock.now += 600
    b = told(ctx, sent, X)                                    # the same device under its other name
    clock.now += 600
    c = told(ctx, sent, ADDR)
    assert (len(a), len(b), len(c)) == (1, 0, 0)


def test_the_firewalls_notice_by_mac_counts_for_the_brains_by_address(box, conn, sent, tmp_path):  # noqa: F811
    cfg, clock, engine, ctx = box
    leased(ctx, tmp_path, clock)
    n = len(sent.msgs)
    with pytest.raises(mcp.ToolError):
        run_tool("isolate_device", ctx, mac=X, reason="20251203-003: rule")
    assert len(sent.msgs) == n + 1                            # the firewall's own notice, keyed by the MAC
    assert told(ctx, sent, ADDR) == []


def static(ctx, monkeypatch):
    """No lease, no [[host]]: the neighbour table alone ties ADDR to X (a static-address device)."""
    inside = next(n.device for n in ctx.running().networks if not (n.proto in ("dhcp", "pppoe") or n.gateway))
    real = mcp._helper
    monkeypatch.setattr(mcp, "_helper", lambda c, v, *a: {"neighbours": [
        {"dev": inside, "address": ADDR, "mac": X, "state": "reachable"}]} if v == "neighbours" else real(c, v, *a))


def test_a_block_of_a_static_devices_address_counts_for_its_mac_message(box, conn, sent, tmp_path,  # noqa: F811
                                                                        monkeypatch):
    cfg, clock, engine, ctx = box
    static(ctx, monkeypatch)
    assert len(told(ctx, sent, X)) == 1
    clock.now += 120
    a = actions.add(conn, cfg, actions.BLOCK, ADDR, 5, actor="admin", reason="by hand", run=engine.nft, now=clock.now)
    clock.now += 60
    assert told(ctx, sent, X) == []                           # held by the block of its address
    actions.release(conn, a.id, actor="admin", run=engine.nft, now=clock.now)
    clock.now += 60
    assert len(told(ctx, sent, X)) == 1                       # the block's end counts for the MAC


def test_an_unreadable_running_config_never_loses_the_message(box, conn, sent, tmp_path, monkeypatch):  # noqa: F811
    cfg, clock, engine, ctx = box
    leased(ctx, tmp_path, clock)
    real, calls = ctx.running, []

    def running():
        calls.append(1)
        if len(calls) > 1:
            raise ValueError("running.toml: corrupt")
        return real()
    monkeypatch.setattr(ctx, "running", running)
    assert len(told(ctx, sent, ADDR)) == 1


def test_one_helper_call_per_notify_and_none_under_the_lock(box, conn, sent, tmp_path, monkeypatch):  # noqa: F811
    cfg, clock, engine, ctx = box
    inside = next(n.device for n in ctx.running().networks if not (n.proto in ("dhcp", "pppoe") or n.gateway))
    calls, under = [], []

    def helper(c, verb, *a):
        calls.append(verb)
        under.append(mcp._NOTIFY_LOCK.locked())
        return {"neighbours": [{"dev": inside, "address": ADDR, "mac": X, "state": "reachable"}]}
    monkeypatch.setattr(mcp, "_helper", helper)
    run_tool("notify", ctx, severity="urgent", title=f"NOT isolated {ADDR}", about={"isolate": ADDR}, device=ADDR)
    assert calls == ["neighbours"] and under == [False]


def test_a_burst_of_twenty_does_not_serialise_on_the_helper(box, conn, sent, monkeypatch):  # noqa: F811
    cfg, clock, engine, ctx = box
    inside = next(n.device for n in ctx.running().networks if not (n.proto in ("dhcp", "pppoe") or n.gateway))
    gate = threading.Barrier(20, timeout=5)                   # passes only if no lookup runs under the lock

    broken: list = []

    def helper(c, verb, *a):
        try:
            gate.wait()                                       # all 20 lookups at once (_device_of swallows errors)
        except threading.BrokenBarrierError:
            broken.append(mcp._NOTIFY_LOCK.locked())
        return {"neighbours": [{"dev": inside, "address": "192.168.40.9", "mac": X, "state": "reachable"}]}
    monkeypatch.setattr(mcp, "_helper", helper)
    errors: list = []

    def one(i):
        try:
            run_tool("notify", ctx, severity="urgent", title=f"NOT isolated {i}", about={"isolate": "192.168.40.9"})
        except Exception as e:                                # noqa: BLE001
            errors.append(e)
    threads = [threading.Thread(target=one, args=(i,)) for i in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(20)
    assert broken == [] and len(errors) < 20


@pytest.mark.parametrize("key", [ADDR, X], ids=["address-key", "mac-key"])
def test_block_is_not_held(box, conn, sent, tmp_path, key):  # noqa: F811
    """A person's BLOCK of the device's address does not cut a bridged device off from its
    network: NOT isolated stays true and is told as for a free device (once an hour per device), with one line that
    the address is blocked by whom until when; never "nothing more to do"."""
    cfg, clock, engine, ctx = box
    leased(ctx, tmp_path, clock)
    assert len(told(ctx, sent, key)) == 1
    clock.now += 120
    b = actions.add(conn, cfg, actions.BLOCK, ADDR, 1440, actor="admin", reason="by hand", run=engine.nft,
                    now=clock.now)
    base = clock.now
    clock.now = base + 720
    assert told(ctx, sent, key) == []                         # the hour's one message went at t0 (no action ended)
    clock.now = base + 4000                                   # +67 min: the next hour
    got = told(ctx, sent, key)
    assert len(got) == 1 and f"is blocked by admin for another" in got[0][3] and f"(action {b.id})" in got[0][3]
    assert re.search(r"for another \d+ min \(action", got[0][3]) and "until" not in got[0][3].split("(action")[0]
    assert "does not cut it off from the devices on its own network" in got[0][3] and "nothing more to do" not in got[0][3]


def test_the_box_wide_hourly_cap_stays_strict_after_an_end(box, conn, sent, tmp_path):  # noqa: F811
    """The firewall's own NOT-done notices are at most NOT_DONE_PER_HOUR an hour for the whole box.
    A device's end makes that device news again, but does not reopen the box-wide cap within the hour."""
    from swirlgate import brain_act
    cfg, clock, engine, ctx = box
    macs = [f"02:00:00:00:78:{i:02x}" for i in range(1, brain_act.NOT_DONE_PER_HOUR + 1)]
    n = len(sent.msgs)

    def notice(m):
        brain_act._not_done_notice(conn, "brain:test", brain_act.ISOLATE_DEVICE, m, lambda: m, "the limit")
    for m in macs:
        notice(m)
        clock.now += 10
    assert len(sent.msgs[n:]) == brain_act.NOT_DONE_PER_HOUR
    a = actions.add(conn, cfg, actions.ISOLATE, macs[0], 5, actor="admin", reason="by hand", run=engine.nft,
                    now=clock.now)
    clock.now += 20
    actions.release(conn, a.id, actor="admin", run=engine.nft, now=clock.now)
    clock.now += 20
    notice(macs[0])                                           # news for that device, but the box's hour is full
    assert len(sent.msgs[n:]) == brain_act.NOT_DONE_PER_HOUR


def test_a_running_block_of_the_same_address_holds_a_not_blocked_notice(box, conn, sent, tmp_path):  # noqa: F811
    """A block holds an OUTSIDE address (all its traffic passes the firewall): the
    firewall's own "NOT blocked <address>" notice at the limit is not sent while a block of that address runs. An
    inside device is never held by a block (test_block_is_not_held)."""
    from swirlgate import brain_act
    cfg, clock, engine, ctx = box
    outside = "203.0.113.77"
    actions.add(conn, cfg, actions.BLOCK, outside, 60, actor="admin", reason="by hand", run=engine.nft, now=clock.now)
    n = len(sent.msgs)
    brain_act._not_done_notice(conn, "brain:test", brain_act.BLOCK_IP, outside, lambda: outside, "the limit")
    assert sent.msgs[n:] == []
    brain_act._not_done_notice(conn, "brain:test", brain_act.BLOCK_IP, "203.0.113.78", lambda: "203.0.113.78",
                               "the limit")
    assert len(sent.msgs[n:]) == 1


# The refusal's "(until <clock>)" group stays for an older agent; the time left follows it.
OLD_AGENT_HELD_RE = re.compile(r"about\.isolate: (\S+) has had its action: the firewall's (action \d+) holds it now "
                               r"\(until ([^)]*)\)")


def test_the_held_refusal_says_the_time_left_after_the_clock_group_an_older_agent_reads(box, conn, sent, tmp_path):  # noqa: F811
    cfg, clock, engine, ctx = box
    leased(ctx, tmp_path, clock)
    actions.add(conn, cfg, actions.ISOLATE, X, 90, actor="admin", reason="by hand", run=engine.nft, now=clock.now)
    clock.now += 600
    with pytest.raises(mcp.ToolError) as e:
        run_tool("notify", ctx, severity="urgent", title=f"NOT isolated {ADDR}", about={"isolate": ADDR})
    text = str(e.value)
    old = OLD_AGENT_HELD_RE.search(text)
    assert old and re.fullmatch(r"\d{4}-\d\d-\d\d \d\d:\d\d", old.group(3))
    assert text.endswith("(80 min left)")
    assert verdicts.HELD_RE.search(text).group(4) == "80"
