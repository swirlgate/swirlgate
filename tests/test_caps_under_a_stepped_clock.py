"""The hourly caps on messages and reports while the wall clock is behind the stamps already stored: an entry dated
after now does not count toward a cap on what the owner is told or on what the brain reports (a cap on actions is
the other rule, tests/test_brain_limit_clock_step.py), and entries written now still bound a flood."""
import time

import pytest

from swirlgate import actions, brain, brain_act, brain_reports, db, mcp
from tests.test_brain import NOW, cfg, conn as brain_conn, paired, sent as brain_sent    # noqa: F401 — fixtures
from tests.test_brain_act import block, conn, limited, mono, rig, run_tool, sent      # noqa: F401 — fixtures
from tests.test_not_done_notice_hourly import X

YEAR = 365 * 86400


def put_audit(conn, at, action, detail="x", actor="brain:test", n=1):
    for _ in range(n):
        conn.execute("INSERT INTO audit (at, actor, action, detail) VALUES (?, ?, ?, ?)", (at, actor, action, detail))


def test_reports_dated_after_now_do_not_fill_the_hour(tmp_path):
    c = db.connect(tmp_path)
    ahead = int(time.time()) + YEAR
    for i in range(30):
        brain_reports.add(c, kind="note", severity="info", title=f"r{i}", body="x", actor="brain:test", now=ahead + i)
    now = int(time.time())
    brain_reports.add(c, kind="note", severity="info", title="now", body="x", actor="brain:test", now=now)
    for i in range(29):                                       # entries written now still bound a flood
        brain_reports.add(c, kind="note", severity="info", title=f"n{i}", body="x", actor="brain:test", now=now + 1)
    with pytest.raises(brain_reports.ReportLimit):
        brain_reports.add(c, kind="note", severity="info", title="one too many", body="x", actor="brain:test",
                          now=now + 2)


def test_an_entry_into_defense_is_told_though_earlier_ones_are_dated_after_now(brain_conn, cfg, brain_sent):
    paired(brain_conn, cfg, brain_sent)
    put_audit(brain_conn, int(time.time()) + YEAR, "brain.mode", "monitoring → defense — x", n=13)
    brain.set_mode(brain_conn, cfg, "defense", "attack", actor="brain:test", by_brain=True, now=NOW, emit=brain_sent)
    assert [m[2] for m in brain_sent.msgs] == ["The brain is in defense mode"]


def test_the_brains_notification_caps_ignore_rows_dated_after_now(conn, sent, monkeypatch):
    _, clock, _, ctx = limited(conn)
    monkeypatch.setattr(time, "time", clock)
    put_audit(conn, int(clock.now) + YEAR, "brain.notify", "info: x", n=mcp.NOTIFY_PER_HOUR)
    put_audit(conn, int(clock.now) + YEAR, "brain.notify.busy", "info: x")
    assert run_tool("notify", ctx, severity="info", title="a note", text="x") == {"queued": True}
    assert run_tool("notify", ctx, severity="info", title="busy", text="x", kind="busy") == {"queued": True}


def test_a_message_row_dated_after_now_is_not_a_dedupe(conn, sent, monkeypatch):
    _, clock, _, ctx = limited(conn)
    monkeypatch.setattr(time, "time", clock)
    put_audit(conn, int(clock.now) + YEAR, "brain.notify.act", "isolate 203.0.113.9 | urgent: x")
    run_tool("notify", ctx, severity="urgent", title="NOT isolated 203.0.113.9", about={"isolate": "203.0.113.9"})
    assert sent.msgs[-1][2].endswith("NOT isolated 203.0.113.9")


def test_a_freeing_dated_after_now_is_no_change_of_the_device(conn):
    cfg, clock, engine, _ = limited(conn)
    a = actions.add(conn, cfg, actions.ISOLATE, X, 10, actor="admin", reason="by hand", run=engine.nft, now=clock.now)
    actions.release(conn, a.id, actor="admin", run=engine.nft, now=clock.now + 30)
    assert actions.last_change(conn, {X}, clock.now - YEAR) == 0
    assert actions.last_change(conn, {X}, clock.now + 60) == int(clock.now + 30)


def test_one_refusal_is_told_once_though_the_device_was_freed_before_the_clock_was_set_back(conn, sent, monkeypatch):
    cfg, clock, engine, ctx = limited(conn, 2)
    monkeypatch.setattr(time, "time", clock)
    block(ctx, 1)
    block(ctx, 2)
    a = actions.add(conn, cfg, actions.ISOLATE, X, 10, actor="admin", reason="by hand", run=engine.nft, now=clock.now)
    clock.now += 300
    actions.release(conn, a.id, actor="admin", run=engine.nft, now=clock.now)
    clock.now -= YEAR
    for _ in range(2):
        clock.now += 60
        with pytest.raises(mcp.ToolError):
            run_tool("isolate_device", ctx, mac=X, reason="20251203-003: rule")
    assert len([m for m in sent.msgs if m[1] == "urgent" and X in m[3]]) == 1


def test_the_limit_refusal_says_which_rows_the_box_cannot_date(conn, sent):
    _, clock, _, ctx = limited(conn, 2)
    block(ctx, 1)
    block(ctx, 2)
    clock.now -= YEAR
    with pytest.raises(mcp.ToolError) as e:
        block(ctx, 3)
    text = str(e.value)
    assert "has started" not in text and "counts 2 (2 of them dated after the box's own clock, counted from when the box first recorded them)" in text
    assert "next is possible in 60 min" in text
    assert any("2 of 2 actions counted (2 dated after the clock)" in m[3] for m in sent.msgs)
    clock.now += YEAR
    clock.now += 3700
    assert brain_act.count_last_hour(conn, "brain:test", clock.now) == 0


def test_turn_downs_noted_before_the_clock_was_set_back_hold_for_the_window_only(rig, conn, sent, mono):  # noqa: F811
    _, clock, engine, ctx = rig
    for i in range(30):
        with pytest.raises(mcp.ToolError):
            run_tool("block_ip", ctx, address=f"198.51.100.{i}", reason="x")
    clock.now -= YEAR
    with pytest.raises(mcp.ToolError, match="turned down 30 of the brain's requests"):
        run_tool("block_ip", ctx, address="198.51.100.3", reason="again")
    assert len(engine.calls) == 30                                    # a brake on actions: doubt counts
    clock.now += 601
    with pytest.raises(mcp.ToolError, match="protected"):             # ... for the window, not for a year
        run_tool("block_ip", ctx, address="198.51.100.3", reason="again")
    assert len(engine.calls) == 31


def test_the_cut_off_notice_is_not_held_by_a_mark_dated_after_now(rig, conn, sent, mono, monkeypatch):  # noqa: F811
    _, clock, _, ctx = rig
    db.set_setting(conn, brain_act.REFUSALS_KEY, str(int(clock.now) + YEAR))
    for i in range(30):
        with pytest.raises(mcp.ToolError):
            run_tool("block_ip", ctx, address=f"198.51.100.{i}", reason="x")
    with pytest.raises(mcp.ToolError):
        run_tool("block_ip", ctx, address="198.51.100.3", reason="again")
    assert [m[2] for m in sent.msgs if m[1] == "urgent"] == [brain_act.REFUSALS_TITLE]


def test_not_isolated_notices_dated_after_now_do_not_fill_the_boxs_hour(conn, sent, monkeypatch):
    _, clock, _, ctx = limited(conn, 1)
    monkeypatch.setattr(time, "time", clock)
    block(ctx, 1)
    put_audit(conn, int(clock.now) + YEAR, "brain.notify.notdone", "isolate 02:00:00:aa:00:01 | x", actor="swirlgate",
              n=brain_act.NOT_DONE_PER_HOUR)
    with pytest.raises(mcp.ToolError):
        run_tool("isolate_device", ctx, mac=X, reason="20251203-003: rule")
    assert [m for m in sent.msgs if m[1] == "urgent" and X in m[3]]


def test_a_maintain_stamp_dated_after_now_holds_the_cooldown_for_the_cooldown_only(conn, sent):
    from tests.test_brain_act import VERBS, mode_ctx
    answers = {v: (0, {"ok": True}) for v in VERBS.values()}
    _, clock, engine, ctx = mode_ctx(conn, ["maintain"], answers)
    run_tool("maintain", ctx, task="refresh_block_feeds")
    clock.now -= YEAR
    with pytest.raises(mcp.ToolError, match="try again in 10 min"):
        run_tool("maintain", ctx, task="refresh_block_feeds")
    clock.now += 601
    run_tool("maintain", ctx, task="refresh_block_feeds")
    assert len(engine.calls) == 2


def test_a_throttle_hit_dated_after_now_holds_for_the_window_only():
    t = brain.Throttle()
    assert t.allow("k", 1, 1000 + YEAR, 60) and not t.allow("k", 1, 1000, 60)
    assert t.allow("k", 1, 1061, 60)
