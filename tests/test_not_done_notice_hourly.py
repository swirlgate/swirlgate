"""The firewall says "NOT isolated X" once an hour per device (the brain's own message with
`about: isolate X`, and the firewall's own NOT-done notice). A device that was isolated or blocked and then freed since
its last such message (a person's release, the action's expiry, a person's own isolate and release) is news again,
so its second attack within the hour reaches the owner even when the limit refuses the action. Without an action
in between it stays once an hour (no storm). These tests are at the FIREWALL TOOL level (the real
tools, limit, notice and ledger, and the agent's real notices.send; one clock for the ledger and the audit trail):
the agent's own path in shadow mode is tests/test_not_isolated_end_to_end.py."""
import time

import pytest

from swirlagent import notices
from swirlagent.channel import ToolRefused
from swirlgate import actions, mcp
from tests.test_brain_act import conn, limited, run_tool, sent  # noqa: F401  (fixtures)

X = "02:00:00:00:77:01"


class Ch:
    """The agent's channel: one call is the firewall's real tool; a ToolError is the agent's ToolRefused."""

    def __init__(self, ctx):
        self.ctx = ctx

    def call(self, tool, args=None):
        try:
            return run_tool(tool, self.ctx, **(args or {}))
        except mcp.ToolError as e:
            raise ToolRefused(str(e)) from None


@pytest.fixture
def box(conn, sent, monkeypatch):  # noqa: F811
    cfg, clock, engine, ctx = limited(conn, 2)
    monkeypatch.setattr(time, "time", clock)            # the audit trail and the ledger on one clock
    clock.now -= 3500
    run_tool("block_ip", ctx, address="203.0.113.1", reason="20251203-001: other")
    clock.now += 100
    run_tool("block_ip", ctx, address="203.0.113.2", reason="20251203-002: other")
    clock.now += 3400                                   # the limit (2 an hour) is full until +100 s
    return cfg, clock, engine, ctx


def fill(ctx):
    """Other attackers' blocks until the brain's hourly limit is full again."""
    for n in range(10, 30):
        try:
            run_tool("block_ip", ctx, address=f"203.0.113.{n}", reason=f"20251203-0{n}: another")
        except mcp.ToolError:
            return


def not_isolated(ctx, sent):
    """The brain's NOT-isolated urgent for X, the agent's real path; returns what reached the owner."""
    n = len(sent.msgs)
    with pytest.raises(mcp.ToolError):
        run_tool("isolate_device", ctx, mac=X, reason="20251203-003: rule")
    notices.send(Ch(ctx), {"severity": "urgent", "title": f"Incident 20251203-003: NOT isolated {X}: the hourly "
                                                          "action limit was reached", "text": "…"},
                 "x", about={"isolate": X}, plain_on_dup=True, device=X)
    return sent.msgs[n:]


def isolated_then(how, cfg, clock, engine, ctx, conn):  # noqa: F811
    clock.now += 200                                    # a slot frees
    if how == "person":                                 # shadow mode: a person isolates X by hand
        a = actions.add(conn, cfg, actions.ISOLATE, X, 5, actor="admin", reason="by hand", run=engine.nft,
                        now=clock.now)
        aid = a.id
    else:
        aid = run_tool("isolate_device", ctx, mac=X, minutes=5, reason="20251203-003: rule (retry)")["id"]
    if how == "expiry":
        clock.now += 5 * 60 + 30                        # it ends by itself
    else:
        clock.now += 120
        actions.release(conn, aid, actor="admin", run=engine.nft, now=clock.now)
    clock.now += 60
    fill(ctx)                                           # the limit is full again
    clock.now += 60


@pytest.mark.parametrize("how", ["release", "expiry", "person"])
def test_a_device_freed_since_its_message_is_told_again(box, conn, sent, how):  # noqa: F811
    cfg, clock, engine, ctx = box
    assert not_isolated(ctx, sent)                       # the first time: told
    isolated_then(how, cfg, clock, engine, ctx, conn)
    again = not_isolated(ctx, sent)
    assert again and any(X in m[2] or X in m[3] for m in again), again


def test_without_an_action_in_between_it_stays_once_an_hour(box, conn, sent):  # noqa: F811
    cfg, clock, engine, ctx = box
    first = not_isolated(ctx, sent)
    clock.now += 50                                     # the limit is still full, nothing held or freed X since
    second = not_isolated(ctx, sent)
    assert first and not second                          # no second message for the same device


# --- the device under every name, one end per action ----------------------------

ADDR = "192.168.40.77"                      # X's address in the firewall's own lease table


def leased(ctx, tmp_path, clock):
    """The firewall's DHCP lease ties ADDR to X (the brain in management cannot read it, the firewall can)."""
    root = tmp_path / "root"
    (root / "var/lib/swirlgate").mkdir(parents=True)
    (root / "var/lib/swirlgate/dnsmasq.leases").write_text(f"{int(clock.now) + 86400} {X} {ADDR} x *\n")
    ctx.sys_root = root


def told(ctx, sent, key):
    n = len(sent.msgs)
    notices.send(Ch(ctx), {"severity": "urgent", "title": f"Incident 20251203-003: NOT isolated {key}", "text": "…"},
                 "x", about={"isolate": key}, plain_on_dup=True, device=key)
    return sent.msgs[n:]


@pytest.mark.parametrize("key, held_kind, held", [(ADDR, actions.ISOLATE, X), (X, actions.ISOLATE, X),
                                                   (X, actions.BLOCK, ADDR), (ADDR, actions.BLOCK, ADDR)],
                         ids=["address-key, isolate MAC", "mac-key, isolate MAC", "mac-key, block address",
                              "address-key, block address"])
def test_held_and_freed_under_another_name_is_news_again(box, conn, sent, tmp_path, key, held_kind, held):  # noqa: F811
    """Shadow mode with may_enter management: the brain names the device by its ADDRESS (it cannot read the leases);
    a person isolates it (by MAC) and releases it; it attacks again within the hour: told. And a block of its address
    counts for its MAC (isolated, blocked or freed alike)."""
    cfg, clock, engine, ctx = box
    leased(ctx, tmp_path, clock)
    assert told(ctx, sent, key)
    clock.now += 120
    a = actions.add(conn, cfg, held_kind, held, 20, actor="admin", reason="by hand", run=engine.nft, now=clock.now)
    clock.now += 600
    actions.release(conn, a.id, actor="admin", run=engine.nft, now=clock.now)
    clock.now += 300
    assert told(ctx, sent, key)


def test_a_released_action_has_one_end(box, conn, sent, tmp_path):  # noqa: F811
    """A person isolates X and releases it early: one more message after the release; its planned end passing later
    is no second end: it does not make X news again."""
    cfg, clock, engine, ctx = box
    assert told(ctx, sent, X)
    clock.now += 60
    a = actions.add(conn, cfg, actions.ISOLATE, X, 20, actor="admin", reason="by hand", run=engine.nft, now=clock.now)
    clock.now += 120
    actions.release(conn, a.id, actor="admin", run=engine.nft, now=clock.now)
    clock.now += 60
    assert told(ctx, sent, X)                                  # after the release: one more
    clock.now += 20 * 60                                       # its planned end (20 min) has passed
    assert not told(ctx, sent, X)                              # nothing happened to X: no third
