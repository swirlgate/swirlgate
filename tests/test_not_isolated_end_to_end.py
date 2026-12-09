"""End to end: the real Pipeline names the device in its "NOT isolated" message (by its ADDRESS:
management grants no leases, may_enter management), and the real firewall `notify` tool decides whether the owner
hears it (its once-an-hour dedupe, counted since the device was last held or freed under ANY of its names). A person
isolates the device by MAC and releases it; the device attacks again within the hour: the owner is told again."""
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent / "agent"))

from pipeline_fakes import Scripted  # noqa: E402
from test_decision_table import D, ISOLATE, MAC, NOW, SRC, Fw  # noqa: E402
from test_decision_and_clock_cases import owner_ms, rnd, severe  # noqa: E402

from swirlagent import incidents, reports  # noqa: E402
from swirlagent.channel import ToolRefused  # noqa: E402
from swirlagent.pipeline import Pipeline  # noqa: E402
from swirlagent.signals import Signal  # noqa: E402
from swirlgate import actions, mcp  # noqa: E402
from tests.test_brain_act import conn, limited, run_tool, sent  # noqa: E402,F401  (fixtures)


class RealNotify(Fw):
    """The agent's firewall fake, but its `notify` is the firewall's real tool on a real console database."""
    ctx = None

    def call(self, tool, args=None):
        if tool == "notify":
            self.calls.append((tool, args))
            try:
                return run_tool("notify", self.ctx, **(args or {}))
            except mcp.ToolError as e:
                raise ToolRefused(str(e)) from None
        return super().call(tool, args)


@pytest.fixture(autouse=True)
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path / "agent"))
    (tmp_path / "agent").mkdir()
    reports.reset()
    yield
    reports.reset()


def test_an_address_keyed_not_isolated_is_told_again_after_a_person_isolated_and_released_the_mac(
        conn, sent, tmp_path, monkeypatch):  # noqa: F811
    cfg, clock, engine, ctx = limited(conn, 20)
    monkeypatch.setattr(time, "time", clock)                 # the firewall's audit trail and ledger on one clock
    root = tmp_path / "root"
    (root / "var/lib/swirlgate").mkdir(parents=True)
    (root / "var/lib/swirlgate/dnsmasq.leases").write_text(f"{int(clock.now) + 86400} {MAC} {SRC} x *\n")
    ctx.sys_root = root
    ch = RealNotify("management", "brain:test", NOW - 5000)
    ch.ceiling, ch.ctx = "management", ctx
    by_address = {**ISOLATE, "actions": [{"kind": "isolate_device", "target": SRC, "minutes": 30, "reason": "x"}]}
    p = Pipeline(owner_ms(Scripted(by_address), protected=()), book=incidents.Book(), save=False)   # no MACs shown
    p.book.add([severe(SRC, D - 5, targets=("192.168.10.20",), count=8)], D - 3)
    rnd(p, ch, D)
    first = [m for m in sent.msgs if SRC in m[2] + m[3] or MAC in m[2] + m[3]]
    assert first, sent.msgs                                   # told (keyed by the address: no leases in management)
    asked = [a for t, a in ch.calls if t == "notify" and (a.get("about") or {}).get("isolate")]
    assert asked and asked[0]["about"]["isolate"] == SRC
    clock.now += 120                                          # a person isolates the device (by MAC), then releases it
    a = actions.add(conn, cfg, actions.ISOLATE, MAC, 30, actor="admin", reason="by hand", run=engine.nft, now=clock.now)
    clock.now += 600
    actions.release(conn, a.id, actor="admin", run=engine.nft, now=clock.now)
    clock.now += 300
    n = len(sent.msgs)
    t = D + 1020                                              # 17 minutes later: it attacks again (a new look)
    p.book.add([severe(SRC, t - 5, targets=("192.168.10.20",), count=30),
                Signal("ids.spread", SRC, 5, {"inside_targets": 12}, at=t - 5)], t - 3)
    rnd(p, ch, t)
    again = [m for m in sent.msgs[n:] if SRC in m[2] + m[3] or MAC in m[2] + m[3]]
    assert again, [a for t_, a in ch.calls[-6:]]
