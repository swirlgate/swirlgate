"""The heartbeat answers a stamp of the running configuration (`config`) that every apply changes, so the
agent fetches `brain_config` again as soon as it changes and a lowered `poll_management` takes effect at once
rather than after the next periodic fetch (agent side: tests/agent/test_agent_daemon.py)."""
from pathlib import Path
from types import SimpleNamespace

from swirlgate import brain, mcp
from tests.conftest import EXAMPLE


def beat(monkeypatch, text):
    monkeypatch.setattr(brain, "heartbeat", lambda conn, client, args: {"mode": "management"})
    ctx = mcp.Context(running_text=lambda: text, priv=lambda *a, **k: (2, {}), sys_root=Path("/"), conn=object(),
                      client=SimpleNamespace(kind="brain", name="b", groups=()))
    return mcp._heartbeat(ctx, {})


def test_the_heartbeat_stamp_follows_the_running_configuration(monkeypatch):
    text = EXAMPLE.read_text()
    one, again = beat(monkeypatch, text), beat(monkeypatch, text)
    assert one["mode"] == "management" and len(one["config"]) == 16 and one["config"] == again["config"]
    other = beat(monkeypatch, text + "\n# an apply\n")
    assert other["config"] != one["config"]


def test_a_configuration_that_cannot_be_read_costs_the_heartbeat_nothing(monkeypatch):
    monkeypatch.setattr(brain, "heartbeat", lambda conn, client, args: {"mode": "defense"})

    def broken():
        raise OSError("gone")
    ctx = mcp.Context(running_text=broken, priv=lambda *a, **k: (2, {}), sys_root=Path("/"), conn=object(),
                      client=SimpleNamespace(kind="brain", name="b", groups=()))
    assert mcp._heartbeat(ctx, {}) == {"mode": "defense"}
