"""Right after a person's own mode change (or offline/online by the CLI) a round still in the old mode asks for
`counters`, `leases`, `neighbours`; the firewall refuses them as not granted in the NEW mode (journal
poll_refusal_not_kept, round_mode_stale) and writes its `mcp.refused.<tool>` rows. The agent's `brain.refused`
signal must not count them ("The firewall refused the brain 3 times in 10 minutes — a person should look at the
brain"): refusals from a round whose mode has gone stale are the brain asking in the mode it last knew. The same
refusals in the round's own mode still count."""
import pytest

from swirlagent.channel import ToolRefused
from swirlagent.monitor import Poller
from swirlagent.signals import Poll, SignalState, evaluate

T = 1_800_000_000.0
TOOLS = ("counters", "leases", "neighbours")


class Ch:
    """A firewall whose mode is now `fw_mode`: the round's reads of TOOLS are refused as not granted in it."""

    def __init__(self, fw_mode):
        self.fw_mode = fw_mode

    def tools(self):
        return [{"name": n} for n in ("alerts", "events", "uplink", "doctor", "counters", "scans")]

    def call(self, tool, args=None):
        if tool in TOOLS:
            raise ToolRefused(f"tool '{tool}' needs the group 'devices', which the {self.fw_mode} mode does not grant",
                              "not_granted", self.fw_mode)
        if tool == "events":
            return {"events": [], "last_id": 1}
        return {}


@pytest.mark.parametrize("fw_mode,stale", [("management", True), ("defense", False)])
def test_the_round_names_its_stale_refusals(fw_mode, stale):
    p = Poller()
    poll = p.poll_once(Ch(fw_mode), "defense", T)
    assert ("counters" in poll.stale) is stale


def rows(at):
    return {"events": [{"id": 10 + k, "time": int(at) + k, "action": f"mcp.refused.{t}", "actor": "brain:test",
                        "detail": "needs the group devices"} for k, t in enumerate(TOOLS)], "last_id": 12}


@pytest.mark.parametrize("stale", [True, False], ids=["stale_round", "own_mode"])
def test_stale_round_refusals_do_not_make_brain_refused(stale):
    state = SignalState()
    first = Poll(at=T, mode="defense", results={"events": {"events": [], "last_id": 9}}, refused=frozenset(TOOLS),
                 stale=frozenset(TOOLS) if stale else frozenset())
    evaluate(None, first, state)
    second = Poll(at=T + 30, mode="management", results={"events": rows(T + 1)})
    fired = [s for s in evaluate(first, second, state) if s.code == "brain.refused"]
    assert bool(fired) is not stale, fired
