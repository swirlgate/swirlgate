"""A person changed the mode after the evidence, so the verdict is held and `_tell_held` says "not carried out:
isolate_device X … If it is still needed, a person should do it". A target a running action of the firewall's
ledger (a person's own isolation of X) already holds is not "a person should do it"; with nothing holding it the
warn is said."""
import pytest
from pipeline_fakes import Scripted
from test_decision_table import D, ISOLATE, MAC, NOW, SRC, Fw
from test_put_back_record import quiet  # noqa: F401  (the fixture)
from test_decision_and_clock_cases import owner_ms, rnd, severe

from swirlagent import incidents
from swirlagent.pipeline import Pipeline


class Ledger(Fw):
    """The decision table's firewall, whose `actions` answers a running action of a person's; it also lets the agent read the
    neighbour table ("truly held" needs it; where the agent cannot read it, the firewall decides: the warn goes
    with `about`, which the firewall refuses for a held device)."""
    live: list = []

    def tools(self):
        return super().tools() + [{"name": "neighbours", "description": "neighbours", "schema": {"type": "object"}}]

    def call(self, tool, args=None):
        if tool == "actions":
            self.calls.append((tool, args))
            return {"live": self.live, "recent": []}
        return super().call(tool, args)


@pytest.mark.parametrize("target", [MAC, SRC], ids=["mac", "address"])
@pytest.mark.parametrize("held", [True, False], ids=["held", "free"])
def test_a_held_verdict_for_a_device_already_held_is_not_a_persons_job(quiet, target, held):
    ms = owner_ms(Scripted({**ISOLATE, "actions": [{"kind": "isolate_device", "target": target, "minutes": 30,
                                                     "reason": "x"}]}), protected=())
    ch = Ledger("monitoring", "admin", D - 2)
    ch.frm = "defense"                                         # a person lowered the mode after the evidence
    live = [{"id": 5, "kind": "isolate_device", "target": MAC, "actor": "admin", "seconds_left": 80000,
             "expires_at": NOW + 80000}] if held else []
    ch.live = live
    p = Pipeline(ms, book=incidents.Book(), save=False)
    p.book.add([severe(SRC, D - 60, targets=("192.168.10.20",), count=8)], D - 58)
    for k in range(3):
        rnd(p, ch, D + 30 * k)
    warn = [a for t, a in ch.calls if t == "notify" and "not carried out" in a["title"]]
    assert (warn == []) if held else (len(warn) == 1), warn
