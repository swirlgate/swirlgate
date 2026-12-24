"""An action that reached the firewall although its answer was lost is found in the firewall's ledger when the link is
back. If the tool list cannot be read on the first try, the owed record stays and the action is adopted on the next
round, once: it is neither issued again nor forgotten."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent / "agent"))

from test_verdict_survives_link_drop import (  # noqa: E402
    ChannelDown, look, live, rounds_after_link_returns, setup, triages)

from tests.test_brain_act import conn, sent  # noqa: E402,F401  (fixtures)
from tests.test_not_isolated_offered_again import state  # noqa: E402,F401  (fixture)
from test_decision_table import D  # noqa: E402


def test_a_lost_action_is_adopted_once_after_a_failed_read_of_the_tool_list(conn, sent, tmp_path, monkeypatch, state):
    clock, ch, p, link = setup(conn, tmp_path, monkeypatch)
    link.cut("isolate_device", after=True)
    assert not look(p, ch, 0)
    inc = next(iter(p.book.incidents.values()))
    assert inc.acted == [] and len(live(ch)) == 1
    owed = inc.verdict_owed
    assert owed is not None
    link.up()
    listed = ch.tools

    def down():
        raise ChannelDown("no route")
    ch.tools = down
    with pytest.raises(ChannelDown):
        p._adopt_lost(ch, inc, owed, D + 30)
    with pytest.raises(ChannelDown):
        p._resume_rule(ch, inc, owed, "defense", D + 30)
    assert inc.acted == [] and inc.verdict_owed is owed        # the record is kept for the next round
    ch.tools = listed
    rounds_after_link_returns(clock, ch, p, link)
    assert [a["by"] for a in inc.acted] == ["model"] and len(live(ch)) == 1
    assert [t for t, _ in ch.calls if t == "isolate_device"] == ["isolate_device"]     # not issued again
    assert triages(p) == 1 and inc.verdict_owed is None
