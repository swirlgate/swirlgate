"""Two devices answer for one address and one of them is the one the lease names: the evidence the brain reads names the
address, not a MAC, so it could be either device's, and the lease's device is not isolated by itself either. The owner
is told both MACs. The firewall's tools carry no per-MAC evidence, so nothing ties the evidence to one of them."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent / "agent"))

from test_decision_table import ISOLATE, MAC  # noqa: E402
from test_hold_end_to_end import MAC_A, attack, isolates, rig  # noqa: E402

from swirlgate import mcp  # noqa: E402
from tests.test_brain_act import conn, sent  # noqa: E402,F401  (fixtures)
from tests.test_not_isolated_offered_again import state  # noqa: E402,F401  (fixture)

BY_ADDRESS = {**ISOLATE, "actions": [{"kind": "isolate_device", "target": "192.168.10.140", "minutes": 30,
                                      "reason": "x"}]}
BY_MAC = {**ISOLATE, "actions": [{"kind": "isolate_device", "target": MAC, "minutes": 30, "reason": "x"}]}


@pytest.mark.parametrize("answer", [None, BY_ADDRESS, BY_MAC], ids=["no_model", "verdict_by_address", "verdict_by_mac"])
def test_the_lease_device_with_another_beside_it_on_the_address_is_not_isolated_and_the_owner_is_told_both(
        conn, sent, tmp_path, monkeypatch, state, answer):  # noqa: F811
    cfg, clock, engine, ctx, ch, p = rig(conn, tmp_path, monkeypatch, "defense", "defense", answer, near=MAC_A)
    inside = next(n.device for n in ctx.running().networks if not (n.proto in ("dhcp", "pppoe") or n.gateway))
    real = mcp._helper
    both = [{"dev": inside, "address": "192.168.10.140", "mac": m, "state": "reachable"} for m in (MAC, MAC_A)]
    monkeypatch.setattr(mcp, "_helper", lambda c, v, *a: {"neighbours": both} if v == "neighbours" else real(c, v, *a))
    ch.results["neighbours"] = {"neighbours": [{"address": r["address"], "mac": r["mac"], "network": "lan",
                                                "state": "reachable"} for r in both]}
    for t in (0, 300):
        attack(p, ch, clock, t)
    assert isolates(ch) == []
    brain = [m for m in sent.msgs if "[brain]" in m[2]]
    told = [m for m in brain if "NOT isolated" in m[2]]
    assert len(told) == 1 and "two devices claim this address" in told[0][3] \
        and MAC in told[0][2] + told[0][3] and MAC_A in told[0][2] + told[0][3], [m[2] for m in brain]
    assert not [m for m in brain if "Done: isolate" in m[3]]


def test_the_lease_device_alone_on_the_address_is_isolated_as_before(conn, sent, tmp_path, monkeypatch, state):  # noqa: F811
    cfg, clock, engine, ctx, ch, p = rig(conn, tmp_path, monkeypatch, "defense", "defense", None)
    attack(p, ch, clock, 0)
    assert [a["mac"] for a in isolates(ch)] == [MAC]
