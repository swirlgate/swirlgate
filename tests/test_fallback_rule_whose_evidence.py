"""The fallback rule acts on a severe alert together with breadth (a spread of alerts, a scan). When another device's
isolation began between the incident's evidence and a different device now answers on the address, the evidence the
rule fired on is judged by the codes it fired on, all of them: the device on the address now is isolated only when its
own severe alert and its own breadth came after the isolation; a mix with the first device's evidence in it isolates
nothing. Addresses are invented."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent / "agent"))

from test_decision_and_clock_cases import rnd, severe  # noqa: E402
from test_decision_table import D, MAC  # noqa: E402

from swirlagent import defense  # noqa: E402
from swirlagent.signals import Signal  # noqa: E402
from tests.test_brain_act import conn, sent  # noqa: E402,F401  (fixtures)
from tests.test_flushed_static_address import SRC  # noqa: E402
from tests.test_isolated_address_and_other_device import MAC_B, HeldBox  # noqa: E402
from tests.test_not_isolated_offered_again import state  # noqa: E402,F401  (fixture)

OLD, NEW = D - 5, D + 30                 # A's isolation begins at D - 3: before it, and well after it

SIGNALS = {
    "spread": lambda at: Signal("ids.spread", SRC, 5, {"inside_targets": 12}, at=at),
    "scan": lambda at: Signal("zeek.scan", SRC, 5, {"responders": 40, "ports": 200, "max_responder_ports": 200,
                                                    "conns": 400, "failed": 380, "targets": ["192.168.10.31"]}, at=at),
}

# (severe, {breadth code: its age}) -> is the device on the address now isolated
MIXES = [
    ("new", {"spread": "new"}, True),
    ("old", {"spread": "old"}, False),
    ("old", {"spread": "new"}, False),
    ("new", {"spread": "old"}, False),
    ("new", {"scan": "new"}, True),
    ("old", {"scan": "old"}, False),
    ("old", {"scan": "new"}, False),
    ("new", {"scan": "old"}, False),
    ("new", {"spread": "old", "scan": "new"}, True),
    ("new", {"spread": "new", "scan": "old"}, True),
    ("new", {"spread": "old", "scan": "old"}, False),
    ("old", {"spread": "new", "scan": "new"}, False),
    ("old", {"spread": "old", "scan": "old"}, False),
]
AT = {"old": OLD, "new": NEW}


@pytest.mark.parametrize("severe_age, breadth, acts", MIXES,
                         ids=[f"{s}-" + "-".join(f"{c}:{a}" for c, a in b.items()) for s, b, _ in MIXES])
@pytest.mark.parametrize("mode, ceiling", [("defense", "defense"), ("management", "defense"), ("management", "management")],
                         ids=["in_defense", "raises_defense", "may_not_raise"])
def test_the_rule_isolates_the_device_now_on_the_address_only_on_its_own_evidence(
        conn, sent, tmp_path, monkeypatch, mode, ceiling, severe_age, breadth, acts):  # noqa: F811
    b = HeldBox(conn, tmp_path, monkeypatch, mode, None)
    b.ch.ceiling = ceiling
    b.clock.now = D - 3
    b.isolate()                                               # a person isolates A; B answers on its address
    b.table[SRC] = MAC_B
    k, m = len(b.ch.calls), len(sent.msgs)
    b.clock.now = D + 40
    b.p.book.add([severe(SRC, AT[severe_age], targets=("192.168.10.30",), count=8)]
                 + [SIGNALS[c](AT[age]) for c, age in breadth.items()], D + 39)
    rnd(b.p, b.ch, D + 40)
    inc = next(iter(b.p.book.incidents.values()))
    if acts and ceiling == "defense":
        assert b.isolated(k) == [MAC_B]
    else:
        assert b.isolated(k) == []
    if not acts and ceiling == "defense":
        assert any(e["why"].startswith(defense.OTHER_DEVICE_WHY) for e in inc.not_done), inc.not_done
        told = [x for x in sent.msgs[m:] if "[brain]" in x[2] and "evidence is from before" in x[2] + x[3]]
        assert len(told) == 1 and MAC in told[0][2] + told[0][3] and MAC_B in told[0][2] + told[0][3]


def test_the_codes_judged_are_the_ones_the_rule_names():
    from swirlagent import incidents
    inc = incidents.Incident("x-001", SRC, D, D)
    inc.codes = {"ids.severe": 5, "zeek.scan": 5}
    assert defense.fallback_codes_of(inc) == ("ids.severe", "zeek.scan")
    inc.codes = {"ids.severe": 5, "ids.spread": 5, "zeek.scan": 5}
    assert defense.fallback_codes_of(inc) == ("ids.severe", "ids.spread", "zeek.scan")
    assert defense.rule_signals(inc).endswith("(ids.severe, ids.spread, ids.scan)".replace("ids.scan", "zeek.scan"))
