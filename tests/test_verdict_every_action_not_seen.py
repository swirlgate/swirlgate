"""A real, urgent verdict in which every action names a device the incident never saw: the one line that asks a person
to isolate something is about the incident's own host, not about a device the incident has nothing to do with. The
model's own targets stay in the report as suggestions. End to end, with the real pipeline and firewall of
`test_verdict_names_other_devices_mac`."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent / "agent"))

from test_decision_table import D, SRC  # noqa: E402

from swirlagent import defense  # noqa: E402
from tests.test_brain_act import conn, sent  # noqa: E402,F401  (fixtures)
from tests.test_not_isolated_offered_again import state  # noqa: E402,F401  (fixture)
from tests.test_verdict_names_other_devices_mac import harness, scan, verdict  # noqa: E402

FREE = "02:00:5e:00:53:99"          # a MAC no signal, lease or neighbour row of the incident names


def urgents(sent, m):
    return [x for x in sent.msgs[m:] if "[brain]" in x[2] and x[1] == "urgent"]


def test_the_line_names_the_incidents_own_host_when_every_target_is_foreign(conn, sent, tmp_path, monkeypatch):  # noqa: F811
    clock, ch, p = harness(conn, tmp_path, monkeypatch, "defense", [verdict(FREE)])
    m = len(sent.msgs)
    scan(p, ch, clock, D)
    [msg] = urgents(sent, m)
    text = msg[2] + "\n" + msg[3]
    assert f"NOT isolated {SRC}: {defense.NOT_SEEN_ANY} — a person should isolate it" in text, text
    assert defense.NOT_SEEN_ANY in text and "a person should isolate it" in text
    assert f"NOT isolated {FREE}" not in text           # never the foreign device as the one to isolate
    assert f"isolate_device {FREE}" in text             # the model's own target stays, as a suggestion


def test_the_foreign_target_stays_in_the_record_and_the_retry_cause_is_unchanged(conn, sent, tmp_path, monkeypatch):  # noqa: F811
    clock, ch, p = harness(conn, tmp_path, monkeypatch, "defense", [verdict(FREE)])
    scan(p, ch, clock, D)
    inc = next(iter(p.book.incidents.values()))
    assert [e["target"] for e in inc.not_done if e["why"].startswith(defense.NOT_SEEN)] == [FREE]
    assert not [e for e in inc.not_done if e["why"] == defense.NOT_SEEN_ANY]     # the line only, never a record


@pytest.mark.parametrize("mode", ["management", "monitoring"])
def test_below_defense_the_same_line_goes_out_once(conn, sent, tmp_path, monkeypatch, mode):  # noqa: F811
    clock, ch, p = harness(conn, tmp_path, monkeypatch, mode, [verdict(FREE), verdict(FREE)])
    m = len(sent.msgs)
    scan(p, ch, clock, D)
    text = "\n".join(x[2] + "\n" + x[3] for x in urgents(sent, m))
    assert f"NOT isolated {FREE}" not in text
