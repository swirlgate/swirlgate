"""A person sets MONITORING between the brain's raise of defense and its put-back (the agent's own
hold: "not lowered: a person set monitoring …"). The line names the mode that runs ("Mode: monitoring stays, a
person set it"), on both paths, and the firewall path returns that mode."""
import pytest
from test_decision_table import D, SRC
from test_decision_and_clock_cases import severe

from swirlagent import backstop, defense, incidents, verdicts


@pytest.mark.parametrize("person", ["monitoring", "management", "defense"])
def test_the_firewall_paths_put_back_names_the_mode_a_person_set(monkeypatch, person):
    monkeypatch.setattr(verdicts, "_mode_set", lambda ch, mode, why: f"{verdicts.LOWER_HELD}a person set {person} (admin)")
    book = incidents.Book()
    [inc] = book.add([severe(SRC, D - 5, targets=("192.168.10.20",), count=8)], D - 3)
    got: list = []
    mode = backstop._put_back(object(), inc, "management", D, "a declared tester", got, whose="the verdict's")
    assert got == ["person"] and mode == person
    line = defense.put_back_line(defense.PutBack("tester", "person", mode, 0), SRC, "the firewall refused its isolate")
    assert line.startswith(f"Mode: {person} stays, a person set it: ")
    assert f"{person} stays, a person set it" in inc.log[-1]["what"]


def test_the_person_mode_is_read_from_the_hold_and_defense_when_unsaid():
    assert defense.person_set_mode(f"{verdicts.LOWER_HELD}a person set monitoring (admin)") == "monitoring"
    assert defense.person_set_mode(f"{verdicts.LOWER_HELD}incident 1 still needs defense") == "defense"
    assert defense.person_set_mode(None) == "defense"
