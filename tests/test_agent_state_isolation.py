"""One test's agent memory must not reach the next one (tests/agent_state.py lists it, the autouse fixture empties it)."""
import pytest

from swirlagent import defense, device, incidents, notices, verdicts
from tests import agent_state


def test_every_module_level_variable_that_can_hold_state_is_classified():
    unlisted = sorted(agent_state.found() - agent_state.LISTED)
    assert not unlisted, (f"{unlisted}: a module-level variable that can hold state between two calls. A container a "
                          "run fills goes in tests/agent_state.py CLEARED (or OTHER with how to forget it); a table "
                          "that is only read goes in TABLES; a lock in LOCKS")


def test_every_listed_variable_still_exists_and_is_of_the_kind_it_is_listed_as():
    for path in agent_state.LISTED:
        assert path in agent_state.found(), f"{path} is listed but is no longer a module-level variable"
    for path in agent_state.CLEARED:
        assert hasattr(agent_state._get(path), "clear"), path


def test_forget_empties_what_a_run_leaves(monkeypatch):
    device._CONFLICT["192.0.2.7"] = ("02:00:5e:00:53:01", "02:00:5e:00:53:02")
    device._UNANSWERED["192.0.2.7"] = 1.0
    device._NOTED["192.0.2.7"] = {}
    device._READ_AT["192.0.2.7"] = 1.0
    defense.REFUSED_HELD["x"] = 1
    defense._refused_overrides.add("RENEW_S")
    incidents.BANDS.append((1.0, 2.0))
    incidents.ARRIVED[1.0] = 2.0
    incidents.BIG.append(3.0)
    notices.LAST_REFUSAL[0] = "refused"
    verdicts._HOLD.v = "held"
    agent_state.forget()
    for path in agent_state.CLEARED:
        assert not agent_state._get(path), path
    assert notices.LAST_REFUSAL == [None] and getattr(verdicts._HOLD, "v", None) is None


def test_a_table_changed_by_a_test_is_found(monkeypatch):
    agent_state.remember_tables()
    monkeypatch.setitem(defense.DEFAULTS, "RENEW_S", 1)
    assert agent_state.changed_tables() == ["swirlagent.defense.DEFAULTS"]
    monkeypatch.undo()
    assert agent_state.changed_tables() == []


@pytest.mark.parametrize("name", ["_CONFLICT", "_UNANSWERED", "_NOTED", "_READ_AT", "REFUSED_HELD"])
def test_the_fixture_starts_every_test_with_the_agents_memory_empty(name):
    assert not getattr(device if name != "REFUSED_HELD" else defense, name)
    getattr(device if name != "REFUSED_HELD" else defense, name)["198.51.100.9"] = ("02:00:5e:00:53:01", "02:00:5e:00:53:02") if name == "_CONFLICT" else 1


def test_a_tests_own_clock_is_no_step_of_the_boxs(monkeypatch):
    import time

    from swirlagent import boxclock
    monkeypatch.setattr(time, "time", lambda: 1_000_000.0)
    assert boxclock.CLOCK.to_wall(1_000_000.0) == boxclock.CLOCK.from_wall(1_000_000.0) == 1_000_000.0
    assert abs(boxclock.CLOCK.now() - 1_000_000.0) < 0.5
