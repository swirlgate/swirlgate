"""What the agent keeps in module-level variables, and how a test starts from none of it.

The agent's modules hold per-process memory (addresses whose probe got no answer, MACs that two tables disagree
about, the firewall's clock steps, refused reports). A test that fills one of them leaves it for every later test
of the same process, and under `pytest -n` the neighbour is whichever test the worker took before: a failure that
comes and goes. `forget()` (the autouse fixture in conftest.py) empties all of it before and after each test, and
`tests/test_agent_state_isolation.py` fails when a module gains a variable of this kind that is not listed here.
A module of its own, because pytest loads conftest.py under another name than `tests.conftest`."""
import copy
import importlib
import pkgutil
import threading
from collections import deque

import swirlagent

# Containers a run fills: emptied with `.clear()`.
CLEARED = (
    "swirlagent.device._UNANSWERED", "swirlagent.device._NOTED", "swirlagent.device._READ_AT",
    "swirlagent.device._CONFLICT", "swirlagent.hold.REFUSED_HELD", "swirlagent.defense.REFUSED_HELD",
    "swirlagent.defense._refused_overrides",
    "swirlagent.incidents.BANDS", "swirlagent.incidents.ARRIVED", "swirlagent.incidents.BIG",
)

# Tables and regular expressions that are written once, at import. A test that changes one is a bug in the test (it
# patches with monkeypatch), and `forget()` says so when one differs from what the import made.
TABLES = (
    "swirlagent.checkup._NUMBERS", "swirlagent.checkup._KINDS", "swirlagent.checkup._COUNT_BEFORE",
    "swirlagent.checkup._COUNT_AFTER", "swirlagent.checkup._NONE_BEFORE", "swirlagent.defense._BREADTH_WORDS",
    "swirlagent.incidents._MAGNITUDE", "swirlagent.incidents._DISTINCT",
    "swirlagent.signals.DEFAULT_THRESHOLDS",
    "swirlagent.checkup.RANK", "swirlagent.checkup.PREFIX", "swirlagent.checkup.LABEL",
    "swirlagent.cli.COMMANDS", "swirlagent.cli.AS_AGENT",
    "swirlagent.defense.ARG_OF", "swirlagent.defense.VERB", "swirlagent.defense.DEFAULTS",
    "swirlagent.defense.CAUSE_WORDS", "swirlagent.defense.SPARED_WHY",
    "swirlagent.incident_report.VERB",
    "swirlagent.loop.DENY", "swirlagent.loop.TRIAGE_SCHEMA", "swirlagent.loop.SCHEMAS", "swirlagent.loop.TRIM",
    "swirlagent.loop.BUDGETS",
    "swirlagent.monitor.DEFAULTS", "swirlagent.words.RANK",
    "swirlagent.calibration.NOBODY",
)

# Objects that hold state of their own and have a way to forget it; the value is that way.
def _forget_refusal():
    from swirlagent import notices
    notices.LAST_REFUSAL[:] = [None]


def _forget_reports():
    from swirlagent import reports
    reports.reset()


def _forget_hold():
    from swirlagent import verdicts
    verdicts._HOLD.__dict__.clear()


def _forget_clock():
    """A test that puts its own clock in the place of `time.time` means one clock that never stepped. Against the
    kernel's boot time it would look like a step of years, and what the agent dates or drops by it would be wrong; a test
    of a step brings a BoxClock of its own."""
    import time

    from swirlagent import boxclock
    boxclock.CLOCK = boxclock.BoxClock(steady=lambda: time.time())


OTHER = {
    "swirlagent.boxclock.CLOCK": _forget_clock,
    "swirlagent.notices.LAST_REFUSAL": _forget_refusal,
    "swirlagent.reports._S": _forget_reports,
    "swirlagent.verdicts._HOLD": _forget_hold,
}

# A lock that is held only for the length of a call and free between two.
LOCKS = ("swirlagent.loop._LOCK",)

LISTED = set(CLEARED) | set(TABLES) | set(OTHER) | set(LOCKS)

_SNAPSHOT: dict[str, object] = {}


def _modules():
    for info in pkgutil.iter_modules(swirlagent.__path__):
        yield importlib.import_module(f"swirlagent.{info.name}")


def _get(path: str):
    module, _, name = path.rpartition(".")
    return getattr(importlib.import_module(module), name)


def is_state(value) -> bool:
    """A module-level value that can hold something between two calls."""
    if isinstance(value, (dict, list, set, deque, bytearray, threading.local)):
        return True
    owner = type(value).__module__ or ""
    return owner.startswith("swirlagent") and not isinstance(value, type) and not callable(value) \
        and not hasattr(value, "pattern")


def found() -> set[str]:
    """Every module-level variable of the agent's modules that `is_state`, by dotted name."""
    return {f"{m.__name__}.{k}" for m in _modules() for k, v in vars(m).items()
            if not k.startswith("__") and is_state(v)}


def remember_tables() -> None:
    for path in TABLES:
        if path not in _SNAPSHOT:
            _SNAPSHOT[path] = copy.deepcopy(_get(path))


def changed_tables() -> list[str]:
    return [p for p in TABLES if p in _SNAPSHOT and _get(p) != _SNAPSHOT[p]]


def forget() -> None:
    for path in CLEARED:
        _get(path).clear()
    for how in OTHER.values():
        how()
