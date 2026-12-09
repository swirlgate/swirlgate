"""The clock-step state the pipeline keeps in module globals is cleared before every
agent test, so no test sees another's bands, arrivals or large steps (an order-dependent failure otherwise)."""
import pytest

from swirlagent import incidents


@pytest.fixture(autouse=True)
def _clean_clock_step_state():
    incidents.BANDS.clear()
    incidents.ARRIVED.clear()
    incidents.BIG.clear()
    yield
