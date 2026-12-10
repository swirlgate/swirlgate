from pathlib import Path

import pytest

from swirlgate import config
from swirlgate.addons import ai as _ai
from tests.ai_switch import AI

ROOT = Path(__file__).resolve().parent.parent
EXAMPLE = ROOT / "tests" / "fixtures" / "reference.toml"


@pytest.fixture
def home() -> config.Config:
    cfg, errors = config.load(EXAMPLE)
    assert errors == []
    return cfg


@pytest.fixture(autouse=True)
def ai_addon(monkeypatch):
    """The MCP and brain tests run with the AI add-on on; the tests of the off state switch it."""
    AI.on = True
    monkeypatch.setattr(_ai, "installed", lambda root=Path("/"): AI.on)
    yield AI
    AI.on = True


@pytest.fixture(autouse=True)
def _agent_apt_dir(tmp_path, monkeypatch):
    """The agent's apt fragments (80swirlagent-proxy, 52swirlagent-unattended-upgrades) never land in this
    machine's /etc/apt, whatever a test forgets to set."""
    monkeypatch.setenv("SWIRLAGENT_APT_CONF", str(tmp_path / "apt.conf.d"))


@pytest.fixture(autouse=True)
def squid(monkeypatch):
    """The brain's update proxy needs squid on the box; the direct-link tests run with it there,
    the tests of the refusal switch it off (`squid.on = False`)."""
    from swirlgate.modules import brain_proxy
    from tests.ai_switch import SQUID
    SQUID.on = True
    monkeypatch.setattr(brain_proxy, "squid_installed", lambda root=Path("/"): SQUID.on)
    yield SQUID
    SQUID.on = True


@pytest.fixture(autouse=True)
def _no_dns_for_the_proxys_names(monkeypatch):
    """The doctor and the upgrade notice resolve the update proxy's names; in tests nothing resolves unless a test
    says what (monkeypatch brain_proxy.resolve_v4)."""
    from swirlgate.modules import brain_proxy
    monkeypatch.setattr(brain_proxy, "resolve_v4", lambda host: [])


@pytest.fixture(autouse=True)
def _fresh_refusal_windows():
    """The brain's refusal throttle is in memory; one test's window must not hide another's rows."""
    from swirlgate import brain_act
    brain_act.reset()
    yield
    brain_act.reset()


@pytest.fixture(autouse=True)
def _fresh_report_queue():
    """The agent's report helper keeps refused reports and the hourly hold in memory: one test's must not leak."""
    from swirlagent import reports
    reports.reset()
    yield
    reports.reset()


@pytest.fixture(autouse=True)
def _neighbour_probes():
    """The console's probe limits live for the process; every test starts with none spent."""
    from swirlgate import mcp
    mcp._PROBES.clear()
    yield
    mcp._PROBES.clear()


@pytest.fixture(autouse=True)
def _agent_state():
    """Everything the agent's modules keep for the process (tests/agent_state.py) is empty when a test starts and
    when it ends."""
    from tests import agent_state
    agent_state.remember_tables()
    agent_state.forget()
    yield
    agent_state.forget()


@pytest.hookimpl(trylast=True)
def pytest_runtest_teardown(item, nextitem):
    """After every fixture is gone, monkeypatch's changes included: a table the agent only reads is as the import
    made it."""
    from tests import agent_state
    changed = agent_state.changed_tables()
    if changed:
        pytest.fail(f"the test changed what the import made (patch with monkeypatch): {changed}", pytrace=False)
