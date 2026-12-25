from pathlib import Path

import pytest

from swirlgate import config
from swirlgate.addons import ai as _ai
from tests.ai_switch import AI

ROOT = Path(__file__).resolve().parent.parent
EXAMPLE = ROOT / "tests" / "fixtures" / "reference.toml"


AGENT_UID = 64990                # the brain's agent in the tests: this machine has no such user


@pytest.fixture(autouse=True)
def _agent_user(monkeypatch):
    """The box has the agent's user; the tests of who may use the agent's socket say otherwise."""
    from swirlgate import brain_local
    monkeypatch.setattr(brain_local, "agent_uid", lambda: AGENT_UID)


@pytest.fixture
def home() -> config.Config:
    cfg, errors = config.load(EXAMPLE)
    assert errors == []
    return cfg


@pytest.fixture(autouse=True)
def _clock_not_synchronised(monkeypatch):
    """The ledger of timed actions takes the time a box was off off its actions only at a look at which the clock is set
    by a time source; whatever this machine's clock is, the tests start with one that is not, and the tests of the
    downtime say when it is (`actions._synced`)."""
    from swirlgate import actions
    monkeypatch.setattr(actions, "_synced", lambda: False)


@pytest.fixture(autouse=True)
def _any_console_host(monkeypatch):
    """The console tests ask under whatever name their client has; the Host check has its own tests
    (test_web_hostcheck.py), which switch the escape off."""
    monkeypatch.setenv("SWIRLGATE_CONSOLE_ANY_HOST", "1")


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
def addon_files(monkeypatch):
    """Suricata, Zeek, CrowdSec, OpenVPN and Unbound are on the box in every test; the tests of the refusal name what is
    missing (`addon_files.missing = {"zeek"}`)."""
    from swirlgate.addons import needs
    from tests.ai_switch import ADDON_FILES
    ADDON_FILES.missing = set()
    monkeypatch.setattr(needs, "installed", lambda name, root=Path("/"): name not in ADDON_FILES.missing)
    yield ADDON_FILES
    ADDON_FILES.missing = set()


@pytest.fixture(autouse=True)
def _no_dns_for_the_proxys_names(monkeypatch):
    """The doctor and the upgrade notice resolve the update proxy's names; in tests nothing resolves unless a test
    says what (monkeypatch brain_proxy.resolve_v4)."""
    from swirlgate.modules import brain_proxy
    monkeypatch.setattr(brain_proxy, "resolve_v4", lambda host: [])


@pytest.fixture(autouse=True)
def agent_user(monkeypatch):
    """The brain agent's user has the same number on every machine the tests run on; a test of a box without the user
    sets it to None."""
    from swirlgate import brain_egress
    monkeypatch.setattr(brain_egress, "agent_uid", lambda: 990)


def pytest_configure(config):
    config.addinivalue_line("markers", "real_device_lookup: the test needs actions.device_addresses as it is")


@pytest.fixture(autouse=True)
def _devices_the_firewall_has_seen(request, monkeypatch):
    """A MAC the tests isolate is a device the firewall has seen, at an address outside any list a test protects
    (the real helper reads the leases, the `[[host]]` entries and the neighbour table). The lookup itself is
    tested with the marker `real_device_lookup`, which leaves it alone."""
    if request.node.get_closest_marker("real_device_lookup") is None:
        from swirlgate import actions
        monkeypatch.setattr(actions, "device_addresses", lambda mac, cfg, root, run: {"100.64.0.250"})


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


@pytest.fixture(scope="session")
def built_docs(tmp_path_factory) -> Path:
    """The documentation site as `zensical build` makes it, built once per process from the tree's own sources
    into a directory of its own. The repository's `site/` is a build product that `make docs` deletes and
    rewrites, so a test never reads it. Skipped, with the reason, where the docs generator is not installed."""
    import shutil
    import subprocess
    exe = ROOT / ".venv-docs" / "bin" / "zensical"
    found = str(exe) if exe.is_file() else shutil.which("zensical")
    if found is None:
        pytest.skip("the docs generator (zensical) is not installed: `make docs` creates .venv-docs")
    project = tmp_path_factory.mktemp("docs-project")
    shutil.copytree(ROOT / "docs", project / "docs")
    shutil.copytree(ROOT / "tools" / "docs-theme", project / "tools" / "docs-theme")
    shutil.copy(ROOT / "zensical.toml", project / "zensical.toml")
    done = subprocess.run([found, "build", "--clean"], cwd=project, capture_output=True, text=True, timeout=300)
    assert done.returncode == 0, done.stdout + done.stderr
    return project / "site"


def name_rows(conn, now=None):
    """Make the ledger's directly inserted rows known to the look as a version that wrote its own record would have:
    each row not yet named has its time read from the wall clock (`now`), once, and is marked over when that has
    passed."""
    import time as _time
    from swirlgate import actions
    now = _time.time() if now is None else now
    tick = actions._tick(conn)
    named = set(tick.get("left", {})) | set(tick.get("ended", ()))
    adopt, end = {}, set()
    for r in conn.execute("SELECT id, created_at, expires_at FROM actions WHERE released_at IS NULL"):
        key = actions._key(r)
        if key not in named:
            (adopt.__setitem__(key, r["expires_at"] - now) if r["expires_at"] > now else end.add(key))
    actions._note(conn, now, None, None, False, adopt, end)
