"""The agent doctor's reference page is made from the code (tools/gen_docs.py), like the firewall's.

Every check `swirlagent doctor` can print has an entry in tools/agent-doctor-checks.toml and nothing else does,
the committed page is what the generator writes now, and the site's navigation lists it."""
import importlib.util
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("gen_docs", ROOT / "tools" / "gen_docs.py")
gen_docs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gen_docs)


def test_every_agent_doctor_check_is_described_and_nothing_else():
    names = gen_docs.agent_doctor_names()
    described = tomllib.loads(gen_docs.AGENT_DOCTOR_FILE.read_text())
    assert set(names) == set(described), (set(names) - set(described), set(described) - set(names))
    assert names == ["pairing", "channel", "unit", "listen", "routes", "ssh", "sudo", "updates", "agent-updates", "disk", "model", "clock"]
    for name, text in described.items():
        assert set(text) == {"what", "why", "fix"}, name


def test_the_committed_page_is_up_to_date_and_in_the_nav():
    assert gen_docs.AGENT_DOCTOR_PAGE.read_text() == gen_docs.agent_doctor_page(), \
        "agent-doctor.md is stale: run python3 tools/gen_docs.py"
    with (ROOT / "zensical.toml").open("rb") as f:
        nav = tomllib.load(f)["project"]["nav"]
    reference = next(item["Reference"] for item in nav if "Reference" in item)
    assert {"Brain health checks (agent doctor)": "reference/agent-doctor.md"} in reference


def test_the_page_links_to_the_guides_hardening_section():
    page = gen_docs.agent_doctor_page()
    assert "../guides/brain.md#hardening-the-brain" in page
    assert "## Hardening the brain" in (ROOT / "docs" / "guides" / "brain.md").read_text()
