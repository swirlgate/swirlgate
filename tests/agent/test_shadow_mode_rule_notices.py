"""In shadow mode (`may_enter` below defense) with the model off, the rule for attacks on protected hosts cannot
act and says so in one urgent ("NOT isolated …, a person should …", which says no model looked): no separate warn
"no model verdict" follows it for the same incident. A rule that acted keeps its report and warn
(tests/agent/test_backstop.py)."""
import pytest
from pipeline_fakes import MS
from test_verdict_with_default_grants import Firewall, attack

from swirlagent import incidents, reports
from swirlagent.calibration import Owner
from swirlagent.pipeline import Pipeline

NOW = 1_795_000_000.0
DST = "192.168.10.131"


@pytest.fixture(autouse=True)
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))
    reports.reset()
    yield
    reports.reset()


def test_shadow_mode_model_off_one_urgent_and_no_extra_no_model_verdict_warn():
    book = incidents.Book()
    [inc] = attack(book)
    ms = MS(None)
    ms.owner = Owner.from_config({"protected": [DST]})
    p = Pipeline(ms, book=book, save=False)
    ch = Firewall("management", may_enter="management")
    p._one(ch, inc, "management", NOW)
    told = ch.told("notify")
    assert [n["severity"] for n in told] == ["urgent"] and "NOT isolated" in told[0]["title"]
    assert not [n for n in told if "no model verdict" in n["title"]]
    assert any(r.get("incident") == inc.id for r in ch.told("report"))          # the report still goes
