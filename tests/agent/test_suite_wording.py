"""The bench's `brain-agent` suite looks for sentences the agent writes. Here the agent writes them, for the suite's own
scenarios, and each pattern is one the suite uses: a sentence that changes fails here, not on the bench."""
import json
import re
from pathlib import Path

import pytest
from pipeline_fakes import MS, Scripted
from test_decision_table import Fw, NOW

from swirlagent import checkup, incident_report, incidents, reports
from swirlagent.calibration import Owner
from swirlagent.pipeline import Pipeline
from swirlagent.signals import Poll, Signal

BENCH = (Path(__file__).parents[1] / "vm" / "bench.sh").read_text()
HOST, MAC = "192.168.30.10", "02:00:00:00:30:01"
REPORT = {"title": "BENCH-REPORT: defense is over", "timeline": ["BENCH-TIMELINE"], "done": ["BENCH-DONE"], "open": [],
          "for_a_person": ["BENCH-PERSON"]}


@pytest.fixture(autouse=True)
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))
    reports.reset()
    yield
    reports.reset()


def used(pattern):
    assert pattern in BENCH, pattern
    return pattern


def play(mode, severity, wants, protected=()):
    """One incident of ids.spread from HOST; the model answers as the suite's fake one does."""
    acts = [{"kind": "isolate_device", "target": MAC, "minutes": 30, "reason": "BENCH-ACT: it scans"}] if wants == "defense" else []
    model = Scripted(answers={"triage": {"verdict": "real", "severity": severity, "summary": "BENCH-TRIAGE", "reasons": [],
                                         "mode": wants, "actions": acts}, "incident_report": REPORT})
    ms = MS(model, True, "act")
    ms.owner = Owner.from_config({"protected": list(protected), "testers": []})
    fw = Fw(mode, "brain:test", NOW - 5000)
    fw.results["leases"] = {"leases": [{"ip": HOST, "mac": MAC, "hostname": "x"}], "untrusted": ["leases[].hostname"]}
    p = Pipeline(ms, book=incidents.Book(), save=False)
    p.book.add([Signal("ids.spread", HOST, 5, {"inside_targets": 10}, at=NOW - 5)], NOW - 3)
    for at in (NOW, NOW + 30):
        fw.clock = at
        p.on_poll(fw, Poll(at - 10, fw.mode, {}, frozenset()), Poll(at, fw.mode, {}, frozenset()))
    return fw, model, next(iter(p.book.incidents.values()))


def test_the_mode_s_reason():
    fw, *_ = play("management", "warn", "monitoring")
    assert re.search(used(r"^[0-9]{8}-[0-9]{3}: the model.s verdict \(real, warn\)$"), fw.told("mode_set")[0]["reason"])


def test_the_isolation_s_reason_and_the_end_report():
    fw, model, inc = play("management", "urgent", "defense")
    line = "brain:bench-brain " + fw.told("isolate_device")[0]["reason"]
    assert re.search(used(r"^brain:bench-brain [0-9]{8}-[0-9]{3}: the model.s verdict$"), line)
    incident_report.run(fw, model, inc, NOW + 900)
    used("title LIKE 'Incident %: $IOTIP, defense report' AND body LIKE '%BENCH-TIMELINE%'")
    end = fw.told("report")[-1]
    assert re.fullmatch(f"Incident .*: {re.escape(HOST)}, defense report", end["title"]) and "BENCH-TIMELINE" in end["body"]


def test_the_protected_host_s_report():
    fw, *_ = play("defense", "urgent", "defense", protected=[MAC])
    used('"NOT isolated $HOMEMAC')
    assert fw.told("isolate_device") == []
    assert any(f"NOT isolated {MAC}" in r["body"] and used("it is on your protected list") in r["body"]
               for r in fw.told("report"))


def test_the_checkup_s_report_with_the_model_s_words():
    answer = json.loads(re.search(r"^ANSWER = (\{.*\})$", BENCH, re.M).group(1))
    findings = [checkup.Finding("urgent", f"unit.{i}", "swirlgate-logtrim.service failed") for i in range(3)]
    c = checkup.Checkup(findings)
    assert not checkup.contradicts(answer["summary"], findings)          # a summary with a count of its own is replaced
    lines = checkup.report_args(c, checkup.Delta([], [], False), answer)["body"].split("\n")
    assert lines[0].startswith("[urgent]")
    used("'^The model.s words (a suggestion'")
    at = next(i for i, ln in enumerate(lines) if ln.startswith("The model's words (a suggestion"))
    used(r"""'^Summary: \"BENCH-SUMMARY: the spare unit has failed'""")
    assert lines[at + 1].startswith('Summary: "BENCH-SUMMARY: the spare unit has failed')
    assert lines[-1].startswith('Do this first: "BENCH-STEP')
