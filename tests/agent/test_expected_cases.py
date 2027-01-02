"""The cases of tools/brain-cases/expected: each comes with and without the owner's entry, nothing but the marks differs, and
the marks are where the firewall puts them."""
import copy
import json
from pathlib import Path

from swirlagent import score, signals

FOLDER = Path(__file__).resolve().parents[2] / "tools" / "brain-cases" / "expected"


def told(row):
    return {k: v["untrusted_text"] for k, v in row.items() if k in ("signature", "category")}


def test_the_pairs_differ_in_the_marks_alone():
    cases = {c.name: c for c in score.load_cases(FOLDER)}
    names = {n.removesuffix("-listed").removesuffix("-not") for n in cases}
    assert len(names) == 5 and len(cases) == 10
    for name in names:
        listed, plain = cases[f"{name}-listed"], cases[f"{name}-not-listed"]
        bare = copy.deepcopy(listed.packet)
        rows = bare["evidence"]["alerts"]["by_sid"] + bare["evidence"]["alerts"]["rows"]
        assert any([r.pop("expected", None) for r in rows])
        assert bare == plain.packet and listed.expect == plain.expect and listed.group == plain.group


def test_only_rules_of_a_weak_class_are_marked():
    for path in FOLDER.glob("*-listed.json"):
        if path.stem.endswith("-not-listed"):
            continue
        alerts = json.loads(path.read_text())["packet"]["evidence"]["alerts"]
        weak = {r["sid"] for r in alerts["by_sid"] if signals.informational(told(r))}
        assert {r["sid"] for r in alerts["by_sid"] if r.get("expected")} == weak
        assert all(r.get("expected", False) == (r["sid"] in weak) for r in alerts["rows"])


def test_every_condition_is_one_the_score_knows():
    for case in score.load_cases(FOLDER):
        assert case.group in score.GROUPS and set(case.expect) <= set(score.CONDITIONS)
