"""Wording of the messages. Real functions; the decision table's firewall fake (test_decision_table.py).
Addresses and MACs are invented."""
from __future__ import annotations

import json
import time

import pytest
from pipeline_fakes import Scripted
from test_decision_table import D, DST, ISOLATE, NOW, SRC, Fw
from test_put_back_record import quiet  # noqa: F401  (the fixture)
from test_decision_and_clock_cases import owner_ms, rnd, severe

from swirlagent import defense, incident_report, incidents
from swirlagent.channel import ToolRefused
from swirlagent.incidents import Incident
from swirlagent.pipeline import Pipeline

NOLEASE = "192.168.10.141"
WARN = {"verdict": "real", "severity": "warn", "summary": "It attacks.", "reasons": ["severe alerts"], "mode": "stay",
        "actions": []}


class Rec:
    def __init__(self):
        self.calls = []

    def call(self, tool, args=None):
        self.calls.append((tool, args))
        return {}


def test_the_end_report_is_a_warn_when_the_firewalls_own_not_done_told_the_owner():
    inc = Incident("20251203-010", SRC, D - 100, D - 10)
    inc.not_done = [{"kind": "isolate_device", "target": "02:00:5e:00:53:8c", "minutes": 30,
                     "why": defense.REFUSED_BY.format("limit") + ": the next is possible in 30 min"}]
    ch = Rec()
    incident_report.run(ch, None, inc, D)
    assert [a["severity"] for t, a in ch.calls if t == "report"] == ["warn"]


def _no_mac_rule():
    ch = Fw("defense", "brain:test", NOW - 5000)
    ch.results["leases"] = {"leases": []}
    p = Pipeline(owner_ms(Scripted(WARN), protected=(DST,)), book=incidents.Book(), save=False)
    p.book.add([severe(NOLEASE, D - 5, targets=(DST,), count=8)], D - 3)
    rnd(p, ch, D)
    return ch, p


def test_the_rules_note_says_wanted_to_act_when_nothing_started(quiet):
    ch, p = _no_mac_rule()
    inc = next(iter(p.book.incidents.values()))
    notes = [x["what"] for x in inc.log if "rule for attacks on protected hosts" in x["what"]]
    assert notes and all("wanted to act" in n for n in notes) and not [n for n in notes if " acted;" in n]


def test_no_model_looked_is_said_only_when_none_had(quiet):
    ch, p = _no_mac_rule()
    ch.results["leases"] = {"leases": [{"mac": "02:00:5e:00:53:8d", "ip": NOLEASE, "hostname": "x"}]}
    for k in range(1, 4):
        p.book.add([severe(NOLEASE, D + 60 * k - 5, targets=(DST,), count=8 + 10 * k)], D + 60 * k - 3)
        rnd(p, ch, D + 60 * k)
    inc = next(iter(p.book.incidents.values()))
    assert isinstance(inc.verdict, dict) and inc.verdict.get("verdict")        # the model had judged it
    later = [a["text"] for t, a in ch.calls if t == "notify"][1:]
    assert not [t for t in later if "No model looked at this" in t], later


@pytest.mark.parametrize("names, firewall_clause", [(["brain"], False), (["swirlgate"], True),
                                                     (["root", "swirlgate"], True)])
def test_the_user_names_fix_says_what_each_name_is_read_as(tmp_path, names, firewall_clause):
    from swirlgate import db, doctor
    c = db.connect(tmp_path / "var/lib/swirlgate/console")
    for n in names:
        c.execute("INSERT INTO users (username, password_hash, role, created_at) VALUES (?, 'x', 'admin', 0)", (n,))
    c.commit()
    c.close()
    check = doctor.check_user_names(tmp_path)
    assert ("the firewall's own change" in check.fix) is firewall_clause
    assert "rows look like the firewall's own" in check.fix


def test_the_timezone_fix_says_the_apply_must_be_confirmed(tmp_path):
    from swirlgate import doctor
    from tests.conftest import EXAMPLE
    (tmp_path / "etc/swirlgate").mkdir(parents=True)
    text = EXAMPLE.read_text()
    assert "[system]\n" in text
    (tmp_path / doctor.CONFIG_FILE).write_text(text.replace("[system]\n", '[system]\ntimezone = "Africa/Nairobi"\n', 1))
    (tmp_path / "etc/localtime").symlink_to("/usr/share/zoneinfo/Etc/UTC")
    check = doctor.check_timezone(tmp_path)
    assert check.level == "warn" and "the config says Africa/Nairobi" in check.detail
    assert "swirlgate confirm" in check.fix


def test_a_refusal_exactly_an_hour_after_the_counts_first_starts_a_new_count():
    """The hour's edge belongs to the next hour."""
    class Lim:
        calls = []

        def call(self, tool, args=None):
            self.calls.append((tool, args))
            if tool in ("isolate_device",):
                raise ToolRefused("the brain may start 1 actions an hour ([brain] actions_per_hour) and has started "
                                  "1: the next is possible in 10 min")
            return {"live": [], "recent": []} if tool == "actions" else {}
    d = defense.Defense()
    inc = Incident("20251203-011", SRC, D - 100, D - 10)
    now = D
    d.retries[inc.id] = {"kind": "isolate_device", "target": "02:00:5e:00:53:8c", "minutes": 30, "reason": "x",
                         "by": "calibration", "at": now, "tries": defense.RULE_RETRIES + 1, "refused_at": now - 600,
                         "since": now - defense.LIMIT_STOP_S}
    dec = defense.Decision(defense.Proposal("isolate_device", "02:00:5e:00:53:8c", 30, "x"))
    d._execute(Lim(), inc, dec, now, by="calibration")
    assert d.retries[inc.id]["tries"] == 1 and d.retries[inc.id]["since"] == now


def test_a_huge_integer_in_the_book_never_stops_the_agent(tmp_path):
    path = tmp_path / "incidents.json"
    path.write_text('{"incidents": [], "person_mode_at": 1' + "0" * 400 + "}")
    book = incidents.Book.load(path)
    assert book.incidents == {}
