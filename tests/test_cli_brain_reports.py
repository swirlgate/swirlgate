"""`swirlgate brain reports` and `swirlgate brain report ID`: what the brain's `report` tool stored, read from
a shell. Read only, and the same rows the page Brain → Reports shows."""
import time

import pytest

from swirlgate import brain_reports, db
from tests.test_brain import cli_box  # noqa: F401

NOW = int(time.time())


@pytest.fixture
def reports(cli_box):
    cli, state = cli_box
    c = db.connect(state)
    ids = {}
    for key, kind, severity, title, body, incident, at in (
            ("check", "checkup", "info", "Checkup: all quiet", "Nothing to do.\nSecond line.", None, NOW - 7200),
            ("inc", "incident", "urgent", "Incident 20261201-1: 192.0.2.7 scanned the lab", "A sweep.", "20261201-1", NOW - 3600),
            ("note", "note", "warn", "A note", "Body.", None, NOW - 60)):
        ids[key] = brain_reports.add(c, kind=kind, severity=severity, title=title, body=body, incident=incident,
                                     actor="brain:test", now=at)
    c.close()
    return cli, state, ids


def test_the_listing_is_newest_first_one_line_each(reports, capsys):
    cli, state, ids = reports
    assert cli.main(["brain", "reports"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == 3
    assert [int(l.split()[0]) for l in lines] == [ids["note"], ids["inc"], ids["check"]]
    assert "warn" in lines[0] and "note" in lines[0] and lines[0].endswith("A note")
    assert "urgent" in lines[1] and lines[1].endswith("scanned the lab  [20261201-1]")
    assert time.strftime("%Y-%m-%d", time.localtime(NOW - 3600)) in lines[1]


def test_limit_and_kind_narrow_the_listing(reports, capsys):
    cli, state, ids = reports
    assert cli.main(["brain", "reports", "--limit", "1"]) == 0
    assert len(capsys.readouterr().out.splitlines()) == 1
    assert cli.main(["brain", "reports", "--kind", "incident"]) == 0
    [line] = capsys.readouterr().out.splitlines()
    assert int(line.split()[0]) == ids["inc"]
    assert cli.main(["brain", "reports", "--kind", "digest"]) == 0
    cap = capsys.readouterr()
    assert cap.out == "" and "no reports of kind digest" in cap.err


@pytest.mark.parametrize("limit", ["0", "201", "-3"])
def test_a_limit_outside_what_is_kept_is_refused(reports, capsys, limit):
    cli, *_ = reports
    assert cli.main(["brain", "reports", "--limit", limit]) == 2
    assert "--limit: 1-200" in capsys.readouterr().err


def test_one_report_in_full(reports, capsys):
    cli, state, ids = reports
    assert cli.main(["brain", "report", str(ids["check"])]) == 0
    out = capsys.readouterr().out
    head, _, body = out.partition("\n\n")
    assert head.splitlines()[0] == f"report {ids['check']}: Checkup: all quiet"
    assert "checkup  info  by brain:test" in head.splitlines()[1] and "incident" not in head.splitlines()[1].split("by")[1]
    assert body == "Nothing to do.\nSecond line.\n"


def test_an_incident_report_names_its_incident(reports, capsys):
    cli, state, ids = reports
    assert cli.main(["brain", "report", str(ids["inc"])]) == 0
    assert "incident 20261201-1" in capsys.readouterr().out.splitlines()[1]


def test_a_report_that_is_not_there_or_has_no_id_is_refused(reports, capsys):
    cli, *_ = reports
    assert cli.main(["brain", "report", "9999"]) == 2 and "no report 9999" in capsys.readouterr().err
    assert cli.main(["brain", "report"]) == 2 and "needs a report id" in capsys.readouterr().err
    assert cli.main(["brain", "reports", "5"]) == 2 and "takes no id" in capsys.readouterr().err


def test_no_reports_is_said_and_is_not_an_error(cli_box, capsys):
    cli, _ = cli_box
    assert cli.main(["brain", "reports"]) == 0
    cap = capsys.readouterr()
    assert cap.out == "" and "no reports" in cap.err


def test_what_an_old_row_carries_never_reaches_the_terminal(reports, capsys):
    """The tool strips control characters when it stores; a row from before that, or edited by hand, is
    stripped again on the way out."""
    cli, state, ids = reports
    c = db.connect(state)
    c.execute("UPDATE brain_reports SET title = ?, body = ? WHERE id = ?",
              ("evil\x1b[2Jtitle", "line\x1b]0;x\x07end", ids["note"]))
    c.commit()
    c.close()
    assert cli.main(["brain", "reports"]) == 0 and cli.main(["brain", "report", str(ids["note"])]) == 0
    out = capsys.readouterr().out
    assert "\x1b" not in out and "\x07" not in out and "evil[2Jtitle" in out


def test_it_reads_and_changes_nothing(reports):
    cli, state, ids = reports
    c = db.connect(state)
    before = [tuple(r) for r in c.execute("SELECT * FROM brain_reports")], c.execute("SELECT COUNT(*) FROM audit").fetchone()[0]
    c.close()
    cli.main(["brain", "reports"])
    cli.main(["brain", "report", str(ids["inc"])])
    c = db.connect(state)
    assert ([tuple(r) for r in c.execute("SELECT * FROM brain_reports")],
            c.execute("SELECT COUNT(*) FROM audit").fetchone()[0]) == before
    c.close()


def test_it_needs_root_like_the_other_brain_verbs(reports, monkeypatch, capsys):
    cli, *_ = reports
    monkeypatch.setattr(cli.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(cli, "_is_console_user", lambda: False)
    assert cli.main(["brain", "reports"]) == 2 and "swirlgate brain reports needs root" in capsys.readouterr().err
