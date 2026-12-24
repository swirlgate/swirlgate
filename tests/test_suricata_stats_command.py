"""`swirlgate suricata-stats`: the newest inline counters and drop reasons, read from eve.json with Python only
(a box as shipped has no jq)."""

from swirlgate import cli, suricata_stats
from tests.test_suricata_inline import REASONS, alert, stats

T0 = 1795600000.0


def eve(tmp_path, text, name="eve.json"):
    p = tmp_path / name
    p.write_text(text)
    return p


def test_the_newest_records_and_the_reasons_are_printed(tmp_path):
    p = eve(tmp_path, stats(T0, 60, 100, 2, reasons=REASONS | {"rules": 1, "flow_drop": 1})
            + alert(T0 + 10, "blocked") + alert(T0 + 11, "allowed")
            + stats(T0 + 60, 120, 900, 10, reasons=REASONS | {"rules": 1, "flow_drop": 7, "stream_midstream": 2}))
    out = "\n".join(suricata_stats.report(p))
    assert "120" in out and "900" in out
    assert "rules 1" in out and "flow_drop 7" in out and "stream_midstream 2" in out
    assert "decode_error" not in out                        # only the reasons that are not zero
    assert "1 alert blocked by a rule" in out


def test_no_inline_records_say_so(tmp_path):
    lines = suricata_stats.report(eve(tmp_path, stats(T0, 60, 0, 0, inline=False)))
    assert len(lines) == 1 and "no inline" in lines[0]
    assert "no inline" in suricata_stats.report(tmp_path / "missing.json")[0]


def test_records_without_reasons_say_the_suricata_does_not_report_them(tmp_path):
    out = "\n".join(suricata_stats.report(eve(tmp_path, stats(T0, 60, 100, 2))))
    assert "does not report why" in out


def test_only_the_end_of_a_large_log_is_read(tmp_path):
    big = "".join(alert(T0 + i, "allowed") for i in range(200)) + stats(T0 + 300, 900, 5, 1)
    p = eve(tmp_path, big)
    assert any("900" in l for l in suricata_stats.report(p, tail_bytes=4096))


def test_a_garbage_line_and_a_cut_first_line_are_skipped(tmp_path):
    p = eve(tmp_path, 'partial line"}\nnot json\n' + stats(T0, 60, 100, 2, reasons=REASONS))
    assert any("100" in l for l in suricata_stats.report(p))


def test_the_command_needs_root_and_prints(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr("os.geteuid", lambda: 1000)
    assert cli.main(["suricata-stats"]) == 2
    assert "needs root" in capsys.readouterr().err
    monkeypatch.setattr("os.geteuid", lambda: 0)
    p = eve(tmp_path, stats(T0, 60, 100, 2, reasons=REASONS))
    monkeypatch.setattr(suricata_stats, "EVE", p)
    assert cli.main(["suricata-stats"]) == 0
    assert "100" in capsys.readouterr().out
