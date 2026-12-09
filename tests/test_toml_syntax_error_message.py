"""`swirlgate validate` and `swirlgate apply` on a file with a TOML syntax error (a duplicated table)
ended in a raw `tomllib.TOMLDecodeError` traceback. Now one line naming the file, the line and the column, rc 2,
and nothing applied."""
import pytest

from swirlgate import apply, cli, config
from swirlgate.apply import Paths

DUPLICATE = '[system]\nhostname = "gw"\n\n[system]\ntimezone = "UTC"\n'


@pytest.mark.parametrize("verb", ["validate", "render"])
def test_a_syntax_error_is_one_line_with_file_line_and_column(tmp_path, capsys, verb):
    f = tmp_path / "s.toml"
    f.write_text(DUPLICATE)
    assert cli.main([verb, str(f)]) == 2
    err = capsys.readouterr().err
    assert "Traceback" not in err and len(err.strip().splitlines()) == 1
    assert err.startswith(f"{f}: line 4, column ") and "twice" in err and "nothing was applied" in err


def test_apply_says_the_same_and_applies_nothing(tmp_path, capsys, monkeypatch):
    f = tmp_path / "s.toml"
    f.write_text('[system]\nhostname = \n')
    called = []
    monkeypatch.setattr(apply, "apply", lambda *a, **k: called.append(a))
    assert cli.main(["apply", str(f)]) == 2
    err = capsys.readouterr().err
    assert err.startswith(f"{f}: line 2, column 12: ") and "TOML syntax" in err
    assert called == []


def test_a_missing_file_is_a_line_too(tmp_path, capsys):
    assert cli.main(["validate", str(tmp_path / "none.toml")]) == 2
    assert capsys.readouterr().err.startswith(f"cannot read {tmp_path / 'none.toml'}: ")


def test_the_console_path_gets_an_apply_error_not_a_traceback(tmp_path):
    p = Paths(tmp_path)
    p.running.parent.mkdir(parents=True)
    with pytest.raises(apply.ApplyError, match=r"^line 4, column \d+: .*twice.*nothing was applied"):
        apply.apply(DUPLICATE, p, run=lambda argv, **k: None)


def test_the_message_without_a_position():
    class E(ValueError):
        pass
    assert config.syntax_error(E("bad"), "x.toml") == "x.toml: bad (a TOML syntax error; nothing was applied)"
