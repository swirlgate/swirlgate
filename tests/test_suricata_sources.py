"""A paid Suricata source's secret code — the file, the root-helper verb, the CLI command."""
import io
import json
import subprocess

import pytest

from swirlgate import cli, priv, suricata_sources
from swirlgate.apply import Paths

CODE = "https://example.com/activate/AbC123"


class Runner:
    def __init__(self):
        self.calls = []

    def __call__(self, argv):
        self.calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, "", "")


# --- the file --------------------------------------------------------------------------------------------

def test_the_file_is_root_private_and_one_line(tmp_path):
    p = suricata_sources.write(tmp_path, "et/pro", CODE)
    assert p == tmp_path / "etc/swirlgate/sources/suricata/et_pro.secret"
    assert p.read_text() == CODE + "\n"
    assert p.stat().st_mode & 0o777 == 0o600
    assert suricata_sources.is_set("et/pro", tmp_path)


def test_the_name_of_the_file_follows_the_source(tmp_path):
    for name, base in (("et/pro", "et_pro"), ("scwx/ti", "scwx_ti"),
                       ("oisf/trafficid", "oisf_trafficid"), ("stamus/lateral", "stamus_lateral")):
        assert suricata_sources.path(name, tmp_path).name == base + ".secret"


@pytest.mark.parametrize("bad", ["ET/Pro", "et", "et/", "/pro", "et/pro extra", "", "et/pro/secret",
                                 "et pro", "../etc/x", "et/pro/"])
def test_a_source_name_the_config_would_refuse_is_refused(tmp_path, bad):
    with pytest.raises(suricata_sources.SecretError):
        suricata_sources.write(tmp_path, bad, CODE)
    assert list((tmp_path / "etc/swirlgate/sources/suricata").glob("*")) == [] \
        if (tmp_path / "etc/swirlgate/sources/suricata").is_dir() else True


@pytest.mark.parametrize("bad", ["", "with space", "line\nbreak", "tab\there", "şifre", "x" * 257,
                                 "back\\slash", "it's", "a'b"])
def test_a_code_that_could_break_the_helpers_quoting_is_refused(tmp_path, bad):
    with pytest.raises(suricata_sources.SecretError, match="printable characters"):
        suricata_sources.write(tmp_path, "et/pro", bad)
    assert not suricata_sources.is_set("et/pro", tmp_path)


def test_a_dollar_or_backtick_is_fine_because_the_helper_quotes_in_single_quotes(tmp_path):
    """The helper writes secret-code='…'; only a single quote or a backslash could get out of that,
    and those are refused above. A vendor code with a $ in it is stored as it stands."""
    for code in ("a$b", "a`b", "a;b", "a&b", "a=b"):
        assert suricata_sources.write(tmp_path, "et/pro", code).read_text() == code + "\n"


def test_the_answer_names_the_source_and_never_the_code(tmp_path):
    out = suricata_sources.set_secret(tmp_path, "scwx/ti", "K3yCode")
    assert out == {"set": True, "source": "scwx/ti"}
    assert "K3yCode" not in json.dumps(out)


# --- swirlgate-priv suricata-source-secret NAME ---------------------------------------------------------

def test_priv_takes_the_name_on_argv_and_the_code_from_stdin(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO(CODE + "\n"))
    assert priv.main(["suricata-source-secret", "et/pro"], paths=Paths(root=tmp_path), run=Runner()) == 0
    out = json.loads(capsys.readouterr().out)
    assert out == {"set": True, "source": "et/pro"} and CODE not in capsys.readouterr().out
    f = tmp_path / "etc/swirlgate/sources/suricata/et_pro.secret"
    assert f.read_text() == CODE + "\n" and f.stat().st_mode & 0o777 == 0o600


def test_priv_refuses_a_code_on_argv(tmp_path, monkeypatch, capsys):
    """The code is never an argument: not in `ps`, not in the sudo log."""
    monkeypatch.setattr("sys.stdin", io.StringIO(""))
    assert priv.main(["suricata-source-secret", "et/pro", CODE],
                     paths=Paths(root=tmp_path), run=Runner()) == 2
    assert "usage" not in capsys.readouterr().out      # usage goes to stderr, nothing to stdout
    assert not (tmp_path / "etc/swirlgate/sources/suricata/et_pro.secret").exists()


def test_priv_refuses_a_bad_name_or_a_bad_code_without_storing(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO(CODE + "\n"))
    assert priv.main(["suricata-source-secret", "ET/Pro"], paths=Paths(root=tmp_path), run=Runner()) == 2
    assert json.loads(capsys.readouterr().out)["error"] == \
        "a source name as suricata-update list-sources prints it (vendor/name, lower case)"
    monkeypatch.setattr("sys.stdin", io.StringIO("has a space\n"))
    assert priv.main(["suricata-source-secret", "et/pro"], paths=Paths(root=tmp_path), run=Runner()) == 2
    out = json.loads(capsys.readouterr().out)
    assert out["error"] == "1-256 printable characters, without a space, a quote or a backslash"
    assert CODE not in json.dumps(out)
    assert not suricata_sources.is_set("et/pro", tmp_path)


def test_the_verb_is_not_a_console_verb():
    """The console has no sources page, so it must not be able to store a code."""
    from swirlgate import privsock
    assert "suricata-source-secret" not in privsock.CONSOLE_VERBS
    assert "suricata-source-secret" in priv.__doc__


# --- swirlgate suricata-source-secret NAME --------------------------------------------------------------

def test_the_cli_reads_the_code_from_stdin_and_stores_it(monkeypatch, capsys):
    """The CLI hands the code to the same function swirlgate-priv does; the code is read from stdin
    and never printed back."""
    seen = []

    def fake_set(root, name, code):
        seen.append((str(root), name, code))
        return {"set": True, "source": name}
    monkeypatch.setattr(suricata_sources, "set_secret", fake_set)
    monkeypatch.setattr("sys.stdin", io.StringIO(CODE + "\n"))
    monkeypatch.setattr("os.geteuid", lambda: 0)     # the verb needs root; run past that check
    assert cli.main(["suricata-source-secret", "et/pro"]) == 0
    assert seen == [("/", "et/pro", CODE)]
    out = capsys.readouterr().out
    assert "et/pro" in out and CODE not in out


def test_the_cli_refuses_a_bad_name_without_reading_the_code(capsys, monkeypatch):
    monkeypatch.setattr("sys.stdin", io.StringIO(CODE + "\n"))
    monkeypatch.setattr("os.geteuid", lambda: 0)     # the verb needs root; run past that check
    assert cli.main(["suricata-source-secret", "ET/Pro"]) == 2
    err = capsys.readouterr().err
    assert "list-sources" in err and CODE not in err

