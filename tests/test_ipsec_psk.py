"""`swirlgate ipsec-psk NAME` — the key from stdin or a prompt, never argv, never logged.

As a normal user the verb returns 2 before it touches stdin or shows a prompt (as every (root) verb does). As
root it writes /etc/swirlgate/ipsec/<name>.psk 0600, refuses a key shorter than 20 characters, keeps
a key that is already there unless --replace, and prints a generated key exactly once."""
import io
import stat

import pytest

from swirlgate import cli, ipsec_psk


@pytest.fixture
def as_root(monkeypatch, tmp_path):
    monkeypatch.setattr("os.geteuid", lambda: 0)
    real = cli.apply.Paths
    monkeypatch.setattr(cli.apply, "Paths", lambda: real(tmp_path))
    return tmp_path


# --- the module ---------------------------------------------------------------------------------

def test_a_key_is_written_0600_in_its_own_directory(as_root):
    ipsec_psk.set_psk(as_root, "office", "an-example-shared-key-long-enough")
    p = as_root / "etc/swirlgate/ipsec/office.psk"
    assert stat.S_IMODE(p.stat().st_mode) == 0o600
    assert stat.S_IMODE(p.parent.stat().st_mode) == 0o750
    assert p.read_text() == "an-example-shared-key-long-enough\n"


def test_a_short_key_is_refused(as_root):
    with pytest.raises(ipsec_psk.PskError):
        ipsec_psk.set_psk(as_root, "office", "short")
    assert not (as_root / "etc/swirlgate/ipsec/office.psk").exists()


def test_a_key_with_a_space_or_a_control_character_is_refused(as_root):
    for bad in ("two words here and long enough", "tab\there and long enough"):
        with pytest.raises(ipsec_psk.PskError):
            ipsec_psk.set_psk(as_root, "office", bad)


def test_a_bad_name_is_refused(as_root):
    for bad in ("Office", "office/x", "../evil", ""):
        with pytest.raises(ipsec_psk.PskError):
            ipsec_psk.set_psk(as_root, bad, "an-example-shared-key-long-enough")


def test_an_existing_key_is_kept(as_root):
    ipsec_psk.set_psk(as_root, "office", "the-first-key-long-enough-here")
    out = ipsec_psk.set_psk(as_root, "office", "a-second-key-long-enough!!")
    assert out["set"] is False and out["exists"] is True
    assert "already has a key" in out["why"]
    assert (as_root / "etc/swirlgate/ipsec/office.psk").read_text().startswith("the-first")
    assert ipsec_psk.set_psk(as_root, "office", "a-second-key-long-enough!!", replace=True)["set"]
    assert (as_root / "etc/swirlgate/ipsec/office.psk").read_text().startswith("a-second")


def test_a_generated_key_is_32_random_bytes_in_base64():
    keys = {ipsec_psk.generate() for _ in range(5)}
    assert len(keys) == 5
    for k in keys:
        assert len(k) == 44 and k.endswith("=")
        assert len(__import__("base64").b64decode(k)) == 32


def test_generate_stores_and_returns_the_key_once(as_root):
    out = ipsec_psk.generate_psk(as_root, "office")
    assert out["set"] and out["key"]
    assert (as_root / "etc/swirlgate/ipsec/office.psk").read_text().strip() == out["key"]
    again = ipsec_psk.generate_psk(as_root, "office")
    assert again["set"] is False and again["key"] is None
    assert (as_root / "etc/swirlgate/ipsec/office.psk").read_text().strip() == out["key"]


# --- the CLI ------------------------------------------------------------------------------------

class ForbiddenIO(io.StringIO):
    def readline(self, *a, **kw):
        raise AssertionError("stdin was read")

    def read(self, *a, **kw):
        raise AssertionError("stdin was read")

    def isatty(self):
        return False


def test_a_normal_user_is_turned_away_before_anything_is_read(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr("os.geteuid", lambda: 1000)
    monkeypatch.setattr("sys.stdin", ForbiddenIO("an-example-shared-key-long-enough\n"))
    import getpass
    monkeypatch.setattr(getpass, "getpass",
                        lambda *a, **kw: (_ for _ in ()).throw(AssertionError("a prompt was shown")))
    assert cli.main(["ipsec-psk", "office"]) == 2
    err = capsys.readouterr().err
    assert "sudo" in err and "ipsec-psk" in err
    assert not (tmp_path / "etc/swirlgate/ipsec").exists()


def test_the_key_comes_from_stdin_not_argv(as_root, monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO("an-example-shared-key-long-enough\n"))
    assert cli.main(["ipsec-psk", "office"]) == 0
    assert (as_root / "etc/swirlgate/ipsec/office.psk").read_text() == "an-example-shared-key-long-enough\n"
    out = capsys.readouterr().out
    assert "an-example-shared-key-long-enough" not in out        # never printed back
    assert "stored for office" in out


def test_a_prompt_is_used_on_a_terminal(as_root, monkeypatch, capsys):
    import getpass
    shown = []

    def fake(prompt):
        shown.append(prompt)
        return "an-example-shared-key-long-enough"
    monkeypatch.setattr(getpass, "getpass", fake)
    term = io.StringIO("")
    term.isatty = lambda: True
    monkeypatch.setattr("sys.stdin", term)
    assert cli.main(["ipsec-psk", "office"]) == 0
    assert shown and "office" in shown[0]


def test_too_short_a_key_is_refused_from_the_cli(as_root, monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO("short\n"))
    assert cli.main(["ipsec-psk", "office"]) == 2
    assert "ipsec-psk:" in capsys.readouterr().err
    assert not (as_root / "etc/swirlgate/ipsec/office.psk").exists()


def test_generate_prints_the_key_once(as_root, capsys):
    assert cli.main(["ipsec-psk", "office", "--generate"]) == 0
    cap = capsys.readouterr()
    key = cap.out.strip()
    assert key and len(key) == 44
    assert "not stored anywhere else" in cap.err
    assert (as_root / "etc/swirlgate/ipsec/office.psk").read_text().strip() == key


def test_generate_keeps_an_existing_key(as_root, monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO("the-first-key-long-enough-here\n"))
    cli.main(["ipsec-psk", "office"])
    assert cli.main(["ipsec-psk", "office", "--generate"]) == 2
    assert "already has a key" in capsys.readouterr().err
    assert (as_root / "etc/swirlgate/ipsec/office.psk").read_text().startswith("the-first")
    assert cli.main(["ipsec-psk", "office", "--generate", "--replace"]) == 0
    assert not (as_root / "etc/swirlgate/ipsec/office.psk").read_text().startswith("the-first")


def test_a_bad_name_is_refused_by_the_cli(as_root, monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO("an-example-shared-key-long-enough\n"))
    assert cli.main(["ipsec-psk", "Office"]) == 2
    assert "ipsec-psk:" in capsys.readouterr().err
