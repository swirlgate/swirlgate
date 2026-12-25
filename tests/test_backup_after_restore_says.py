"""`swirlgate backup --after-restore FILE` does two things and says what it did of each: the configuration's files get the
owner and mode they need on this box, and a confirmed copy that is not the restored one goes."""
import tarfile

import pytest

from swirlgate import backup, cli


@pytest.fixture
def after(tmp_path, monkeypatch, capsys):
    archive = tmp_path / "a.tar.gz"
    with tarfile.open(archive, "w:gz"):
        pass
    monkeypatch.setattr(cli, "_need_root", lambda cmd: True)

    def run(**done):
        monkeypatch.setattr(backup, "after_restore",
                            lambda root, members: {"copy_removed": False, "settled": [], "problems": []} | done)
        code = cli.main(["backup", "--after-restore", str(archive)])
        return code, *capsys.readouterr()
    return run


def test_it_names_each_file_it_changed_and_the_copy_it_removed(after):
    code, out, err = after(copy_removed=True, settled=["/etc/swirlgate/swirlgate.toml"])
    assert (code, err) == (0, "")
    assert out == ("/etc/swirlgate/swirlgate.toml: mode and owner set\n"
                   "the box's own confirmed copy was removed: the restored config is the confirmed one\n")


def test_it_says_so_when_there_was_nothing_to_do(after):
    code, out, _ = after()
    assert code == 0 and "already had their owner and mode" in out and "no confirmed copy to remove" in out


def test_a_file_that_could_not_be_settled_is_a_failure(after):
    code, out, err = after(problems=["/etc/swirlgate/swirlgate.toml: Read-only file system"])
    assert code == 1 and "already had" not in out
    assert err == "mode and owner not set: /etc/swirlgate/swirlgate.toml: Read-only file system\n"


def test_the_help_says_both(capsys):
    with pytest.raises(SystemExit):
        cli.main(["backup", "--help"])
    text = " ".join(capsys.readouterr().out.split())
    assert "owner and mode" in text and "what a rollback returns to" in text


def test_the_step_reports_what_it_changed(tmp_path):
    toml = tmp_path / "etc/swirlgate/swirlgate.toml"
    copy = tmp_path / "var/lib/swirlgate/confirmed.toml"
    for p in (toml, copy):
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("")
    toml.chmod(0o644)
    assert backup.after_restore(tmp_path, []) == {"copy_removed": True, "settled": ["/etc/swirlgate/swirlgate.toml"],
                                                  "problems": []}
    assert backup.after_restore(tmp_path, []) == {"copy_removed": False, "settled": [], "problems": []}
