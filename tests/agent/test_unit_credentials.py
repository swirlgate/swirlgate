"""The secrets systemd hands the agent's unit: read from $CREDENTIALS_DIRECTORY, nowhere else."""
import os

from swirlagent import paths


def test_a_credential_is_read_and_stripped(tmp_path, monkeypatch):
    (tmp_path / "token").write_text("abc123\n")
    monkeypatch.setenv("CREDENTIALS_DIRECTORY", str(tmp_path))
    assert paths.credential("token") == "abc123"


def test_no_directory_no_file_and_an_empty_file_are_all_no_credential(tmp_path, monkeypatch):
    monkeypatch.delenv("CREDENTIALS_DIRECTORY", raising=False)
    assert paths.credential("token") is None
    monkeypatch.setenv("CREDENTIALS_DIRECTORY", str(tmp_path))
    assert paths.credential("token") is None
    (tmp_path / "model.key").write_text("\n")
    assert paths.credential("model.key") is None


def test_a_name_cannot_leave_the_directory(tmp_path, monkeypatch):
    inside = tmp_path / "creds"
    inside.mkdir()
    (tmp_path / "outside").write_text("secret")
    monkeypatch.setenv("CREDENTIALS_DIRECTORY", str(inside))
    assert paths.credential("../outside") is None
    assert paths.credential("..") is None


def test_a_link_in_place_of_a_credential_is_not_followed(tmp_path, monkeypatch):
    (tmp_path / "elsewhere").write_text("secret")
    os.symlink(tmp_path / "elsewhere", tmp_path / "token")
    monkeypatch.setenv("CREDENTIALS_DIRECTORY", str(tmp_path))
    assert paths.credential("token") is None


def test_an_oversized_or_binary_credential_is_refused(tmp_path, monkeypatch):
    monkeypatch.setenv("CREDENTIALS_DIRECTORY", str(tmp_path))
    (tmp_path / "token").write_text("x" * (paths.CREDENTIAL_MAX + 1))
    assert paths.credential("token") is None
    (tmp_path / "token").write_bytes(b"\xff\xfe")
    assert paths.credential("token") is None
