"""Console account commands in swirlgate. They work on the console state directory
(SWIRLGATE_STATE_DIR, default /var/lib/swirlgate/console) and need no web dependencies."""
import pytest

from swirlgate import cli, db, passwords, setup_code, users


@pytest.fixture
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLGATE_STATE_DIR", str(tmp_path))
    return tmp_path


def test_setup_code_prints_and_creates(state, capsys):
    assert cli.main(["setup-code"]) == 0
    code = capsys.readouterr().out.strip()
    assert setup_code.check(state, code)


def test_setup_code_is_stable(state, capsys):
    cli.main(["setup-code"])
    first = capsys.readouterr().out
    cli.main(["setup-code"])
    assert capsys.readouterr().out == first


def test_setup_code_after_setup_is_refused(state, capsys):
    conn = db.connect(state)
    users.create_first_admin(conn, "admin", "correct horse battery")
    conn.close()
    assert cli.main(["setup-code"]) == 2
    assert "already set up" in capsys.readouterr().err


def test_users_lists_names_and_roles(state, capsys):
    conn = db.connect(state)
    users.create_first_admin(conn, "admin", "correct horse battery")
    users.create(conn, "eve", "correct horse battery", "viewer", actor="admin")
    conn.close()
    assert cli.main(["users"]) == 0
    out = capsys.readouterr().out.split("\n")
    assert "admin  admin" in out and "eve  viewer" in out


def test_reset_password_prints_a_new_one_and_ends_sessions(state, capsys):
    conn = db.connect(state)
    uid = users.create_first_admin(conn, "admin", "correct horse battery")
    token = users.start_session(conn, users.User(uid, "admin", "admin"))
    conn.close()
    assert cli.main(["reset-password", "admin"]) == 0
    new = capsys.readouterr().out.strip().splitlines()[-1]
    assert len(new) >= passwords.MIN_LENGTH
    conn = db.connect(state)
    assert users.authenticate(conn, "admin", new) is not None
    assert users.authenticate(conn, "admin", "correct horse battery") is None
    assert users.session_for(conn, token) is None
    row = conn.execute("SELECT actor, action, detail FROM audit ORDER BY id DESC LIMIT 1").fetchone()
    assert (row["actor"], row["action"], row["detail"]) == ("console", "user.password", "admin")


def test_reset_password_unknown_user(state, capsys):
    db.connect(state).close()
    assert cli.main(["reset-password", "nobody"]) == 2
    assert "no user" in capsys.readouterr().err


def test_an_unreadable_console_db_says_how_instead_of_a_traceback(tmp_path, monkeypatch, capsys):
    """A caller that cannot read the state directory is told to use sudo; no sqlite traceback."""
    from swirlgate import cli
    locked = tmp_path / "console"
    locked.mkdir(mode=0o000)
    monkeypatch.setenv("SWIRLGATE_STATE_DIR", str(locked))
    try:
        assert cli.main(["setup-code"]) == 2
    finally:
        locked.chmod(0o700)
    err = capsys.readouterr().err
    assert "sudo swirlgate setup-code" in err and "Traceback" not in err
