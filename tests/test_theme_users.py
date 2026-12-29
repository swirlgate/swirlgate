"""The users table's `theme` column — migration, read and write.

A new migration (never an edit of an old one), the column defaults to 'auto' for
users that already exist, set_theme reads back, and an unknown value is refused.
"""
import sqlite3

import pytest

from swirlgate import db, users

PASSWORD = "correct horse battery"


def _db_before_the_theme(tmp_path, with_user: bool):
    """A state DB as a box had it before: every migration up to (not including) `theme`."""
    import sqlite3
    conn = sqlite3.connect(tmp_path / "swirlgate.db", isolation_level=None)
    upto = next(i for i, s in enumerate(db.MIGRATIONS) if "ADD COLUMN theme" in s)
    for i, script in enumerate(db.MIGRATIONS[:upto], start=1):
        for statement in filter(str.strip, script.split(";")):
            conn.execute(statement)
        conn.execute(f"PRAGMA user_version = {i}")
    if with_user:
        conn.execute("INSERT INTO users (username, password_hash, role, created_at) "
                     "VALUES ('owner', 'x', 'admin', 0)")
    conn.close()


def test_an_existing_user_gets_auto_when_the_db_is_upgraded(tmp_path):
    _db_before_the_theme(tmp_path, with_user=True)
    conn = db.connect(tmp_path)
    row = conn.execute("SELECT theme FROM users WHERE username = 'owner'").fetchone()
    assert row["theme"] == "auto"


def test_a_new_user_starts_at_auto(tmp_path):
    conn = db.connect(tmp_path)
    user_id = users.create_first_admin(conn, "admin", PASSWORD)
    row = conn.execute("SELECT theme FROM users WHERE id = ?", (user_id,)).fetchone()
    assert row["theme"] == "auto"


def test_set_theme_is_read_back_by_the_session(tmp_path):
    conn = db.connect(tmp_path)
    users.create_first_admin(conn, "admin", PASSWORD)
    user = users.authenticate(conn, "admin", PASSWORD)
    assert user.theme == "auto"
    token = users.start_session(conn, user)
    users.set_theme(conn, user.id, "light")
    assert users.session_for(conn, token).user.theme == "light"
    users.set_theme(conn, user.id, "dark")
    assert users.authenticate(conn, "admin", PASSWORD).theme == "dark"


def test_set_theme_refuses_an_unknown_value(tmp_path):
    conn = db.connect(tmp_path)
    user_id = users.create_first_admin(conn, "admin", PASSWORD)
    for bad in ("AUTO", "cyan", "", "auto; --"):
        with pytest.raises(users.UserError):
            users.set_theme(conn, user_id, bad)
    row = conn.execute("SELECT theme FROM users WHERE id = ?", (user_id,)).fetchone()
    assert row["theme"] == "auto"


def test_the_column_itself_rejects_an_unknown_value(tmp_path):
    """The CHECK is in the schema, so nothing can write a theme outside the listed words."""
    conn = db.connect(tmp_path)
    user_id = users.create_first_admin(conn, "admin", PASSWORD)
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("UPDATE users SET theme = 'neon' WHERE id = ?", (user_id,))


def test_terminal_is_a_theme_a_user_can_pick(tmp_path):
    conn = db.connect(tmp_path)
    users.create_first_admin(conn, "admin", PASSWORD)
    user = users.authenticate(conn, "admin", PASSWORD)
    users.set_theme(conn, user.id, "terminal")
    assert users.authenticate(conn, "admin", PASSWORD).theme == "terminal"


def test_widening_the_list_keeps_each_choice_and_every_session(tmp_path):
    """A box whose column knew three words: after the upgrade each user still has their choice,
    nobody was signed out, and the column takes the fourth word."""
    conn = sqlite3.connect(tmp_path / "swirlgate.db", isolation_level=None)
    upto = next(i for i, s in enumerate(db.MIGRATIONS) if "theme_wide" in s)
    for i, script in enumerate(db.MIGRATIONS[:upto], start=1):
        for statement in filter(str.strip, script.split(";")):
            conn.execute(statement)
        conn.execute(f"PRAGMA user_version = {i}")
    for name, theme in (("owner", "light"), ("guest", "dark"), ("third", "auto")):
        conn.execute("INSERT INTO users (username, password_hash, role, created_at, theme) "
                     "VALUES (?, 'x', 'admin', 0, ?)", (name, theme))
    conn.execute("INSERT INTO sessions (token_hash, user_id, csrf, created_at, seen_at) "
                 "SELECT 'h', id, 'c', 0, 0 FROM users WHERE username = 'owner'")
    conn.close()

    conn = db.connect(tmp_path)
    themes = dict(conn.execute("SELECT username, theme FROM users").fetchall())
    assert themes == {"owner": "light", "guest": "dark", "third": "auto"}
    assert conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == 1
    conn.execute("UPDATE users SET theme = 'terminal' WHERE username = 'owner'")
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("UPDATE users SET theme = 'neon' WHERE username = 'owner'")
    columns = [row["name"] for row in conn.execute("PRAGMA table_info(users)")]
    assert "theme" in columns and "theme_wide" not in columns


def test_graphite_is_a_theme_a_user_can_pick(tmp_path):
    conn = db.connect(tmp_path)
    users.create_first_admin(conn, "admin", PASSWORD)
    user = users.authenticate(conn, "admin", PASSWORD)
    users.set_theme(conn, user.id, "graphite")
    assert users.authenticate(conn, "admin", PASSWORD).theme == "graphite"


def test_the_fifth_word_keeps_each_choice_and_every_session(tmp_path):
    """A box whose column knew four words: after the upgrade each user still has their choice,
    terminal among them, nobody was signed out, and the column takes the fifth word."""
    conn = sqlite3.connect(tmp_path / "swirlgate.db", isolation_level=None)
    upto = next(i for i, s in enumerate(db.MIGRATIONS) if "theme_next" in s)
    for i, script in enumerate(db.MIGRATIONS[:upto], start=1):
        for statement in filter(str.strip, script.split(";")):
            conn.execute(statement)
        conn.execute(f"PRAGMA user_version = {i}")
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("INSERT INTO users (username, password_hash, role, created_at, theme) "
                     "VALUES ('early', 'x', 'admin', 0, 'graphite')")
    for name, theme in (("owner", "terminal"), ("guest", "light"), ("third", "auto")):
        conn.execute("INSERT INTO users (username, password_hash, role, created_at, theme) "
                     "VALUES (?, 'x', 'admin', 0, ?)", (name, theme))
    conn.execute("INSERT INTO sessions (token_hash, user_id, csrf, created_at, seen_at) "
                 "SELECT 'h', id, 'c', 0, 0 FROM users WHERE username = 'owner'")
    conn.close()

    conn = db.connect(tmp_path)
    themes = dict(conn.execute("SELECT username, theme FROM users").fetchall())
    assert themes == {"owner": "terminal", "guest": "light", "third": "auto"}
    assert conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == 1
    conn.execute("UPDATE users SET theme = 'graphite' WHERE username = 'guest'")
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("UPDATE users SET theme = 'neon' WHERE username = 'owner'")
    columns = [row["name"] for row in conn.execute("PRAGMA table_info(users)")]
    assert "theme" in columns and "theme_next" not in columns
