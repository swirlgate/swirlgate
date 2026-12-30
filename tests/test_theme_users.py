"""The users table's `theme` and `mode` columns — migrations, read and write.

A new migration each time (never an edit of an old one). A user that already exists gets the swirlgate
theme in the auto mode, set_appearance reads back, and an unknown value is refused.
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


def _db_up_to(tmp_path, marker: str):
    """A state DB as a box had it before the migration whose text holds `marker`."""
    conn = sqlite3.connect(tmp_path / "swirlgate.db", isolation_level=None)
    upto = next(i for i, s in enumerate(db.MIGRATIONS) if marker in s)
    for i, script in enumerate(db.MIGRATIONS[:upto], start=1):
        for statement in filter(str.strip, script.split(";")):
            conn.execute(statement)
        conn.execute(f"PRAGMA user_version = {i}")
    return conn


def _appearance(conn) -> dict:
    return {row["username"]: (row["theme"], row["mode"]) for row in conn.execute("SELECT username, theme, mode FROM users")}


def test_an_existing_user_gets_the_defaults_when_the_db_is_upgraded(tmp_path):
    _db_before_the_theme(tmp_path, with_user=True)
    conn = db.connect(tmp_path)
    assert _appearance(conn) == {"owner": ("swirlgate", "auto")}


def test_a_new_user_starts_at_swirlgate_and_auto(tmp_path):
    conn = db.connect(tmp_path)
    users.create_first_admin(conn, "admin", PASSWORD)
    assert _appearance(conn) == {"admin": ("swirlgate", "auto")}
    user = users.authenticate(conn, "admin", PASSWORD)
    assert (user.theme, user.mode) == ("swirlgate", "auto")


def test_set_appearance_is_read_back_by_the_session(tmp_path):
    conn = db.connect(tmp_path)
    users.create_first_admin(conn, "admin", PASSWORD)
    user = users.authenticate(conn, "admin", PASSWORD)
    token = users.start_session(conn, user)
    users.set_appearance(conn, user.id, mode="light")
    seen = users.session_for(conn, token).user
    assert (seen.theme, seen.mode) == ("swirlgate", "light")
    users.set_appearance(conn, user.id, theme="graphite")              # the mode is not given: it stays
    seen = users.authenticate(conn, "admin", PASSWORD)
    assert (seen.theme, seen.mode) == ("graphite", "light")
    users.set_appearance(conn, user.id, "terminal", "dark")
    seen = users.session_for(conn, token).user
    assert (seen.theme, seen.mode) == ("terminal", "dark")


def test_every_theme_takes_every_mode(tmp_path):
    conn = db.connect(tmp_path)
    user_id = users.create_first_admin(conn, "admin", PASSWORD)
    for theme in users.THEMES:
        for mode in users.MODES:
            users.set_appearance(conn, user_id, theme, mode)
            assert _appearance(conn) == {"admin": (theme, mode)}


def test_set_appearance_refuses_an_unknown_value_and_writes_nothing(tmp_path):
    conn = db.connect(tmp_path)
    user_id = users.create_first_admin(conn, "admin", PASSWORD)
    for bad in ("AUTO", "cyan", "", "auto; --", "light"):
        with pytest.raises(users.UserError, match="Theme: choose"):
            users.set_appearance(conn, user_id, theme=bad, mode="dark")    # a good mode beside it is not written either
    for bad in ("AUTO", "cyan", "", "graphite"):
        with pytest.raises(users.UserError, match="Mode: choose"):
            users.set_appearance(conn, user_id, theme="terminal", mode=bad)
    with pytest.raises(users.UserError, match="a theme or a mode"):
        users.set_appearance(conn, user_id)
    assert _appearance(conn) == {"admin": ("swirlgate", "auto")}


def test_the_columns_themselves_reject_an_unknown_value(tmp_path):
    """The CHECKs are in the schema, so nothing can write a word outside the two lists."""
    conn = db.connect(tmp_path)
    user_id = users.create_first_admin(conn, "admin", PASSWORD)
    for column, bad in (("theme", "neon"), ("theme", "light"), ("mode", "neon"), ("mode", "terminal")):
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(f"UPDATE users SET {column} = ? WHERE id = ?", (bad, user_id))


def test_a_box_from_the_three_word_column_keeps_each_choice_and_every_session(tmp_path):
    """A box whose one column holds auto, light or dark: the upgrade leaves each user the page they had and
    signs nobody out."""
    conn = _db_up_to(tmp_path, "theme_wide")
    for name, theme in (("owner", "light"), ("guest", "dark"), ("third", "auto")):
        conn.execute("INSERT INTO users (username, password_hash, role, created_at, theme) "
                     "VALUES (?, 'x', 'admin', 0, ?)", (name, theme))
    conn.execute("INSERT INTO sessions (token_hash, user_id, csrf, created_at, seen_at) "
                 "SELECT 'h', id, 'c', 0, 0 FROM users WHERE username = 'owner'")
    conn.close()

    conn = db.connect(tmp_path)
    assert _appearance(conn) == {"owner": ("swirlgate", "light"), "guest": ("swirlgate", "dark"),
                                 "third": ("swirlgate", "auto")}
    assert conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == 1


def test_splitting_the_column_keeps_what_each_user_saw(tmp_path):
    """A box whose one column held five words: light, dark and auto become modes of swirlgate; terminal and
    graphite, which were dark only, stay dark. The helper columns are gone and no session was lost."""
    conn = _db_up_to(tmp_path, "theme_name")
    for name, theme in (("a", "auto"), ("b", "light"), ("c", "dark"), ("d", "terminal"), ("e", "graphite")):
        conn.execute("INSERT INTO users (username, password_hash, role, created_at, theme) "
                     "VALUES (?, 'x', 'admin', 0, ?)", (name, theme))
    conn.execute("INSERT INTO sessions (token_hash, user_id, csrf, created_at, seen_at) "
                 "SELECT 'h', id, 'c', 0, 0 FROM users WHERE username = 'd'")
    conn.close()

    conn = db.connect(tmp_path)
    assert _appearance(conn) == {"a": ("swirlgate", "auto"), "b": ("swirlgate", "light"), "c": ("swirlgate", "dark"),
                                 "d": ("terminal", "dark"), "e": ("graphite", "dark")}
    assert conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == 1
    columns = [row["name"] for row in conn.execute("PRAGMA table_info(users)")]
    assert "theme" in columns and "mode" in columns
    assert not {"theme_name", "theme_next", "theme_wide"} & set(columns)
