"""Accounts and sessions.

Sessions are rows, not signed cookies: removing a user, changing a role or a password must end
that person's sessions at once, and a signed cookie cannot be taken back. The cookie carries a
random token; the database stores only its SHA-256, so a copy of the database signs nobody in.
"""
import hashlib
import re
import secrets
import sqlite3
import time
from dataclasses import dataclass

from swirlgate import audit, passwords

ROLES = ("admin", "viewer")
THEMES = ("swirlgate", "terminal", "graphite")   # the look; each has a light and a dark palette. Per user
MODES = ("auto", "light", "dark")                # which of the two; auto follows the browser. Per user
# The console's languages. 'en' is the source language and needs no catalog; every other code
# here must have swirlgate/web/locale/<code>/LC_MESSAGES/swirlgate.po next to it.
LANGUAGES = ("en", "tr")
USERNAME = re.compile(r"^[a-z][a-z0-9_.-]{1,31}\Z")
# The actor names the firewall writes itself (audit rows, `mode_by`): `swirlgate` its own clocks
# (the brain reads a mode change by it as the firewall's, not a person's), `brain` its watch, `root` / `cli` /
# `console` the shell, `sshd` the imported SSH failures. A console user of such a name would be read as them.
RESERVED = frozenset({"swirlgate", "brain", "root", "cli", "console", "sshd"})
SESSION_IDLE = 4 * 3600        # signed out after 4 h without a request
SESSION_TOUCH = 300            # refresh `seen_at` at most every 5 minutes


class UserError(ValueError):
    """A request that cannot be honoured; the message is shown to the user."""


class BadCurrentPassword(UserError):
    """The signed-in user's own current password did not verify."""


@dataclass(frozen=True)
class User:
    id: int
    username: str
    role: str
    theme: str = "swirlgate"   # a THEMES word; the console writes no attribute for 'swirlgate'
    language: str = "en"  # the language this user sees the console in (a LANGUAGES code)
    mode: str = "auto"    # a MODES word; 'auto' follows the browser, and the console writes no attribute for it

    @property
    def is_admin(self) -> bool:
        return self.role == "admin"


@dataclass(frozen=True)
class Session:
    user: User
    csrf: str


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _now() -> int:
    return int(time.time())


def count(conn: sqlite3.Connection) -> int:
    return conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]


def all_users(conn: sqlite3.Connection) -> list[sqlite3.Row]:
    return conn.execute("SELECT id, username, role, created_at, last_login_at FROM users "
                        "ORDER BY username").fetchall()


def validate_new(username: str, password: str, role: str) -> None:
    if not USERNAME.match(username):
        raise UserError("Username: 2–32 lowercase letters, digits, '.', '_' or '-', starting with a letter.")
    if username in RESERVED:
        raise UserError(f"Username: '{username}' is a name the firewall uses for itself; choose another.")
    if role not in ROLES:
        raise UserError("Unknown role.")
    reason = passwords.check_strength(password)
    if reason:
        raise UserError(reason)


def create(conn: sqlite3.Connection, username: str, password: str, role: str, *, actor: str) -> int:
    validate_new(username, password, role)
    try:
        cur = conn.execute(
            "INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
            (username, passwords.hash_password(password), role, _now()))
    except sqlite3.IntegrityError:
        raise UserError("That username is taken.") from None
    audit.record(conn, actor, "user.create", f"{username} ({role})")
    return cur.lastrowid


def create_first_admin(conn: sqlite3.Connection, username: str, password: str) -> int:
    """Create the admin, but only if there is still no account.

    The check and the insert share one IMMEDIATE transaction: two people submitting the setup form
    at the same moment cannot both become admin.
    """
    validate_new(username, password, "admin")
    conn.execute("BEGIN IMMEDIATE")
    try:
        if count(conn):
            raise UserError("This box is already set up. Sign in instead.")
        user_id = create(conn, username, password, "admin", actor=username)
        audit.record(conn, username, "setup.complete")
        conn.execute("COMMIT")
        return user_id
    except BaseException:
        conn.execute("ROLLBACK")
        raise


def authenticate(conn: sqlite3.Connection, username: str, password: str) -> User | None:
    row = conn.execute("SELECT id, username, role, theme, mode, language, password_hash FROM users "
                       "WHERE username = ?", (username,)).fetchone()
    if row is None:
        passwords.verify_password(password, passwords.DUMMY_HASH)
        return None
    if not passwords.verify_password(password, row["password_hash"]):
        return None
    conn.execute("UPDATE users SET last_login_at = ? WHERE id = ?", (_now(), row["id"]))
    return User(row["id"], row["username"], row["role"], row["theme"], row["language"], row["mode"])


def password_is(conn: sqlite3.Connection, user: User, password: str) -> bool:
    """Whether `password` is this signed-in user's own (asked again before something that must not ride on a
    stolen session cookie). Same hash check, same constant-ish cost as the sign-in."""
    row = conn.execute("SELECT password_hash FROM users WHERE id = ?", (user.id,)).fetchone()
    if row is None:
        passwords.verify_password(password, passwords.DUMMY_HASH)
        return False
    return passwords.verify_password(password, row["password_hash"])


def _admins(conn: sqlite3.Connection) -> int:
    return conn.execute("SELECT COUNT(*) FROM users WHERE role = 'admin'").fetchone()[0]


def _get(conn: sqlite3.Connection, user_id: int) -> sqlite3.Row:
    row = conn.execute("SELECT id, username, role FROM users WHERE id = ?", (user_id,)).fetchone()
    if row is None:
        raise UserError("No such user.")
    return row


def set_appearance(conn: sqlite3.Connection, user_id: int, theme: str | None = None, mode: str | None = None) -> None:
    """Remember this user's appearance: the theme, the mode, or both; what is not given stays. Their own account only:
    the caller picks the id. Nothing is written unless everything given is a word of its list."""
    if theme is None and mode is None:
        raise UserError("Appearance: choose a theme or a mode.")
    if theme is not None and theme not in THEMES:
        raise UserError("Theme: choose Swirlgate, Terminal or Graphite.")
    if mode is not None and mode not in MODES:
        raise UserError("Mode: choose Auto, Light or Dark.")
    _get(conn, user_id)
    if theme is not None:
        conn.execute("UPDATE users SET theme = ? WHERE id = ?", (theme, user_id))
    if mode is not None:
        conn.execute("UPDATE users SET mode = ? WHERE id = ?", (mode, user_id))


def set_language(conn: sqlite3.Connection, user_id: int, language: str) -> None:
    """Remember this user's console language. Their own account only: the caller picks the id."""
    if language not in LANGUAGES:
        raise UserError("Language: choose English or Türkçe.")
    _get(conn, user_id)
    conn.execute("UPDATE users SET language = ? WHERE id = ?", (language, user_id))


def set_role(conn: sqlite3.Connection, user_id: int, role: str, *, actor: str) -> None:
    if role not in ROLES:
        raise UserError("Unknown role.")
    conn.execute("BEGIN IMMEDIATE")
    try:
        row = _get(conn, user_id)
        if row["role"] == "admin" and role != "admin" and _admins(conn) == 1:
            raise UserError("This is the only admin. Make someone else admin first.")
        conn.execute("UPDATE users SET role = ? WHERE id = ?", (role, user_id))
        end_sessions(conn, user_id)
        audit.record(conn, actor, "user.role", f"{row['username']}: {row['role']} → {role}")
        conn.execute("COMMIT")
    except BaseException:
        conn.execute("ROLLBACK")
        raise


def delete(conn: sqlite3.Connection, user_id: int, *, actor: str) -> None:
    conn.execute("BEGIN IMMEDIATE")
    try:
        row = _get(conn, user_id)
        if row["role"] == "admin" and _admins(conn) == 1:
            raise UserError("This is the only admin and cannot be removed.")
        conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
        audit.record(conn, actor, "user.delete", row["username"])
        conn.execute("COMMIT")
    except BaseException:
        conn.execute("ROLLBACK")
        raise


def change_own_password(conn: sqlite3.Connection, user: User, current: str, new: str,
                        token: str) -> None:
    row = conn.execute("SELECT password_hash FROM users WHERE id = ?", (user.id,)).fetchone()
    if row is None:
        raise UserError("Your account no longer exists.")
    if not passwords.verify_password(current, row["password_hash"]):
        raise BadCurrentPassword("The current password is wrong.")
    set_password(conn, user.id, new, actor=user.username, keep_session=token)


def set_password(conn: sqlite3.Connection, user_id: int, new_password: str, *, actor: str,
                 keep_session: str | None = None) -> None:
    """Change a password and end every session of that user except `keep_session` (a token)."""
    reason = passwords.check_strength(new_password)
    if reason:
        raise UserError(reason)
    password_hash = passwords.hash_password(new_password)   # compute before taking the write lock
    conn.execute("BEGIN IMMEDIATE")
    try:
        row = _get(conn, user_id)
        conn.execute("UPDATE users SET password_hash = ? WHERE id = ?",
                     (password_hash, user_id))
        end_sessions(conn, user_id, except_token=keep_session)
        audit.record(conn, actor, "user.password", row["username"])
        conn.execute("COMMIT")
    except BaseException:
        conn.execute("ROLLBACK")
        raise



def start_session(conn: sqlite3.Connection, user: User) -> str:
    token = secrets.token_urlsafe(32)
    now = _now()
    conn.execute("INSERT INTO sessions (token_hash, user_id, csrf, created_at, seen_at) "
                 "VALUES (?, ?, ?, ?, ?)",
                 (_token_hash(token), user.id, secrets.token_urlsafe(24), now, now))
    return token


def session_for(conn: sqlite3.Connection, token: str | None, touch: bool = True) -> Session | None:
    """The signed-in session behind `token`, or None. `touch=False` is a request the browser made by
    itself (the Status page's auto-refresh): it is served but does not count as use, so a tab left
    open still signs out after SESSION_IDLE."""
    if not token:
        return None
    row = conn.execute(
        "SELECT s.token_hash, s.csrf, s.seen_at, u.id, u.username, u.role, u.theme, u.mode, u.language "
        "FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?",
        (_token_hash(token),)).fetchone()
    if row is None:
        return None
    now = _now()
    if now - row["seen_at"] > SESSION_IDLE:
        conn.execute("DELETE FROM sessions WHERE token_hash = ?", (row["token_hash"],))
        return None
    if touch and now - row["seen_at"] > SESSION_TOUCH:
        conn.execute("UPDATE sessions SET seen_at = ? WHERE token_hash = ?", (now, row["token_hash"]))
    return Session(User(row["id"], row["username"], row["role"], row["theme"], row["language"], row["mode"]),
                   row["csrf"])


def end_session(conn: sqlite3.Connection, token: str | None) -> None:
    if token:
        conn.execute("DELETE FROM sessions WHERE token_hash = ?", (_token_hash(token),))


def end_sessions(conn: sqlite3.Connection, user_id: int, except_token: str | None = None) -> None:
    keep = _token_hash(except_token) if except_token else ""
    conn.execute("DELETE FROM sessions WHERE user_id = ? AND token_hash != ?", (user_id, keep))
