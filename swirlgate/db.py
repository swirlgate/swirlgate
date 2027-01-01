"""The console's state directory and its SQLite database (users, sessions, audit).

The console's state is separate from the network state: `/var/lib/swirlgate/console` belongs to user
`swirlgate`; `/var/lib/swirlgate` (pending config, history) belongs to root and the root helper.
"""
import logging
import os
import sqlite3
from pathlib import Path

DEFAULT_STATE_DIR = "/var/lib/swirlgate/console"

# Each entry upgrades the schema by one version; `PRAGMA user_version` records how far we got.
# Append only — never edit a migration that has shipped.
MIGRATIONS = [
    """
    CREATE TABLE users (
        id            INTEGER PRIMARY KEY,
        username      TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        role          TEXT NOT NULL CHECK (role IN ('admin', 'viewer')),
        created_at    INTEGER NOT NULL,
        last_login_at INTEGER
    );
    CREATE TABLE sessions (
        token_hash TEXT PRIMARY KEY,
        user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        csrf       TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        seen_at    INTEGER NOT NULL
    );
    CREATE TABLE audit (
        id     INTEGER PRIMARY KEY,
        at     INTEGER NOT NULL,
        actor  TEXT NOT NULL,
        action TEXT NOT NULL,
        detail TEXT NOT NULL DEFAULT ''
    );
    """,
    # MCP client tokens. Only the hash is kept; the token is shown once when it is made.
    """
    CREATE TABLE mcp_tokens (
        id           INTEGER PRIMARY KEY,
        name         TEXT NOT NULL UNIQUE,
        scope        TEXT NOT NULL CHECK (scope IN ('status', 'config', 'traffic')),
        token_hash   TEXT NOT NULL UNIQUE,
        created_at   INTEGER NOT NULL,
        created_by   TEXT NOT NULL,
        last_used_at INTEGER
    );
    """,
    # The console's own flags, kept apart from the config so that finishing or skipping the
    # first-login wizard never shows up as an unapplied change. Other modules keep their own small records here.
    """
    CREATE TABLE settings (
        key   TEXT PRIMARY KEY,
        value TEXT NOT NULL
    );
    -- a box that already has a console account was set up before the wizard existed: no nag
    INSERT INTO settings (key, value) SELECT 'welcome_done', '1' WHERE EXISTS (SELECT 1 FROM users);
    """,
    # Each console user's own appearance choice: auto (follow the browser), light or dark.
    # Per user, not per box, so it lives on `users` and never in the config.
    """
    ALTER TABLE users ADD COLUMN theme TEXT NOT NULL DEFAULT 'auto'
        CHECK (theme IN ('auto', 'light', 'dark'));
    """,
    # Each console user's own console language. 'en' is the source language (no catalog); a
    # catalog for another one lives in swirlgate/web/locale/<lang>/. Per user, like theme.
    """
    ALTER TABLE users ADD COLUMN language TEXT NOT NULL DEFAULT 'en'
        CHECK (language IN ('en', 'tr'));
    """,
    # The ledger of timed actions (swirlgate/actions.py). The nft sets are the effect, this is
    # the record: a reload puts back whatever is still running from it.
    """
    CREATE TABLE actions (
        id          INTEGER PRIMARY KEY,
        kind        TEXT NOT NULL CHECK (kind IN ('block_ip', 'isolate_device')),
        target      TEXT NOT NULL,
        created_at  INTEGER NOT NULL,
        expires_at  INTEGER NOT NULL,
        actor       TEXT NOT NULL,
        reason      TEXT NOT NULL DEFAULT '',
        released_at INTEGER,
        released_by TEXT
    );
    CREATE INDEX actions_expires ON actions (expires_at);
    """,
    # The one paired brain (swirlgate/brain.py). At most one row. The token is stored hashed
    # like an MCP token's; `silent` is the watch's memory so a change is told once; the mode columns
    # are created here so that they need no second migration.
    """
    CREATE TABLE brain (
        id            INTEGER PRIMARY KEY CHECK (id = 1),
        name          TEXT NOT NULL,
        token_hash    TEXT NOT NULL,
        paired_at     INTEGER NOT NULL,
        paired_by     TEXT NOT NULL,
        agent_version TEXT NOT NULL DEFAULT '',
        last_seen_at  INTEGER,
        silent        INTEGER NOT NULL DEFAULT 0 CHECK (silent IN (0, 1)),
        mode          TEXT NOT NULL DEFAULT 'management' CHECK (mode IN ('management', 'monitoring', 'defense')),
        mode_since    INTEGER,
        mode_by       TEXT,
        mode_reason   TEXT NOT NULL DEFAULT ''
    );
    """,
    # What the brain's `report` tool says (swirlgate/brain_reports.py): model output, kept as text,
    # the newest 200. `actor` is brain:<name>.
    """
    CREATE TABLE brain_reports (
        id       INTEGER PRIMARY KEY,
        at       INTEGER NOT NULL,
        actor    TEXT NOT NULL,
        kind     TEXT NOT NULL CHECK (kind IN ('checkup', 'incident', 'digest', 'note')),
        severity TEXT NOT NULL CHECK (severity IN ('info', 'warn', 'urgent')),
        title    TEXT NOT NULL,
        body     TEXT NOT NULL,
        incident TEXT NOT NULL DEFAULT ''
    );
    CREATE INDEX brain_reports_at ON brain_reports (at);
    """,
    # The brain switched online and offline. `online` defaults to 1 so that a brain paired
    # before this keeps working as it did; `came_up` (a heartbeat arrived since `online_since`) defaults to 1
    # for the same reason. `online_by` is who switched last, either way; `offline_at` when it last went offline.
    """
    ALTER TABLE brain ADD COLUMN online INTEGER NOT NULL DEFAULT 1 CHECK (online IN (0, 1));
    ALTER TABLE brain ADD COLUMN online_since INTEGER;
    ALTER TABLE brain ADD COLUMN online_by TEXT;
    ALTER TABLE brain ADD COLUMN offline_at INTEGER;
    ALTER TABLE brain ADD COLUMN came_up INTEGER NOT NULL DEFAULT 1 CHECK (came_up IN (0, 1));
    """,
    # The MAC the brain paired from (the neighbour entry for [brain] address when the code was accepted), so
    # that nothing isolates the brain's own host. NULL: paired before this, or not in the neighbour table then.
    """
    ALTER TABLE brain ADD COLUMN mac TEXT;
    """,
    # The mode before the last change, so the brain tells a person's raise (a request for a closer
    # look, which holds nothing) from a lowering (a decision about what came before). NULL: never changed since this.
    """
    ALTER TABLE brain ADD COLUMN mode_from TEXT;
    """,
    # The wait that grows after rounds of wrong passwords, per source address and form (swirlgate/web/signin_wait.py).
    # The `until_*` columns are the end of the wait on the wall clock and on the monotonic clock of boot `boot`.
    """
    CREATE TABLE signin_wait (
        source     TEXT NOT NULL,
        kind       TEXT NOT NULL,
        rounds     INTEGER NOT NULL,
        wait       INTEGER NOT NULL,
        until_wall REAL NOT NULL,
        until_mono REAL NOT NULL,
        boot       TEXT NOT NULL,
        last_fail  REAL NOT NULL,
        name       TEXT NOT NULL DEFAULT '',
        mixed      INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (source, kind)
    );
    """,
    # A fourth appearance, 'terminal'. SQLite cannot change a CHECK in place, so the column is made
    # again under a second name with the wider list, filled from the old one, and takes its name.
    """
    ALTER TABLE users ADD COLUMN theme_wide TEXT NOT NULL DEFAULT 'auto'
        CHECK (theme_wide IN ('auto', 'light', 'dark', 'terminal'));
    UPDATE users SET theme_wide = theme;
    ALTER TABLE users DROP COLUMN theme;
    ALTER TABLE users RENAME COLUMN theme_wide TO theme;
    """,
    # The brain runs on this box: a pairing made with a brain on another machine ends here, before anything can accept
    # its token again. The name stays in `settings` for the one notice (swirlgate/brain.py `tell_ended`) and the page.
    """
    INSERT INTO settings (key, value) SELECT 'brain_ended', name FROM brain;
    INSERT INTO audit (at, actor, action, detail)
        SELECT CAST(strftime('%s', 'now') AS INTEGER), 'swirlgate', 'brain.unpair',
               name || ': the brain now runs on this box, so the pairing with another machine has ended' FROM brain;
    DELETE FROM brain;
    DELETE FROM settings WHERE key IN ('brain_pair_code', 'brain_mac_seen', 'brain_mac_conflict', 'suricata_proposals');
    """,
    # A timed action's last lengthening (swirlgate/actions.py `extend`): when, and by whom; no row: never lengthened. A
    # table of its own, not columns of `actions`: older versions make their record of every column that table has,
    # and one they do not know would stop them after a downgrade. Filed under the id and the start: ids can come again.
    """
    CREATE TABLE actions_extended (
        action_id   INTEGER NOT NULL,
        created_at  INTEGER NOT NULL,
        extended_at INTEGER NOT NULL,
        extended_by TEXT NOT NULL,
        PRIMARY KEY (action_id, created_at)
    );
    """,
    # A third kind of timed action, 'block_pair'. SQLite cannot change a CHECK in place, so the ledger is made again
    # with the wider list. Its columns stay as they are: older versions make their record of every column it has, and
    # pass over a row whose kind they do not know.
    """
    CREATE TABLE actions_wide (
        id          INTEGER PRIMARY KEY,
        kind        TEXT NOT NULL CHECK (kind IN ('block_ip', 'isolate_device', 'block_pair')),
        target      TEXT NOT NULL,
        created_at  INTEGER NOT NULL,
        expires_at  INTEGER NOT NULL,
        actor       TEXT NOT NULL,
        reason      TEXT NOT NULL DEFAULT '',
        released_at INTEGER,
        released_by TEXT
    );
    INSERT INTO actions_wide (id, kind, target, created_at, expires_at, actor, reason, released_at, released_by)
        SELECT id, kind, target, created_at, expires_at, actor, reason, released_at, released_by FROM actions;
    DROP TABLE actions;
    ALTER TABLE actions_wide RENAME TO actions;
    CREATE INDEX actions_expires ON actions (expires_at);
    """,
    # A fifth appearance, 'graphite': the column is made again with the wider list, as for the fourth.
    """
    ALTER TABLE users ADD COLUMN theme_next TEXT NOT NULL DEFAULT 'auto'
        CHECK (theme_next IN ('auto', 'light', 'dark', 'terminal', 'graphite'));
    UPDATE users SET theme_next = theme;
    ALTER TABLE users DROP COLUMN theme;
    ALTER TABLE users RENAME COLUMN theme_next TO theme;
    """,
    # The appearance becomes two choices: a theme (swirlgate, terminal, graphite) and a mode (auto, light, dark), since
    # every theme has a light and a dark palette. What `theme` held is split: light, dark and auto were modes of the one
    # theme there was; terminal and graphite were dark only, and stay dark.
    """
    ALTER TABLE users ADD COLUMN mode TEXT NOT NULL DEFAULT 'auto' CHECK (mode IN ('auto', 'light', 'dark'));
    UPDATE users SET mode = CASE WHEN theme IN ('auto', 'light', 'dark') THEN theme ELSE 'dark' END;
    ALTER TABLE users ADD COLUMN theme_name TEXT NOT NULL DEFAULT 'swirlgate'
        CHECK (theme_name IN ('swirlgate', 'terminal', 'graphite'));
    UPDATE users SET theme_name = theme WHERE theme IN ('terminal', 'graphite');
    ALTER TABLE users DROP COLUMN theme;
    ALTER TABLE users RENAME COLUMN theme_name TO theme;
    """,
    # The names an administrator gives devices in the console (swirlgate/device_names.py), by MAC address.
    """
    CREATE TABLE device_names (
        mac      TEXT PRIMARY KEY,
        name     TEXT NOT NULL,
        named_at INTEGER NOT NULL,
        named_by TEXT NOT NULL
    );
    """,
]


# The key in the `settings` table under which the first-login wizard records that it was
# finished or skipped, so that neither the flag nor the wizard's half-done work is a config key.
WELCOME_DONE = "welcome_done"


def get_setting(conn: sqlite3.Connection, key: str) -> str | None:
    row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
    return row["value"] if row else None


def set_setting(conn: sqlite3.Connection, key: str, value: str) -> None:
    """An empty value takes the row away again; that is how the wizard's flag is unset when it is
    run a second time."""
    if value == "":
        conn.execute("DELETE FROM settings WHERE key = ?", (key,))
        return
    conn.execute("INSERT INTO settings (key, value) VALUES (?, ?) "
                 "ON CONFLICT(key) DO UPDATE SET value = excluded.value", (key, value))


def state_dir() -> Path:
    return Path(os.environ.get("SWIRLGATE_STATE_DIR", DEFAULT_STATE_DIR))


def connect(directory: Path | None = None, timeout: float = 10) -> sqlite3.Connection:
    directory = directory or state_dir()
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    # isolation_level=None: transactions are opened explicitly. check_same_thread=False: FastAPI may
    # run a request's dependencies and handler on different threads; still one request at a time.
    conn = sqlite3.connect(directory / "swirlgate.db", isolation_level=None, timeout=timeout,
                           check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    _migrate(conn)
    return conn


def _migrate(conn: sqlite3.Connection) -> None:
    version = conn.execute("PRAGMA user_version").fetchone()[0]
    if version > len(MIGRATIONS):
        # Written by a newer version (the package was downgraded). It still opens: refusing would lock the
        # owner out of the console, and a newer schema only adds to the older one.
        logging.getLogger("swirlgate.db").warning(
            "the console database is at schema version %d, newer than the %d this version knows: it was written by "
            "a newer swirlgate; reinstall that version or newer", version, len(MIGRATIONS))
    for i, script in enumerate(MIGRATIONS[version:], start=version + 1):
        conn.execute("BEGIN IMMEDIATE")
        try:
            for statement in filter(str.strip, script.split(";")):
                conn.execute(statement)
            conn.execute(f"PRAGMA user_version = {i}")
            conn.execute("COMMIT")
        except BaseException:
            conn.execute("ROLLBACK")
            raise
