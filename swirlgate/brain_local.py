"""The brain's agent on this box: who it is to the console, and its pairing.

The agent runs as the system user `swirlagent` and calls the console over a Unix socket of its own (`SOCKET`, opened by
swirlgate/web/serve.py). Two things together say that a caller is the agent:

- the kernel's word for who opened the connection (`SO_PEERCRED`). The console names such a caller `uid:<number>`, a
  name no caller over the network can have: its name is always an IP address;
- the pairing's token, whose hash is in the console's database and which exists in clear only in `TOKEN`: a file only
  root reads, handed to the agent's unit as a systemd credential.

Two functions make and end the pairing. The root helper calls them, because both write below /etc/swirlgate:

  make_pairing(root, conn, *, actor, now=None) -> None
      A new token: the file, and the brain's row with the token's hash. Called again it replaces the token, and only the
      new one works. The unit reads its credentials when it starts, so the caller (re)starts the agent afterwards.
  drop_pairing(root, conn, *, actor) -> None
      The row, the file and the file's directory go. From then on the token is refused, whatever still runs as the
      agent's user. Nothing to remove is not an error.

`root` is the file system's root (`/`), `conn` the console's database, `actor` who asked, for the audit row each of
the two writes. OSError and sqlite3.Error are the caller's; neither carries the token, and nothing returns or logs it."""
from __future__ import annotations

import os
import pwd
import secrets
import sqlite3
import stat
import time
from pathlib import Path

from swirlgate import __version__, audit, brain_model, fsio, safefs

AGENT_USER = "swirlagent"
SOCKET = Path("/run/swirlgate-console/agent.sock")
PEER = "uid:"                    # what the name of a caller on the agent's socket starts with
NAME = "local"                   # the brain's name in the console: there is one, on this box
TOKEN = "etc/swirlgate/brain-agent/token"


def agent_uid() -> int | None:
    """The agent's user id, or None when the box has no such user (then nobody is the agent). Asked for each time: the
    package that makes the user comes and goes while the console runs."""
    try:
        return pwd.getpwnam(AGENT_USER).pw_uid
    except KeyError:
        return None


def peer_name(uid: int) -> str:
    return f"{PEER}{uid}"


def is_socket_peer(peer: str | None) -> bool:
    """Did the caller come over the agent's socket (whoever it is)?"""
    return isinstance(peer, str) and peer.startswith(PEER)


def is_agent_peer(peer: str | None) -> bool:
    uid = agent_uid()
    return uid is not None and peer == peer_name(uid)


def token_path(root: Path | str) -> Path:
    return Path(root) / TOKEN


def paired(root: Path | str) -> bool:
    """Is there a token for the agent? Only root can look into the token's directory. The directory exists only with a
    token in it, so to everybody else being shut out of it is the answer yes."""
    try:
        return stat.S_ISREG(os.lstat(token_path(root)).st_mode)
    except PermissionError:
        return True
    except OSError:
        return False


def _write_token(root: Path | str, token: str) -> None:
    """The token's file, 0600 in a 0700 directory, both root's. A link in place of the directory is refused
    (safefs.Unsafe, or FileExistsError when it leads nowhere); one in place of the file is replaced by the file. What
    either points to is not opened."""
    p = token_path(root)
    fd = safefs.open_root_dir(p.parent)
    try:
        safefs.install(fd, p.name, (token + "\n").encode(), 0o600, owner=(0, 0))
    finally:
        os.close(fd)
    fsio.fsync_dir(p.parent.parent)


def _remove_token(root: Path | str) -> None:
    """The file and its directory. A link in place of the directory is removed itself; what it points to stays."""
    d = token_path(root).parent
    try:
        fd = safefs.open_dir(d, owners=frozenset({os.geteuid()}))
    except FileNotFoundError:
        return
    except safefs.Unsafe:
        if not d.is_symlink():
            raise
        d.unlink()
    else:
        try:
            for name in os.listdir(fd):            # the token, and a half-written one a power cut left
                os.unlink(name, dir_fd=fd)
        finally:
            os.close(fd)
        d.rmdir()
    fsio.fsync_dir(d.parent)


def make_pairing(root: Path, conn: sqlite3.Connection, *, actor: str, now: float | None = None) -> None:
    from swirlgate import brain
    at = int(time.time() if now is None else now)
    brain_model.tighten(root)
    token = brain.PREFIX + secrets.token_urlsafe(32)
    with brain._txn(conn):
        again = brain.get(conn) is not None
        # A whole new row: nothing of an earlier pairing (its mode, its name, a MAC) is this one's. It starts online and
        # counts as come up, so an agent that never speaks is told of as silent.
        conn.execute("INSERT OR REPLACE INTO brain (id, name, token_hash, paired_at, paired_by, agent_version, "
                     "last_seen_at, online, online_since, online_by, came_up) VALUES (1, ?, ?, ?, ?, ?, ?, 1, ?, ?, 1)",
                     (NAME, brain._hash(token), at, actor, __version__, at, at, actor))
        audit.record(conn, actor, "brain.pair", NAME + (": a new token, the one before no longer works" if again else ""))
        # Last, inside the transaction: when the file cannot be written the row stays as it was, with the token it knows
        _write_token(root, token)


def drop_pairing(root: Path, conn: sqlite3.Connection, *, actor: str) -> None:
    from swirlgate import brain, brain_proposals
    with brain._txn(conn):                         # first, and on its own: the token is dead even if its file stays
        row = brain.get(conn)
        if row is not None:
            conn.execute("DELETE FROM brain WHERE id = 1")
            brain_proposals.forget_list(conn)
        audit.record(conn, actor, "brain.unpair", row["name"] if row is not None else "no brain was paired")
    _remove_token(root)
