"""Tokens for MCP clients: one per client, made by an admin in the console,
shown once, stored as a SHA-256 hash (a token is 256 random bits, so a fast hash is enough, the
same reasoning as session tokens in users.py). Each has a data scope, which is a fixed set of
permission groups (SCOPE_GROUPS); a wider scope includes the narrower ones:

  status   group health: version, uptime, load, memory, temperatures, links, rates, doctor, IPv6 state
  config   + group config: the running config (URLs cut to scheme, host and port; the PPPoE
           password, WireGuard keys and the setup code live elsewhere) and its history
  traffic  + groups alerts (with the audit trail: who signed in, who changed what), devices (DHCP leases: names
           the devices chose, untrusted; the neighbour table), dns, traffic

A token never holds the `brain` group or a say, draft or act group, whatever its scope.

Revoking deletes the row: the token stops working on its next request."""
from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import sqlite3
import time
from dataclasses import dataclass

from swirlgate import audit
from swirlgate.config import GRANTABLE, GROUPS_ACT, GROUPS_DRAFT, GROUPS_READ, GROUPS_SAY  # noqa: F401  (re-exported)

SCOPES = ("status", "config", "traffic")
# What a client may use is a set of permission groups.
# A token's scope is nothing but a fixed set of them; the paired brain's set comes from its mode.
# (the group names live in swirlgate/config.py: the config validates them too)
BRAIN_GROUP = "brain"                                   # what every paired brain has; never granted, never a token's
SCOPE_GROUPS = {"status": frozenset({"health"}),
                "config": frozenset({"health", "config"}),
                "traffic": frozenset(GROUPS_READ)}
# The scopes whose tools only read. pages_mcp audits their calls once per hour per token and tool;
# a tool of any scope not listed here — a new one, or one that changes the box — is audited on every
# call. Kept apart from SCOPES on purpose: adding a scope to SCOPES must not quietly thin its audit.
READ_SCOPES = ("status", "config", "traffic")
NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,32}\Z")
PREFIX = "swirlgate_mcp_"
TOUCH = 300                    # refresh `last_used_at` at most every 5 minutes (as users.SESSION_TOUCH):
                               # a client polling every few seconds must not write the disk each time


def read_groups() -> frozenset[str]:
    """The groups whose tools only read: those of the scopes in READ_SCOPES. A group that is not in a
    scope on that list is audited on every call, so a group that changes something stays out of it."""
    return frozenset().union(*(SCOPE_GROUPS[s] for s in READ_SCOPES))


def scope_for(group: str) -> str | None:
    """The narrowest token scope that holds `group`, or None (a group no token can have)."""
    return next((s for s in SCOPES if group in SCOPE_GROUPS[s]), None)


class TokenError(ValueError):
    pass


@dataclass(frozen=True)
class Client:
    id: int
    name: str
    scope: str
    kind: str = "token"          # "brain" (swirlgate/brain.py): the paired brain, not a token of this module
    groups: frozenset[str] | None = None     # a token's are its scope's; the brain's come with its mode
    mode: str = ""               # the brain's mode when the client was made (kind "brain")
    online: bool = True          # a brain switched offline has the heartbeat tool and nothing else

    def __post_init__(self) -> None:
        if self.groups is None:
            object.__setattr__(self, "groups", SCOPE_GROUPS.get(self.scope, frozenset()))

    def allows(self, group: str) -> bool:
        return group in self.groups


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def create(conn: sqlite3.Connection, name: str, scope: str, *, actor: str) -> str:
    """Make a token and return it — the only time it exists outside the client."""
    if not NAME_RE.match(name or ""):
        raise TokenError("name: 1-32 letters, digits, '_', '.', '-'")
    if scope not in SCOPES:
        raise TokenError(f"scope: one of {', '.join(SCOPES)}")
    token = PREFIX + secrets.token_urlsafe(32)
    try:
        conn.execute("INSERT INTO mcp_tokens (name, scope, token_hash, created_at, created_by) "
                     "VALUES (?, ?, ?, ?, ?)", (name, scope, _hash(token), int(time.time()), actor))
    except sqlite3.IntegrityError:
        raise TokenError(f"a token named '{name}' already exists") from None
    audit.record(conn, actor, "mcp.token.create", f"{name} ({scope})")
    return token


def all_tokens(conn: sqlite3.Connection) -> list[sqlite3.Row]:
    return conn.execute("SELECT id, name, scope, created_at, created_by, last_used_at "
                        "FROM mcp_tokens ORDER BY name").fetchall()


def revoke(conn: sqlite3.Connection, token_id: int, *, actor: str) -> None:
    row = conn.execute("SELECT name FROM mcp_tokens WHERE id = ?", (token_id,)).fetchone()
    if row is None:
        raise TokenError("no such token")
    conn.execute("DELETE FROM mcp_tokens WHERE id = ?", (token_id,))
    audit.record(conn, actor, "mcp.token.revoke", row["name"])


def client_for(conn: sqlite3.Connection, authorization: str | None) -> Client | None:
    """The client a `Authorization: Bearer <token>` header belongs to, or None."""
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization[len("Bearer "):].strip()
    if not token.startswith(PREFIX):
        return None
    h = _hash(token)
    row = conn.execute("SELECT id, name, scope, token_hash, last_used_at FROM mcp_tokens "
                       "WHERE token_hash = ?", (h,)).fetchone()
    if row is None or not hmac.compare_digest(row["token_hash"], h):
        return None
    now = int(time.time())
    if row["last_used_at"] is None or now - row["last_used_at"] > TOUCH:
        conn.execute("UPDATE mcp_tokens SET last_used_at = ? WHERE id = ?", (now, row["id"]))
    return Client(row["id"], row["name"], row["scope"])
