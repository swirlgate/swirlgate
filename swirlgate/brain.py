"""The one paired brain.

The brain is an agent (`swirlagent`) that runs on this box. This module is the firewall's half of it:

  pair         writes the one brain row and makes its token, of a kind of its own (`swirlgate_brain_` + 256 random bits,
               stored as a SHA-256 hash like an MCP token). Called by the root helper's make_pairing
               (swirlgate/brain_local.py), which puts the token where the agent's unit reads it.
  client_for   /mcp's Bearer check for that token: it works only for a caller the kernel says is the agent's user on the
               agent's own socket (swirlgate/brain_local.py), and only while `[brain]` is in the running config
               (otherwise it is refused and the page says so).
  heartbeat    the one tool only the brain has; it says "I am here" and is not written to the audit log.
  watch        `python3 -m swirlgate.brain watch`, every minute (swirlgate-brain-watch.timer): no heartbeat
               for 90 s turns `silent` on, once, with one urgent notification that says what systemd knows of
               the agent's service (swirlgate/brain_unit.py); the heartbeat that ends it says so once. The timer,
               the database and the notification spool are all it needs: it works while the console is down. It also ends a defense that ran past `[brain] defense_minutes`: back to
               monitoring, the only thing that lowers a mode by itself. It switches the brain at the edges
               of `[brain] window`, and it never calls a brain switched offline silent. A model that has not
               answered `start_minutes` after the brain was switched online "did not come up" (a warning, once).
  unpair       deletes the row: the token dies with it. Called by the root helper's drop_pairing, which also takes
               the token's file away.
  tell_ended   a pairing with a brain on another machine ends when the console's database is brought to this version
               (swirlgate/db.py); the watch tells the owner so, once.
  set_online   an admin, the CLI or the daily window switches the brain online or offline. Offline
               the firewall acts as if there were no brain: the token answers `heartbeat` and nothing else, the
               mode is management, the watch raises no alarm. Online starts like a fresh connection. Either way root is
               asked to start or stop the unit that notices severe alerts for it (swirlgate/alert_stamp.py).
  state        offline | starting | online | silent, from the row and a clock: the page, the card, the watch
               and the CLI all ask it.
  model_state  waiting | up | down, what the agent's heartbeats say of the model since the switch online.
  wake         `python3 -m swirlgate.brain wake` (swirlgate-brain-wake.service, started by its .path unit when a
               switch online writes the request file): one Wake-on-LAN magic packet to `[brain] wake_mac`, the
               machine the model runs on, sent to the directed broadcast of the network that machine is in,
               three times.

Nothing secret is logged, audited or put in a notification: the token exists in clear only in
the answer that makes it. No brain paired means none of this does anything."""
from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import re
import secrets
import socket
import sqlite3
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path

from swirlgate import actions, audit, brain_local, brain_reports, brain_unit, config, fsio, mcp_tokens, notify
from swirlgate.mcp_tokens import Client
from swirlgate.web import signin_wait

PREFIX = "swirlgate_brain_"
NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,32}\Z")
VERSION_RE = re.compile(r"^[ -~]{0,32}\Z")
ENDED_KEY = "brain_ended"        # settings: the name of a brain on another machine whose pairing has ended (db.py writes it)
ENDED_TOLD_KEY = "brain_ended_told"
SILENT_AFTER = 90                # seconds without a heartbeat
REFUSED_EVERY = 60               # one brain.refused audit row a minute for each reason and caller (audit_refused)
THROTTLE_KEYS = 1024             # how many keys a Throttle remembers (Throttle.allow)
REFUSED_CALLERS = 4              # and for so many callers a minute under one reason
START_MINUTES = 15               # the default of [brain] start_minutes: how long the model may take to answer
MODEL_SEEN_KEY = "brain_model_seen"      # settings: what the heartbeats of this online period said of the model
MODEL_WAIT_KEY = "brain_model_wait"      # settings: since when the watch waits for the model, and whether it told
WAKE_FILE = "brain-wake"         # in the console's state directory: the MAC to wake, written by a switch online
WAKE_PORT = 9                    # UDP "discard": where Wake-on-LAN packets go
WAKE_SENDS = 3                   # one second apart: a sleeping card can miss one
STATES = ("offline", "starting", "online", "silent")
MODES = config.BRAIN_MODES
SOURCE = "swirlgate-brain"


class BrainError(ValueError):
    """A request an admin made that cannot be done; the message is a sentence."""


class Throttle:
    """Per-key 'at most N in a window', in memory (one console process; a restart forgets, which only
    ever lets a few more through). A key may hold a caller's address, so only the THROTTLE_KEYS last asked for are kept:
    the one longest unused is forgotten first."""

    def __init__(self) -> None:
        self._at: dict[str, list[float]] = {}
        self._members: dict[str, dict[str, float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str, limit: int, now: float, window: float = 60.0) -> bool:
        with self._lock:
            # A hit dated after now (the clock was set back since) counts from now: a brake holds for its window, not
            # until the date comes.
            hits = [min(t, now) for t in self._at.pop(key, []) if now - t < window]
            ok = len(hits) < limit
            if ok:
                hits.append(now)
            self._at[key] = hits                   # taken out above: the dict stays in the order of last use
            if len(self._at) > THROTTLE_KEYS:
                del self._at[next(iter(self._at))]
            return ok

    def allow_member(self, group: str, member: str, limit: int, now: float, window: float = 60.0) -> bool:
        """Once per window for each member of `group`, and for at most `limit` members in a window. A refused member
        is not remembered, so a caller who makes up members fills neither the group nor the memory past `limit`."""
        with self._lock:
            seen = {m: min(t, now) for m, t in self._members.get(group, {}).items() if now - t < window}
            ok = member not in seen and len(seen) < limit
            if ok:
                seen[member] = now
            self._members[group] = seen
            return ok


def token_hash(secret: str) -> str:
    return hashlib.sha256(secret.encode()).hexdigest()


def _emit(emit: Callable | None, *args) -> None:
    (emit or notify.emit)(*args, source=SOURCE)


def get(conn: sqlite3.Connection) -> sqlite3.Row | None:
    return conn.execute("SELECT * FROM brain WHERE id = 1").fetchone()


def valid_name(name) -> bool:
    return isinstance(name, str) and bool(NAME_RE.fullmatch(name))


def pair(conn: sqlite3.Connection, *, actor: str, name: str = "brain", now: float | None = None,
         emit: Callable | None = None, keep: Callable[[str], None] | None = None) -> str:
    """Pair the brain: the row, and its token, which exists in clear only in this answer. It starts online and is
    "starting" until the agent's first heartbeat. Called again it replaces the row whole: nothing of the pairing before
    (its mode, its name, its token) is this one's. `keep` is given the token as the last step of the transaction: when
    it raises, the row stays as it was, with the token it knows, and nobody is told of a pairing."""
    now = int(time.time() if now is None else now)
    if not valid_name(name):
        raise BrainError("name: 1-32 letters, digits, '_', '.', '-'")
    token = PREFIX + secrets.token_urlsafe(32)
    from swirlgate import db
    with _txn(conn):
        again = get(conn) is not None
        conn.execute("INSERT OR REPLACE INTO brain (id, name, token_hash, paired_at, paired_by, online, online_since, "
                     "online_by, came_up) VALUES (1, ?, ?, ?, ?, 1, ?, ?, 0)", (name, token_hash(token), now, actor, now, actor))
        for key in (ENDED_KEY, ENDED_TOLD_KEY):              # what the owner was told to do is done
            db.set_setting(conn, key, "")
        audit.record(conn, actor, "brain.pair", name + (": a new token, the one before no longer works" if again else ""))
        if keep is not None:
            keep(token)
    _emit(emit, "brain", "warn", f"A brain was paired: {name}",
          f"{actor} paired the brain '{name}'. If that was not you, switch it off on Brain → Status.")
    return token


def ended(conn: sqlite3.Connection) -> str | None:
    """The name of the brain on another machine whose pairing ended, until a brain is paired on this box."""
    from swirlgate import db
    return db.get_setting(conn, ENDED_KEY)


def tell_ended(conn: sqlite3.Connection, emit: Callable | None = None) -> int:
    """The one notification about it; 1 when it was sent now."""
    from swirlgate import db
    name = ended(conn)
    if not name or db.get_setting(conn, ENDED_TOLD_KEY):
        return 0
    with _txn(conn):                          # two watches at once: one of them tells
        if db.get_setting(conn, ENDED_TOLD_KEY):
            return 0
        db.set_setting(conn, ENDED_TOLD_KEY, "1")
    _emit(emit, "brain", "warn", "The brain now runs on this box",
          f"The pairing with the brain '{name}' on another machine has ended and its token no longer works. Switch the "
          "brain on under Add-ons. Nothing is carried over from the other machine; to take the agent off it, run "
          "there: sudo apt purge swirlagent.")
    return 1


def unpair(conn: sqlite3.Connection, *, actor: str, emit: Callable | None = None) -> None:
    row = get(conn)
    if row is None:
        raise BrainError("no brain is paired")
    from swirlgate import brain_proposals, brain_score
    with _txn(conn):
        conn.execute("DELETE FROM brain WHERE id = 1")
        brain_proposals.forget_list(conn)
        brain_score.forget(conn)
        audit.record(conn, actor, "brain.unpair", row["name"])
    _emit(emit, "brain", "warn", f"The brain was unpaired: {row['name']}",
          f"{actor} removed the brain '{row['name']}'. Its token no longer works.")



def is_brain_token(authorization: str | None) -> bool:
    return bool(authorization) and authorization.startswith("Bearer " + PREFIX)


def client_for(conn: sqlite3.Connection, authorization: str | None, peer: str | None,
               cfg: config.Config | None, emit: Callable | None = None) -> tuple[Client | None, str | None]:
    """(the brain's client, None) or (None, why not). The reason is for the audit row only; the caller
    answers 401 either way. A good token from anyone but the agent on its own socket (the loopback included), or
    after `[brain]` left the config, is a refusal."""
    if not is_brain_token(authorization):
        return None, "not a brain token"
    token = authorization[len("Bearer "):].strip()
    row = get(conn)
    known = row is not None and hmac.compare_digest(row["token_hash"], token_hash(token))
    if not brain_local.is_agent_peer(peer):                    # audit_refused adds from where
        # The paired token in other hands has leaked. A made-up one is told apart, so that whoever sends made-up ones
        # cannot use up the audit rows that would say so.
        return None, ("a brain token over the network" if known or row is None
                      else "an unknown brain token over the network")
    if not known:
        return None, "unknown token"
    if cfg is None or cfg.brain is None:
        return None, "[brain] is not in the running configuration"
    if follow_may_enter(conn, cfg, emit=emit):         # a lowered may_enter ends a higher mode at once
        row = get(conn)
    if not row["online"]:                     # switched offline: the heartbeat tool and nothing else
        return Client(row["id"], row["name"], "brain", kind="brain", mode=row["mode"], groups=frozenset(),
                      online=False, agent_version=row["agent_version"]), None
    return Client(row["id"], row["name"], "brain", kind="brain", mode=row["mode"],
                  groups=groups_for(cfg, row["mode"]), agent_version=row["agent_version"],
                  incident_reads=cfg.brain.incident_reads is True), None


def groups_for(cfg: config.Config, mode: str) -> frozenset[str]:
    """What the brain may use in `mode`: its own group and the groups the *running* config grants for that
    mode. A mode the grants leave out, or no [brain.grants] at all, grants nothing."""
    grants = cfg.brain.grants if cfg.brain is not None else None
    held = getattr(grants, mode, []) if grants is not None and mode in MODES else []
    return frozenset({mcp_tokens.BRAIN_GROUP}) | {g for g in held if g in config.GRANTABLE}


def audit_refused(conn: sqlite3.Connection, throttle: Throttle, peer: str | None, why: str,
                  now: float | None = None) -> None:
    """One row a minute for each reason and caller. `why` is one of client_for's few sentences (or the console's own),
    never the caller's text. A network caller counts as an IPv4 address or an IPv6 /64, and only REFUSED_CALLERS of
    them get a row a minute under one reason: varying the source address cannot fill the audit log. A caller on the
    agent's socket has slots of its own, so that nobody there can keep a refusal on the network out of the log, nor the
    other way round."""
    now = time.time() if now is None else now
    where = "socket" if brain_local.is_socket_peer(peer) else "network"
    if throttle.allow_member(f"brain.refused:{where}:{why}", signin_wait.source_of(str(peer)), REFUSED_CALLERS, now,
                             REFUSED_EVERY):
        audit.record(conn, "brain", "brain.refused", f"{why} (from {str(peer)[:45]})"[:200])


def audit_offline(conn: sqlite3.Connection, throttle: Throttle, name: str, tool: str, now: float | None = None) -> None:
    """A call from a brain switched offline: one row a minute whatever the tool, in a slot of its own."""
    now = time.time() if now is None else now
    if throttle.allow("brain.refused:offline", 1, now, REFUSED_EVERY):
        audit.record(conn, f"brain:{name}", "brain.refused", f"{str(tool)[:64]}: the brain is offline")



class HeartbeatError(ValueError):
    pass


def check_heartbeat(args: dict) -> str:
    """The arguments' shape: agent_version (string ≤ 32), model_ok (bool or null), note (string ≤ 120)."""
    v = args.get("agent_version", "")
    if v is None:
        v = ""
    if not isinstance(v, str) or not VERSION_RE.fullmatch(v):
        raise HeartbeatError("agent_version: a string of at most 32 printable characters")
    if args.get("model_ok") is not None and not isinstance(args.get("model_ok"), bool):
        raise HeartbeatError("model_ok: true, false or null")
    note = args.get("note", "")
    if note is not None and (not isinstance(note, str) or len(note) > 120):
        raise HeartbeatError("note: a string of at most 120 characters")
    return v


@contextlib.contextmanager
def _txn(conn: sqlite3.Connection):
    """One write transaction around a read-modify-write: the tool calls run in worker threads (a heartbeat and a
    mode change can meet), and `silent` or the mode must not be decided on a row that changes under it. Joins
    the caller's transaction if there is one."""
    if conn.in_transaction:
        yield
        return
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield
        conn.execute("COMMIT")
    except BaseException:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise


def heartbeat(conn: sqlite3.Connection, client: Client, args: dict, *, now: float | None = None,
              emit: Callable | None = None) -> dict:
    with _txn(conn):
        return _heartbeat(conn, client, args, now=now, emit=emit)


def _heartbeat(conn: sqlite3.Connection, client: Client, args: dict, *, now: float | None = None,
               emit: Callable | None = None) -> dict:
    now = time.time() if now is None else now
    version = check_heartbeat(args)
    row = get(conn)
    if row is None or client.kind != "brain":
        raise HeartbeatError("no brain is paired")
    if not row["online"]:                      # the box is on, but switched offline: only "seen"
        conn.execute("UPDATE brain SET last_seen_at = ? WHERE id = 1", (int(now),))
    else:
        conn.execute("UPDATE brain SET last_seen_at = ?, silent = 0, came_up = 1, "
                     "agent_version = COALESCE(NULLIF(?, ''), agent_version) WHERE id = 1", (int(now), version))
        # The first heartbeat after a switch online was sent before the agent knew of it: what it says of the model is
        # from the time before.
        _note_model(conn, row, args.get("model_ok") if row["came_up"] else None, now)
        if row["silent"]:
            audit.record(conn, f"brain:{row['name']}", "brain.back")
            _emit(emit, "brain", "info", "The brain is back", f"The brain '{row['name']}' is sending heartbeats again.")
    return {"mode": row["mode"], "time": _iso(now), "clock": round(float(now), 3), "state": "online" if row["online"] else "offline",
            "online_since": _iso(row["online_since"]) if row["online"] and row["online_since"] else None,
            "offline_at": _iso(row["offline_at"]) if row["offline_at"] else None,
            "incident_seq": brain_reports.incident_seq(conn, now)}     # a new incident book continues from here



MODE_SEVERITY = {"management": "info", "monitoring": "warn", "defense": "urgent"}
REASON_MAX = 200
DEFENSE_MINUTES = 60                    # the default of [brain] defense_minutes, for when the config cannot be read


def _iso(ts: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


def defense_ends(row: sqlite3.Row, cfg: config.Config) -> int | None:
    """When the clock of a running defense runs out (None outside defense)."""
    if row["mode"] != "defense" or cfg.brain is None:
        return None
    return int(row["mode_since"] or row["paired_at"]) + cfg.brain.defense_minutes * 60


def _mode_from(row) -> str | None:
    """The mode before the last change, only when it was written with that change (`<mode>@<since>`): a
    firewall downgraded to a version that does not keep it, then upgraded again, has an older one, which could
    make a person's lowering read as a raise. Anything else: None (unknown: the agent uses the mode it last read)."""
    raw = row["mode_from"] if "mode_from" in row.keys() else None
    mode, _, at = str(raw or "").partition("@")
    return mode if mode in MODES and at.isdigit() and int(at) == (row["mode_since"] or -1) else None


def mode_info(row: sqlite3.Row, cfg: config.Config, groups, now: float | None = None) -> dict:
    """What `mode_get` answers: the mode, since when, by whom and why, how far the brain may raise it on its
    own, when defense runs out, and the groups the brain has now. And `now`, the firewall's own clock at the
    answer, so the agent compares `since` (and every other time the firewall gives) on one clock."""
    ends = defense_ends(row, cfg)
    return {"mode": row["mode"], "since": _iso(row["mode_since"] or row["paired_at"]),
            "by": row["mode_by"] or "swirlgate", "reason": row["mode_reason"],
            # the mode before the last change (None: unknown, e.g. the pairing's own)
            "from": _mode_from(row),
            "may_enter": cfg.brain.may_enter if cfg.brain is not None else MODES[0],
            "defense_ends_at": _iso(ends) if ends else None, "groups": sorted(groups),
            "now": _iso(time.time() if now is None else now),
            # the same with its fraction (the agent measures the clocks' difference to the second)
            "clock": round(float(time.time() if now is None else now), 3)}


def set_mode(conn: sqlite3.Connection, cfg: config.Config, mode, reason, *, actor: str, by_brain: bool,
             now: float | None = None, emit: Callable | None = None) -> dict:
    """Set the mode. The brain (`by_brain`) may go down, or stay (a renewal, which restarts the defense clock),
    always, and up only as far as `[brain] may_enter`; an admin has no limit. A change is audited
    (`old → new — reason`) and told (urgent for defense, warn for monitoring, info for management); a
    renewal is audited and not told."""
    with _txn(conn):
        row = get(conn)
        if row is not None and not row["online"]:
            raise BrainError("the brain is offline: switch it online first")
        return _set_mode(conn, cfg, mode, reason, actor=actor, by_brain=by_brain, now=now, emit=emit)


def _set_mode(conn: sqlite3.Connection, cfg: config.Config, mode, reason, *, actor: str, by_brain: bool,
              now: float | None = None, emit: Callable | None = None) -> dict:
    now = time.time() if now is None else now
    row = get(conn)
    if row is None:
        raise BrainError("no brain is paired")
    if mode not in MODES:
        raise BrainError(f"mode: one of {', '.join(MODES)}")
    reason = reason.strip() if isinstance(reason, str) else ""
    if not 1 <= len(reason) <= REASON_MAX:
        raise BrainError(f"reason: 1-{REASON_MAX} characters, say why")
    old = row["mode"]
    limit = cfg.brain.may_enter if cfg.brain is not None else MODES[0]
    if by_brain and MODES.index(mode) > MODES.index(old) and MODES.index(mode) > MODES.index(limit):
        raise BrainError(f"the brain may not enter {mode}: on its own it may go up to {limit} "
                         "([brain] may_enter); an admin can set it")
    if mode == old:                       # a renewal: only defense has a clock to restart
        if mode == "defense" or not by_brain:
            # An admin who sets the mode that runs makes a decision now: who and when go together
            # (otherwise `by` would become the admin while `since` stayed at the earlier change, and the
            # agent would date the person's decision too early).
            conn.execute("UPDATE brain SET mode_since = ?, mode_by = ?, mode_reason = ?, mode_from = ? WHERE id = 1",
                         (int(now), actor, reason, f"{old}@{int(now)}"))
        # The brain setting the management or monitoring that runs changes nothing: the decision it would
        # overwrite (a person's, the firewall's) keeps its `by` and `since`, so the agent still sees a
        # person's decision.
        audit.record(conn, actor, "brain.mode", f"{old} → {mode} — {reason} (renewed)")
        return {"mode": mode, "changed": False, "from": old}
    conn.execute("UPDATE brain SET mode = ?, mode_since = ?, mode_by = ?, mode_reason = ?, mode_from = ? WHERE id = 1",
                 (mode, int(now), actor, reason, f"{old}@{int(now)}"))
    audit.record(conn, actor, "brain.mode", f"{old} → {mode} — {reason}")
    if by_brain:
        brain_reports.note_seq(conn, reason)                     # "<id>: ..."
    entries, told = _mode_changes_told(conn, actor) if by_brain else (0, 0)
    if mode == "defense" and by_brain:
        # An entry INTO defense has a budget of its own, outside the 6; past its 4 it is in the audit
        # trail only.
        if entries <= DEFENSE_TOLD_PER_HOUR:
            _emit(emit, "brain", MODE_SEVERITY[mode], f"The brain is in {mode} mode",
                  f"{actor} changed the mode from {old} to {mode}: {reason}")
    elif told <= MODE_TOLD_PER_HOUR:
        _emit(emit, "brain", MODE_SEVERITY[mode], f"The brain is in {mode} mode",
              f"{actor} changed the mode from {old} to {mode}: {reason}")
    elif told == MODE_TOLD_PER_HOUR + 1:
        _emit(emit, "brain", "warn", MODE_FLAP_TITLE,
              f"{actor} changed the mode {told} times in the last hour; the next changes this hour are in the audit "
              f"trail only. It is now {mode}: {reason}. Look at Brain → Status.")
    # The mode it changed from, the firewall's own word (the agent puts a raise back to it).
    return {"mode": mode, "changed": True, "from": old}


MAY_ENTER_KEY = "brain_may_enter_seen"     # settings: the `[brain] may_enter` the firewall last followed
MAY_ENTER_REASON = "[brain] may_enter was lowered to {limit}; running timed actions keep their time (Actions page)"


def follow_may_enter(conn: sqlite3.Connection, cfg: config.Config | None, *, now: float | None = None,
                     emit: Callable | None = None) -> bool:
    """An apply that lowers `[brain] may_enter` below the current mode lowers the mode to the new limit at
    once, whoever set it (the owner who switches to shadow mode during an incident wants no acting brain).
    Audited and told once like any change by the firewall (actor `swirlgate`). Running timed actions keep
    their lifetime, as when a person lowers the mode or switches the brain offline; a person releases them on
    the Actions page. Edge-triggered on the limit the firewall last saw (`settings`), so an admin may still set
    a mode above the new limit by hand afterwards. With no record yet (the first look after an upgrade) only a
    mode the brain set itself is lowered: an admin's is not second-guessed. Called on every brain request
    (`client_for`) and by the watch; True when it lowered the mode."""
    from swirlgate import db
    if cfg is None or cfg.brain is None or cfg.brain.may_enter not in MODES:
        return False
    limit = cfg.brain.may_enter
    row = get(conn)
    if row is None or db.get_setting(conn, MAY_ENTER_KEY) == limit:
        return False                                     # the common case: the limit did not change, no write
    with _txn(conn):
        row = get(conn)
        if row is None:
            return False
        seen = db.get_setting(conn, MAY_ENTER_KEY)
        if seen != limit:
            db.set_setting(conn, MAY_ENTER_KEY, limit)
        above = MODES.index(row["mode"]) > MODES.index(limit)
        if seen in MODES:
            lowered = MODES.index(limit) < MODES.index(seen)
        else:
            lowered = str(row["mode_by"] or "").startswith("brain:")
        if not (above and lowered):
            return False
        _set_mode(conn, cfg, limit, MAY_ENTER_REASON.format(limit=limit), actor="swirlgate", by_brain=False,
                  now=now, emit=emit)
    return True


MODE_TOLD_PER_HOUR = 6              # a brain's own mode changes told an hour; a flapping brain could fill the box's
#                                     own urgent room on every channel otherwise (each change to defense is urgent)
DEFENSE_TOLD_PER_HOUR = 4           # entries into defense, told outside the 6 (their own budget)
MODE_FLAP_TITLE = "The brain keeps changing its mode — a person should look"


def _mode_changes_told(conn: sqlite3.Connection, actor: str) -> tuple[int, int]:
    """The brain's own mode changes (not renewals) in the last hour, this one included, as (entries into defense,
    every other change). Told apart by the "old → new" head the firewall writes (a renewal has old == new),
    never by the brain's reason, which could end in "(renewed)" to hide a change."""
    entries = others = 0
    now = int(time.time())          # a row dated after now is of a clock set back since: it is not in the last hour
    for (detail,) in conn.execute("SELECT detail FROM audit WHERE actor = ? AND action = 'brain.mode' AND at > ? "
                                  "AND at <= ?", (actor, now - 3600, now + actions.SLACK)):
        old, _, rest = str(detail).partition(" → ")
        new = rest.split(" — ", 1)[0]
        if new != old:
            if new == "defense":
                entries += 1
            else:
                others += 1
    return entries, others



def _setting(conn: sqlite3.Connection, key: str) -> dict:
    from swirlgate import db
    try:
        data = json.loads(db.get_setting(conn, key) or "")
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def _period(row: sqlite3.Row) -> int:
    """When the brain was last switched online: the name of the online period its records belong to."""
    return int(row["online_since"] or row["paired_at"])


def _note_model(conn: sqlite3.Connection, row: sqlite3.Row, ok: bool | None, now: float) -> None:
    """The agent's last probe of the model, as this heartbeat gives it: `ok`, and `ok_at`, when it last answered in this
    online period. None (no model, one that cannot be probed, no probe yet) is kept as it is: it says nothing."""
    from swirlgate import db
    was = _setting(conn, MODEL_SEEN_KEY)
    if was.get("period") != _period(row):
        was = {}
    ok_at = was.get("ok_at")
    if ok and (ok_at is None or not 0 <= now - ok_at < 60):          # once a minute is enough, not at every heartbeat
        ok_at = int(now)
    seen = {"period": _period(row), "ok": ok, "ok_at": ok_at}
    if seen != was:
        db.set_setting(conn, MODEL_SEEN_KEY, json.dumps(seen))


def _model_wait(conn: sqlite3.Connection, row: sqlite3.Row, cfg: config.Config) -> dict:
    """The watch's record of this model in this online period, {} when it has none yet."""
    wait = _setting(conn, MODEL_WAIT_KEY)
    return wait if (wait.get("period"), wait.get("url")) == (_period(row), cfg.brain.model.url) else {}


def model_state(conn: sqlite3.Connection, row: sqlite3.Row | None, cfg: config.Config | None, now: float) -> str | None:
    """up; waiting (not answered since the switch online, within `start_minutes`); down. None when there is nothing to
    say: no brain, no model, switched offline, a silent agent, or an agent that gives no answer (a model it cannot
    probe without a paid request, or no probe yet)."""
    if row is None or cfg is None or cfg.brain is None or cfg.brain.model is None or state(row, cfg, now) != "online":
        return None
    seen = _setting(conn, MODEL_SEEN_KEY)
    if seen.get("period") != _period(row) or not isinstance(seen.get("ok"), bool):
        return None
    if seen["ok"]:
        return "up"
    since = _model_wait(conn, row, cfg).get("since", _period(row))
    came_up = seen.get("ok_at") is not None and seen["ok_at"] >= since
    return "waiting" if not came_up and now - since <= start_minutes(cfg) * 60 else "down"


def _watch_model(conn: sqlite3.Connection, row: sqlite3.Row, cfg: config.Config | None, now: float,
                 emit: Callable | None) -> int:
    """One warning when the model has not answered `start_minutes` after the brain was switched online. A model set or
    changed while the brain is online has its time from then. One that answered and went away again later is not told
    here: the agent goes on by `fallback`, and the page shows it."""
    from swirlgate import db
    if cfg is None or cfg.brain is None or cfg.brain.model is None or not row["online"]:
        return 0
    wait = _model_wait(conn, row, cfg)
    if not wait:
        fresh = now - _period(row) <= 2 * 60             # seen in the first minutes: the wait is for this switch online
        wait = {"period": _period(row), "url": cfg.brain.model.url, "since": _period(row) if fresh else int(now),
                "told": False}
        db.set_setting(conn, MODEL_WAIT_KEY, json.dumps(wait))
    seen = _setting(conn, MODEL_SEEN_KEY)
    if wait["told"] or model_state(conn, row, cfg, now) != "down" or (seen.get("ok_at") or 0) >= wait["since"]:
        return 0
    db.set_setting(conn, MODEL_WAIT_KEY, json.dumps({**wait, "told": True}))
    b, minutes = cfg.brain, start_minutes(cfg)
    host, port, _ = config.model_endpoint(b.model.url) or ("?", 0, "")
    audit.record(conn, "brain", "brain.model", f"no answer from {host}:{port} within {minutes} minutes")
    woken = " (the firewall sent it a Wake-on-LAN packet: that must be on in its BIOS and its network card)" if b.wake_mac else ""
    without = ("still isolates the clearest attacks by rule" if b.fallback == "act" else "only tells you what it sees")
    _emit(emit, "brain", "warn", "The model did not come up",
          f"The brain is online, and its model at {host}:{port} has not answered within {minutes} minutes. Check that its "
          f"machine is on{woken} and that the model server runs there. The brain works on without it: it {without} "
          f"([brain] fallback = \"{b.fallback}\").")
    return 1


def start_minutes(cfg: config.Config | None) -> int:
    b = cfg.brain if cfg is not None else None
    return b.start_minutes if b is not None else START_MINUTES


def state(row: sqlite3.Row | None, cfg: config.Config | None, now: float) -> str | None:
    """offline (switched off); starting (switched on, no heartbeat yet, for at most 90 s: the agent is on this box and
    asks once a minute while offline); online (heartbeats come); silent (none for 90 s). None with no brain. Whether
    the model answers is another question: model_state."""
    if row is None:
        return None
    if not row["online"]:
        return "offline"
    if not row["came_up"]:
        return "starting" if now - _period(row) <= SILENT_AFTER else "silent"
    return "online" if alive(row, now) else "silent"


def set_online(conn: sqlite3.Connection, cfg: config.Config | None, on: bool, *, actor: str, reason: str = "",
               now: float | None = None, emit: Callable | None = None, state_dir: Path | None = None) -> dict:
    """Switch the brain online or offline: runtime state like the mode, one audit row (`brain.online` /
    `brain.offline`). The same state again changes nothing and writes nothing. Offline drops the mode to
    management (its own `brain.mode` row, no notification) and leaves running timed actions alone: they keep
    their lifetime. Only the window (actor `swirlgate`) tells the channels; a person who switched knows.
    Online with `[brain] wake_mac` set also writes the wake request into `state_dir` (the console's state directory)."""
    now = time.time() if now is None else now
    with _txn(conn):
        row = get(conn)
        if row is None:
            raise BrainError("no brain is paired")
        if bool(row["online"]) == bool(on):
            return {"online": bool(on), "changed": False}
        reason = (reason or "").strip()[:REASON_MAX]
        if on:
            conn.execute("UPDATE brain SET online = 1, online_since = ?, online_by = ?, came_up = 0, silent = 0 "
                         "WHERE id = 1", (int(now), actor))
            mac = cfg.brain.wake_mac if cfg is not None and cfg.brain is not None else None
            if mac:
                request_wake(mac, state_dir)
        else:
            conn.execute("UPDATE brain SET online = 0, offline_at = ?, online_by = ?, silent = 0 WHERE id = 1",
                         (int(now), actor))
            if row["mode"] != "management":
                _set_mode(conn, cfg or config.Config(), "management", "offline", actor=actor, by_brain=False,
                          now=now, emit=lambda *a, **k: True)
        audit.record(conn, actor, "brain.online" if on else "brain.offline",
                     row["name"] + (f" — {reason}" if reason else ""))
    if actor == "swirlgate":
        word = "online" if on else "offline"
        _emit(emit, "brain", "info", f"The brain is {word}",
              f"The daily window switched the brain '{row['name']}' {word}."
              + ("" if on else " The firewall works without it."))
    if not conn.in_transaction:                    # inside the caller's, root would still read the state before
        follow_alert_watch()
    return {"online": bool(on), "changed": True}


def follow_alert_watch() -> None:
    """Have root start or stop the unit that notices a severe alert for the brain (swirlgate/alert_stamp.py), now that
    the switch is stored. The console, the watch and the CLI all ask the root helper. A failure is said and does not
    undo the switch: without the unit the brain looks at its ordinary interval, and without the brain nobody reads
    what the unit writes."""
    from swirlgate import privsock
    code, out, err = privsock.request(["brain-alert-watch"], timeout=30)
    if code:
        print(f"brain: the watch for severe alerts did not follow the switch: {(err or out).strip()[-300:]}", file=sys.stderr)



def wake_file(state_dir: Path | None = None) -> Path:
    from swirlgate import db
    return (state_dir or db.state_dir()) / WAKE_FILE


def request_wake(mac: str, state_dir: Path | None = None) -> None:
    """Ask swirlgate-brain-wake.service (through its .path unit) to wake `mac`: the MAC in a file, atomically.
    The console and the watch have no network of their own to send it with."""
    fsio.atomic_write(wake_file(state_dir), mac.lower() + "\n", mode=0o640)


def magic_packet(mac: str) -> bytes:
    """Six 0xff, then the MAC sixteen times."""
    raw = bytes.fromhex(mac.replace(":", ""))
    if len(raw) != 6:
        raise ValueError("not a MAC")
    return b"\xff" * 6 + raw * 16


def wake_destination(cfg: config.Config) -> str | None:
    """The directed broadcast of the network the model's machine is in (for a /31, which has none, the machine's own
    address). None when the model's URL does not name a machine in one of the box's networks."""
    net = config.wake_network(cfg)
    if net is None:
        return None
    n = net.interface.network
    return str(n.broadcast_address) if n.prefixlen < 31 else config.model_endpoint(cfg.brain.model.url)[0]


def send_wake(mac: str, dest: str, *, sock_factory: Callable | None = None,
              sleep: Callable | None = None) -> int:
    """The magic packet to `dest`:9 over UDP with SO_BROADCAST, WAKE_SENDS times one second apart. How many went."""
    packet = magic_packet(mac)
    sent = 0
    sock_factory, sleep = sock_factory or socket.socket, sleep or time.sleep     # looked up now: tests replace them
    with sock_factory(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        for i in range(WAKE_SENDS):
            if i:
                sleep(1)
            try:
                s.sendto(packet, (dest, WAKE_PORT))
                sent += 1
            except OSError:
                continue
    return sent


def wake(conn: sqlite3.Connection, cfg: config.Config | None, *, state_dir: Path | None = None,
         sock_factory: Callable | None = None, sleep: Callable | None = None) -> int:
    """The service's one job: read and remove the request file, send the packet, audit `brain.wake`. 0 sent, 1 when
    it could not (no request, a bad MAC, a model in none of the box's networks), 2 when every send failed."""
    path = wake_file(state_dir)
    try:
        mac = path.read_text().strip().lower()[:32]
    except OSError:
        return 1
    with contextlib.suppress(OSError):
        path.unlink()
    if not config.unicast_mac(mac):
        print("brain wake: the request holds no unicast MAC", file=sys.stderr)
        return 1
    dest = wake_destination(cfg) if cfg is not None else None
    if dest is None:
        why = "brain.model.url names no machine in one of this box's networks"
        audit.record(conn, "swirlgate", "brain.wake", f"{mac}: not sent, {why}")
        print(f"brain wake: {why}", file=sys.stderr)
        return 1
    sent = send_wake(mac, dest, sock_factory=sock_factory, sleep=sleep)
    audit.record(conn, "swirlgate", "brain.wake", f"{mac} to {dest}:{WAKE_PORT}, {sent} of {WAKE_SENDS} sent")
    return 0 if sent else 2



def alive(row: sqlite3.Row, now: float) -> bool:
    return now - (row["last_seen_at"] or row["paired_at"]) <= SILENT_AFTER


WINDOW_EDGE_KEY = "brain_window_edge"     # settings: the last window edge applied, "<YYYY-MM-DD> start|end"


def window_edge(window: str | None, now: float) -> tuple[str, str] | None:
    """The window's most recent edge at `now`, in the firewall's local time: ("start" | "end", "<date> start|end"),
    the date being the day the edge fell on. None with no (valid) window."""
    bounds = config.brain_window(window)
    if bounds is None:
        return None
    start, end = bounds
    lt = time.localtime(now)
    minute = lt.tm_hour * 60 + lt.tm_min
    inside = (minute - start) % 1440 < (end - start) % 1440
    edge, at = ("start", start) if inside else ("end", end)
    day = now if minute >= at else now - 86400          # the edge was earlier today, or yesterday
    return edge, f"{time.strftime('%Y-%m-%d', time.localtime(day))} {edge}"


def next_edge(window: str | None, now: float) -> tuple[str, int] | None:
    """("start" | "end", when) of the window's next edge after `now`, for the page. None with no window.

    Each edge is a wall-clock time: today's date at its HH:MM, tomorrow's when that is not after `now`, read
    back as epoch seconds with `tm_isdst = -1`, so a daylight-saving change between `now` and the edge is in
    the answer (a DST night is 23 or 25 hours long). An edge time a spring-forward skips (02:30 when the
    clocks jump 02:00 → 03:00) is whatever `mktime` makes of it."""
    bounds = config.brain_window(window)
    if bounds is None:
        return None
    lt = time.localtime(now)
    today = (lt.tm_year, lt.tm_mon, lt.tm_mday)

    def at_epoch(minute: int) -> int:                        # the edge's HH:MM today (tomorrow when past), second 0
        h, m = divmod(minute, 60)
        when = int(time.mktime((*today, h, m, 0, 0, 0, -1)))
        return when if when > now else int(time.mktime((today[0], today[1], today[2] + 1, h, m, 0, 0, 0, -1)))

    edges = [(edge, at_epoch(at)) for edge, at in (("start", bounds[0]), ("end", bounds[1]))]
    return min(edges, key=lambda e: e[1])


def _window(conn: sqlite3.Connection, cfg: config.Config | None, now: float, emit: Callable | None) -> int:
    """The daily window: an edge is applied once (remembered in `settings`), so a missed minute, a restart or a
    second run does not repeat it and a person's switch holds until the next edge. A firewall that was off across
    an edge applies the side it is on when it comes back. The end edge waits while the mode is defense: it is
    applied on the first watch after defense ended. 1 when it switched (one info message), else 0."""
    from swirlgate import db
    b = cfg.brain if cfg is not None else None
    edge = window_edge(b.window if b is not None else None, now)
    if edge is None:
        return 0
    side, key = edge
    with _txn(conn):                                   # the edge and its record: both or neither
        if db.get_setting(conn, WINDOW_EDGE_KEY) == key:
            return 0
        row = get(conn)
        if side == "end" and row["mode"] == "defense":
            return 0                                   # waits for defense to end (clock or brain)
        out = set_online(conn, cfg, side == "start", actor="swirlgate", reason="window", now=now, emit=emit)
        db.set_setting(conn, WINDOW_EDGE_KEY, key)
    if out["changed"]:
        follow_alert_watch()
    return 1 if out["changed"] else 0


def watch(conn: sqlite3.Connection, *, now: float | None = None, emit: Callable | None = None,
          cfg: config.Config | None = None, unit: Callable[[], dict] | None = None) -> int:
    """One look. Returns how many messages it queued. Defense that has run past its time falls back to
    monitoring (the only thing that lowers a mode on its own, whoever set it); the window switches the brain at
    its edges; a model that did not come up is told, once per switch online; and a brain switched online that sends no
    heartbeats is called silent, once. Offline it is never silent. `cfg` is the running config (`defense_minutes`, `window`,
    `start_minutes`); without it the defaults apply and there is no window. `unit` reads the agent's service
    (brain_unit.look), asked only when there is a silence to explain; without it the message does not name a cause."""
    now = time.time() if now is None else now
    told = tell_ended(conn, emit)
    row = get(conn)
    if row is None:
        return told
    sent = told + int(follow_may_enter(conn, cfg, now=now, emit=emit))
    row = get(conn)
    sent += _defense_clock(conn, row, cfg, now, emit)
    sent += _window(conn, cfg, now, emit)
    row = get(conn)
    sent += _watch_model(conn, row, cfg, now, emit)
    if row["silent"] or state(row, cfg, now) != "silent":
        return sent
    conn.execute("UPDATE brain SET silent = 1 WHERE id = 1")
    since = (row["last_seen_at"] or row["paired_at"]) if row["came_up"] else _period(row)
    at = time.strftime("%H:%M", time.localtime(since))
    audit.record(conn, "brain", "brain.silent", f"{row['name']}: no heartbeat since {at}")
    _emit(emit, "brain", "urgent", f"The brain is silent since {at}",
          f"The brain '{row['name']}' has not sent a heartbeat for {SILENT_AFTER} seconds. "
          f"{brain_unit.explain(unit() if unit is not None else {})} The firewall works without it.")
    return sent + 1


def _defense_clock(conn: sqlite3.Connection, row: sqlite3.Row, cfg: config.Config | None, now: float,
                   emit: Callable | None) -> int:
    """Defense past `mode_since + defense_minutes` becomes monitoring: actor swirlgate, reason "defense time is up",
    one warn notification (what set_mode does for a change to monitoring). 1 when it did, else 0."""
    if row["mode"] != "defense":
        return 0
    minutes = cfg.brain.defense_minutes if cfg is not None and cfg.brain is not None else DEFENSE_MINUTES
    if now < int(row["mode_since"] or row["paired_at"]) + minutes * 60:
        return 0
    set_mode(conn, cfg or config.Config(), "monitoring", "defense time is up", actor="swirlgate", by_brain=False,
             now=now, emit=emit)
    return 1


def main(argv: list[str] | None = None) -> int:
    from swirlgate import db
    argv = sys.argv[1:] if argv is None else argv
    if argv not in (["watch"], ["wake"]):
        print("usage: python3 -m swirlgate.brain watch|wake", file=sys.stderr)
        return 2
    from swirlgate.addons import ai
    if not ai.installed():
        return 0                                   # the AI add-on is off: no brain to watch or wake
    if argv == ["wake"]:
        return _wake_main()
    if not (db.state_dir() / "swirlgate.db").exists():
        return 0                                   # no console database yet: no brain
    try:
        conn = db.connect()
    except (OSError, sqlite3.Error) as e:
        print(str(e)[-300:], file=sys.stderr)
        return 1
    try:
        row = get(conn)
        cfg = None
        if row is not None:          # the config is read only with a brain paired (defense clock, window, start)
            try:
                cfg = config.load(config.DEFAULT_PATH)[0]
            except (OSError, ValueError):
                cfg = None
        watch(conn, cfg=cfg, unit=brain_unit.look)
    except sqlite3.Error as e:
        print(str(e)[-300:], file=sys.stderr)
        return 1
    finally:
        conn.close()
    return 0


def _wake_main() -> int:
    from swirlgate import db
    if not wake_file().exists() or not (db.state_dir() / "swirlgate.db").exists():
        return 0                                   # nothing asked for
    try:
        cfg = config.load(config.DEFAULT_PATH)[0]
    except (OSError, ValueError):
        cfg = None
    try:
        conn = db.connect()
    except (OSError, sqlite3.Error) as e:
        print(str(e)[-300:], file=sys.stderr)
        return 1
    try:
        return wake(conn, cfg)
    except sqlite3.Error as e:
        print(str(e)[-300:], file=sys.stderr)
        return 1
    finally:
        conn.close()


if __name__ == "__main__":
    sys.exit(main())
