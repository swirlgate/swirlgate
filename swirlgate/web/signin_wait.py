"""The wait that grows after repeated wrong passwords from one source address.

The console lets an address make FAIL_LIMIT wrong tries in a minute (`app.py`). That alone allows thousands of guesses
a day from one address, so every time an address fills its burst it must also wait before its next try is even
looked at, and the wait grows with each round: LADDER seconds, the last rung repeating. A round is forgotten after
QUIET seconds without a wrong try, and a successful sign-in that matches the failures clears it.

What is counted is the source address and the kind of form (`login`, `account`, `backup`), never the account name, so
a remote party cannot make an account unusable for others by guessing its name from another address. The only use
of the name is the way back: a sign-in clears the ladder only when every wrong try was for that same name, so a
valid low-privilege account is no way to reset the guesses made at another one.

State lives in the console's database (`signin_wait`), so a restart does not reset it, and is read and written
per request, so `swirlgate signin-wait clear` takes effect at once. The table holds at most MAX_ROWS rows.
"""
import ipaddress
import math
import sqlite3
import time
from collections.abc import Callable
from pathlib import Path

from swirlgate import bootclock, db

LADDER = (60, 120, 300, 900, 1800)     # seconds of waiting after the 1st, 2nd, ... round of wrong tries
QUIET = 7200                           # seconds without a wrong try after which the ladder starts again
MAX_ROWS = 512
WAIT_SAYING = "Too many failed attempts. Wait %(minutes)s min and try again."


def wait_saying(seconds: int) -> str:
    """The refusal that says how long to wait, rounded up to whole minutes (the wait itself is the only figure)."""
    return WAIT_SAYING % {"minutes": max(1, -(-seconds // 60))}


def source_of(ip: str) -> str:
    """The unit a limit counts: an IPv4 address as it is, an IPv6 address as its /64 (one host can rotate through
    the 2^64 addresses of its prefix, and a LAN gives each host one /64), an IPv4-mapped address as its IPv4 one.
    Anything that is not an address (the test client's name, "?") stays as written."""
    try:
        addr = ipaddress.ip_address(ip.split("%", 1)[0])
    except ValueError:
        return ip
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped:
            return str(addr.ipv4_mapped)
        return str(ipaddress.ip_network(f"{addr}/64", strict=False))
    return str(addr)


class Ladder:
    """`clock`, `mono` and `boot` are the wall clock, the monotonic clock and the boot id; a test drives them."""

    def __init__(self, state: Path, clock: Callable[[], float] = time.time,
                 mono: Callable[[], float] = bootclock.monotonic,
                 boot: Callable[[], str] = bootclock.boot_id):
        self.state, self.clock, self.mono, self.boot = state, clock, mono, boot

    def _conn(self) -> sqlite3.Connection:
        return db.connect(self.state)

    def remaining(self, source: str, kind: str) -> int:
        """Whole seconds this source still has to wait, 0 when it may try. Counted on the monotonic clock while
        the box has not rebooted since the wait began (a clock step cannot shorten or stretch it); after a reboot
        the wall clock is all there is, and whatever it says is held between 0 and the wait's own length, so a
        clock set far back never makes an absurd wait and one set far ahead ends it, never more."""
        conn = self._conn()
        try:
            row = conn.execute("SELECT wait, until_wall, until_mono, boot FROM signin_wait WHERE source = ? AND kind = ?",
                               (source, kind)).fetchone()
        finally:
            conn.close()
        if row is None:
            return 0
        left = row["until_mono"] - self.mono() if row["boot"] == self.boot() else row["until_wall"] - self.clock()
        if not math.isfinite(left):
            return 0
        return math.ceil(min(max(left, 0.0), float(row["wait"])))

    def round_filled(self, source: str, kind: str, names: set[str]) -> int:
        """The burst of wrong tries is full: start the next wait and return its seconds. `names` are the account
        names those tries were for."""
        now, mono = self.clock(), self.mono()
        conn = self._conn()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT rounds, last_fail, name, mixed FROM signin_wait WHERE source = ? AND kind = ?",
                               (source, kind)).fetchone()
            rounds, mixed, name = 0, 0, ""
            if row is not None and now - min(row["last_fail"], now) <= QUIET:
                rounds, mixed, name = row["rounds"], row["mixed"], row["name"]
            rounds = min(rounds + 1, len(LADDER))
            wait = LADDER[rounds - 1]
            seen = names | ({name} if name else set())
            conn.execute("INSERT OR REPLACE INTO signin_wait (source, kind, rounds, wait, until_wall, until_mono, boot, "
                         "last_fail, name, mixed) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                         (source, kind, rounds, wait, now + wait, mono + wait, self.boot(), now,
                          sorted(seen)[0] if len(seen) == 1 else "", int(mixed or len(seen) > 1)))
            self._prune(conn, now, source, kind)
            conn.execute("COMMIT")
            return wait
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def _prune(self, conn: sqlite3.Connection, now: float, source: str, kind: str) -> None:
        """Rows quiet for QUIET seconds go; if more than MAX_ROWS are left the ones nearest to their end go
        first, so rotating addresses cannot grow the table, and a source that is waiting now is the last to be
        forgotten. The row just written (`source`, `kind`) is never the one that goes: its wait is the shortest
        in a table full of longer ones, and losing it would let that source try again at once."""
        conn.execute("DELETE FROM signin_wait WHERE last_fail < ? OR last_fail > ?", (now - QUIET, now + QUIET))
        conn.execute("DELETE FROM signin_wait WHERE rowid IN (SELECT rowid FROM signin_wait "
                     "WHERE NOT (source = ? AND kind = ?) "
                     "ORDER BY until_wall DESC, last_fail DESC LIMIT -1 OFFSET ?)", (source, kind, MAX_ROWS - 1))

    def signed_in(self, source: str, kind: str, name: str) -> None:
        """A correct password for `name`: the ladder of this source starts again unless wrong tries for another
        name are part of it."""
        conn = self._conn()
        try:
            conn.execute("DELETE FROM signin_wait WHERE source = ? AND kind = ? AND mixed = 0 AND name IN ('', ?)",
                         (source, kind, name))
        finally:
            conn.close()

    def waiting(self) -> list[tuple[str, str, int, int]]:
        """(source, kind, round, seconds left) of every row, longest wait first."""
        conn = self._conn()
        try:
            rows = conn.execute("SELECT source, kind FROM signin_wait").fetchall()
            rounds = {(r["source"], r["kind"]): r["rounds"] for r in
                      conn.execute("SELECT source, kind, rounds FROM signin_wait")}
        finally:
            conn.close()
        out = [(r["source"], r["kind"], rounds[(r["source"], r["kind"])], self.remaining(r["source"], r["kind"]))
               for r in rows]
        return sorted(out, key=lambda x: -x[3])

    def clear(self, source: str | None = None) -> int:
        """Forget one source (every kind) or, with None, all of them. Returns how many rows went."""
        conn = self._conn()
        try:
            if source is None:
                cur = conn.execute("DELETE FROM signin_wait")
            else:
                cur = conn.execute("DELETE FROM signin_wait WHERE source = ?", (source_of(source),))
            return cur.rowcount
        finally:
            conn.close()
