"""Unbound's state for the DNS page and the doctor (via `swirlgate-priv unbound-status`).

Three questions: is the unit up, does it answer a signed name, and did it check the signature. The last one is what
the add-on is for, and a resolver says it in one bit of the answer (AD), which Unbound sets only when the whole chain
from the root key to the name was valid. A name with a broken signature is not asked for: there is none that this box
could make for itself without the internet, and one that somebody else keeps broken on purpose can be repaired or
withdrawn any day. Refusing a bad signature and setting the bit for a good one are the same check.

The rest is read from the unit's own log since its last start: the totals it writes at an interval, and the names that
failed with Unbound's reason. The names are part of what the devices looked up: the page shows them to admins only.
"""
from __future__ import annotations

import os
import re
import socket
import struct
import subprocess
import time
from collections.abc import Callable

from swirlgate import textclean
from swirlgate.doh_status import build_query
from swirlgate.modules.unbound import PORT, UNIT

NAME = "debian.org"          # signed, and a box that cannot resolve it gets no updates either
TIMEOUT = 5.0                # a first lookup walks from the root and takes a second or two
WANT_AD = 0x0120             # recursion desired, and "say whether you validated"
SERVFAIL = 2
FAILURES = 5
LOG_LINES = 1000

STARTED = "info: start of service (unbound"
TOTALS = re.compile(r"server stats for thread \d+: (\d+) queries, (\d+) answers from cache")
FAILED = re.compile(r"(?:SERVFAIL|validation failure) <(\S+) (\S+) IN>: (.+)$")

Run = Callable[[list[str]], subprocess.CompletedProcess]


def verdict(data: bytes, qid: int) -> tuple[bool, bool, str | None]:
    """(answered, validated, what is wrong) of an answer to the query with this id."""
    if len(data) < 12:
        return False, False, "Unbound sent something that is not an answer"
    rid, flags, _, answers = struct.unpack(">HHHH", data[:8])
    if rid != qid or not flags & 0x8000:
        return False, False, "Unbound sent something that is not an answer"
    if flags & 0x000F == SERVFAIL:
        return False, False, f"Unbound could not resolve or could not validate {NAME}"
    if flags & 0x000F or not answers:
        return False, False, f"Unbound found no address for {NAME}"
    if not flags & 0x0020:
        return True, False, f"Unbound answered {NAME} without having validated it"
    return True, True, None


def probe(timeout: float = TIMEOUT, sock: Callable[..., socket.socket] = socket.socket, qid: int | None = None) -> dict:
    qid = int.from_bytes(os.urandom(2), "big") if qid is None else qid
    started = time.monotonic()
    try:
        s = sock(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.settimeout(timeout)
            s.connect(("127.0.0.1", PORT))
            s.send(build_query(NAME, qid, WANT_AD))
            data, _ = s.recvfrom(4096)
        finally:
            s.close()
    except OSError as e:
        return {"answered": False, "validating": False, "ms": None, "error": str(e) or "Unbound did not answer"}
    ms = round((time.monotonic() - started) * 1000)
    answered, validated, error = verdict(data, qid)
    return {"answered": answered, "validating": validated, "ms": ms if answered else None, "error": error}


def from_log(run: Run) -> dict:
    """The totals and the last names that failed, newest first, from the log since the last start."""
    out: dict = {"queries": None, "cached": None, "failures": []}
    try:
        r = run(["journalctl", "-u", UNIT, "-b", "-n", str(LOG_LINES), "--no-pager", "-o", "cat"])
    except (OSError, subprocess.SubprocessError):
        return out
    if r.returncode != 0:
        return out
    failures: dict[tuple[str, str], str] = {}
    for line in r.stdout.splitlines():
        if STARTED in line:
            out["queries"] = out["cached"] = None
            failures.clear()
        elif m := TOTALS.search(line):
            out["queries"], out["cached"] = int(m[1]), int(m[2])
        elif m := FAILED.search(line):
            key = (textclean.clean(m[1].rstrip(".") or ".", 253), textclean.clean(m[2], 16))
            failures.pop(key, None)                  # the newest reason, in the newest place
            failures[key] = textclean.clean(m[3], 200)
    out["failures"] = [{"name": n, "type": t, "reason": why} for (n, t), why in list(failures.items())[::-1][:FAILURES]]
    return out


def active(run: Run) -> bool:
    try:
        return run(["systemctl", "is-active", "-q", UNIT]).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def status(run: Run, probe: Callable[[], dict] = probe) -> dict:
    if not active(run):
        return {"active": False, "answered": False, "validating": False, "ms": None,
                "error": "the Unbound service is not running", "queries": None, "cached": None, "failures": []}
    return {"active": True, **probe(), **from_log(run)}
