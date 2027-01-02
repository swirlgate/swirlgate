"""Warnings the owner has read and decided to live with.

A doctor warning that is a known state of this box (a passwordless sudo rule on a development machine, a port left
open on purpose) can be accepted: it stays on the list, marked as accepted with who accepted it and when, and stops
being presented as something to act on. Nothing is hidden: the check keeps its level (`warn`), so every reader that
only knows levels sees exactly what it saw before, and gains a field that says "accepted".

What "the same warning" means: the check's name plus the check's *finding key* (`doctor.finding`), a short stable
string for what the check found (the sudoers entries, the unexpected sockets), not its wording and not its advice.
Acceptance is per (check, key): when the finding changes, the key changes and the warning is a warning again; when
the check turns ok or a different finding takes its place, the hourly watch drops the stale acceptance, so a finding
that returns later has to be accepted again. A failing check can never be accepted, and neither can a check that
was skipped or is ok: only a warning that is on screen now.

The list is a small JSON file in the box's state directory, not the configuration: it is the owner's decision about
what the box reports, not what the box is. It is root's alone to write, and a read-only reader (the doctor verb in
the helper's sandbox) can read it, which a database the console keeps open in WAL mode would not allow."""
from __future__ import annotations

import json
import re
import time
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path

from swirlgate import fsio, textclean

NAME = "accepted-warnings.json"
ROOT = Path("/")            # the box's root; a test points it at a temp tree
MAX_REASON = 200
MAX_ROWS = 200
CHECK_RE = re.compile(r"^[a-z0-9-]{1,40}\Z")
Audit = Callable[[str, str], object]


class AcceptError(ValueError):
    """A refusal that says why in one line; nothing was changed."""


def path(root: Path | str | None = None) -> Path:
    return Path(root or ROOT) / "var/lib/swirlgate" / NAME


def _locked(root: Path | str | None):
    """Each helper call is its own root process, and the list is read, changed and written back: two at once would
    lose one of the changes."""
    return fsio.locked(path(root).with_suffix(".lock"))


def load(root: Path | str | None = None) -> dict[tuple[str, str], dict]:
    """(check, key) -> {"by", "at", "reason", "detail"}. A missing, unreadable or malformed file is an empty list:
    the owner sees the warnings again, never fewer."""
    try:
        doc = json.loads(path(root).read_text())
        rows = doc["accepted"]
    except (OSError, ValueError, KeyError, TypeError):
        return {}
    out = {}
    for r in rows if isinstance(rows, list) else []:
        try:
            out[(r["check"], r["key"])] = {"by": textclean.clean(str(r["by"]), 64), "at": int(r["at"]), "reason": str(r.get("reason", "")),
                                          "detail": str(r.get("detail", ""))}
        except (KeyError, TypeError, ValueError):
            continue
    return out


def _save(root: Path | str | None, rows: dict[tuple[str, str], dict]) -> None:
    doc = {"version": 1, "accepted": [{"check": c, "key": k, **v} for (c, k), v in sorted(rows.items())]}
    fsio.atomic_write(path(root), json.dumps(doc, indent=1) + "\n", mode=0o640)


def mark(checks: list, rows: dict[tuple[str, str], dict]) -> list:
    """The checks with their finding key filled in and, for a warning that is on the list, `accepted` set to who, when
    and why. The level is not touched: a reader that only knows levels still sees a warning."""
    from swirlgate import doctor
    out = []
    for c in checks:
        key = doctor.finding(c)
        row = rows.get((c.name, key)) if c.level == "warn" else None
        out.append(replace(c, key=key, accepted={k: row[k] for k in ("by", "at", "reason")} if row else None))
    return out


def clean_reason(text: str) -> str:
    one = " ".join(str(text or "").split())
    if len(one) > MAX_REASON:
        raise AcceptError(f"the reason is at most {MAX_REASON} characters")
    if any(not ch.isprintable() for ch in one):
        raise AcceptError("the reason is plain text")
    return one


def accept(root: Path | str | None, checks: list, name: str, key: str, reason: str, who: str,
           audit: Audit | None = None, now: float | None = None) -> dict:
    """Accept the warning `name` has in `checks` (a fresh run). `key`, when given, is the finding the person
    read: a different one now means the box changed since, and nothing is accepted."""
    from swirlgate import doctor
    reason = clean_reason(reason)
    if not isinstance(name, str) or not CHECK_RE.match(name):
        raise AcceptError("not a check name")
    c = next((c for c in checks if c.name == name), None)
    if c is None:
        raise AcceptError(f"doctor has no check named '{name}'")
    if c.level == "fail":
        raise AcceptError(f"'{name}' fails: a failing check is never accepted; fix it")
    if c.level != "warn":
        raise AcceptError(f"'{name}' is {'ok' if c.level == 'ok' else 'skipped'}: there is no warning to accept")
    found = doctor.finding(c)
    if not isinstance(key, str) or not key:
        raise AcceptError("an acceptance names the finding it accepts: pass the check's key (swirlgate doctor shows it)")
    if key != found:
        raise AcceptError(f"'{name}' found something else since you read it: look at it again")
    with _locked(root):
        rows = load(root)
        if (name, found) not in rows and len(rows) >= MAX_ROWS:
            raise AcceptError(f"at most {MAX_ROWS} warnings can be accepted at once")
        rows[(name, found)] = {"by": textclean.clean(who, 64) or "root", "at": int(time.time() if now is None else now), "reason": reason,
                               "detail": c.detail[:300]}
        _save(root, rows)
    if audit is not None:
        audit("doctor.accept", f"{name}" + (f": {reason}" if reason else ""))
    return {"check": name, "key": found, "detail": c.detail, "by": textclean.clean(who, 64) or "root", "reason": reason}


def withdraw(root: Path | str | None, name: str, audit: Audit | None = None) -> dict:
    """Take back every acceptance of `name` (there is at most one for a finding that is there now, and older ones)."""
    with _locked(root):
        rows = load(root)
        gone = [k for k in rows if k[0] == name]
        if not gone:
            raise AcceptError(f"nothing is accepted for '{name}'")
        for k in gone:
            del rows[k]
        _save(root, rows)
    if audit is not None:
        audit("doctor.withdraw", name)
    return {"check": name, "withdrawn": len(gone)}


def lapse(root: Path | str | None, checks: list, audit: Audit | None = None) -> list[str]:
    """Drop the acceptances whose finding is not there any more: the check is ok, fails, or warns about something
    else now. A check that was skipped (no root) or is missing from this run says nothing, so its acceptance stays.
    Returns the names dropped, one audit row each (`doctor.accept.lapsed`)."""
    from swirlgate import doctor
    by_name = {c.name: c for c in checks}
    gone = []
    with _locked(root):
        rows = load(root)
        for (name, key) in list(rows):
            c = by_name.get(name)
            if c is None or c.level == "skip":
                continue
            if c.level == "warn" and doctor.finding(c) == key:
                continue
            del rows[(name, key)]
            gone.append(name)
        if gone:
            _save(root, rows)
    if gone:
        if audit is not None:
            for name in gone:
                audit("doctor.accept.lapsed", f"{name}: the warning is not there any more")
    return gone
