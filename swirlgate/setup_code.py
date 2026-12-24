"""The setup code: proof that the person creating the first account can see this box's console.

A fresh box on a LAN serves its setup page to anyone. Without a code, whoever opens it first owns
the network's gatekeeper. The code is generated while there are no users, shown on the console
(the text above the login prompt, `swirlgate setup-code`) and deleted once the admin exists.
"""
import hmac
import os
import secrets
from pathlib import Path

FILENAME = "setup-code"
# No 0/O, 1/I/L: it is read off a screen and typed by hand.
ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"


def _path(state: Path) -> Path:
    return state / FILENAME


def ensure(state: Path) -> str:
    """The current code, creating one if there is none."""
    p = _path(state)
    try:
        code = p.read_text().strip()
        if code:
            return code
    except FileNotFoundError:
        pass
    code = "-".join("".join(secrets.choice(ALPHABET) for _ in range(4)) for _ in range(4))
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    # Created 0600 from the start, not chmod-ed after: no window where another user can read it.
    p.unlink(missing_ok=True)
    with open(p, "x", opener=lambda path, flags: os.open(path, flags, 0o600)) as f:
        f.write(code + "\n")
    return code


def check(state: Path, given: str) -> bool:
    try:
        expected = _path(state).read_text().strip()
    except FileNotFoundError:
        return False  # fail closed: no code means setup was not prepared, not "no code needed"
    normalized = given.strip().upper().replace(" ", "")
    return bool(expected) and hmac.compare_digest(normalized.encode(), expected.encode())


def discard(state: Path) -> None:
    _path(state).unlink(missing_ok=True)
