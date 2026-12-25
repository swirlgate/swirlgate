"""The pairing between the console and the brain's agent on this box.

The root helper calls the two functions here when the owner switches the brain on or off (swirlgate/addons/install.py):

  make_pairing   the agent may talk to the console from now on. A new token of the brain's kind: its hash goes into the
                 console's database, the token into a file only the agent's user reads. The pairing file beside it says
                 where the console is (loopback) and the public key it must present.
  drop_pairing   it may not any more: the row goes first, so the token is dead whatever happens to the files.

`swirlgate.brain.client_for` takes the token from the box's own loopback only. The token is in no argument, log line,
exception or answer."""
from __future__ import annotations

import contextlib
import json
import os
import pwd
import re
import secrets
import sqlite3
import time
from pathlib import Path

from swirlgate import brain, brain_proposals, config, db, fsio

USER = "swirlagent"
NAME = "brain"                                       # its name in the audit log: `brain:brain`
ADDRESS = "127.0.0.1"
ETC = Path("etc/swirlagent")
DROPIN = Path("etc/systemd/system/swirlagent.service.d/10-addresses.conf")
STATE_PIN = Path("var/lib/swirlagent/pin.json")      # an agent's own later pin, which would win over the pairing file's


class PairingFailed(Exception):
    """The message is a sentence for the owner."""


def _state(root: Path) -> Path:
    return root / str(db.state_dir()).lstrip("/")


def _write(path: Path, text: str, mode: int, uid: int, gid: int) -> None:
    fsio.atomic_write(path, text, mode, prepare=lambda tmp: os.chown(tmp, uid, gid) if os.geteuid() == 0 else None)


def make_pairing(root: Path = Path("/")) -> None:
    pin = brain.console_fingerprint(_state(root))
    if pin is None:
        raise PairingFailed("the console's certificate cannot be read, so the agent could not check whom it talks to")
    token = brain.PREFIX + secrets.token_urlsafe(32)
    pairing = {"url": f"https://{ADDRESS}:{config.CONSOLE_PORT}", "key_pin": re.sub("[^0-9a-f]", "", pin.lower()), "name": NAME}
    now = int(time.time())
    try:
        agent = pwd.getpwnam(USER)
        _write(root / ETC / "token", token + "\n", 0o400, agent.pw_uid, agent.pw_gid)
        _write(root / ETC / "pairing.json", json.dumps(pairing, indent=2) + "\n", 0o640, 0, agent.pw_gid)
        _write(root / DROPIN, f"# written by swirlgate when the brain is switched on\n[Service]\nIPAddressAllow={ADDRESS}\n", 0o644, 0, 0)
        (root / STATE_PIN).unlink(missing_ok=True)
        conn = db.connect(_state(root))
        try:
            with brain._txn(conn):
                conn.execute("DELETE FROM brain WHERE id = 1")
                conn.execute("INSERT INTO brain (id, name, token_hash, paired_at, paired_by, agent_version, online, "
                             "online_since, online_by, came_up) VALUES (1, ?, ?, ?, 'swirlgate', '', 1, ?, 'swirlgate', 0)",
                             (NAME, brain._hash(token), now, now))
        finally:
            conn.close()
    except KeyError:
        raise PairingFailed(f"the user {USER}, which the agent's package creates, does not exist") from None
    except (OSError, sqlite3.Error) as e:
        raise PairingFailed(f"the pairing could not be written ({type(e).__name__})") from None


def drop_pairing(root: Path = Path("/")) -> None:
    try:
        if (_state(root) / "swirlgate.db").exists():
            conn = db.connect(_state(root))
            try:
                conn.execute("DELETE FROM brain WHERE id = 1")
                brain_proposals.forget_list(conn)
            finally:
                conn.close()
        for path in (ETC / "token", ETC / "pairing.json", DROPIN, STATE_PIN):
            (root / path).unlink(missing_ok=True)
        with contextlib.suppress(OSError):          # a directory with a drop-in of the administrator's stays
            (root / DROPIN).parent.rmdir()
    except (OSError, sqlite3.Error) as e:
        raise PairingFailed(f"the pairing could not be ended ({type(e).__name__})") from None
