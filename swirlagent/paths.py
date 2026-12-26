"""Where the agent keeps things, and how it reads its unit's secrets.

The state directory and the console's socket can be moved with environment variables so the tests (and nobody else) can
run without root: SWIRLAGENT_STATE, SWIRLAGENT_CONSOLE_SOCKET."""
from __future__ import annotations

import os
import secrets
from pathlib import Path

USER = "swirlagent"
UNIT = "swirlagent.service"


def state_dir() -> Path:
    return Path(os.environ.get("SWIRLAGENT_STATE", "/var/lib/swirlagent"))


def console_socket() -> Path:
    """The console's Unix socket for the agent. Its directory can be written only by root and the console's user,
    which is what tells the agent that the listener there is the console."""
    return Path(os.environ.get("SWIRLAGENT_CONSOLE_SOCKET", "/run/swirlgate-console/agent.sock"))


CREDENTIAL_MAX = 4096


def credential(name: str) -> str | None:
    """A secret systemd handed to the unit (`LoadCredential=` in swirlagent.service): the file `name` in
    $CREDENTIALS_DIRECTORY, which only the unit's user can read and which is never on disk. None when the unit has no
    such credential, when it is empty (the unit's fallback for a secret that is not set) or when it is not a small
    plain file. The content is never part of an error."""
    base = os.environ.get("CREDENTIALS_DIRECTORY")
    if not base or "/" in name or name in ("", ".", ".."):
        return None
    try:
        fd = os.open(Path(base) / name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        with os.fdopen(fd, "rb") as f:
            data = f.read(CREDENTIAL_MAX + 1)
    except OSError:
        return None
    if len(data) > CREDENTIAL_MAX:
        return None
    try:
        text = data.decode("ascii").strip()
    except UnicodeDecodeError:
        return None
    return text or None


def state_file() -> Path:
    return state_dir() / "state.json"


def checkup_file() -> Path:
    return state_dir() / "checkup.json"


def incidents_file() -> Path:
    return state_dir() / "incidents.json"


def reports_written_file() -> Path:
    """The incidents whose final report was written, kept by the report worker the moment it is written (the book
    is saved by the round, later: a restart between the two would write a report twice)."""
    return state_dir() / "reports-written.json"


def write_atomic(path: Path, text: str, mode: int = 0o640, *, uid: int | None = None, gid: int | None = None,
                 sync: bool = False) -> None:
    """Replace `path` with `text`, never through a link. The state directory belongs to the agent's user and root
    writes there too (`sudo swirlagent checkup`), so the temporary file has a name nobody can
    know beforehand, is created new (a link or a file waiting under that name is an error, not a target), and gets
    its mode and owner by its descriptor. `uid`/`gid` are applied when given; raises OSError and leaves nothing."""
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(8)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode)
    try:
        with os.fdopen(fd, "w") as f:
            os.fchmod(f.fileno(), mode)
            if uid is not None or gid is not None:
                os.fchown(f.fileno(), -1 if uid is None else uid, -1 if gid is None else gid)
            f.write(text)
            if sync:
                f.flush()
                os.fsync(f.fileno())
        os.replace(tmp, path)
    except OSError:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def agent_ids() -> tuple[int | None, int | None]:
    """The uid and gid of the agent's user when root is the one writing (the daemon must keep what `sudo
    swirlagent …` wrote), else (None, None): nothing to hand over."""
    if os.geteuid() != 0:
        return None, None
    try:
        import pwd
        pw = pwd.getpwnam(USER)
        return pw.pw_uid, pw.pw_gid
    except KeyError:
        return None, None
