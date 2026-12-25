"""Where the agent keeps things, and how it reads its unit's secrets.

The directories can be moved with environment variables so the tests (and nobody else) can run
without root: SWIRLAGENT_ETC, SWIRLAGENT_STATE, SWIRLAGENT_UNIT_DROPIN,
SWIRLAGENT_APT_CONF."""
from __future__ import annotations

import json
import os
import secrets
from pathlib import Path

USER = "swirlagent"
UNIT = "swirlagent.service"


def etc() -> Path:
    return Path(os.environ.get("SWIRLAGENT_ETC", "/etc/swirlagent"))


def state_dir() -> Path:
    return Path(os.environ.get("SWIRLAGENT_STATE", "/var/lib/swirlagent"))


def dropin_dir() -> Path:
    return Path(os.environ.get("SWIRLAGENT_UNIT_DROPIN", "/etc/systemd/system/swirlagent.service.d"))


def apt_conf_dir() -> Path:
    """apt's configuration fragments (the update proxy, swirlagent's own upgrade origin)."""
    return Path(os.environ.get("SWIRLAGENT_APT_CONF", "/etc/apt/apt.conf.d"))


def apt_proxy_file() -> Path:
    return apt_conf_dir() / "80swirlagent-proxy"


def apt_origin_file() -> Path:
    return apt_conf_dir() / "52swirlagent-unattended-upgrades"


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


def pairing_file() -> Path:
    return etc() / "pairing.json"


def token_file() -> Path:
    return etc() / "token"


def dropin_file() -> Path:
    return dropin_dir() / "10-addresses.conf"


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


def doctor_file() -> Path:
    """The last `swirlagent doctor` (root writes it, root:swirlagent 0640; the daemon's checkup reads it)."""
    return state_dir() / "doctor.json"


class PairingError(Exception):
    """The pairing file is missing or unusable; the message is a sentence."""


def load_pairing() -> dict:
    path = pairing_file()
    try:
        data = json.loads(path.read_text())
    except FileNotFoundError:
        raise PairingError(f"this box is not paired: there is no {path}") from None
    except (OSError, ValueError) as e:
        raise PairingError(f"{path} cannot be read ({type(e).__name__})") from None
    if not isinstance(data, dict) or any(not isinstance(data.get(k), str) or not data[k] for k in ("url", "name")):
        raise PairingError(f"{path} is not a pairing file")
    return data


def write_atomic(path: Path, text: str, mode: int = 0o640, *, uid: int | None = None, gid: int | None = None,
                 sync: bool = False) -> None:
    """Replace `path` with `text`, never through a link. The state directory belongs to the agent's user and root
    writes there too (`sudo swirlagent checkup`, the doctor's timer), so the temporary file has a name nobody can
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
