"""The egress allow-list of the unit: the firewall and the model, nothing else.

The unit runs with `IPAddressDeny=any` and a drop-in `10-addresses.conf` that allows two things. The
sandboxed agent must not be able to write systemd configuration (a drop-in can carry `User=root`), so it
does not touch the drop-in. It writes one word, the **model's entry**, into its own state directory
(`allow-request`); a root-owned `swirlagent-allow.path` unit sees the change and runs
`swirlagent apply-allow`, which validates that word, composes the drop-in from the firewall's address
(from the root-owned pairing file) and the entry, and restarts the agent when the drop-in changed.

An entry is `localhost`, an IP address literal, or `any`. A model reached **by name** cannot be an
address (the sandbox has no DNS and the name may resolve anywhere), so the entry is `any` and the
firewall's egress rule for the brain is what holds; the daemon logs one warning line for it.

The request is written only when it changes, so a drop-in that lost the entry (an `unpair` that kept the old
`allow-request`, then a `pair` whose fresh drop-in holds only the firewall) would never be fixed: the agent would
see no change and ask nothing. So at its first model poll after a start the agent compares the drop-in with its
entry (`dropin_allows`) and, when the entry is missing, writes the request again (`force`), which wakes the root
helper; the helper's own compare keeps that from looping."""
from __future__ import annotations

import ipaddress
import os
import stat
import urllib.parse
from pathlib import Path

from . import paths

REQUEST = "allow-request"
MAX_REQUEST = 64


def request_file() -> Path:
    return paths.state_dir() / REQUEST


def host_of(url: str) -> str | None:
    try:
        return urllib.parse.urlsplit(url).hostname
    except ValueError:
        return None


def valid_entry(entry: str) -> bool:
    if entry in ("localhost", "any"):
        return True
    try:
        ipaddress.ip_address(entry)
    except ValueError:
        return False
    return True


def model_entry(url: str) -> str | None:
    """`localhost`, the address literal of the URL's host, or `any` for any other host name. None: no host."""
    host = host_of(url)
    if not host:
        return None
    host = host.lower()
    if host == "localhost":
        return "localhost"
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        return "any"


def read_request() -> str | None:
    """The word in the request file as the agent last wrote it, None when absent."""
    try:
        return request_file().read_text().strip()
    except OSError:
        return None


def write_request(entry: str, *, force: bool = False) -> bool:
    """Record the wanted entry; True when it was written (which is what wakes the root helper): when it changed, or
    always with `force` (the drop-in lost it)."""
    if not valid_entry(entry):
        raise ValueError("not an allow-list entry")
    if read_request() == entry and not force:
        return False
    path = request_file()
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640)
    with os.fdopen(fd, "w") as f:
        f.write(entry + "\n")
    os.replace(tmp, path)
    return True


def read_request_untrusted(path: Path) -> str | None:
    """For the root helper: the file is written by the sandboxed user, so it is opened without following a
    link, must be a small regular file, and holds one valid entry; anything else is None."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            os.close(fd)
            return None
        f = os.fdopen(fd, "rb")
    except OSError:
        return None
    with f:
        data = f.read(MAX_REQUEST + 1)
    if len(data) > MAX_REQUEST:
        return None
    try:
        entry = data.decode("ascii").strip()
    except UnicodeDecodeError:
        return None
    return entry if valid_entry(entry) else None


def firewall_address(url: str) -> str | None:
    host = host_of(url)
    try:
        return str(ipaddress.ip_address(host)) if host else None
    except ValueError:
        return None


def dropin_allows(entry: str) -> bool | None:
    """Does the unit's drop-in (10-addresses.conf) allow `entry`? None when it cannot be read: the caller then does
    nothing rather than guess. `any` in the drop-in allows everything."""
    try:
        text = paths.dropin_file().read_text()
    except OSError:
        return None
    allowed = {line.split("=", 1)[1].strip() for line in text.splitlines()
               if line.strip().startswith("IPAddressAllow=")}
    return "any" in allowed or entry in allowed


def render(firewall: str | None, entry: str | None) -> str:
    """The drop-in. `any` stands alone (it already includes the firewall)."""
    allow = ["any"] if entry == "any" else [a for a in (firewall, entry) if a]
    return ("# written by swirlagent: the firewall and the model are the only addresses the agent may reach\n"
            "[Service]\n" + "".join(f"IPAddressAllow={a}\n" for a in allow))
