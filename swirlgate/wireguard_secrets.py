"""`swirlgate wg-psk`: handing one peer's preshared key to its owner.

The key is a secret, so it is not in the config and the console never shows it (the WireGuard page
says only "preshared key: on/off"). The way to it is this one command, run as root from a shell: it
prints the file's contents, and nothing else — no JSON, no other peer, no key of the interface.

Read from the RUNNING config: the peer has to be in the config the box actually applies, so a staged
change cannot make the helper print a file the owner did not ask for. The names are checked against
that config, which is what keeps them safe as file names (config.RULE_NAME_RE, WG_NAME_RE, and never
"." or "..").

Not a console verb: `swirlgate/privsock.py`'s CONSOLE_VERBS does not list it, so the console user cannot
ask for it over the root helper's socket.
"""
from __future__ import annotations

from pathlib import Path

from swirlgate import config
from swirlgate.modules import wireguard_keys


class PskError(Exception):
    """One line for the shell: no such interface or peer, the peer has no preshared key, or the file
    is not there yet."""


def read(root: Path | str, running: Path, interface: str, peer: str) -> str:
    try:
        cfg, _ = config.loads(running.read_text())
    except OSError:
        raise PskError(f"no running config to read ({running})") from None
    # The peer lookup is what decides: an interface that is not in the config has no peer in it
    # either, and neither name reaches a path until it matches a peer in the running config.
    p = next((q for q in cfg.wireguard_peers if q.interface == interface and q.name == peer), None)
    if p is None:
        raise PskError(f"'{interface}' has no peer named '{peer}'")
    if not p.preshared_key:
        raise PskError(f"peer '{peer}' has no preshared_key in the running config")
    path = wireguard_keys.psk_path(interface, peer, root)
    try:
        return path.read_text().strip()
    except OSError:
        raise PskError(f"{path} is not there yet: apply the config first") from None
