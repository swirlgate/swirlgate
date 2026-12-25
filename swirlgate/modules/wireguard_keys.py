"""wireguard_keys: the secrets of a WireGuard interface, on the box itself.

A private key is not configuration. It never goes in /etc/swirlgate/swirlgate.toml, so it is not in the
history and not in the console's staged config (the box's backup does hold it): `wg genkey` makes it here,
under /etc/swirlgate/wireguard/, and the rendered unit points at it (PrivateKeyFile in
50-swirlgate-<name>.netdev, see modules/network.py). apply.activate() calls ensure() before it installs
those units, so the first apply that adds an interface also gives it a key.

ensure() never overwrites an existing key: regenerating one would silently lock out every peer. And a key
outlives its interface: install() cleans the units under /run, not this directory, so removing [[wireguard]]
from the config leaves the key alone. Deleting it is a human decision, because the peer configs on the
other end would have to be rewritten with it.

A peer's preshared key ([[wireguard_peer]] preshared_key = true) is the same kind of secret and is treated
the same way: /etc/swirlgate/wireguard/<interface>.<peer>.psk, made by `wg genpsk` on first apply, never
overwritten. So to move a peer over from another box, write that file by hand first and then apply: the
peer keeps the key its other configs already have. The netdev points at it with PresharedKeyFile
(modules/network.py).

Modes: directory 0750, key 0640. systemd-networkd reads PrivateKeyFile as user root in group
systemd-network, so on a real box the caller (swirlgate-priv, root) chowns the new keys to
root:systemd-network; the group is what makes 0640 enough, and a test root only checks the mode.
"""
from __future__ import annotations

import subprocess
from collections.abc import Callable
from pathlib import Path

from swirlgate import fsio
from swirlgate.config import Config

KEY_DIR = "etc/swirlgate/wireguard"
DIR_MODE = 0o750
KEY_MODE = 0o640

# run(argv, input=None) → CompletedProcess (text mode: stdout is str). Kept separate from
# apply.Run because generating a key is the one thing here that needs stdin.
Run = Callable[..., subprocess.CompletedProcess]


def key_path(name: str, root: Path | str) -> Path:
    return Path(root) / KEY_DIR / f"{name}.key"


def psk_path(interface: str, peer: str, root: Path | str) -> Path:
    """The preshared key of one peer. `peer` is a config name (config.RULE_NAME_RE, never "." or
    ".."), so it is safe as a file name; `interface` is wg + digits (WG_NAME_RE)."""
    return Path(root) / KEY_DIR / f"{interface}.{peer}.psk"


def _write_secret(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=DIR_MODE)
    path.parent.chmod(DIR_MODE)           # mkdir's mode is cut by the umask; insist on 0750
    # Written 0600 and set to KEY_MODE before the rename: a key is never visible in a wider mode.
    fsio.atomic_write(path, text, mode=KEY_MODE)


def ensure(cfg: Config, root: Path | str, run: Run) -> tuple[list[str], list[str]]:
    """Create the private key of every interface and the preshared key of every peer that asks for
    one, when the file is not already there.

    Returns (interfaces, peers) it created (interfaces by name, peers as (interface, peer)), both empty
    when every key exists. Raises ApplyError (the config is refused and nothing is installed) if wg itself
    refuses or is not installed.
    Neither key is ever rewritten: a new private key would lock out every peer, and a new preshared
    key the peer already has would lock out that one.
    """
    from swirlgate.apply import ApplyError        # late: apply imports the modules
    made: list[str] = []
    made_psk: list[str] = []
    for wg in cfg.wireguard:
        path = key_path(wg.name, root)
        if path.exists():
            continue
        try:
            r = run(["wg", "genkey"])
        except FileNotFoundError:
            raise ApplyError("wg is not installed: install wireguard-tools before a WireGuard "
                             "interface is applied") from None
        if r.returncode != 0:
            raise ApplyError(f"wg genkey failed for '{wg.name}': {(r.stderr or r.stdout).strip()}")
        text = r.stdout if r.stdout.endswith("\n") else r.stdout + "\n"
        _write_secret(path, text)
        made.append(wg.name)
    for peer in cfg.wireguard_peers:
        if not peer.preshared_key:
            continue
        path = psk_path(peer.interface, peer.name, root)
        if path.exists():
            continue
        try:
            r = run(["wg", "genpsk"])
        except FileNotFoundError:
            raise ApplyError("wg is not installed: install wireguard-tools before a peer with a "
                             "preshared key is applied") from None
        if r.returncode != 0:
            raise ApplyError(f"wg genpsk failed for '{peer.interface}.{peer.name}': "
                             f"{(r.stderr or r.stdout).strip()}")
        text = r.stdout if r.stdout.endswith("\n") else r.stdout + "\n"
        _write_secret(path, text)
        made_psk.append((peer.interface, peer.name))
    return made, made_psk


def public_key(name: str, root: Path | str, run: Run) -> str:
    """The peer side of a key swirlgate generated: what the other end has to be told."""
    r = run(["wg", "pubkey"], input=key_path(name, root).read_text())
    return r.stdout.strip()
