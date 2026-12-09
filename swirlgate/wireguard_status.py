"""WireGuard as the console sees it (via `swirlgate-priv wg-status`): each interface's public key and its
peers' live state.

The private key file is root:systemd-network 0640, so the console (user `swirlgate`) cannot read it; the
helper derives the public key from it and returns only that. `wg show <name> dump` carries the private
key on its first line and each peer's preshared key — neither is ever copied into the result: the
parser takes fixed fields by position and nothing else.

Read from the RUNNING config: an interface that is only staged has no key yet (apply makes it).
"""
from __future__ import annotations

import subprocess
from collections.abc import Callable
from pathlib import Path

from swirlgate import config
from swirlgate.modules import wireguard_keys

KeyRun = Callable[..., subprocess.CompletedProcess]


def _int(s: str) -> int:
    try:
        return int(s)
    except ValueError:
        return 0


def parse_dump(text: str) -> dict:
    """`wg show <if> dump` → {"listen_port", "peers": {public_key: {endpoint, latest_handshake, rx, tx}}}.

    Line 1 (interface): private-key public-key listen-port fwmark — only the port is kept.
    Then one line per peer: public-key preshared-key endpoint allowed-ips latest-handshake rx tx keepalive.
    """
    lines = [ln.split("\t") for ln in text.splitlines() if ln.strip()]
    out: dict = {"listen_port": None, "peers": {}}
    if not lines or len(lines[0]) != 4:
        return out
    out["listen_port"] = _int(lines[0][2]) or None
    for f in lines[1:]:
        if len(f) != 8:
            continue
        out["peers"][f[0]] = {"endpoint": None if f[2] == "(none)" else f[2],
                              "latest_handshake": _int(f[4]) or None, "rx": _int(f[5]), "tx": _int(f[6])}
    return out


def status(root: Path | str, run: KeyRun, running: Path | None = None) -> dict:
    root = Path(root)
    running = running or root / "etc/swirlgate/swirlgate.toml"
    try:
        cfg, _ = config.loads(running.read_text())
    except OSError:
        return {"interfaces": []}
    out = []
    for wg in cfg.wireguard:
        item: dict = {"name": wg.name, "public_key": None, "up": False, "listen_port": None, "peers": {}}
        if wireguard_keys.key_path(wg.name, root).exists():
            try:
                pub = wireguard_keys.public_key(wg.name, root, run)
                item["public_key"] = pub if config.WG_KEY_RE.match(pub) else None
            except (OSError, subprocess.SubprocessError):
                pass
        try:
            r = run(["wg", "show", wg.name, "dump"])
        except (OSError, subprocess.SubprocessError):
            r = None
        if r is not None and r.returncode == 0:
            item["up"] = True
            item.update(parse_dump(r.stdout))
        out.append(item)
    return {"interfaces": out}
