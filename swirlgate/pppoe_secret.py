"""The PPPoE password: /etc/swirlgate/pppoe.secret, root 0600, one line `password "<pw>"` that the rendered
pppd options pull in with `file`. Never in swirlgate.toml, the history or the console's pages (the box's backup
does hold it).

set() takes the password from the caller (swirlgate-priv reads it from stdin, never argv, so it is not
in `ps` or the sudo log) and refuses what could break out of pppd's quoted string.

With one PPPoE uplink the file is pppoe.secret, with several it is pppoe-<network>.secret. A change that moves a
box from one form to the other, or renames a network, changes which file a session reads: `carry` copies the
stored password to where the new configuration looks for it.
"""
from __future__ import annotations

import os
import re
import subprocess
from collections.abc import Callable, Collection
from pathlib import Path

from swirlgate import fsio

SECRET = "etc/swirlgate/pppoe.secret"
NAME_RE = re.compile(r"[a-z][a-z0-9_]{0,9}\Z")
OPTIONS = "run/swirlgate/pppoe.options"
PASSWORD_RE = re.compile(r'^[\x20-\x7e]{1,128}\Z')


class SecretError(ValueError):
    pass


def check(password: str) -> None:
    if not PASSWORD_RE.match(password) or '"' in password or "\\" in password:
        raise SecretError("1-128 printable ASCII characters, without \" or \\")


def secret_of(network: str | None = None) -> str:
    """The password file of one session: the one file with a single PPPoE uplink, one file per network when several
    sessions are used together (each login has its own password)."""
    return SECRET if network is None else f"etc/swirlgate/pppoe-{network}.secret"


def write(root: Path | str, password: str, network: str | None = None) -> Path:
    check(password)
    if network is not None and not NAME_RE.match(network):
        raise SecretError("a network name")
    path = Path(root) / secret_of(network)
    path.parent.mkdir(parents=True, exist_ok=True)
    fsio.atomic_write(path, f'password "{password}"\n', mode=0o600)
    return path


def is_set(root: Path | str, network: str | None = None) -> bool:
    return (Path(root) / secret_of(network)).is_file()


def read_by(cfg) -> dict[str, str]:
    """Which password file each PPPoE network of `cfg` reads: network name -> the name `secret_of` takes, "" for the one
    file of a box with a single session."""
    nets = [n.name for n in cfg.networks if n.proto == "pppoe"] if cfg is not None else []
    return {n: n for n in nets} if len(nets) > 1 else {n: "" for n in nets}


def _same_lines(before, after) -> dict[str, str]:
    """Which PPPoE network of `before` each one of `after` is, by name. A password belongs to a login, so a network that
    was renamed is found by its login, and the name alone decides only when the login changed too. Each line is given
    to one network; two that fit equally well get none."""
    old = [n for n in before.networks if n.proto == "pppoe"] if before is not None else []
    new = [n for n in after.networks if n.proto == "pppoe"]
    out: dict[str, str] = {}
    for key in (lambda n: (n.name, n.username), lambda n: (n.username, sorted(n.ports)), lambda n: n.username,
                lambda n: n.name):
        left = [n for n in new if n.name not in out]
        for n in left:
            fits = [o for o in old if o.name not in out.values() and key(o) == key(n)]
            if len(fits) == 1 and sum(key(m) == key(n) for m in left) == 1:
                out[n.name] = fits[0].name
    return out


def _age(root: Path | str, name: str) -> int | None:
    """When the password in this file was stored (a copy keeps the time); None without one."""
    try:
        return (Path(root) / secret_of(name or None)).stat().st_mtime_ns
    except OSError:
        return None


def plan(root: Path | str, before, after, typed: Collection[str] = ()) -> dict[str, str]:
    """The copies that give every session of `after` the password this box has for it: file to write -> file to read, as
    the names `secret_of` takes. `before` is the running configuration, `typed` the files whose password was stored
    for a record that is not running yet. A file the running configuration reads is never written, so a rollback finds
    it as it was; and a password stored later under the new name is the newer one and stays."""
    reads, had = read_by(after), read_by(before)
    lines, copies = _same_lines(before, after), {}
    for net, target in reads.items():
        if target in had.values():
            continue
        if net in lines:
            source = had[lines[net]]
        elif target == "" and net in typed:          # typed while the staged copy still had several sessions
            source = net
        else:
            continue
        then, now = _age(root, source), _age(root, target)
        if then is not None and (now is None or now < then):
            copies[target] = source
    # Typed while the staged copy had one session, before the others were added: it is that of the one session
    # without a password, when there is exactly one.
    without = [t for t in reads.values() if t not in copies and _age(root, t) is None]
    if not had and "" in typed and len(without) == 1 and _age(root, "") is not None:
        copies[without[0]] = ""
    return copies


def warnings(root: Path | str, after, copies: Collection[str] = ()) -> list[dict]:
    """The PPPoE networks of `after` that have no stored password, not even one that `copies` (see `plan`) will write,
    each with the command that stores it where the session reads it."""
    return [{"network": net, "command": "sudo swirlgate pppoe-password" + (f" --network {f}" if f else "")}
            for net, f in read_by(after).items() if f not in copies and _age(root, f) is None]


def sentence(w: dict) -> str:
    return (f"network {w['network']}: no PPPoE password is stored for it, so its session does not dial until one is: "
            f"{w['command']}")


def carry(root: Path | str, before, after, copies: dict[str, str]) -> None:
    """Make the copies of `plan`. The files written, and the files that `after` no longer reads, go on the list of
    pending secrets: a confirm removes the old ones, a rollback the new ones (swirlgate/pending_secrets.py). A box
    that leaves PPPoE altogether keeps its file."""
    from swirlgate import pending_secrets
    now = set(read_by(after).values())
    unread = set(read_by(before).values()) - now if now else set()
    # listed first: a copy cut short is then settled with the rest
    pending_secrets.expect(root, [(pending_secrets.PPPOE, n) for n in sorted(unread | set(copies))])
    for target, source in copies.items():
        src, dst = (Path(root) / secret_of(n or None) for n in (source, target))
        at = src.stat()
        fsio.atomic_write(dst, src.read_text(), mode=0o600)
        os.utime(dst, ns=(at.st_atime_ns, at.st_mtime_ns))


def set_and_restart(root: Path | str, password: str,
                    run: Callable[[list[str]], subprocess.CompletedProcess], network: str | None = None) -> dict:
    write(root, password, network)
    restarted = False
    if network is not None:
        if (Path(root) / f"run/swirlgate/pppoe-{network}.options").is_file():     # that session is applied: dial again
            run(["systemctl", "restart", f"swirlgate-pppoe@{network}.service"])
            restarted = True
    elif (Path(root) / OPTIONS).is_file():           # a PPPoE network is applied: dial with the new one
        run(["systemctl", "restart", "swirlgate-pppoe.service"])
        restarted = True
    return {"set": True, "restarted": restarted}


def status(root: Path | str, device: str | None,
           run: Callable[[list[str]], subprocess.CompletedProcess], network: str | None = None) -> dict:
    """Is a password stored, is the ppp device up, and with which address and peer."""
    out = {"password_set": is_set(root, network), "device": device, "up": False, "address": None, "peer": None}
    if not device:
        return out
    import json
    try:
        r = run(["ip", "-j", "-4", "addr", "show", "dev", device])
    except (OSError, subprocess.SubprocessError):
        return out
    if r.returncode != 0:
        return out
    try:
        data = json.loads(r.stdout or "[]")
    except ValueError:
        return out
    for link in data:
        for a in link.get("addr_info", []):
            if a.get("family") == "inet":
                out.update(up=True, address=a.get("local"), peer=a.get("address") if a.get("address") != a.get("local") else None)
    return out
