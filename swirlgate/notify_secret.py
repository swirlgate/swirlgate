"""Notification channel secrets: /etc/swirlgate/notify/<name>.secret, root:swirlgate 0640, one line.

A Telegram channel's bot token, a webhook's optional bearer token. Never in swirlgate.toml, the history
or the console's pages. `swirlgate-priv notify-secret NAME` reads the line from stdin (never argv) and
the answer never repeats it. An empty line removes the file (a webhook without a token).
The sender (`swirlgate-notify.service`, user swirlgate) reads them through the group.
"""
from __future__ import annotations

import os
import re
import shutil
from collections.abc import Callable
from pathlib import Path

from swirlgate import config, fsio, notify

SECRET_RE = re.compile(r"^[!-~]{1,256}$")
NAME_RE = re.compile(r"^[a-z0-9-]{1,32}$")
MESSAGE = "1-256 printable characters without a space"
GROUP = "swirlgate"


class SecretError(ValueError):
    pass


def _dir(root: Path | str) -> Path:
    return Path(root) / str(notify.SECRET_DIR).lstrip("/")


def path(root: Path | str, name: str) -> Path:
    if not isinstance(name, str) or not NAME_RE.match(name):
        raise SecretError("not a channel name")
    return _dir(root) / f"{name}.secret"


def _chown(p: Path) -> None:
    if os.geteuid() == 0:                  # a test (or a dev checkout) is not root and has no such group
        shutil.chown(p, user="root", group=GROUP)


def write(root: Path | str, name: str, secret: str, chown: Callable[[Path], None] = _chown) -> Path:
    if not SECRET_RE.match(secret):
        raise SecretError(MESSAGE)
    target = path(root, name)
    if not target.parent.exists():
        target.parent.mkdir(parents=True, mode=0o750)
        chown(target.parent)
    fsio.atomic_write(target, secret + "\n", mode=0o640, prepare=chown)
    return target


def set_secret(root: Path | str, cfg: config.Config, name: str, line: str,
               chown: Callable[[Path], None] = _chown) -> dict:
    """The verb's answer: which channel, whether a secret is now stored; never the secret."""
    if name not in {c.name for c in cfg.notify}:
        raise SecretError(f"no notification channel {name!r} in the applied configuration")
    if line == "":
        path(root, name).unlink(missing_ok=True)
        return {"set": False, "channel": name}
    write(root, name, line, chown)
    return {"set": True, "channel": name}


def prune(root: Path | str, cfg: config.Config) -> list[str]:
    """A confirmed config (apply.prune_secrets): remove the secret of every channel it no longer has. Returns the
    names removed."""
    keep = {c.name for c in cfg.notify}
    gone = []
    d = _dir(root)
    if d.is_dir():
        for p in sorted(d.glob("*.secret")):
            if p.name[:-len(".secret")] not in keep:
                p.unlink(missing_ok=True)
                gone.append(p.name[:-len(".secret")])
    return gone
