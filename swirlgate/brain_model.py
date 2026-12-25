"""The model's API key, /etc/swirlgate/brain-model.secret, root:root 0600, one line.

Only root reads it. It is never in swirlgate.toml, its history, an audit row, a log line, a page or an MCP result.
The brain's agent, which calls the model, gets it from systemd as a credential of its unit; the console's user can
see that the file is there (`is_set`) and not what is in it.
`swirlgate-priv brain-model-key` reads the line from stdin (never argv); the answer never repeats it.
An empty line removes the file. The key is optional for an `openai` endpoint, required for `anthropic`.
It travels in the backup with the rest of /etc/swirlgate and goes when `[brain.model]` leaves the
config and that change is confirmed (`prune`, from apply.prune_secrets; never on trial)."""
from __future__ import annotations

import os
import re
import shutil
import stat
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from swirlgate import config, fsio

SECRET = "etc/swirlgate/brain-model.secret"
KEY_RE = re.compile(r"^[!-~]{1,512}\Z")
MESSAGE = "1-512 printable characters without a space"
MODE = 0o600


class SecretError(ValueError):
    pass


def path(root: Path | str) -> Path:
    return Path(root) / SECRET


def _chown(p: Path) -> None:
    if os.geteuid() == 0:                  # a test (or a dev checkout) is not root and cannot give a file away
        shutil.chown(p, user="root", group="root")


def check(key: str) -> None:
    if not KEY_RE.match(key):
        raise SecretError(MESSAGE)


def write(root: Path | str, key: str, chown: Callable[[Path], None] = _chown) -> Path:
    check(key)
    target = path(root)
    fsio.atomic_write(target, key + "\n", mode=MODE)
    chown(target)
    return target


def tighten(root: Path | str) -> None:
    """A key that is there already becomes root's alone: a file that came from an archive or an older package can have
    another group and mode. A link in its place is not followed."""
    try:
        fd = os.open(path(root), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return
    try:
        if stat.S_ISREG(os.fstat(fd).st_mode):
            if os.geteuid() == 0:
                os.fchown(fd, 0, 0)
            os.fchmod(fd, MODE)
    finally:
        os.close(fd)


def set_key(root: Path | str, cfg: config.Config, line: str, chown: Callable[[Path], None] = _chown) -> dict:
    """The verb's answer: whether a key is now stored; never the key. Only while the applied config has a
    `[brain.model]` (a key for no model is a file nobody explained)."""
    if cfg.brain is None or cfg.brain.model is None:
        raise SecretError("no [brain.model] in the applied configuration")
    if line == "":
        path(root).unlink(missing_ok=True)
        return {"set": False}
    write(root, line, chown)
    return {"set": True}


def is_set(root: Path | str) -> bool:
    return path(root).is_file()


def read(root: Path | str) -> str | None:
    """The key, or None when there is none or the caller may not read it (anyone but root)."""
    try:
        text = path(root).read_text().strip()
    except OSError:
        return None
    return text if KEY_RE.match(text) else None


def prune(root: Path | str, cfg: config.Config, keep: bool = False) -> bool:
    """A confirmed config (apply.prune_secrets): the key goes with the model, unless `keep` (a model that is only
    staged or on trial, see pending_secrets.protected). True when a file was removed."""
    if keep or (cfg.brain is not None and cfg.brain.model is not None):
        return False
    p = path(root)
    if p.is_file():
        p.unlink()
        return True
    return False


# The brain's way out on a direct link.

SET_V4 = "brain_model_v4"      # the nft set dnsmasq fills while it resolves the model's host name for the brain


@dataclass(frozen=True)
class Egress:
    """What the firewall lets the brain reach on a direct link: one host and one TCP port. `by_name`: the
    host is a name, so its addresses come from the set `SET_V4`, which the main dnsmasq fills as the brain
    resolves it; otherwise `host` is the literal address."""
    where: str              # private | external
    host: str
    port: int
    by_name: bool


def egress(cfg: config.Config) -> Egress | None:
    """None whenever the firewall renders nothing for the model: no model, a `lan` link (the firewall cannot
    hold a host on a shared network to one destination), a model on the brain itself or at its own address
    (those packets never cross the link), or an IPv6 literal (a direct link carries none; validation says so)."""
    b = cfg.brain
    if b is None or b.model is None or b.link != "direct":
        return None
    where = config.model_location(b.model.url, b.address)
    ep = config.model_endpoint(b.model.url)
    if where in (None, "on-brain") or ep is None or ep[0] == b.address or ":" in ep[0]:
        return None
    host, port, _ = ep
    return Egress(where, host, port, by_name=config._ip(host, config.BOTH) is None)
