"""The credential of a source the box downloads: /etc/swirlgate/sources/<kind>/<name>.secret, root:swirlgate 0640, one line.

The configuration says how the credential is sent (`auth = "basic"` or `"bearer"`), never what it is: the
configuration is kept in the history and shown in the console. The line is `user:password` for basic and the token for
bearer. The nightly backup carries the file with the rest of /etc/swirlgate.

`swirlgate block-feed-secret NAME` and `swirlgate zeek-intel-secret NAME` store one, read from stdin or asked for, never an argument. No message of this
module repeats what it was given."""
from __future__ import annotations

import base64
import os
import re
import shutil
import urllib.parse
import urllib.request
from collections.abc import Callable
from pathlib import Path

from swirlgate import config, fsio

DIR = Path("/etc/swirlgate/sources")
BLOCK_FEED, ZEEK_INTEL = "block_feed", "zeek_intel"
COMMANDS = {BLOCK_FEED: "block-feed-secret", ZEEK_INTEL: "zeek-intel-secret"}       # kind -> what stores its credential
NOUNS = {BLOCK_FEED: "block feed", ZEEK_INTEL: "Zeek intel feed"}
GROUP = "swirlgate"
BASIC_RE = re.compile(r"[^:\x00-\x1f\x7f-\x9f]{1,256}:[^\x00-\x1f\x7f-\x9f]{1,1024}")
BEARER_RE = re.compile(r"[!-~]{1,4096}")
BASIC_MESSAGE = "a basic credential is one line, user:password"
BEARER_MESSAGE = "a bearer credential is one line, the token: up to 4096 printable characters without a space"


class SecretError(ValueError):
    pass


def path(root: Path | str, kind: str, name: str) -> Path:
    if not isinstance(name, str) or not config.FEED_NAME_RE.match(name):
        raise SecretError("not a source's name")
    return Path(root) / DIR.relative_to("/") / kind / f"{name}.secret"


def check(auth: str, line: str) -> None:
    ok, message = {"basic": (BASIC_RE, BASIC_MESSAGE), "bearer": (BEARER_RE, BEARER_MESSAGE)}[auth]
    if not isinstance(line, str) or not ok.fullmatch(line):
        raise SecretError(message)


def _chown(p: Path) -> None:
    if os.geteuid() == 0:                  # a test, or a development checkout, has no such group
        shutil.chown(p, user="root", group=GROUP)


def write(root: Path | str, kind: str, name: str, auth: str, line: str, chown: Callable[[Path], None] = _chown) -> Path:
    check(auth, line)
    target = path(root, kind, name)
    if not target.parent.exists():
        target.parent.mkdir(parents=True, mode=0o750)
        chown(target.parent)
    fsio.atomic_write(target, line + "\n", mode=0o640, prepare=chown)
    return target


def stored_at(root: Path | str, kind: str, name: str) -> float | None:
    """When the credential was stored; None when there is none."""
    p = path(root, kind, name)
    try:
        return p.stat().st_mtime if p.is_file() else None
    except OSError:
        return None


def authorization(root: Path | str, kind: str, name: str, auth: str) -> str | None:
    """The Authorization header's value, None when no credential is stored. The file is checked again here: one edited
    by hand must not reach the HTTP library, whose refusal of a header repeats it."""
    try:
        line = path(root, kind, name).read_text().removesuffix("\n")
    except FileNotFoundError:
        return None
    except (OSError, UnicodeDecodeError):
        raise SecretError("the stored credential cannot be read") from None
    check(auth, line)
    return "Basic " + base64.b64encode(line.encode()).decode() if auth == "basic" else f"Bearer {line}"


def for_fetch(root: Path | str, kind: str, feed, rec: dict) -> tuple[bool, str | None]:
    """(may `feed` be asked for, the Authorization header to send). `rec` is the feed's record in its fetcher's state:
    `tried` goes when the credential, or the way to send it, is not the one of the last try, so the feed is due now;
    `error` says it when none is stored."""
    if feed.auth is None:
        rec.pop("auth", None)
        return True, None
    if rec.get("auth") != feed.auth:
        rec.pop("tried", None)
    rec["auth"] = feed.auth
    stored = stored_at(root, kind, feed.name)
    if stored is not None and stored > rec.get("tried", stored):
        rec.pop("tried")
    try:
        value = authorization(root, kind, feed.name, feed.auth)
        problem = None if value else "no credential is stored"
    except SecretError as e:
        value, problem = None, str(e)
    if problem is None:
        return True, value
    rec["error"] = f"{problem}: sudo swirlgate {COMMANDS[kind]} {feed.name}"
    rec.pop("tried", None)                         # nothing was asked: due as soon as there is one
    return False, None


def set_feed_secret(root: Path | str, cfg: config.Config, name: str, line: str, kind: str = BLOCK_FEED) -> None:
    """Store the credential of one feed of the applied configuration."""
    feeds = cfg.block_feeds if kind == BLOCK_FEED else config.zeek_intel(cfg)
    feed = next((f for f in feeds if f.name == name), None)
    if feed is None:
        raise SecretError(f"the applied configuration has no {NOUNS[kind]} of that name")
    if feed.auth is None:
        raise SecretError(f"{NOUNS[kind]} '{name}' has no `auth` in the applied configuration: "
                          'set auth = "basic" or "bearer" and apply first')
    write(root, kind, name, feed.auth, line)


def prune_feeds(root: Path | str, keep: set[str], kind: str = BLOCK_FEED) -> list[str]:
    """Remove the credential of every feed of `kind` not in `keep`. One left behind would be sent to whatever address a
    later feed of the same name has. Returns the names removed."""
    gone = []
    for p in sorted((Path(root) / DIR.relative_to("/") / kind).glob("*.secret")):
        if p.stem not in keep:
            p.unlink(missing_ok=True)
            gone.append(p.stem)
    return gone


def _origin(url: str) -> tuple:
    u = urllib.parse.urlsplit(url)
    return u.scheme, u.hostname, u.port or {"https": 443, "http": 80}.get(u.scheme)


class SameOrigin(urllib.request.HTTPRedirectHandler):
    """The library sends every header on to wherever a redirect points. The credential stays with the server it is for."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None and _origin(req.full_url) != _origin(newurl):
            new.remove_header("Authorization")
        return new


def urlopen(req: urllib.request.Request, authorization: str | None = None, timeout: float = 60):
    """`urllib.request.urlopen`, sending `authorization` to the request's own server only."""
    if authorization is None:
        return urllib.request.urlopen(req, timeout=timeout)      # noqa: S310 (URLs from the config)
    req.add_header("Authorization", authorization)
    return urllib.request.build_opener(SameOrigin).open(req, timeout=timeout)
