"""How a URL from the config is named in a message that leaves the page it was typed on.

An address can carry a secret in its user info, its path or its query (`https://hooks.example/T000/B000/<secret>`,
`https://lists.example/list?token=<secret>`). The journal is read by the `adm` group and may be exported, apt keeps what
a package script prints, and a notification goes to another machine. So a line for one of these names a feed by its
configured name, and a URL by its scheme and host and nothing more."""
from __future__ import annotations

import http.client
import ipaddress
import re
import tomllib
import urllib.error
import urllib.parse

import tomli_w

from swirlgate import config

HIDDEN = "an address that is not shown"
_URL = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://[^\s'\"<>]*")
_NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?")


def bare(url, port: bool = False) -> str:
    """`<scheme>://<host>` of a URL, with its port when `port` asks for it; the name of a list that ships with the
    package is shown as it is. HIDDEN for a value that is none, or is so malformed that what stands where the host
    belongs may be something else: a secret with a `/` in it, pasted before the `@`, ends the host part early."""
    if isinstance(url, str) and url.removeprefix(config.BUILTIN_PREFIX) in config.BUILTIN_FEEDS:
        return url
    try:
        u = urllib.parse.urlsplit(url)
        host, number = u.hostname, u.port               # `port` raises for one that is no number
        end = f":{number}" if port and number is not None else ""
        if not u.scheme or not host or "@" in u.path + u.query + u.fragment:
            return HIDDEN
        if ":" in host:
            return f"{u.scheme}://[{ipaddress.IPv6Address(host.split('%', 1)[0])}]{end}"
    except (ValueError, TypeError, AttributeError):
        return HIDDEN
    return f"{u.scheme}://{host}{end}" if _NAME.fullmatch(host) else HIDDEN


def scrub(text: str, *urls: str) -> str:
    """`text` with every URL in it cut to `bare`, and the given ones also where they stand without their scheme and
    host (an error may quote only the path and the query)."""
    for url in urls:
        if not isinstance(url, str) or not url:
            continue
        text = text.replace(url, bare(url))
        rest = re.sub(r"^[A-Za-z][A-Za-z0-9+.-]*://[^/?#]*", "", url)
        for part in (rest, rest.partition("?")[0], rest.partition("?")[2]):
            if len(part) > 1:
                text = text.replace(part, "…")
    return _URL.sub(lambda m: bare(m.group(0)), text)


def reason(e: BaseException, *urls: str) -> str:
    """Why a fetch of `urls` failed. An HTTP answer is its number with the standard phrase: the phrase on the wire is
    the server's own text and can repeat the request."""
    if isinstance(e, urllib.error.HTTPError):
        return f"HTTP Error {e.code}: {http.client.responses.get(e.code, 'unknown status')}"
    if isinstance(e, http.client.InvalidURL):
        return "the address holds characters no request can carry"
    return scrub(str(e), *urls)


def value(data, key: str = "", port: bool = False):
    """A config value as a message may quote it: at any depth, the text under a key `url` and any other text that holds
    a URL is only its `bare` form."""
    if isinstance(data, dict):
        return {k: value(v, k, port) for k, v in data.items()}
    if isinstance(data, list):
        return [value(v, key, port) for v in data]
    return bare(data, port) if isinstance(data, str) and (key == "url" or "://" in data) else data


def toml(text: str) -> str:
    """A configuration's text with each URL in it cut to `bare` and its port, in its comments too. The rest stays as it
    is written; a text whose URLs are written in a way that is not found (an escape in the string) is written anew,
    without its comments. Raises tomllib.TOMLDecodeError."""
    data = tomllib.loads(text)
    plain, out = value(data, port=True), text
    for old, new in sorted(_changed(data, plain), key=lambda c: -len(c[0])):
        out = out.replace(old, new)
    out = _URL.sub(lambda m: bare(m.group(0), port=True), out)
    try:
        if tomllib.loads(out) == plain:
            return out
    except tomllib.TOMLDecodeError:
        pass
    return tomli_w.dumps(plain)


def _changed(old, new) -> set[tuple[str, str]]:
    if isinstance(old, dict):
        return set().union(*(_changed(v, new[k]) for k, v in old.items()))
    if isinstance(old, list):
        return set().union(*(_changed(a, b) for a, b in zip(old, new)))
    return {(old, new)} if isinstance(old, str) and old and old != new else set()
