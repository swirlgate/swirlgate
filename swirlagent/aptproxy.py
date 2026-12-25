"""Apt on a direct-link brain goes through the firewall's update proxy.

On the recommended direct link the brain's only route is the firewall, and the firewall forwards nothing for
it but the model's connection. Its update proxy (squid, on the link's own address, allow-listed by host name)
is how the box gets its OS security updates and new `swirlagent` versions. The firewall says whether it runs
one in two answers: the pair answer and `brain_config` (`"updates": {"port": 3128}` or null).

`/etc/apt/apt.conf.d/80swirlagent-proxy` (root, 0644) points apt — apt only, never a system-wide `http_proxy`
— at `http://<firewall's link address>:<port>/` for both http and https sources. `swirlagent pair` (root) writes
it from the pair answer. Later changes ride `brain_config`: the sandboxed agent cannot write /etc/apt, so it
writes one word, `off` or the port, to its state directory (`apt-request`), and the root-owned
`swirlagent-apt.path` runs `swirlagent apply-apt` — opened without following a link, a
small regular file, one valid word, else nothing changes.

The proxy's **address is never taken from the request** (nor from the firewall's answer): it is the firewall's
address in the root-owned pairing.json URL. A request can only say `off` or `3128` (the one port swirlgate's proxy has),
so a compromised agent can at worst switch apt's proxy on or off, never point it elsewhere.

An old firewall sends no `updates` key: treated as null (`off`). An old agent ignores the key."""
from __future__ import annotations

import ipaddress
import os
import re
import stat
from pathlib import Path

from . import paths
from .model import host_of

REQUEST = "apt-request"
MAX_REQUEST = 16
OFF = "off"
PROXY_PORT = 3128            # swirlgate's BRAIN_PROXY_PORT: the only port the root helper points apt at
_WORD_RE = re.compile(r"^(off|3128)$")
HEADER = ("// written by swirlagent: apt reaches its package sources through the firewall's update proxy "
          "(docs/guides/brain-link.md). Removed by `swirlagent unpair`.\n")


def request_file() -> Path:
    return paths.state_dir() / REQUEST


def valid_word(word) -> bool:
    return isinstance(word, str) and bool(_WORD_RE.fullmatch(word))


def word_of(updates) -> str:
    """The firewall's `updates` as a request word: the port, or `off` for null, a missing key or anything else."""
    if isinstance(updates, dict):
        port = updates.get("port")
        if isinstance(port, int) and not isinstance(port, bool) and port == PROXY_PORT:
            return str(port)
    return OFF


def read_request() -> str | None:
    try:
        return request_file().read_text().strip()
    except OSError:
        return None


def write_request(word: str) -> bool:
    """Record the wanted state; True when it changed (which is what wakes the root helper)."""
    if not valid_word(word):
        raise ValueError("not an apt request")
    if read_request() == word:
        return False
    path = request_file()
    paths.write_atomic(path, word + "\n", 0o640)
    return True


def read_request_untrusted(path: Path) -> str | None:
    """For the root helper: the file is the sandboxed user's, so no link is followed, it must be a small regular
    file, and it holds one valid word; anything else is None (and nothing changes)."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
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
        word = data.decode("ascii").strip()
    except UnicodeDecodeError:
        return None
    return word if valid_word(word) else None


def firewall_address(url: str) -> str | None:
    """The address literal of the pairing URL's host, None for a name."""
    host = host_of(url)
    try:
        return str(ipaddress.ip_address(host)) if host else None
    except ValueError:
        return None


def proxy_url(firewall_url: str, port: int) -> str | None:
    """http://<the firewall's address>:<port>/ from the pairing URL, or None when the URL holds no address."""
    addr = firewall_address(firewall_url)
    if addr is None or not 1 <= port <= 65535:
        return None
    host = f"[{addr}]" if ipaddress.ip_address(addr).version == 6 else addr
    return f"http://{host}:{port}/"


def render(firewall_url: str, port: int) -> str | None:
    url = proxy_url(firewall_url, port)
    if url is None:
        return None
    return (HEADER + f'Acquire::http::Proxy "{url}";\n' + f'Acquire::https::Proxy "{url}";\n')


def apply(word: str, firewall_url: str, write) -> str:
    """Make 80swirlagent-proxy say `word` (root). `write(path, text)` writes a root 0644 file. Returns what was done:
    "written", "removed" or "unchanged"."""
    target = paths.apt_proxy_file()
    if word == OFF:
        try:
            target.unlink()
        except FileNotFoundError:
            return "unchanged"
        return "removed"
    text = render(firewall_url, int(word))
    if text is None:
        return "unchanged"
    try:
        if target.read_text() == text:
            return "unchanged"
    except OSError:
        pass
    write(target, text)
    return "written"


def remove() -> None:
    for p in (paths.apt_proxy_file(), request_file()):
        try:
            p.unlink()
        except FileNotFoundError:
            pass
