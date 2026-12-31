"""Which `Host` header the console answers to.

A page on the internet can make a browser send requests to the console under the page's own name by
pointing that name at the box's address (DNS rebinding). The browser then treats the console as part of
the page's site. The box's resolver drops such answers, but that is one layer; this is the second: a
request whose `Host` is not one the box answers to is refused (421) before any route, sign-in or static
file sees it.

What passes, and why each is safe:

- An IP literal, any address, IPv6 in brackets. A browser sends an IP in `Host` only when the address is
  what the user typed, and a rebinding page can only reach the box under a name. Taking every literal
  also means a changed address, a second interface, a VPN address, a port forward or the window of a
  change on trial never locks the owner out: the box's addresses cannot be listed reliably and need not be.
- `localhost`, the OS host name (the running and the staged config's `[system] hostname` and the kernel's)
  and each of them with `.local`.
- The names the owner gave: `[console] name` (the certificate's), `[console] allowed_hosts` (a reverse
  proxy's or an alias's name), every `[[dns_record]]` name (and what is below it when `subdomains` is
  set), and the domains in `[dns] rebind_domains`, the name and everything below it.

The names come from the running and the staged config, so a name an apply has just added or is about to
remove works through the whole of the change on trial. A config that cannot be read keeps the last names
that could be, and a box with no config yet (before the first setup) answers to the built-in ones only.

A root escape for a box that is out of reach by name: `SWIRLGATE_CONSOLE_ANY_HOST=1` in the unit's
environment (`systemctl edit swirlgate-web`) turns the check off.
"""
from __future__ import annotations

import ipaddress
import os
import re
import socket
import sys
import threading
from pathlib import Path

ESCAPE_ENV = "SWIRLGATE_CONSOLE_ANY_HOST"
_NAME_RE = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*\Z")
_PORT_RE = re.compile(r"^[1-9][0-9]{0,4}\Z")       # 1-65535: no zero, no leading zero (see _port_ok)
_LOGGED_MAX = 64


def _port_ok(port: str) -> bool:
    return bool(_PORT_RE.match(port)) and int(port) <= 65535


def parse(header: str) -> tuple[str, bool] | None:
    """(`host`, is an IP literal) from a Host header, lower case, without port, brackets or trailing dot;
    None when it is not a well-formed host name or address."""
    if not header.isascii():
        return None                      # a name is ASCII here: str.lower() would fold a Kelvin sign into a "k"
    h = header.strip().lower()
    if h.startswith("["):
        end = h.find("]")
        if end < 0:
            return None
        addr, rest = h[1:end], h[end + 1:]
        if rest and not (rest.startswith(":") and _port_ok(rest[1:])):
            return None
        try:
            ipaddress.IPv6Address(addr.split("%", 1)[0])
        except ValueError:
            return None
        return addr, True
    if h.count(":") > 1:
        return None                      # an IPv6 literal must be bracketed
    name, sep, port = h.partition(":")
    if sep and not _port_ok(port):
        return None
    name = name.rstrip(".")
    try:
        ipaddress.IPv4Address(name)
        return name, True
    except ValueError:
        pass
    if len(name) > 253 or not _NAME_RE.match(name):
        return None
    return name, False


class HostCheck:
    def __init__(self, stage, hostname=socket.gethostname):
        self.stage = stage
        self._hostname = hostname
        self._lock = threading.Lock()
        self._seen: dict[Path, tuple] = {}            # file -> (mtime_ns, size)
        self._names: dict[Path, tuple[frozenset, tuple]] = {}   # file -> (exact names, domains)
        self._logged: set[str] = set()

    def _read(self, path: Path) -> tuple[frozenset, tuple]:
        """The names one config file gives, parsed again only when the file changed."""
        try:
            st = path.stat()
        except OSError:
            return frozenset(), ()
        key = (st.st_mtime_ns, st.st_size)
        if self._seen.get(path) == key and path in self._names:
            return self._names[path]
        try:
            cfg, _ = self.stage.loads(path.read_text())
        except Exception:
            return self._names.get(path, (frozenset(), ()))        # unreadable: the last good answer
        exact: set[str] = set()
        below: list[str] = []
        if cfg.system.hostname:
            exact.update({cfg.system.hostname, cfg.system.hostname + ".local"})
        if cfg.console:
            if cfg.console.name:
                exact.add(cfg.console.name)
            exact.update(cfg.console.allowed_hosts or [])
        for rec in cfg.dns_records:
            exact.add(rec.name.lower())
            if rec.subdomains:
                below.append(rec.name.lower())
        below.extend(d.lower() for d in cfg.dns.rebind_domains)
        self._seen[path] = key
        self._names[path] = (frozenset(n.lower().rstrip(".") for n in exact), tuple(below))
        return self._names[path]

    def _builtin(self) -> set[str]:
        names = {"localhost"}
        try:
            h = self._hostname().lower()
        except OSError:
            return names
        names.update({h, h.split(".")[0], h.split(".")[0] + ".local"})
        return names

    def allowed(self, header: str | None) -> bool:
        if os.environ.get(ESCAPE_ENV) == "1":
            return True
        if not header:
            return True                  # HTTP/1.0 sends none; a browser always does
        parsed = parse(header)
        if parsed is None:
            return False
        name, is_ip = parsed
        if is_ip or name in self._builtin() or name.endswith(".localhost"):
            return True
        with self._lock:
            for path in (self.stage.running, self.stage.staged_path):
                exact, below = self._read(path)
                if name in exact or any(name == d or name.endswith("." + d) for d in below):
                    return True
        return False

    def refused(self, header: str | None) -> None:
        """One journal line per distinct refused name (a bounded set), so a reverse proxy that is not
        listed shows up in the journal without a line for every request."""
        shown = (header or "")[:100]
        with self._lock:
            if shown in self._logged or len(self._logged) >= _LOGGED_MAX:
                return
            self._logged.add(shown)
        print(f"console: refused a request for host {shown!r}; a name of this box that should work "
              f"belongs in [console] allowed_hosts", file=sys.stderr, flush=True)
