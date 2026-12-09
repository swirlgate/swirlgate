"""swirlagent: the brain's agent.

A small program that runs on a second box (the brain), not on the firewall. It talks to the firewall's
`/mcp` over HTTPS with a pinned certificate and one token, and to nothing else. It opens outbound
connections only: it has no listener and no conversation.

Rules this package keeps (tests/agent/ checks them):

* standard library only, and nothing from the `swirlgate` package;
* it runs on Python 3.10 and newer (Debian 12, Ubuntu 22.04 and later): no syntax or module newer than
  that (no `tomllib`, no `datetime.UTC`, no `except*`);
* nothing in it binds or listens on a socket;
* a secret (the pairing code, the token) is never put in argv, a log line or the status output.
"""
from __future__ import annotations

from importlib.metadata import PackageNotFoundError, version as _version

try:
    __version__ = _version("swirlagent")
except PackageNotFoundError:
    __version__ = "0.0.0+dev"
