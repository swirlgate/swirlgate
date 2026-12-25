"""swirlagent: the brain's agent.

A small program that runs on the firewall as a user of its own. It talks to the console's `/mcp` over the console's
Unix socket for it, with one token, and to the model the owner chose, and to nothing else. It opens
connections only: it has no listener and no conversation.

Rules this package keeps (tests/agent/ checks them):

* standard library only, and nothing from the `swirlgate` package;
* it runs on Python 3.10 and newer (Debian 12, Ubuntu 22.04 and later): no syntax or module newer than
  that (no `tomllib`, no `datetime.UTC`, no `except*`);
* nothing in it binds or listens on a socket;
* a secret (the token, the model's key) is never put in argv, a log line or the status output.
"""
from __future__ import annotations

from importlib.metadata import PackageNotFoundError, version as _version

try:
    __version__ = _version("swirlagent")
except PackageNotFoundError:
    __version__ = "0.0.0+dev"
