"""swirlagent: the brain's agent.

A small program that runs beside the firewall, as its own user. It talks to the firewall's `/mcp` over HTTPS
with a pinned key and one token, to the model the owner chose, and to nothing else. It opens outbound
connections only: it has no listener and no conversation.

Rules this package keeps (tests/agent/ checks them):

* standard library only, and nothing from the `swirlgate` package;
* it runs on Python 3.10 and newer: no syntax or module newer than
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
