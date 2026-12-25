"""Telling systemd that the agent runs: the notify protocol (sd_notify(3)), one datagram to the unix socket named in
NOTIFY_SOCKET. Without that variable (a run by hand, the tests) nothing is sent.

`READY=1` starts the unit's watchdog (WatchdogSec= in swirlagent.service); from then on each `WATCHDOG=1` starts its
time again, and an agent that sends none for that long is killed and started again."""
from __future__ import annotations

import os
import socket

READY = "READY=1"
ALIVE = "WATCHDOG=1"
SEND_TIMEOUT = 5                  # seconds: systemd's receive queue can be full; the agent's loop must not hang on it


def send(message: str) -> bool:
    """True when the datagram went out. Never raises: an agent that cannot say it is alive goes on working (and
    systemd, which hears nothing, starts it again)."""
    path = os.environ.get("NOTIFY_SOCKET", "")
    if not path.startswith(("/", "@")):
        return False
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM | socket.SOCK_CLOEXEC) as s:
            s.settimeout(SEND_TIMEOUT)
            s.connect("\0" + path[1:] if path.startswith("@") else path)       # "@": the abstract namespace
            s.sendall(message.encode())
    except (OSError, ValueError):
        return False
    return True
