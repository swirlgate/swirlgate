"""Logging: to the journal through stderr, one line per event.

Never a token, a pairing code, an API key or a full tool result: callers pass names, counts and sizes.
`event("heartbeat_failed", error="…")` writes `heartbeat_failed error="…"`. The journal adds the time."""
from __future__ import annotations

import sys


def _fmt(value) -> str:
    text = str(value).replace("\n", " ").replace("\r", " ")
    if len(text) > 200:
        text = text[:200] + "…"
    return '"' + text.replace('"', "'") + '"' if (" " in text or text == "" or "=" in text) else text


def event(name: str, **fields) -> None:
    line = name + "".join(f" {k}={_fmt(v)}" for k, v in fields.items())
    try:
        print(line, file=sys.stderr, flush=True)
    except (OSError, ValueError):                   # a closed stderr must not stop the loop
        pass
