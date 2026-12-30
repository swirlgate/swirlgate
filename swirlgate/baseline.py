"""The running configuration a staged copy was made from, as a comparable fingerprint.

The console keeps the running config as it was when a change was staged (the copy's base). Applying the copy
over a running config that has changed since would put the other change back, so the console and the root helper
both ask the same question of two texts: do they say the same thing? Layout, comments and defaults left out do not
count, which is what `canonical` is for."""
from __future__ import annotations

import hashlib
from collections.abc import Callable

from swirlgate import config


def canonical(text: str, loads: Callable | None = None) -> str:
    """`text` as swirlgate writes a config (`config.dumps`), so two files that say the same thing compare equal. A
    file that does not parse is compared as it is. A key the file holds and swirlgate no longer writes is part of what
    it says, so taking it out shows as a change. `loads`: what reads the text in place of `config.loads`."""
    try:
        cfg, _ = (loads or config.loads)(text)
        return config.dumps(cfg, keep_retired=True)
    except Exception:
        return text


def digest(text: str) -> str:
    return hashlib.sha256(canonical(text).encode()).hexdigest()
