"""keymap: [system] keymap → the keyboard on the box's own screen.

The installer pins `us` (installer/preseed.cfg) and nothing changes it afterwards, so someone who set a
password with Turkish `tr` keys types it wrong at the console. With the key, /etc/default/keyboard holds the
layout in Debian's own format (console-setup reads it at boot) and reload runs `setupcon --save --force`,
which takes it up straight away: the console, and the framebuffer login prompt.

No key means no file: a box that got swirlgate through apt keeps whatever was set. The file is never
removed, the rule /etc/hostname and /etc/swirlgate/timezone follow.
"""
from __future__ import annotations

from pathlib import Path

from swirlgate.config import Config, ConfigError

PATH = Path("/etc/default/keyboard")
RELOAD = ["setupcon", "--save", "--force"]


def conf(keymap: str) -> str:
    """Debian's /etc/default/keyboard (what console-setup writes): the model and layout, the variant
    when the name carries one, and Debian's own BACKSPACE line."""
    layout, _, variant = keymap.partition(":")
    return (f'XKBMODEL="pc105"\nXKBLAYOUT="{layout}"\n'
            f'XKBVARIANT="{variant}"\nXKBOPTIONS=""\nBACKSPACE="guess"\n')


class Keymap:
    name = "keymap"

    def validate(self, cfg: Config) -> list[ConfigError]:
        return []

    def render(self, cfg: Config) -> dict[Path, str]:
        if cfg.system.keymap is None:
            return {}
        return {PATH: conf(cfg.system.keymap)}

    def reload(self, changed: set[Path]) -> list[list[str]]:
        # setupcon reads /etc/default/keyboard and pushes it to the running consoles; --save writes
        # the derived kbd setup under /var/lib/console-setup so the next boot reuses it, and
        # --force does it even when the files look up to date (they were just rewritten).
        return [RELOAD] if PATH in changed else []


MODULE = Keymap()
