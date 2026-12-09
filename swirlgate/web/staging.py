"""The console's working copy of the config, and the bridge to the root helper.

Edits go to `<console state>/staged.toml`; the running config (`/etc/swirlgate/swirlgate.toml`) is only
read. Applying hands the staged file to `swirlgate-priv apply` through the root helper's socket
(`swirlgate/privsock.py`). The helper is a callable so tests can stand in for it.
"""
from __future__ import annotations

import difflib
import json
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from swirlgate import config, fsio, privsock


def canonical(text: str) -> str:
    """`text` as swirlgate writes a config (`config.dumps`), so two files that say the same thing
    compare equal. A file that does not parse is compared as it is."""
    try:
        cfg, _ = config.loads(text)
        return config.dumps(cfg)
    except Exception:
        return text

Priv = Callable[..., tuple[int, dict]]


def root_priv(verb: str, *args: str, input: str | None = None) -> tuple[int, dict]:
    """`swirlgate-priv <verb> [args]` as root, through the socket. `input` goes to its stdin: the one
    way a secret (the PPPoE password) reaches the helper, never as an argument."""
    code, stdout, stderr = privsock.request([verb, *args], input=input if input is not None else "")
    try:
        out = json.loads(stdout.strip().splitlines()[-1]) if stdout.strip() else {}
    except json.JSONDecodeError:
        out = {}
    if not out:
        out = {"error": (stderr or stdout or f"swirlgate-priv exited {code}").strip()}
    return code, out


@dataclass
class Staging:
    state: Path                              # console state dir (staged.toml lives here)
    running: Path = config.DEFAULT_PATH
    priv: Priv = root_priv

    @property
    def staged_path(self) -> Path:
        return self.state / "staged.toml"

    def running_text(self) -> str:
        try:
            return self.running.read_text()
        except FileNotFoundError:
            return ""

    def text(self) -> str:
        """What the console edits: the staged copy if there is one, else the running config."""
        try:
            return self.staged_path.read_text()
        except FileNotFoundError:
            return self.running_text()

    def load(self) -> tuple[config.Config, list[config.ConfigError]]:
        return config.loads(self.text())

    def has_changes(self) -> bool:
        """A staged copy that means something else than the running config (not just a different
        layout of the same thing)."""
        return (self.staged_path.exists()
                and canonical(self.staged_path.read_text()) != canonical(self.running_text()))

    def save(self, cfg: config.Config) -> None:
        self.write_text(config.dumps(cfg))

    def write_text(self, text: str) -> None:
        fsio.atomic_write(self.staged_path, text, mode=0o640)

    def discard(self) -> None:
        self.staged_path.unlink(missing_ok=True)

    def diff(self) -> list[str]:
        """The staged change, line by line, both sides in swirlgate's own written form so only what
        means something different shows. The running file is often not in that form (the installer's
        factory config writes `[[port]]` tables and comments; a hand-edited file leaves defaults out),
        and a plain text diff would mark untouched sections as changed."""
        return list(difflib.unified_diff(canonical(self.running_text()).splitlines(),
                                         canonical(self.text()).splitlines(),
                                         "running", "staged", lineterm=""))
