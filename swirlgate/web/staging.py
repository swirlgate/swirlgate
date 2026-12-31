"""The console's working copy of the config, and the bridge to the root helper.

Edits go to `<console state>/staged.toml`; the running config (`/etc/swirlgate/swirlgate.toml`) is only
read. Applying hands the staged file to `swirlgate-priv apply` through the root helper's socket
(`swirlgate/privsock.py`). The helper is a callable so tests can stand in for it.
"""
from __future__ import annotations

import copy
import difflib
import json
import tomllib
from collections.abc import Callable
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from swirlgate import baseline, config, fsio, privsock


# The two sentences the console says about a staged copy that was started from a config that has since changed.
# Both go through gettext where they are shown (the Changes page and the wizard's review step).
MOVED_UNDER_STAGED = ("The running configuration changed after this change was staged, so nothing was applied. "
                      "Applying it would put back what it was when you staged it. Carry your change over onto the running "
                      "configuration, or discard it, on the Changes page.")
NO_PORT_MATCHES = ("No port of this configuration matches a wired network card of this machine, so nothing was "
                   "applied. The file looks like it was made for another machine. Compare the lists below; if you "
                   "mean to apply it anyway, run swirlgate apply --allow-unmatched-ports FILE as root in a shell.")
SWEEP_FAILED = ("The change was discarded, but the secrets that were stored with its records could not be cleaned up. "
                "They stay on the box until the next change is confirmed or discarded; look at the audit log.")
SWEEP_REMOVED = ("The change was discarded, and the secrets that were stored with its records were removed from "
                 "this box.")
REBASE_REFUSED = ("Your change could not be carried over: it and the change made since both touch the same lines. "
                  "Nothing was changed. Discard your change and make it again.")
NOTHING_TO_ROLL_BACK = ("No change is on trial, so there is nothing to roll back. A change that was confirmed stays; to go "
                        "back to an earlier configuration, apply it again from History.")


def merge3(base: list[str], mine: list[str], theirs: list[str]) -> list[str] | None:
    """Both sides' changes to `base`, line by line, or None when they cannot be told apart from one
    another: two changes that touch or overlap are a conflict unless they are the same change. Nothing
    is guessed about what a line means; the caller shows the result before anything is applied."""
    def changes(side: list[str], who: int) -> list[tuple[int, int, list[str], int]]:
        ops = difflib.SequenceMatcher(None, base, side, autojunk=False).get_opcodes()
        return [(i1, i2, side[j1:j2], who) for tag, i1, i2, j1, j2 in ops if tag != "equal"]

    todo = sorted(changes(mine, 0) + changes(theirs, 1), key=lambda c: (c[0], c[1], c[3]))
    out: list[str] = []
    pos = k = 0
    while k < len(todo):
        group, end = [todo[k]], todo[k][1]
        while k + 1 < len(todo) and todo[k + 1][0] <= end:
            k += 1
            group.append(todo[k])
            end = max(end, todo[k][1])
        k += 1
        if len(group) > 1 and not (len(group) == 2 and group[0][:3] == group[1][:3]):
            return None
        i1, i2, lines, _ = group[0]
        out += base[pos:i1] + lines
        pos = i2
    return out + base[pos:]


def _keyed(lines: list[str]) -> list[str]:
    """Each line with the table it belongs to in front of it (`[[zone]]` plus its first line, the record's name),
    so a line only matches the same line of the same record."""
    out, key = [], ""
    for i, line in enumerate(lines):
        if line.startswith("["):
            key = line + ("|" + lines[i + 1] if line.startswith("[[") and i + 1 < len(lines) else "")
        out.append(key + "\x00" + line)
    return out


def aligned_diff(old: str, new: str, fromfile: str, tofile: str) -> list[str]:
    """A unified diff of two config texts that does not pair the lines of one record with another's. Records
    often start with the same few lines (a new zone written like the one next to it), and a plain line diff then
    shows the new record's lines under the neighbour's name, as if the neighbour had gained them."""
    a, b = old.splitlines(), new.splitlines()
    out = []
    for line in difflib.unified_diff(_keyed(a), _keyed(b), fromfile, tofile, lineterm=""):
        out.append(line[:1] + line.partition("\x00")[2] if "\x00" in line else line)
    return out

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


def apply_failed(code: int, out: dict) -> bool:
    """An `apply` that never got as far as arming the timer: the helper could not be reached, died or gave
    an answer without a state. A refusal (2) and a timeout (124, the apply may still be running) have their own
    words; an apply that is pending, with or without failed steps (exit 1 and a `failures` list), is not one."""
    return code not in (0, 2, 124) and out.get("state") != "pending"


def apply_audit_detail(code: int, out: dict) -> str:
    """The audit row's detail for an apply: what happened, in words that tell the four outcomes apart."""
    if code == 2:
        return "refused: " + out.get("error", "")[:500]
    if code == 124:
        return "timeout: " + out.get("error", "")[:500]
    if apply_failed(code, out):
        return "failed: " + (out.get("error") or f"exit {code}")[:500]
    return "pending"


# How many texts the console keeps the parsed form of: the running config, the staged copy and its start, each as the
# file has it and as it was a moment ago.
KEPT = 8


@dataclass
class Staging:
    state: Path                              # console state dir (staged.toml lives here)
    running: Path = config.DEFAULT_PATH
    priv: Priv = root_priv

    def __post_init__(self):
        # A page asks for the same two texts several times. What is worked out from a text is kept by the text itself,
        # never by a path or a time, so it cannot be another file's or an earlier one's answer. The files are read
        # anew every time. A text that raises is not kept.
        self._parsed = lru_cache(KEPT)(lambda text: config.loads(text))
        self._written = lru_cache(KEPT)(lambda text: baseline.canonical(text, self.loads))
        self._without_retired = lru_cache(KEPT)(config.without_retired_keys)

    def loads(self, text: str) -> tuple[config.Config, list[config.ConfigError]]:
        """`config.loads`, with the work done once per text. Every call hands out a copy of its own: an edit changes the
        object it gets."""
        cfg, errors = self._parsed(text)
        zone = cfg.system.timezone
        # The one thing that is not in the text: whether the box has that time zone.
        if zone is not None and config.zone_ok(zone) == any(e.path == "system.timezone" for e in errors):
            self._parsed.cache_clear()
            cfg, errors = self._parsed(text)
        return copy.deepcopy((cfg, errors))

    def canonical(self, text: str) -> str:
        return self._written(text)

    @property
    def staged_path(self) -> Path:
        return self.state / "staged.toml"

    @property
    def base_path(self) -> Path:
        """The running config as it was when the staged copy was started: what that copy is a change to."""
        return self.state / "staged.base.toml"

    def running_text(self) -> str:
        try:
            return self.running.read_text()
        except FileNotFoundError:
            return ""

    def text(self) -> str:
        """What the console edits: the staged copy if there is one, else the running config."""
        try:
            return self.staged_text()
        except FileNotFoundError:
            return self.running_text()

    def staged_text(self) -> str:
        """The staged copy without the keys swirlgate has retired: a copy staged under an earlier version may hold them."""
        return self._without_retired(self.staged_path.read_text())

    def load(self) -> tuple[config.Config, list[config.ConfigError]]:
        """The config to edit. A retired key of the running config is not carried into it: the next change that is
        staged takes the key out, and the diff shows that."""
        return self.loads(self._without_retired(self.text()))

    def load_running(self) -> tuple[config.Config, list[config.ConfigError]]:
        """The config that runs. Raises what reading and parsing the file raise."""
        return self.loads(self.running_text())

    def has_changes(self) -> bool:
        """A staged copy that means something else than the running config (not just a different
        layout of the same thing)."""
        return (self.staged_path.exists()
                and self.canonical(self.staged_text()) != self.canonical(self.running_text()))

    def base_text(self) -> str | None:
        try:
            return self.base_path.read_text()
        except OSError:
            return None

    def moved(self) -> bool:
        """The running config is no longer the one the staged copy was started from, and the copy still
        means something else than it: applying it would put back whatever changed in between (a change
        made from the command line, or by another admin). A staged copy without a record of its start (one
        made before the record was kept) is not known to have moved."""
        base = self.base_text()
        return base is not None and self.has_changes() and self.canonical(base) != self.canonical(self.running_text())

    def base_digest(self) -> str:
        """What the root helper compares against the running config under its own lock (empty: a copy with no
        recorded start, which is applied as it always was)."""
        base = self.base_text()
        return "" if base is None else baseline.digest(base)

    def apply(self) -> tuple[int, dict]:
        """Hand the staged copy to the helper, with the fingerprint of the config it was started from: the helper
        refuses, under its apply lock, when the running config is another one by then. The answer then has
        `moved: true`."""
        if self.staged_path.exists() and self.staged_text() != self.staged_path.read_text():
            fsio.atomic_write(self.staged_path, self.staged_text(), mode=0o640)
        return self.priv("apply", input=self.base_digest())

    def moved_diff(self) -> list[str]:
        """What changed in the running config since the staged copy was started, in swirlgate's written form."""
        return aligned_diff(self.canonical(self.base_text() or ""), self.canonical(self.running_text()),
                            "when you staged", "running now")

    def rebase(self) -> bool:
        """Carry the staged change over onto the running config as it is now: the lines the staged copy changed
        against its start, on top of the running config. False, with nothing touched, when the two changed the
        same lines (or the result is not a TOML file)."""
        base = self.base_text()
        if base is None:
            return False
        running = self.running_text()         # read once: the text merged against is the text recorded as the new base
        merged = merge3(self.canonical(base).splitlines(), self.canonical(running).splitlines(),
                        self.canonical(self.text()).splitlines())
        if merged is None:
            return False
        text = "\n".join(merged) + "\n"
        try:
            tomllib.loads(text)
        except tomllib.TOMLDecodeError:
            return False
        self.write_text(text, restart=True, base=running)
        return True

    def save(self, cfg: config.Config) -> None:
        self.write_text(config.dumps(cfg))

    def write_text(self, text: str, restart: bool = False, base: str | None = None) -> None:
        """Stage `text`. The first write of a staged copy (or `restart`) keeps the running config it starts from:
        `base` when the caller read it already (what it worked from), else the file as it is now."""
        if restart or not self.staged_path.exists() or not self.has_changes():
            fsio.atomic_write(self.base_path, self.running_text() if base is None else base, mode=0o640)
        fsio.atomic_write(self.staged_path, config.without_retired_keys(text), mode=0o640)

    def settle_after_confirm(self) -> bool:
        """A change was confirmed, so the running config is what was on trial. A staged copy that is that same
        config is spent and goes; a staged copy that differs was edited after the apply: it stays, now a change
        to the config just confirmed. True when it stayed."""
        if self.has_changes():
            fsio.atomic_write(self.base_path, self.running_text(), mode=0o640)
            return True
        self.discard()
        return False

    def discard(self) -> None:
        self.staged_path.unlink(missing_ok=True)
        self.base_path.unlink(missing_ok=True)

    def diff(self) -> list[str]:
        """The staged change, line by line, both sides in swirlgate's own written form so only what
        means something different shows. The running file is often not in that form (the installer's
        factory config writes `[[port]]` tables and comments; a hand-edited file leaves defaults out),
        and a plain text diff would mark untouched sections as changed."""
        return aligned_diff(self.canonical(self.running_text()), self.canonical(self.text()), "running", "staged")
