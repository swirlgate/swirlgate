"""Secrets stored for a record that no confirmed configuration has yet.

The console takes a record's secret in the form that adds the record. The secret is stored at once, in its
usual place, by the verb for that kind of secret; the record itself is only staged. Between the two the secret
belongs to a record that may never be applied (the change is discarded, rolled back, or the record deleted
again), and a file for a record nobody can name is a secret nobody explained.

So the root helper keeps a short list of what it stored for a record the running configuration did not have
(`/var/lib/swirlgate/pending-secrets.json`, root 0600: kind and name, never a value) and `sweep` settles it
whenever a configuration is confirmed, rolled back or re-activated, and when the console discards its staged
copy. An entry is dropped, and its file kept, once the confirmed configuration has the record; it is kept
while the change on trial or the staged copy still has the record; any other entry takes its file with it.

A secret stored for a record that the running configuration already has is not in the list: it replaces the
stored one at once, and neither a discard nor a rollback brings the old one back.

A PPPoE password's file depends on how many sessions there are (swirlgate/pppoe_secret.py), so for that kind the
running configuration "has the record" only when one of its sessions reads the file. An apply that changes which
files are read lists the ones it wrote and the ones it leaves behind, and the same sweep settles both.
"""
from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

from swirlgate import config, fsio, safefs

MAX_STAGED = 1 << 20
NAME = "pending-secrets.json"
LOCK_NAME = "pending-secrets.lock"
STAGED = Path("console") / "staged.toml"
Audit = Callable[[str, str], object]

NOTIFY, IPSEC, MODEL_KEY, PPPOE, ACME = "notify", "ipsec", "brain-model", "pppoe", "acme"
BLOCK_FEED, ZEEK_INTEL = "block-feed", "zeek-intel"      # stored for an applied record only, so never in the list; `protected` names it
KINDS = (NOTIFY, IPSEC, MODEL_KEY, PPPOE, ACME)
REMOVED = "secret.pending.removed"
MODEL_KEY_GONE = f"{REMOVED} {MODEL_KEY} "        # how `sweep`'s line for the model's key begins


def records(cfg: config.Config | None) -> set[tuple[str, str]]:
    """The (kind, name) of every record in `cfg` that can hold a secret. A kind with one secret for the whole box
    has the empty name; the ACME token is named after its provider."""
    if cfg is None:
        return set()
    out = {(NOTIFY, c.name) for c in cfg.notify} | {(IPSEC, t.name) for t in cfg.ipsec}
    if cfg.brain is not None and cfg.brain.model is not None:
        out.add((MODEL_KEY, ""))
    if any(n.proto == "pppoe" for n in cfg.networks):
        out.add((PPPOE, ""))
    out |= {(PPPOE, n.name) for n in cfg.networks if n.proto == "pppoe"}      # one password per session (several uplinks)
    if cfg.console is not None and cfg.console.tls == "acme":
        out.add((ACME, cfg.console.provider))
    out |= {(BLOCK_FEED, f.name) for f in cfg.block_feeds if f.auth is not None}
    out |= {(ZEEK_INTEL, f.name) for f in config.zeek_intel(cfg) if f.auth is not None}
    return out


def in_use(cfg: config.Config | None) -> set[tuple[str, str]]:
    """The records whose stored secret `cfg` reads when it runs: `records` without the PPPoE files of the other form
    (one file for a single session, one per network for several)."""
    from swirlgate import pppoe_secret
    return {r for r in records(cfg) if r[0] != PPPOE} | {(PPPOE, f) for f in pppoe_secret.read_by(cfg).values()}


def _path(root: Path | str) -> Path:
    return Path(root) / "var/lib/swirlgate" / NAME


def _read(root: Path | str) -> list[tuple[str, str]]:
    """The list as stored. An entry that is not a [kind, name] pair of a known kind is skipped on its own: one
    damaged entry must not make the rest unreadable (nothing would then be swept and nothing protected)."""
    try:
        doc = json.loads(_path(root).read_text())
    except (OSError, ValueError):
        return []
    out: list[tuple[str, str]] = []
    for item in doc if isinstance(doc, list) else []:
        if isinstance(item, (list, tuple)) and len(item) == 2 and item[0] in KINDS and isinstance(item[1], str):
            if (item[0], item[1]) not in out:
                out.append((item[0], item[1]))
    return out


def _lock(root: Path | str):
    """Every helper call is its own root process: the list is read, changed and written under this lock."""
    return fsio.locked(Path(root) / "var/lib/swirlgate" / LOCK_NAME)


def _write(root: Path | str, entries: list[tuple[str, str]]) -> None:
    p = _path(root)
    if not entries:
        p.unlink(missing_ok=True)
        return
    p.parent.mkdir(parents=True, exist_ok=True)
    fsio.atomic_write(p, json.dumps([list(e) for e in entries]) + "\n", mode=0o600)


def pending(root: Path | str) -> list[tuple[str, str]]:
    return _read(root)


def typed_pppoe(root: Path | str) -> frozenset[str]:
    """The PPPoE password files that were stored for a record the running configuration does not have."""
    return frozenset(name for kind, name in _read(root) if kind == PPPOE)


def load(path: Path) -> config.Config | None:
    try:
        # the staged copy sits in a directory the console's user writes: only a plain file of its own is read
        cfg, errors = config.loads(safefs.read_path(path, limit=MAX_STAGED).decode())
    except (OSError, ValueError):
        return None
    return None if errors else cfg


def _state(path: Path) -> tuple[config.Config | None, bool]:
    """(config, unreadable): a file that is not there is no configuration and not a problem; one that is there and
    cannot be read or has errors is a configuration nobody can name the records of."""
    try:
        text = safefs.read_path(path, limit=MAX_STAGED).decode()
        cfg, errors = config.loads(text)
    except FileNotFoundError:
        return None, False
    except (OSError, ValueError):
        return None, True
    return (None, True) if errors else (cfg, False)


def protected(paths, staged: Path | None = None) -> set[tuple[str, str]] | None:
    """The records whose stored secret must stay: the running configuration has them, or the change on trial (a
    rollback must find every secret where it was), or the console's staged copy (the secret was typed with the
    record that waits for Apply), or the pending list names them. None when one of those files exists and cannot be
    read: then nothing may be removed. The one rule behind every removal of a stored secret."""
    keep: set[tuple[str, str]] = set(_read(paths.root))
    for path in (paths.running, paths.pending, staged or paths.state_dir / STAGED):
        cfg, bad = _state(path)
        if bad:
            return None
        keep |= records(cfg)
    return keep


def note(root: Path | str, kind: str, name: str, running: config.Config | None) -> bool:
    """Called right after a secret was stored. True when the record is not in the running configuration, so the
    secret now waits on the record's fate."""
    if (kind, name) in in_use(running):
        return False
    expect(root, [(kind, name)])
    return True


def expect(root: Path | str, new: list[tuple[str, str]]) -> None:
    """Put secrets on the list, whatever the running configuration says: the next sweep that can settles them."""
    if not new:
        return
    with _lock(root):
        entries = _read(root)
        if add := [e for e in new if e not in entries]:
            _write(root, entries + add)


def _remove(root: Path | str, kind: str, name: str) -> None:
    from swirlgate import acme_secret, brain_model, ipsec_psk, notify_secret, pppoe_secret
    if kind == NOTIFY:
        notify_secret.path(root, name).unlink(missing_ok=True)
    elif kind == IPSEC:
        ipsec_psk.path(name, root).unlink(missing_ok=True)
    elif kind == MODEL_KEY:
        brain_model.path(root).unlink(missing_ok=True)
    elif kind == PPPOE:
        (Path(root) / pppoe_secret.secret_of(name or None)).unlink(missing_ok=True)
    elif kind == ACME:
        acme_secret.remove(root)


def sweep(paths, audit: Audit | None = None, staged: Path | None = None) -> list[str]:
    """Settle the list against what exists now: the running configuration (kept as it is), the change on trial,
    and the console's staged copy (`staged`, by default the console's own file). Returns what was removed, in words, one audit row each
    (`secret.pending.removed`). A file that will not go stays listed for the next sweep. When a configuration file
    cannot be read nothing is removed."""
    with _lock(paths.root):
        return _sweep(paths, audit, staged)


def _sweep(paths, audit: Audit | None, staged: Path | None) -> list[str]:
    entries = _read(paths.root)
    if not entries:
        return []
    states = [_state(p) for p in (paths.running, paths.pending, staged or paths.state_dir / STAGED)]
    if any(bad for _, bad in states):
        return []
    running, trial = in_use(states[0][0]), states[1][0]
    waiting = records(trial) | records(states[2][0])
    left: list[tuple[str, str]] = []
    gone: list[str] = []
    for kind, name in entries:
        if (kind, name) in running:
            if trial is not None and kind == PPPOE and (kind, name) not in in_use(trial):
                left.append((kind, name))       # the change on trial leaves this file behind: its confirm removes it
            continue
        if (kind, name) in waiting:
            left.append((kind, name))
            continue
        try:
            _remove(paths.root, kind, name)
        except OSError:
            left.append((kind, name))
            continue
        label = f"{kind} {name}".strip()
        why = ("no session of the running configuration reads it" if kind == PPPOE
               else "its record never reached the running configuration")
        gone.append(f"{REMOVED} {label} ({why})")
        if audit is not None:
            audit(REMOVED, f"{label} ({why})")
    if left != entries:
        try:
            _write(paths.root, left)
        except OSError:
            pass
    return gone
