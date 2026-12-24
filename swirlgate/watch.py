"""The hourly doctor watch.

`python3 -m swirlgate.watch` runs doctor, compares every check with the level it had at the last look
(/var/lib/swirlgate/watch.json) and sends one `system` message per change that matters:

  a check that was not `fail` and now is   -> warn
  a check that was `fail` and now is not   -> info  (also when the check is gone from doctor)

An accepted warning is not news and no failure can be accepted, so what the watch tells does not depend on the list;
it only drops the acceptances whose finding is gone (swirlgate.accepted).

The first run (no watch.json, or one that cannot be read) records the levels and says nothing: a box
that already has a failing check is not news at install time. Runs as root, like doctor.

Before doctor, the timed actions' nft sets are compared with their ledger (actions.reconcile); when
they differ and the ledger can be read, the ledger is loaded into them and one warn says what was put right (a
reload that could not read the ledger keeps the kernel's elements, but not what the ledger changed meanwhile).
A ledger that still cannot be read is doctor `actions-sync`'s fail, told as any other."""
from __future__ import annotations

import json
import sys
from collections.abc import Callable
from pathlib import Path

from swirlgate import doctor, fsio, notify

WATCH_PATH = Path("/var/lib/swirlgate/watch.json")
SOURCE = "swirlgate-watch"


def _load(path: Path) -> dict[str, str] | None:
    """The levels saved last time, or None for 'first run' (missing, unreadable or not what we wrote)."""
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in data.items()):
        return None
    return data


def _save(path: Path, levels: dict[str, str]) -> None:
    fsio.atomic_write(path, json.dumps(levels, sort_keys=True), mode=0o640)


def _refill() -> list[str]:
    from swirlgate import actions
    return actions.reconcile()


def _lapse(checks: list[doctor.Check], root: Path | None = None) -> None:
    """An accepted warning whose finding is gone is dropped (swirlgate.accepted.lapse), so that one that comes back
    is a warning until it is accepted again. Best effort: the watch's job is the failing checks."""
    try:
        from swirlgate import accepted, priv
        accepted.lapse(root, checks, audit=lambda action, detail: priv._audit(action, detail, "swirlgate", limit=500))
    except Exception:                      # noqa: BLE001 — a list that cannot be written is not a reason to miss a failure
        pass


def watch(run_checks: Callable[[], list[doctor.Check]] = doctor.run_all, path: Path = WATCH_PATH,
          emit: Callable[..., bool] = notify.emit, refill: Callable[[], list[str]] = _refill,
          root: Path | None = None) -> int:
    """One look. Returns how many messages it queued."""
    sent = 0
    try:
        fixed = refill()
    except Exception:                      # noqa: BLE001 — the doctor's look goes on; actions-sync says the rest
        fixed = []
    if fixed:
        text = ("The nft sets of the timed actions differed from their ledger, and the ledger was loaded into them "
                "again: " + "; ".join(fixed[:8]) + (f" (and {len(fixed) - 8} more)" if len(fixed) > 8 else "")
                + ". Swirlgate action list shows what runs now.")
        sent += bool(emit("system", "warn", "Timed actions put back into their sets", text, source=SOURCE))
    checks = run_checks()
    _lapse(checks, root)
    now = {c.name: c.level for c in checks}
    before = _load(path)
    if before is not None:
        by_name = {c.name: c for c in checks}
        for name, level in sorted(now.items()):
            if level == "fail" and before.get(name) != "fail":
                c = by_name[name]
                text = c.detail + (f"\nFix: {c.fix}" if c.fix else "")
                sent += bool(emit("system", "warn", f"Doctor check failed: {name}", text, source=SOURCE,
                                 opens=f"doctor:{name}"))
        for name, level in sorted(before.items()):
            if level == "fail" and now.get(name, "gone") != "fail":
                text = (f"The check is {now[name]} again." if name in now
                        else "Doctor no longer reports this check.")
                sent += bool(emit("system", "info", f"Doctor check recovered: {name}", text, source=SOURCE,
                                 answers=f"doctor:{name}"))
    _save(path, now)
    return sent


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv:
        print("usage: python3 -m swirlgate.watch", file=sys.stderr)
        return 2
    watch()
    return 0


if __name__ == "__main__":
    sys.exit(main())
