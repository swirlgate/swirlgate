"""Does the config on the box load with this code, and if it does not, what exactly is wrong?

An upgrade can make the checks of the config stricter, and a config the old version ran is then refused by the new
one: the next boot would find no config it can render. This module is the answer to that, in three parts:

- `examine`: the config text read the way the boot reads it, with each problem named by its key, its line in the
  file and the value found there, and the forms that were only rewritten (swirlgate/confignorm.py).
- `upgrade_check`, run by the package after it is unpacked and before the box can be rebooted into the new code:
  the forms that were only rewritten are written back plain (the old file stays in the history); a config that
  still does not load is recorded (state.json `config_refused`), notified, and printed with the way out.
- `repair`, the console-less way to the same: `swirlgate config repair`.

Nothing here guesses. A value with one obvious meaning was already rewritten by the loader; every other
problem is named and left for the owner."""
from __future__ import annotations

import json
import os
import re
import sys
import time
import tomllib
from dataclasses import dataclass

from swirlgate import apply, config, fsio, private_files, urltext

STATE_KEY = "config_refused"
MAX_PROBLEMS = 20


@dataclass
class Problem:
    path: str                  # the key as the config names it: `ssh_key[0].key`
    message: str
    line: int | None = None    # in the file, when the key can be found
    value: str | None = None   # what the file holds there, shortened, a URL cut to its scheme and host

    def text(self) -> str:
        where = f"line {self.line}: " if self.line else ""
        shown = f" (the value is {self.value})" if self.value is not None else ""
        return f"{where}{self.path + ': ' if self.path else ''}{self.message}{shown}"


_HEADER = re.compile(r"^\s*(\[\[?)\s*([^\]]+?)\s*\]\]?\s*(#.*)?$")
_KEY = re.compile(r'^\s*("(?:[^"\\]|\\.)*"|[A-Za-z0-9_-]+)\s*=')


def _split_path(path: str) -> list:
    out: list = []
    for part in re.findall(r"[^.\[\]]+|\[\d+\]", path):
        out.append(int(part[1:-1]) if part.startswith("[") else part)
    return out


def _table_name(text: str) -> list[str]:
    return [p.strip().strip('"') for p in re.findall(r'"[^"]*"|[^.\s]+', text)]


def locate(text: str, path: str) -> int | None:
    """The 1-based line of the key `path` names in the TOML `text`, or the line of its table when the key is one of
    a list's elements or cannot be found. The text is walked line by line (table headers and `key =` lines);
    a multi-line value can hide a key from this and the answer is then None, never a wrong line."""
    want = _split_path(path)
    if not want:
        return None
    counts: dict[tuple, int] = {}
    table: list = []
    found_table: int | None = None
    for no, line in enumerate(text.splitlines(), 1):
        m = _HEADER.match(line)
        if m:
            name = tuple(_table_name(m.group(2)))
            if m.group(1) == "[[":
                counts[name] = counts.get(name, -1) + 1
                table = list(name[:-1]) + [name[-1], counts[name]]
            else:
                table = list(name)
            # the index of an enclosing array table counts too: [[dns.feed]] inside the first [dns] has index 0 of feed
            if want[:len(table)] == table and len(want) == len(table):
                found_table = no
            continue
        k = _KEY.match(line)
        if k and want[:len(table)] == table and len(want) == len(table) + 1 \
                and want[-1] == k.group(1).strip('"'):
            return no
    if found_table is not None:
        return found_table
    # a list element (`dns.allow[1]`): the line of the list's own key
    if isinstance(want[-1], int) and len(want) > 1:
        return locate(text, path[:path.rindex("[")])
    return None


def value_at(data, path: str):
    node = data
    for step in _split_path(path):
        try:
            node = node[step]
        except (KeyError, IndexError, TypeError):
            return None
    return node


def _shown(value, path: str) -> str | None:
    """The value for a message: apt's log and a notification hold it, so a URL in it is not shown whole."""
    if value is None:
        return None
    text = repr(urltext.value(value, next((str(s) for s in reversed(_split_path(path)) if isinstance(s, str)), "")))
    return text if len(text) <= 80 else text[:77] + "…"


def examine(text: str) -> tuple[config.Config | None, list[Problem], list[str]]:
    """`text` as the boot reads it: the config (None when there is a problem), each problem, and what was only
    rewritten into its plain form."""
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        line = re.search(r"line (\d+)", str(e))
        return None, [Problem("", f"not valid TOML: {e}", int(line.group(1)) if line else None)], []
    cfg, errors = config.parse(data)
    if errors:
        found = []
        for e in errors[:MAX_PROBLEMS]:
            p = e.path or ""
            found.append(Problem(p, e.message, locate(text, p) if p else None,
                                 _shown(value_at(data, p), p) if p else None))
        return None, found, cfg.normalised
    try:
        apply.render(cfg)
    except Exception as e:                    # noqa: BLE001 — what the boot would meet: a module's refusal or bug
        return None, [Problem("", " ".join(urltext.scrub(str(e)).split())[:300] or type(e).__name__)], cfg.normalised
    return cfg, [], cfg.normalised


def _fix_line(paths: apply.Paths, problems: list[Problem], used: str | None) -> str:
    first = problems[0] if problems else None
    where = f"line {first.line} of {paths.running}" if first and first.line else str(paths.running)
    return (f"edit {where} (sudoedit {paths.running}), then run: sudo swirlgate config repair"
            + (f"; until then a reboot runs the confirmed config {used} from the history" if used
               else "; until then a reboot has no config this version can render"))


def _newest_loadable(paths: apply.Paths) -> str | None:
    for name in reversed(apply.history_names(paths)):
        try:
            cfg, errors = config.loads((paths.history / name).read_text())
            if not errors:
                apply.render(cfg)
                return name
        except Exception:                     # noqa: BLE001 — the next older one
            continue
    return None


def _set_marker(paths: apply.Paths, record: dict | None) -> None:
    apply._write_state(paths, **{**apply.read_state(paths), STATE_KEY: record})


def heal(paths: apply.Paths, text: str, cfg: config.Config, confirmed: bool = True) -> str:
    """Write the config in its plain form as the running one. Caller holds the lock. Returns where the file as it was is
    kept. `confirmed`: the file was the last confirmed config (or the owner mended it on purpose): it stays in the
    history, the plain form is added after it so that the newest entry is what runs, and the plain form is the confirmed
    copy now. A file somebody edited in place and did not apply was never confirmed and never enters the history (the
    boot's fallback would walk to it): it is kept under the set-aside directory, and the confirmed copy stays what a
    rollback returns to."""
    plain = config.dumps(cfg, keep_retired=True)     # nobody asked for a key to go
    if not confirmed:
        kept = apply.set_aside(paths, text.encode())
        private_files.write(paths.running, plain)
        return str(kept)
    old = apply.write_history(paths, text)
    apply.write_history(paths, plain)
    private_files.write(paths.running, plain)
    apply.record_confirmed(paths, plain)
    return old


def _adopt_before_the_first_rollback(paths: apply.Paths) -> None:
    """A box that confirmed its config under an earlier version has no private copy of it (swirlgate/apply.py
    `confirmed`). Made now, while nothing is on trial, by the rule a rollback and a boot use: a loadable file in /etc is
    the confirmed config (the previous version rolled back to the file, and a boot adopts it); the newest history entry
    only where /etc is missing or does not load. A fresh install has no file and gets none."""
    if apply.read_state(paths)["state"] != "pending":
        apply.bootstrap_copy(paths)


REWRITTEN = "upgrade/config-rewritten.json"       # under the state directory: read by the upgrade's run record


def _note_rewrite(paths: apply.Paths, notes: list[str], history: str) -> None:
    """Leave what the rewrite changed where `packaging/lib/upgrade` finds it, so that the record of the run that
    installed the new version carries it (the Updates page and `swirlgate updates` show it). Best effort."""
    try:
        target = paths.state_dir / REWRITTEN
        doc = {"at": int(time.time()), "notes": notes, "history": history}
        run = os.environ.get("SWIRLGATE_UPGRADE_RUN", "")
        if re.fullmatch(r"[0-9]{1,12}-[0-9]{1,10}", run):       # the id the upgrade script gave its run
            doc["run"] = run
        fsio.atomic_write(target, json.dumps(doc), mode=0o600)
    except OSError:
        pass


def upgrade_check(paths: apply.Paths, notify_fn=None) -> dict:
    """What the package does after unpacking a new version. Returns {"state": "none" | "ok" | "normalised" |
    "refused" | "waiting", "notes": [...], "problems": [...], "history": name}. Never raises for the config."""
    if notify_fn is None:
        from swirlgate import notify
        notify_fn = notify.emit
    with fsio.locked(paths.lock):
        if not paths.running.exists():
            return {"state": "none", "notes": [], "problems": []}
        try:
            text = paths.running.read_text()
        except (OSError, UnicodeDecodeError) as e:
            cfg, problems, notes = None, [Problem("", f"the file could not be read: {e}")], []
        else:
            cfg, problems, notes = examine(text)
        if problems:
            used = _newest_loadable(paths)
            record = {"at": int(__import__("time").time()), "problems": [p.text() for p in problems],
                      "history": used, "fix": _fix_line(paths, problems, used)}
            _set_marker(paths, record)
            try:
                notify_fn("system", "urgent", "The configuration will not load after this upgrade",
                          "This version of swirlgate refuses the configuration in /etc/swirlgate/swirlgate.toml: "
                          + "; ".join(p.text() for p in problems[:5]) + ". " + record["fix"] + ".")
            except Exception:             # noqa: BLE001 — a notification must not fail an upgrade
                pass
            return {"state": "refused", "notes": [], "problems": record["problems"], "history": used,
                    "fix": record["fix"]}
        was = apply.read_state(paths)
        mended = bool(was.get(STATE_KEY) or was.get("boot_fallback"))     # the owner corrected what was refused
        if was["state"] != "pending":
            try:
                if mended and not notes:
                    apply._keep_in_history(paths, text)
                    apply.record_confirmed(paths, text)
                else:
                    _adopt_before_the_first_rollback(paths)
            except OSError:
                pass
        if was.get(STATE_KEY):
            _set_marker(paths, None)
        if not notes:
            return {"state": "ok", "notes": [], "problems": []}
        if was["state"] == "pending":
            return {"state": "waiting", "notes": notes, "problems": []}
        same = apply._read_bytes(paths.confirmed) == text.encode()
        confirmed = same or mended
        old = heal(paths, text, cfg, confirmed=confirmed)
        if confirmed:
            _note_rewrite(paths, notes, old)
            return {"state": "normalised", "notes": notes, "problems": [], "history": old}
        _note_rewrite(paths, notes + [f"the file as it was is kept in {old}"], "")
        return {"state": "normalised", "notes": notes, "problems": [], "history": "", "set_aside": old}


def repair(paths: apply.Paths, check_only: bool = False, run=apply.system_run) -> dict:
    """`swirlgate config repair`: write the plain form of what can be rewritten, name what cannot. A change on
    trial is never touched (the confirm or the rollback settles it first). `check_only` writes nothing. When the
    config loads again after an upgrade refused it, or after a boot ran on the history, the fallback ends and the
    config is activated now, as `reactivate` does after an upgrade. There is no trial window: it is the
    configuration the owner confirmed before, in its plain form, not a new change, and a rollback would have nothing
    better to go back to than the fallback that is being left. The caller says that the network may change under the
    session that runs it."""
    if check_only:
        with fsio.locked(paths.lock):
            if not paths.running.exists():
                return {"state": "none", "notes": [], "problems": []}
            cfg, problems, notes = examine(paths.running.read_text())
            return {"state": "refused" if problems else "normalised" if notes else "ok", "notes": notes,
                    "problems": [p.text() for p in problems]}
    was = apply.read_state(paths)
    out = upgrade_check(paths, notify_fn=lambda *a, **k: True)
    if out["state"] in ("ok", "normalised") and (was.get("boot_fallback") or was.get(STATE_KEY)):
        try:
            done = apply.reactivate(paths, run)
        except apply.ApplyError as e:
            out["activated"] = False
            out["activation_refused"] = str(e)
            return out
        out["activated"] = not done.get("skipped")
        out["failures"] = done.get("failures", [])
    return out


def main(argv: list[str] | None = None) -> int:
    """`python3 -I -m swirlgate.configcheck upgrade`: the package's step. Prints to stderr what the owner needs and
    always exits 0: an upgrade must finish."""
    args = sys.argv[1:] if argv is None else argv
    if args != ["upgrade"]:
        print("usage: python3 -I -m swirlgate.configcheck upgrade", file=sys.stderr)
        return 2
    try:
        out = upgrade_check(apply.Paths())
    except Exception as e:                    # noqa: BLE001
        print(f"swirlgate: the config check after the upgrade could not run ({e}); see: sudo swirlgate doctor",
              file=sys.stderr)
        return 0
    print_report(out, sys.stderr)
    return 0


def print_report(out: dict, stream) -> None:
    if out["state"] == "normalised":
        for n in out["notes"]:
            print(f"swirlgate: {n}", file=stream)
        kept = (f"is in the history ({out['history']})" if out.get("history")
                else f"is kept in {out.get('set_aside')}; it was never confirmed, so it is not in the history")
        print(f"swirlgate: the config in /etc/swirlgate/swirlgate.toml was rewritten in the plain form; the file "
              f"as it was {kept}", file=stream)
    elif out["state"] == "waiting":
        print("swirlgate: the config holds forms an earlier release took; a change waits for confirmation, so the "
              "file is rewritten at the next confirm or by: sudo swirlgate config repair", file=stream)
    elif out["state"] == "refused":
        print("swirlgate: the configuration in /etc/swirlgate/swirlgate.toml will NOT load with this version, and "
              "a reboot would not bring up its network:", file=stream)
        for p in out["problems"]:
            print(f"    {p}", file=stream)
        print(f"swirlgate: {out['fix']}", file=stream)


if __name__ == "__main__":
    sys.exit(main())
