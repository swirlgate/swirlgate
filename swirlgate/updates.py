"""What the box's OS updates look like right now, and how one is started.

Everything here runs as root behind `swirlgate-priv` (verbs `updates-status`, `updates-refresh`,
`updates-run`, `reboot`); the console only sees the fixed fields this module keeps. Every external command
goes through `run(argv)` so the tests can stand in for apt, and every part of the status fails on its own
into `errors`, one line each: a page that shows the pending table is worth more than a page that refuses
to render over a broken log file.

Read-only part (`status`):
  pending      `apt-get -s -q upgrade --with-new-pkgs`, a simulation, so it needs no lock
  held         `apt-mark showhold`
  lists_age    how old the newest file in /var/lib/apt/lists is (seconds)
  last_auto    the newest run in Debian's own unattended-upgrades log
  reboot       /run/reboot-required and the packages that asked for it
  busy         apt/dpkg in use right now: the units and dpkg's frontend lock
  last_manual  the record the upgrade script left (see `packaging/lib/upgrade`), read by `read_record`

Write part: `refresh` (apt-get update) and `start_upgrade`, which hands the work to a transient systemd
unit so the run survives the console being restarted by the upgrade itself."""
from __future__ import annotations

import gzip
import json
import os
import re
import subprocess
import time
import zlib
from collections.abc import Callable
from pathlib import Path

Run = Callable[[list[str]], subprocess.CompletedProcess]

UNIT = "swirlgate-upgrade"
UNIT_SERVICE = f"{UNIT}.service"
# The units that mean "apt is already busy here": Debian's two daily ones (the nightly
# unattended-upgrade runs inside apt-daily-upgrade.service) and ours. Not unattended-upgrades.service:
# on Debian 13 that one is the shutdown helper (`unattended-upgrade-shutdown --wait-for-signal`),
# active all the time, so it would make every check say "busy".
UNITS = ("apt-daily.service", "apt-daily-upgrade.service", UNIT_SERVICE)
STATE_DIR = "/var/lib/swirlgate/upgrade"
CURRENT = "current.json"
LAST = "last.json"
LAST_LOG = "last.log"
HOOK_PRE = "/usr/lib/swirlgate/upgrade.d/pre"
HOOK_POST = "/usr/lib/swirlgate/upgrade.d/post"
UPGRADE_SCRIPT = "/usr/lib/swirlgate/upgrade"
AUTO_LOG = "/var/log/unattended-upgrades/unattended-upgrades.log"
LISTS_DIR = "/var/lib/apt/lists"
DPKG_LOCK = "/var/lib/dpkg/lock-frontend"
# A oneshot unit is `activating` for as long as its script runs (it is `active` only with
# RemainAfterExit); apt-daily-upgrade and swirlgate-upgrade are both oneshot. Checking for `active`
# alone would see a running upgrade as idle.
RUNNING = frozenset({"active", "activating", "deactivating", "reloading"})
REFRESH_TIMEOUT = 120
MAX_ERROR = 200
MAX_LOG_LINES = 50


def _line(text: str) -> str:
    """One line, at most MAX_ERROR characters: what an `errors` entry or an `error` field may hold."""
    s = " ".join((text or "").split())
    return s[:MAX_ERROR]



INST_RE = re.compile(r"^Inst (\S+)(?: \[([^\]]*)\])?(?: \(([^)]*)\))?")
# The origin apt prints in an Inst line is "Origin:Suite" (for example "Debian-Security:13/
# trixie-security"), so "-security" in it is what makes an update a security one. A local test
# repository without "-security" in its name is not one.
SECURITY_MARK = "-security"


def parse_simulation(text: str) -> tuple[list[dict], list[str], list[str]]:
    """apt's simulation output → (pending, kept_back, new).

    `Inst <name> [<from>] (<to> <origin> [arch])` lines are the work the upgrade would do; a line
    with no `[from]` is a package it would install (in `pending` with from=None and in `new`).
    `security` looks at the origin only (the words between the version and `[arch]`): Debian's
    security archive names contain "-security" ("Debian-Security:13/trixie-security"), a plain
    mirror or a local test repository does not. The "kept back" block is what `apt-get upgrade`
    refuses to touch; `--with-new-pkgs` still never removes anything, so those stay kept back.
    """
    pending: list[dict] = []
    kept: list[str] = []
    new_list: list[str] = []
    block: list[str] | None = None
    for line in text.splitlines():
        if line.startswith("Inst "):
            m = INST_RE.match(line)
            if not m:
                continue
            name, src, parens = m.group(1), m.group(2), m.group(3)
            rest = (parens or "").partition("[")[0].split(None, 1)
            origin = rest[1] if len(rest) > 1 else ""      # everything between version and [arch]
            pending.append({"name": name, "from": src, "to": _version(parens),
                            "security": SECURITY_MARK in origin})
            continue
        stripped = line.strip()
        if stripped.startswith("The following NEW packages will be installed"):
            block = new_list
            continue
        if stripped.startswith("The following packages have been kept back"):
            block = kept
            continue
        if block is None or not line or line[0] not in (" ", "\t"):
            block = None
            continue
        block.extend(p for p in stripped.split() if p)
    names = [p["name"] for p in pending if p["from"] is None]
    new = [n for n in dict.fromkeys(new_list + names)]
    return pending, kept, new


def _version(target: str | None) -> str | None:
    """The version out of `(1.1 example [amd64])` — the first word."""
    return target.split()[0] if target else None


def parse_held(text: str) -> list[str]:
    return [w for line in text.splitlines() for w in line.split()]



# unattended-upgrades' own log, as Debian 13 writes it: "<date> <time>,<ms> <LEVEL> <message>", for example
# "YYYY-MM-DD HH:MM:SS,698 INFO All upgrades installed". There is no time zone in it: the time is the box's
# local time when the line was written. The messages below are the ones /usr/bin/unattended-upgrade itself
# logs (checked against unattended-upgrades 2.12's source and a real log); an unknown message is simply
# not an outcome. Anything the script logs at ERROR level is a failed run, whatever its wording.
AUTO_TS_RE = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d),\d{3} ([A-Z]+) (.*)$")
AUTO_START_RE = re.compile(r"^(Starting unattended upgrades script|starting package upgrade process|Log started)", re.I)
AUTO_PKG_RE = re.compile(r"^Packages that will be upgraded: (.*)$")
AUTO_OK_RES = (re.compile(r"^All upgrades installed$"),
               re.compile(r"^Packages that were successfully auto-removed:"))
AUTO_NONE_RE = re.compile(r"^No packages found that can be upgraded unattended")
AUTO_ERR_LEVELS = frozenset({"ERROR", "CRITICAL"})
AUTO_ERR_DETAIL_RE = re.compile(r"^error message: ", re.I)       # the line that says why ("Installing the upgrades failed!" does not)
AUTO_LOG_ROTATED = AUTO_LOG + ".1.gz"
AUTO_READ_MAX = 256 * 1024


def _auto_runs(text: str) -> list[list[tuple[str, str, str]]]:
    """The log's lines as runs: a new run starts at each "Starting unattended upgrades script". Lines before
    the first start (a log cut in the middle of a run) form a run of their own."""
    runs: list[list[tuple[str, str, str]]] = []
    for line in text.splitlines():
        m = AUTO_TS_RE.match(line)
        if not m:
            continue
        rec = (m.group(1), m.group(2), m.group(3))
        if AUTO_START_RE.match(rec[2]) or not runs:
            runs.append([])
        runs[-1].append(rec)
    return runs


def _auto_outcome(run: list[tuple[str, str, str]]) -> dict | None:
    packages: list[str] = []
    errors = [msg for _ts, level, msg in run if level in AUTO_ERR_LEVELS]
    for _ts, _level, msg in run:
        m = AUTO_PKG_RE.match(msg)
        if m:
            packages = m.group(1).split()
    if errors:
        why = next((e for e in errors if AUTO_ERR_DETAIL_RE.match(e)), errors[0])
        outcome, error = "error", _line(why)
    elif any(AUTO_NONE_RE.match(msg) for _ts, _lv, msg in run):
        outcome, error = "nothing", None
    elif any(r.match(msg) for _ts, _lv, msg in run for r in AUTO_OK_RES):
        outcome, error = "ok", None
    else:
        return None
    return {"started": run[0][0], "packages": packages, "outcome": outcome, "error": error}


def parse_auto_log(text: str) -> dict | None:
    """The newest run in the unattended-upgrades log that has an outcome → {started, packages, outcome, error}.

    Debian 13 writes "<date> <time>,<ms> <LEVEL> <message>"; a run is everything from one "Starting
    unattended upgrades script" to the next. Its outcome is: `error` when the script logged anything at
    ERROR level (`error` is the "error message:" line when there is one, else the first ERROR line, cut to
    MAX_ERROR characters), `nothing` for "No packages found that can be upgraded unattended", `ok` for
    "All upgrades installed" (or an auto-removal that finished); `packages` is the list from "Packages that
    will be upgraded". `started` is that run's first line's time, "YYYY-MM-DD HH:MM:SS" in the box's local
    time (the log carries no zone).

    A run with none of these lines (the script was killed, or is running right now, or stopped early) has
    no outcome. It is skipped, and the newest run that has one is reported: "last automatic run" is the
    last time the box did or decided something. The cost: a newest run that keeps ending early is not
    mentioned; the date shown is the older run's. Nothing in the log at all, or no run with an outcome,
    gives None. Only the one error line leaves this function; times, package names and the outcome are
    fixed fields."""
    for run in reversed(_auto_runs(text)):
        found = _auto_outcome(run)
        if found:
            return found
    return None


def read_auto(root: Path) -> dict | None:
    """The newest automatic run with an outcome: the current log's tail, else the newest rotated log's (logrotate
    keeps `unattended-upgrades.log.1.gz`, monthly, compressed), so the first days of a month do not say "no run found".
    Reads at most AUTO_READ_MAX bytes of the current file and AUTO_READ_MAX decompressed bytes of the rotated one."""
    try:
        with open(root / AUTO_LOG.lstrip("/"), "rb") as f:
            f.seek(0, 2)
            f.seek(max(0, f.tell() - AUTO_READ_MAX))
            found = parse_auto_log(f.read().decode(errors="replace"))
    except FileNotFoundError:
        found = None
    if found:
        return found
    try:
        with gzip.open(root / AUTO_LOG_ROTATED.lstrip("/"), "rb") as f:
            data = f.read(8 * AUTO_READ_MAX)
    except (OSError, EOFError, zlib.error):
        return None
    return parse_auto_log(data[-AUTO_READ_MAX:].decode(errors="replace"))


# Packages dpkg has not finished (fix: a postinst failed and left the package half-configured, and every later apt
# run fails on it). `${db:Status-Abbrev}` is three characters, want, status, error flag ("iF "); the second is dpkg's status:
#   n not-installed, c config-files (`rc`: removed, its conffiles kept: fine), i installed: fine;
#   H half-installed, U unpacked, F half-configured, W triggers-awaited, t triggers-pending: not finished.
# `dpkg --configure -a` finishes U, F, W and t, and apt refuses to go on while any of them stands (dpkg's own
# audit, `dpkg --audit`, lists the same five). H (an unpack that died midway) is the one it may not mend: the
# package then needs `apt install --reinstall`; it is still named, because every apt run fails on it too.
UNFINISHED = {"H": "half-installed", "U": "unpacked", "F": "half-configured",
              "W": "triggers-awaited", "t": "triggers-pending"}
UNFINISHED_CMD = ["env", "LC_ALL=C", "dpkg-query", "-W", "-f=${db:Status-Abbrev} ${Package} ${Version}\\n"]
FINISH_CMD = "sudo dpkg --configure -a"


def parse_unfinished(text: str) -> list[dict]:
    """`dpkg-query -W -f='${db:Status-Abbrev} ${Package} ${Version}\\n'` → [{name, version, state}] for the packages
    dpkg has not finished (UNFINISHED), in the order dpkg-query printed them. A line is the three-character
    abbreviation ("iF "), a space, the name and the version (empty for a package that never got one)."""
    out = []
    for line in text.splitlines():
        abbrev, _sp, rest = line[:3], line[3:4], line[4:]
        state = UNFINISHED.get(abbrev[1:2]) if len(abbrev) == 3 else None
        parts = rest.split()
        if state and parts:
            out.append({"name": _line(parts[0]), "version": _line(parts[1]) if len(parts) > 1 else "", "state": state})
    return out


def read_unfinished(run: Run) -> list[dict]:
    r = run(UNFINISHED_CMD)
    if r.returncode != 0:
        raise RuntimeError(_line(r.stderr or r.stdout or "dpkg-query said nothing"))
    return parse_unfinished(r.stdout)




# apt gives every list file the server's Last-Modified time, not the time it was fetched, and a refresh
# that finds nothing new ("Hit:" for every source) touches no file under the lists at all. So right
# after "Check now" the newest list could be hours old ("0.1 days old"). The moments a refresh happened:
REFRESH_STAMP = "var/lib/swirlgate/apt-lists-refreshed"     # written by `refresh` (Check now) when it was usable
PERIODIC_STAMP = "var/lib/apt/periodic/update-stamp"        # Debian's daily apt run (apt.systemd.daily) after its update


def lists_age(root: Path, now: float | None = None) -> float | None:
    """Seconds since the package lists were last refreshed: the newest of the files under /var/lib/apt/lists and
    the two refresh stamps (None if there is no list at all)."""
    newest = None
    for path in (root / LISTS_DIR.lstrip("/")).rglob("*"):
        try:
            if path.is_file():
                newest = max(newest or 0.0, path.stat().st_mtime)
        except OSError:
            continue
    if newest is None:
        return None
    for stamp in (REFRESH_STAMP, PERIODIC_STAMP):
        try:
            newest = max(newest, (root / stamp).stat().st_mtime)
        except OSError:
            continue
    return max(0.0, (now if now is not None else time.time()) - newest)


def _stamp_refresh(root: Path) -> None:
    path = root / REFRESH_STAMP
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()
        os.utime(path)
    except OSError:
        pass                                        # the age then falls back to the files: never a failed refresh


def read_reboot(root: Path) -> dict:
    """The reboot marker and the packages that set it. The .pkgs file is "<trigger>:<package>" per
    line (update-notifier-common's format), so the name is the part after the colon."""
    marker = root / "run/reboot-required"
    out = {"required": marker.exists(), "packages": []}
    if out["required"]:
        try:
            text = (root / "run/reboot-required.pkgs").read_text()
        except OSError:
            text = ""
        names = {line.strip().rpartition(":")[2] for line in text.splitlines() if line.strip()}
        out["packages"] = sorted(n for n in names if n)
    return out


def busy(run: Run, root: Path = Path("/")) -> dict:
    """Is apt in use right now, and by what? The units answer for themselves; dpkg's frontend lock
    is probed with a non-blocking flock, which is exactly the lock apt waits on."""
    reasons: list[str] = []
    units: list[str] = []
    r = run(["systemctl", "is-active", *UNITS])
    states = r.stdout.split()
    for name, state in zip(UNITS, states):
        if state in RUNNING:
            units.append(name)
            reasons.append(f"{name} is running")
    if len(states) != len(UNITS):
        reasons.append("systemctl did not answer about every apt unit")
    probe = run(["flock", "-n", str(root / DPKG_LOCK.lstrip("/")), "-c", "/bin/true"])
    if probe.returncode == 1:
        reasons.append("another process holds dpkg's lock")
    elif probe.returncode not in (0, 1):
        reasons.append(_line(f"the dpkg lock probe failed: {probe.stderr or probe.stdout}"))
    return {"busy": bool(reasons), "reasons": reasons, "active_units": units}


def _read_json(path: Path) -> dict | None:
    try:
        doc = json.loads(path.read_text())
    except (OSError, ValueError):
        return None
    return doc if isinstance(doc, dict) else None



EPOCH_MIN, EPOCH_MAX = 946684800, 4102444800        # 2000-01-01 .. 2100-01-01: anything else is not a time


def _epoch(value) -> float | None:
    """A time out of a record: a real number in a sane range, else None (a bool, a string, nan, 1e30)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return value if EPOCH_MIN <= value <= EPOCH_MAX else None


def _names(value) -> list[str]:
    return [x for x in value if isinstance(x, str)] if isinstance(value, list) else []


def read_record(doc: dict | None) -> dict | None:
    """What `packaging/lib/upgrade` left in last.json, the same for every version that wrote it.

    The first six fields (started, finished, outcome, packages, reboot_required, apt_exit) are in every
    record; the rest (result, upgraded, held, kept_back, refresh_ok, refresh_error, error) came later. A record
    without them is read as far as it goes: `legacy` is true, `upgraded` holds the package names with no versions,
    and a run that set up nothing is `result: "finished"`, not "nothing to do": an older script also said ok for a
    run whose package lists failed to refresh, so the record cannot tell. Every field a newer script might add or
    change is optional here, and a value of the wrong type reads as absent. The original fields stay as they were.
    """
    if doc is None:
        return None
    rec = dict(doc)
    outcome = rec.get("outcome") if isinstance(rec.get("outcome"), str) else ""
    legacy = "result" not in rec
    rec["started"], rec["finished"] = _epoch(rec.get("started")), _epoch(rec.get("finished"))
    rec["packages"] = _names(rec.get("packages"))
    rec["reboot_required"] = rec.get("reboot_required") is True
    rec["apt_exit"] = rec["apt_exit"] if isinstance(rec.get("apt_exit"), int) and not isinstance(rec["apt_exit"], bool) else 0
    if legacy:
        packages = _names(rec.get("packages"))
        if outcome.startswith("failed"):
            result = "failed"
        elif outcome == "ok":
            result = "upgraded" if packages else "finished"
        else:
            result = "other"
        rec["upgraded"] = [{"name": n, "from": None, "to": None} for n in packages]
        rec["held"], rec["kept_back"] = [], []
        rec["refresh_ok"], rec["refresh_error"], rec["error"] = None, "", ""
        rec["versions_known"] = False
        rec["result"] = result
    else:
        rec["result"] = rec["result"] if isinstance(rec["result"], str) else "other"
        up = rec.get("upgraded")
        rec["upgraded"] = [{"name": u["name"], "from": u.get("from") if isinstance(u.get("from"), str) else None,
                            "to": u.get("to") if isinstance(u.get("to"), str) else None}
                           for u in (up if isinstance(up, list) else [])
                           if isinstance(u, dict) and isinstance(u.get("name"), str)]
        rec["held"], rec["kept_back"] = _names(rec.get("held")), _names(rec.get("kept_back"))
        rec["refresh_ok"] = rec["refresh_ok"] if isinstance(rec.get("refresh_ok"), bool) else None
        rec["versions_known"] = rec.get("versions_known") is not False
        for key in ("refresh_error", "error"):
            rec[key] = _line(rec[key]) if isinstance(rec.get(key), str) else ""
    rec["outcome"] = outcome
    rec["legacy"] = legacy
    return rec


def run_succeeded(rec: dict) -> bool:
    """Exit status of `swirlgate upgrade`, from `result` and not from the outcome word: 0 when packages were
    upgraded (also with something held, or a source that failed: the warning is printed), when there was nothing
    to do, or when only a hold (the administrator's own) stood in the way; 1 when the lists could not be refreshed
    and nothing was upgraded, when the run failed, and, for a result this version does not
    know (a later script may add one), whatever its `outcome` says: ok is success. A record of the older script has no
    `result`: its ok is success too."""
    result = rec.get("result")
    if result in ("upgraded", "nothing", "held"):
        return not rec.get("legacy") or rec.get("outcome") == "ok"
    if result in ("refresh_failed", "failed"):
        return False
    return rec.get("outcome") == "ok"


def fmt_time(epoch) -> str:
    """An epoch as the box's local time with its offset, for the terminal ("YYYY-MM-DD HH:MM:SS +03")."""
    if _epoch(epoch) is None:
        return "unknown time"
    stamp = time.strftime("%Y-%m-%d %H:%M:%S %z", time.localtime(epoch))
    date, clock, offset = stamp.split()
    return f"{date} {clock} {offset[:-2] if offset.endswith('00') else offset}"


def describe_run(rec: dict) -> list[str]:
    """A manual run in words, one line each, for `swirlgate updates` and `swirlgate upgrade`."""
    when = fmt_time(rec.get("finished") or rec.get("started"))
    up, result = rec.get("upgraded", []), rec.get("result")
    lines: list[str] = []
    if result == "upgraded":
        lines.append(f"upgraded {len(up)} package{'s' if len(up) != 1 else ''} at {when}"
                     + (" (an older record: versions not recorded)" if rec.get("legacy") else ""))
        lines += [f"  {u['name']}: {u['from'] or '-'} -> {u['to']}" if u["to"] else f"  {u['name']}" for u in up]
    elif result == "nothing":
        lines.append(f"nothing to do at {when}: everything was up to date")
    elif result == "held":
        lines.append(f"held back at {when}: nothing was upgraded")
    elif result == "refresh_failed":
        lines.append(f"nothing was upgraded at {when}: the package lists could not be refreshed")
    elif result == "failed":
        lines.append(f"failed at {when}: {rec.get('outcome') or 'unknown'}")
    elif result == "finished":
        lines.append(f"finished at {when}; no package was set up (an older record: it does not say whether the "
                     "package lists were refreshed or something was held back)")
    else:
        lines.append(f"{rec.get('outcome') or 'ended'} at {when}")
    if rec.get("held"):
        lines.append(f"  held by apt-mark hold: {', '.join(rec['held'])}")
    if rec.get("kept_back"):
        lines.append(f"  kept back (apt would have to remove something to touch them): {', '.join(rec['kept_back'])}")
    if rec.get("refresh_ok") is False:
        lines.append(f"  the package lists could not be refreshed: {rec.get('refresh_error') or 'apt-get update failed'}")
    if rec.get("error"):
        lines.append(f"  {rec['error']}")
    return lines


def status(run: Run, root: Path = Path("/")) -> dict:
    """Every part on its own; a part that failed is one line in `errors` and the rest still answers."""
    out: dict = {"pending": [], "kept_back": [], "new": [], "held": [], "lists_age": None,
                 "last_auto": None, "unfinished": [], "reboot": {"required": False, "packages": []},
                 "busy": {"busy": False, "reasons": [], "active_units": []},
                 "upgrade": {"running": False, "started": None, "interrupted": None},
                 "last_manual": None, "pending_skipped": False, "errors": []}

    def part(key: str, fn):
        """Run one part of the status; its failure is one line in `errors`, nothing else changes.
        A part that returns a value puts it under its key; one that fills several keys returns None."""
        try:
            value = fn()
            if value is not None:
                out[key] = value
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as e:
            out["errors"].append(_line(f"{key}: {e}"))
        except Exception as e:                                    # a bad line in a file must not kill the page
            out["errors"].append(_line(f"{key}: {type(e).__name__}: {e}"))

    def pending_part():
        r = run(["apt-get", "-s", "-q", "upgrade", "--with-new-pkgs"])
        if r.returncode != 0:
            raise RuntimeError(_line(r.stderr or r.stdout or "apt-get -s said nothing"))
        pend, kept, new = parse_simulation(r.stdout)
        out["pending"], out["kept_back"], out["new"] = pend, kept, new
        return None

    part("busy", lambda: busy(run, root))
    part("upgrade", lambda: upgrade_part(out["busy"], root))
    # While our own run goes, the simulation is meaningless (dpkg is changing under it) and by far the dearest
    # part of this answer, which the page asks for every few seconds: it is not run, and `pending_skipped` says so.
    if out["upgrade"]["running"]:
        out["pending_skipped"] = True
    else:
        part("pending", pending_part)
    # dpkg is mid-state, by design, while an upgrade or any apt run goes: only an idle box can have a package stuck
    if not out["busy"].get("busy"):
        part("unfinished", lambda: read_unfinished(run))
    part("held", lambda: parse_held(run(["apt-mark", "showhold"]).stdout))
    part("lists_age", lambda: lists_age(root))
    part("last_auto", lambda: _auto_part(root))
    part("reboot", lambda: read_reboot(root))
    part("last_manual", lambda: read_record(_read_json(root / STATE_DIR.lstrip("/") / LAST)))
    out["security_count"] = sum(1 for p in out["pending"] if p.get("security"))
    return out


def _auto_part(root: Path) -> dict | None:
    return read_auto(root)


def upgrade_part(busy: dict, root: Path) -> dict:
    """Our own run: is the unit up, and if it left `current.json` behind without finishing, when did
    it start? `interrupted` is what the console shows then (a run killed by an OOM or a reboot)."""
    running = UNIT_SERVICE in busy.get("active_units", [])
    cur = _read_json(root / STATE_DIR.lstrip("/") / CURRENT)
    started = _epoch((cur or {}).get("started"))
    # A record that exists but holds no usable time is still an interrupted run: the page says so without a time.
    return {"running": running, "started": started,
            "interrupted": None if running or cur is None else (started or True)}




def capped(timeout: int) -> Run:
    """A `run` with its own ceiling: `apt-get update` should take seconds, and a mirror that has
    gone quiet must not hold the root helper for the default 380 s."""

    def run(argv: list[str]) -> subprocess.CompletedProcess:
        return subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    return run


def update_outcome(r: subprocess.CompletedProcess) -> tuple[bool, str]:
    """What an `apt-get update` that exited non-zero still did. apt exits 100 when one source failed
    (an expired Release file, say) although it fetched the others in the same run, and Debian's own daily units
    go on with what was fetched. (usable, the failing sources' E:/W: lines): usable when it exited 0, or when at
    least one source answered (`Hit:` or `Get:` lines: with every source down there are none, only `Err:`)."""
    text = "\n".join(x for x in (r.stdout, r.stderr) if x)
    failed = "; ".join(line.strip() for line in text.splitlines() if line.startswith(("E:", "W:", "Err:")))
    answered = any(line.startswith(("Hit:", "Get:")) for line in text.splitlines())
    if r.returncode == 0:
        # apt 3.0.4 exits 0 with every source unreachable (connection failures are only `W:` lines);
        # a run in which no source answered and one failed fetched nothing.
        if not answered and any(line.startswith("Err:") for line in text.splitlines()):
            return False, failed
        return True, failed
    return answered, failed or f"apt-get update exited {r.returncode}"


def refresh(run: Run, root: Path = Path("/")) -> dict:
    """`apt-get update`, so the pending list is not days old. Refused while apt is busy. A failing source among
    others that answered is a warning, not a failed refresh (update_outcome)."""
    b = busy(run, root)
    if b["busy"]:
        return {"ok": False, "refused": _line("apt is busy: " + "; ".join(b["reasons"]))}
    try:
        r = run(["apt-get", "-q", "update"])
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": f"apt-get update did not finish within {REFRESH_TIMEOUT} s"}
    usable, failed = update_outcome(r)
    if not usable:
        why = failed if r.returncode == 0 else (r.stderr or r.stdout or f"apt-get update exited {r.returncode}")
        return {"ok": False, "error": _line("no package source answered: " + why if r.returncode == 0 else why)}
    _stamp_refresh(root)
    if r.returncode != 0 or any(x.strip().startswith("Err:") for x in failed.split("; ")):
        return {"ok": True, "warning": _line("the package lists were refreshed, but a source failed: " + failed)}
    return {"ok": True}


def start_upgrade(run: Run, root: Path = Path("/")) -> dict:
    """Start the upgrade in a transient unit and answer at once.

    Why a unit and not a child: upgrading the swirlgate package restarts the console (and this helper),
    which would kill a child halfway through `dpkg`. A transient unit belongs to systemd, so the run
    outlives the process that asked for it. `--collect` means the unit is gone once it is done, so
    the outcome is read from the record the script writes, not from the unit.
    `--no-block`: a oneshot unit's start job lasts until the script exits, and systemd-run waits
    for the start job by default, which would hold the console request for the whole upgrade."""
    b = busy(run, root)
    if b["busy"]:
        return {"started": False, "refused": _line("apt is busy: " + "; ".join(b["reasons"]))}
    argv = ["systemd-run", f"--unit={UNIT}", "--collect", "--no-block",
            "--property=Type=oneshot", "--property=TimeoutStartSec=3600", UPGRADE_SCRIPT]
    r = run(argv)
    if r.returncode != 0:
        return {"started": False, "error": _line(r.stderr or r.stdout or "systemd-run failed")}
    return {"started": True, "unit": UNIT_SERVICE}


def wait(run: Run, root: Path = Path("/"), until: float | None = None,
         sleep: Callable[[float], None] = time.sleep, step: float = 2.0) -> dict:
    """`swirlgate upgrade`'s wait: poll `systemctl is-active` until the unit is down, then answer
    with the record the script left (and the tail of its log).

    Polling, not `journalctl -fu`: the journal is root's and the console user is not in adm, while
    `is-active` is one cheap command; and the outcome lives in last.json anyway, so following the
    journal would only copy text we already keep in last.log. `until` is a monotonic deadline (the
    unit's own TimeoutStartSec is 3600, so waiting an hour and a minute at most is enough).
    """
    deadline = (time.monotonic() + 3660) if until is None else until
    while True:
        r = run(["systemctl", "is-active", UNIT_SERVICE])
        if r.stdout.strip() not in RUNNING:
            break
        if time.monotonic() >= deadline:
            return {"finished": False, "error": f"{UNIT_SERVICE} is still running after an hour"}
        sleep(step)
    last = _read_json(root / STATE_DIR.lstrip("/") / LAST)
    log = ""
    try:
        log = (root / STATE_DIR.lstrip("/") / LAST_LOG).read_text(errors="replace")[-4000:]
    except OSError:
        pass
    if last is None:
        return {"finished": False, "error": f"{UNIT_SERVICE} ended and left no record (its log follows)",
                "log": log}
    return {"finished": True, "result": read_record(last), "log": log}


def reboot(run: Run, root: Path = Path("/")) -> dict:
    """The owner's reboot. Refused while an upgrade or dpkg is busy: rebooting halfway
    through dpkg is the one thing worse than waiting a minute. Audit-logged by the caller (the
    console) or by the shell admin who runs it; `swirlgate` itself does not need this verb, it has
    a shell. `systemctl reboot` goes through the manager and returns; the machine is down for
    about a minute."""
    b = busy(run, root)
    if b["busy"]:
        return {"ok": False, "refused": _line("apt is busy: " + "; ".join(b["reasons"]))}
    r = run(["systemctl", "reboot"])
    if r.returncode != 0:
        return {"ok": False, "error": _line(r.stderr or r.stdout or "systemctl reboot failed")}
    return {"ok": True}


def poweroff(run: Run, root: Path = Path("/")) -> dict:
    """The owner's shut down. Same shape as reboot(): refused while an upgrade or
    dpkg is busy, but `systemctl poweroff`: the box stays down until someone presses its power
    button. Audit-logged by the caller like reboot()."""
    b = busy(run, root)
    if b["busy"]:
        return {"ok": False, "refused": _line("apt is busy: " + "; ".join(b["reasons"]))}
    r = run(["systemctl", "poweroff"])
    if r.returncode != 0:
        return {"ok": False, "error": _line(r.stderr or r.stdout or "systemctl poweroff failed")}
    return {"ok": True}
