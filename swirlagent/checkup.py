"""The checkup: what a brain does first, with no model.

`run(channel)` reads the firewall through its read tools (doctor, status, updates, backup, snapshots,
storage, services, uplink, actions, mode_get) and turns what it finds into `Finding`s by fixed rules, urgent
first. A tool the current mode does not grant, or that errors, is a finding of its own (info) and the rest goes
on; a channel that is *down* stops the run (`ChannelDown` propagates), because nothing it said would be true.
The brain's own doctor (`swirlagent doctor`, run as root by its timer) joins as findings `brain.<check>`,
read from the `doctor.json` it leaves (`brain_findings`).

`cycle(channel)` is the whole job: run, compare with the last run (`checkup.json` in the state directory),
`report` the result (always) and `notify` what is new (when granted), then remember the set. The daemon runs it
after the first good heartbeat of each start and every 6 hours; `swirlagent checkup` runs it on demand.

Text that came from a device (a mode's reason, anything a tool lists under `untrusted`) never reaches a
finding's title; it goes into `detail`, wrapped by `mark_untrusted`, so a model that reads it later can tell it
from the agent's own words."""
from __future__ import annotations

import hashlib
import json
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

from . import log, notices, paths, reports
from .channel import ToolRefused

FS_URGENT_PCT = 95
FS_WARN_PCT = 85
MEMORY_WARN_PCT = 90
TEMP_WARN_C = 85
BACKUP_STALE_S = 3 * 86400
SECURITY_UPDATES_WARN_S = 7 * 86400       # used only when `updates` ever tells how long they have waited
INTERVAL = 6 * 3600                       # the daemon's period
RETRY = 300                               # after a failed run (the channel was down): try again soon
COALESCE_S = 600                          # a run with nothing new this soon after the last report is not reported again
NOTIFY_TEXT_MAX = 1000                    # the firewall's own limit on a notification's text
TITLE_MAX = 120
BODY_MAX = 8000
UNTRUSTED_MAX = 200

SEVERITIES = ("info", "warn", "urgent")   # lowest first, as the firewall orders them
RANK = {s: i for i, s in enumerate(SEVERITIES)}
TOOLS = ("doctor", "status", "updates", "backup", "snapshots", "storage", "services", "uplink", "actions", "mode_get")


@dataclass(frozen=True)
class Finding:
    severity: str
    code: str                 # stable across runs: 'doctor.ssh', 'backup.stale', 'storage./'
    title: str                # the agent's own words; nothing a device chose
    detail: str = ""
    fix: str = ""
    as_of: float | None = None  # a result read from an earlier run (the brain's own doctor): when
    model_detail: str | None = None  # the detail as the MODEL reads it (fenced); `detail` is the owner's
    accepted: dict | None = None  # a warning the owner accepted: {"by", "at", "reason"}; never acted on or notified
    key: str = ""             # what the firewall says the finding is (a doctor check's own key), whatever its wording


def mark_untrusted(text) -> str:
    """Text from outside, one line, bounded, and fenced so it reads as data."""
    flat = re.sub(r"[<>\x00-\x1f\x7f]+", " ", str(text)).strip()
    if len(flat) > UNTRUSTED_MAX:
        flat = flat[:UNTRUSTED_MAX] + "…"
    return f"<untrusted>{flat}</untrusted>"


def _slug(text) -> str:
    return re.sub(r"[^A-Za-z0-9_./-]+", "-", str(text)).strip("-")[:64] or "unnamed"


@dataclass
class Checkup:
    findings: list[Finding] = field(default_factory=list)
    unread: dict = field(default_factory=dict)      # tool -> why it could not be read this time
    accepted: list[Finding] = field(default_factory=list)   # warnings the owner accepted: listed, not findings

    @property
    def nothing_read(self) -> bool:
        """Every read was refused or failed (the brain offline, the firewall restarting)."""
        return len(self.unread) == len(TOOLS)

    @property
    def read_little(self) -> bool:
        """A pairing before the Permissions were saved: nothing but the brain's own mode could be read —
        the run reads nothing a checkup is for."""
        return not (set(TOOLS) - set(self.unread) - {"mode_get"})

    @property
    def worst(self) -> str:
        return max((f.severity for f in self.findings), key=RANK.__getitem__, default="info")

    def count(self, severity: str) -> int:
        return sum(1 for f in self.findings if f.severity == severity)

    def exit_code(self) -> int:
        """0 nothing or info only, 1 a warning, 2 something urgent."""
        return {"info": 0, "warn": 1, "urgent": 2}[self.worst] if self.findings else 0

    @property
    def current(self) -> list[Finding]:
        """The findings of this run (not an earlier run's result read again)."""
        return [f for f in self.findings if f.as_of is None]

    def as_packet(self) -> dict:
        """The compact dict a model is handed: only this run's findings, so an earlier run's result (fixed since,
        perhaps) is never the model's "Do this first"; the report lists it with its time."""
        now = self.current
        return {"worst": max((f.severity for f in now), key=RANK.__getitem__) if now else "none",
                "report_title_counts": _summary(self.findings) or "nothing found",
                "counts": {s: sum(1 for f in now if f.severity == s) for s in reversed(SEVERITIES)},
                "findings": [{k: (f.model_detail if k == "detail" and f.model_detail is not None else v)
                              for k, v in asdict(f).items() if k not in ("as_of", "model_detail", "accepted", "key")}
                             for f in now]}


def _sorted(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: -RANK[f.severity])      # stable: the rule order inside a severity


def _num(value) -> float | None:
    return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def _rows(value) -> list[dict]:
    return [r for r in value if isinstance(r, dict)] if isinstance(value, list) else []


def _doctor(d: dict) -> list[Finding]:
    out = []
    for c in _rows(d.get("checks")):
        level, name = c.get("level"), c.get("name")
        if level not in ("fail", "warn") or not isinstance(name, str):
            continue
        odd = re.fullmatch(r"[a-z0-9-]{1,40}", name) is None      # a check's name is the firewall's own; if not, it is data
        label = "unnamed" if odd else name
        rest = str(c.get("detail") or "")
        detail = (_owner_quoted(name) + " " if odd else "") + rest
        taken = accepted_of(c) if level == "warn" else None      # a failing check is never accepted
        out.append(Finding("urgent" if level == "fail" else "warn", f"doctor.{label}",
                           f"Doctor check '{label}' {'fails' if level == 'fail' else 'warns'}",
                           detail, str(c.get("fix") or ""),
                           model_detail=(mark_untrusted(name) + " " + rest) if odd else None, accepted=taken,
                           key=c["key"][:64] if isinstance(c.get("key"), str) else ""))
    return out


def accepted_of(check: dict) -> dict | None:
    """Who accepted a doctor warning and when, from the check's `accepted` field; None for a firewall that sends
    none (an older one) or a shape that is not {by, at}: such a warning stays a warning."""
    a = check.get("accepted")
    if not isinstance(a, dict) or not isinstance(a.get("by"), str) or not isinstance(a.get("at"), (int, float)) \
            or isinstance(a.get("at"), bool):
        return None
    return {"by": a["by"][:64], "at": float(a["at"]), "reason": str(a.get("reason") or "")[:200]}


def _status(d: dict) -> list[Finding]:
    out = []
    mem = _num(d.get("memory_used_pct"))
    if mem is not None and mem >= MEMORY_WARN_PCT:
        out.append(Finding("warn", "status.memory", f"Memory is {mem:g}% used",
                           "", "see what uses it (System → Status); a restart of the heaviest service may be enough"))
    temps = d.get("temperatures_c") if isinstance(d.get("temperatures_c"), dict) else {}
    for name, value in temps.items():
        t = _num(value)
        if t is not None and t >= TEMP_WARN_C:
            out.append(Finding("warn", f"status.temp.{_slug(name)}", f"Temperature '{_slug(name)}' is {t:g} °C",
                               "", "check the airflow and the fan; the box throttles or shuts down when it stays hot"))
    return out


def _updates(d: dict) -> list[Finding]:
    out = []
    pending, security = _num(d.get("pending")) or 0, _num(d.get("security")) or 0
    if security > 0:
        age = _num(d.get("security_age_s"))
        if age is None or age >= SECURITY_UPDATES_WARN_S:
            out.append(Finding("warn", "updates.security", f"{int(security)} security update(s) pending", "",
                               "System → Updates: apply them"))
    if d.get("reboot_required"):
        out.append(Finding("warn", "updates.reboot", "A reboot is needed", "an update replaced something that "
                           "is still running old code", "reboot in a quiet moment (System → Updates)"))
    if pending - security > 0:
        out.append(Finding("info", "updates.pending", f"{int(pending - security)} other update(s) pending"))
    return out


def _backup(d: dict) -> list[Finding]:
    if not d.get("configured"):
        return [Finding("warn", "backup.none", "No backup is configured", "",
                        "add a [backup] section (see the backup guide)")]
    out = []
    if d.get("last_error"):
        out.append(Finding("warn", "backup.failed", "The last backup run failed", str(d["last_error"]),
                           "systemctl status swirlgate-backup, then fix the cause"))
    if d.get("readable") is False:
        out.append(Finding("info", "backup.unreadable", "The backup directory cannot be read from here",
                           "the nightly run may still work", "check it on the firewall"))
        return out
    age = _num(d.get("last_success_age_s"))
    if age is None:
        out.append(Finding("warn", "backup.stale", "No backup archive exists yet", "",
                           "run swirlgate-backup once and look at its output"))
    elif age > BACKUP_STALE_S:
        out.append(Finding("warn", "backup.stale", f"The newest backup is {int(age // 86400)} days old", "",
                           "systemctl status swirlgate-backup.timer; run swirlgate-backup by hand"))
    return out


def _snapshots(d: dict) -> list[Finding]:
    staged = d.get("rollback_staged")
    if isinstance(staged, dict):
        return [Finding("urgent", "snapshots.rollback_staged", "An OS rollback is staged and not yet booted",
                        f"snapshot {staged.get('number')} from {staged.get('snapshot_date')}",
                        "reboot to finish it, or cancel it before the next reboot (System → Snapshots)")]
    return []


def _storage(d: dict) -> list[Finding]:
    out = []
    for fs in _rows(d.get("filesystems")):
        pct, mount = _num(fs.get("used_pct")), fs.get("mount")
        if pct is None or not isinstance(mount, str):
            continue
        if pct >= FS_URGENT_PCT:
            sev = "urgent"
        elif pct >= FS_WARN_PCT:
            sev = "warn"
        else:
            continue
        out.append(Finding(sev, f"storage.{_slug(mount)}", f"Filesystem {_slug(mount)} is {pct:g}% full", "",
                           "free space: old snapshots, logs, or a larger disk"))
    return out


def _services(d: dict) -> list[Finding]:
    out = []
    for u in _rows(d.get("units")):
        unit, state = u.get("unit"), u.get("state")
        if not isinstance(unit, str):
            continue
        if state == "failed":
            out.append(Finding("urgent", f"service.{_slug(unit)}", f"Unit {_slug(unit)} has failed", "",
                               f"systemctl status {_slug(unit)}; journalctl -u {_slug(unit)}"))
        elif state == "restarting":
            out.append(Finding("warn", f"service.{_slug(unit)}", f"Unit {_slug(unit)} keeps restarting",
                               f"{u.get('restarts')} restarts" if u.get("restarts") is not None else "",
                               f"journalctl -u {_slug(unit)}"))
    return out


def _uplink(d: dict) -> list[Finding]:
    out = []
    for u in _rows(d.get("uplinks")):
        name = u.get("network")
        if not isinstance(name, str) or not (u.get("link_up") and u.get("carrier")):
            continue
        if not u.get("address_present"):
            out.append(Finding("urgent", f"uplink.{_slug(name)}.address", f"Uplink '{_slug(name)}' has link but no address",
                               "", "check the provider's side and the uplink's protocol (Network → Uplinks)"))
        elif not u.get("default_route"):
            out.append(Finding("urgent", f"uplink.{_slug(name)}.route", f"Uplink '{_slug(name)}' has an address but no default route",
                               "", "check the uplink's gateway (Network → Uplinks)"))
    return out


def _actions(d: dict) -> list[Finding]:
    n = len(_rows(d.get("live")))
    return [Finding("info", "actions.live", f"{n} timed action(s) running")] if n else []


def _owner_quoted(value) -> str:
    """Text from outside as the OWNER reads it: one line, cut, in double quotes (someone else's
    words), never the model's `<untrusted>` fence."""
    from .loop import quoted
    return quoted(re.sub(r"[<>]+", " ", str(value)), UNTRUSTED_MAX)     # (no markup, as the fence strips it too)


def _held_for(value, now, fence=None) -> str:
    """How long the mode has been held, from the firewall's own `since` and `now`: a duration, never a clock time (a
    firewall whose clock was wrong would print a date of the wrong year, and a date says nothing about "how long").
    Nothing when either is missing or the order is wrong; a `since` that does not parse as it came, marked as the
    firewall's text (`fence`: the model's form)."""
    from .digest import parse_iso
    t, end = parse_iso(value), parse_iso(now)
    if t is None:
        return f"since {(fence or _owner_quoted)(str(value))}"
    if end is None or end < t:
        return ""
    seconds = int(end - t)
    if seconds < 90:
        return f"for {seconds} s"
    if seconds < 5400:
        return f"for {seconds // 60} min"
    if seconds < 2 * 86400:
        return f"for {seconds // 3600} h"
    return f"for {seconds // 86400} days"


def _mode(d: dict) -> list[Finding]:
    mode = d.get("mode")
    if mode in (None, "management") or not isinstance(mode, str):
        return []
    known = mode in ("monitoring", "defense")
    def parts(fence):
        return ", ".join(p for p in [_held_for(d.get("since"), d.get("now"), fence) if d.get("since") else "",
                                     f"by {fence(d['by'])}" if d.get("by") else "",
                                     f"why: {fence(d['reason'])}" if d.get("reason") else ""] if p)
    return [Finding("info", f"mode.{mode if known else 'other'}",
                    f"The brain is in {mode + ' mode' if known else 'a mode other than management'}",
                    parts(_owner_quoted), model_detail=parts(mark_untrusted))]


RULES = (("doctor", _doctor), ("status", _status), ("updates", _updates), ("backup", _backup),
         ("snapshots", _snapshots), ("storage", _storage), ("services", _services), ("uplink", _uplink),
         ("actions", _actions), ("mode_get", _mode))
PREFIX = {"doctor": "doctor.", "status": "status.", "updates": "updates.", "backup": "backup.",
          "snapshots": "snapshots.", "storage": "storage.", "services": "service.", "uplink": "uplink.",
          "actions": "actions.", "mode_get": "mode."}      # the codes each read's rule produces
LABEL = {"doctor": "the doctor's checks", "status": "the status", "updates": "updates", "backup": "backups",
         "snapshots": "snapshots", "storage": "storage", "services": "services", "uplink": "the uplinks",
         "actions": "timed actions", "mode_get": "the mode"}


DOCTOR_STALE_S = 24 * 3600            # the doctor's timer runs every 6 hours: a day without it is worth a note
DOCTOR_FRESH_S = 15 * 60              # an older result is said with its time, never "do this first"
DOCTOR_LEVEL = {"fail": "urgent", "warn": "warn"}


def brain_findings(path: Path | None = None, now: float | None = None) -> list[Finding]:
    """The brain's own doctor (`swirlagent doctor`, run as root by swirlagent-doctor.timer, which this sandbox
    cannot do) as findings `brain.<check>`: fail → urgent, warn → warning, ok and skip → nothing. `channel` is left
    out: the checkup that reads this has just used the channel. No file yet (a fresh pairing) is nothing; a file
    older than a day is one note that the doctor stopped running."""
    try:
        data = json.loads((path or paths.doctor_file()).read_text())
        at, checks = data["at"], data["checks"]
        if not isinstance(at, (int, float)) or not isinstance(checks, list):
            raise ValueError
    except FileNotFoundError:
        return []
    except (OSError, ValueError, KeyError, TypeError):
        return [Finding("info", "brain.doctor", "The brain's own doctor left an unreadable result",
                        "", "sudo swirlagent doctor")]
    try:
        if at < int(paths.pairing_file().stat().st_mtime):   # `at` is whole seconds; only `pair` writes the file
            return []
    except OSError:
        pass
    out = []
    age = (time.time() if now is None else now) - at
    # The brain's own checks run as root on their timer (this sandbox cannot run them before a
    # checkup): a result older than DOCTOR_FRESH_S says when it is from ("as of HH:MM", UTC) and is no first step
    as_of = float(at) if age > DOCTOR_FRESH_S else None
    when = f" (as of {time.strftime('%H:%M', time.gmtime(at))} UTC)" if as_of is not None else ""
    for c in checks:
        if not isinstance(c, dict) or c.get("level") not in DOCTOR_LEVEL:
            continue
        name = c.get("name")
        if not isinstance(name, str) or not re.fullmatch(r"[a-z]{1,16}", name) or name == "channel":
            continue
        out.append(Finding(DOCTOR_LEVEL[c["level"]], f"brain.{name}",
                           f"Brain check '{name}' {'fails' if c['level'] == 'fail' else 'warns'}{when}",
                           str(c.get("detail") or "")[:300], str(c.get("fix") or "")[:300], as_of))
    if age > DOCTOR_STALE_S:
        out.append(Finding("info", "brain.doctor", f"The brain's own doctor last ran {int(age // 3600)} hours ago",
                           "", "systemctl status swirlagent-doctor.timer; sudo swirlagent doctor"))
    return out


def run(channel, doctor_path: Path | None = None) -> Checkup:
    """Read everything, apply the rules, add the brain's own doctor (brain_findings). Raises ChannelDown (and its
    kinds) when the firewall cannot be reached."""
    findings: list[Finding] = []
    unread: dict[str, str] = {}
    for tool, rule in RULES:
        try:
            data = channel.call(tool)
        except ToolRefused as e:
            findings.append(Finding("info", f"read.{tool}", f"Could not read {LABEL[tool]}",
                                    f"not permitted or failed: {str(e)[:200]}"))
            unread[tool] = str(e)[:200]
            continue
        try:
            findings.extend(rule(data))
        except (TypeError, ValueError, AttributeError, KeyError):
            findings.append(Finding("info", f"read.{tool}", f"Could not read {LABEL[tool]}",
                                    "the answer had an unexpected shape"))
            unread[tool] = "the answer had an unexpected shape"
    findings.extend(brain_findings(doctor_path))
    accepted = [f for f in findings if f.accepted]
    return Checkup(_sorted([f for f in findings if not f.accepted]), unread, accepted)


def load_known(path: Path | None = None) -> dict | None:
    """code → {severity, title} of the last run; None when there is no usable file (a first run)."""
    try:
        data = json.loads((path or paths.checkup_file()).read_text())
        known = data["findings"]
        if not isinstance(known, dict) or any(
                not isinstance(v, dict) or v.get("severity") not in RANK or not isinstance(v.get("title"), str)
                for v in known.values()):
            return None
        return {str(k): {"severity": v["severity"], "title": v["title"]} for k, v in known.items()}
    except (OSError, ValueError, KeyError, TypeError):
        return None


def known_age(path: Path | None = None, now: float | None = None) -> float | None:
    """Seconds since the last checkup was remembered; None without a usable file."""
    try:
        at = json.loads((path or paths.checkup_file()).read_text())["at"]
    except (OSError, ValueError, KeyError, TypeError):
        return None
    if not isinstance(at, (int, float)) or isinstance(at, bool):
        return None
    return (time.time() if now is None else now) - at


def source_of(code: str) -> str | None:
    """The read tool a finding's code comes from (None: the brain's own doctor, or a read.* note)."""
    return next((tool for tool, prefix in PREFIX.items() if code.startswith(prefix)), None)


def kept(checkup: Checkup, known: dict | None) -> dict:
    """The last run's findings of a source that could not be read now: not resolved (nobody
    looked), and remembered for the next run, so that one does not announce them as new."""
    if not known or not checkup.unread:
        return {}
    now_codes = {f.code for f in checkup.findings}
    return {k: v for k, v in known.items() if k not in now_codes and source_of(k) in checkup.unread}


FIRST_STEP_MAX = 300


def findings_key(checkup: Checkup) -> str:
    """A hash of this run's findings as a set (code, severity and what distinguishes the finding from another of the
    same code: the firewall's own key for it where it sends one, else a digest of its detail): the same set gives the
    same key, and a doctor check that warns about something else is another finding."""
    rows = sorted(f"{f.code}|{f.severity}|{f.key or hashlib.sha256(f.detail.encode()).hexdigest()[:12]}"
                  for f in checkup.current)
    return hashlib.sha256("\n".join(rows).encode()).hexdigest()[:32]


def load_first_step(path: Path | None = None) -> dict | None:
    """The model's first step kept with the findings it was given for ({"key", "text"}); None when there is none,
    or the file is not one that carries it (a file an earlier version wrote has none)."""
    try:
        step = json.loads((path or paths.checkup_file()).read_text())["first_step"]
        if isinstance(step, dict) and isinstance(step.get("key"), str) and isinstance(step.get("text"), str) \
                and step["text"].strip():
            return {"key": step["key"], "text": step["text"][:FIRST_STEP_MAX]}
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return None


def save_known(checkup: Checkup, path: Path | None = None, now: float | None = None,
               keep: dict | None = None, first_step: dict | None = None) -> None:
    path = path or paths.checkup_file()
    body = {"at": int(time.time() if now is None else now),
            "findings": {**(keep or {}),
                         **{f.code: {"severity": f.severity, "title": f.title} for f in checkup.findings}}}
    if first_step is not None:
        body["first_step"] = first_step
    uid, gid = paths.agent_ids()                        # `sudo swirlagent checkup`: the daemon must keep it
    paths.write_atomic(path, json.dumps(body), 0o640, uid=uid, gid=gid)


@dataclass
class Delta:
    new: list[Finding]                  # not in the last run, or at a higher severity than then
    resolved: list[str]                 # titles of what was there last time and is gone
    first: bool                         # no usable last run: everything is new
    kept: list[str] = field(default_factory=list)   # titles of the last run's, from a source not read now
    told: dict | None = None            # what `tell` did ({"reported", "notified"}), or None: nothing was sent


def compare(checkup: Checkup, known: dict | None) -> Delta:
    if known is None:
        return Delta(list(checkup.findings), [], True)
    new = [f for f in checkup.findings
           if f.code not in known or RANK[f.severity] > RANK[known[f.code]["severity"]]]
    # An accepted warning is no finding now, and it is not "resolved" either: it is still there
    now_codes = {f.code for f in checkup.findings} | {f.code for f in checkup.accepted}
    held = kept(checkup, known)
    return Delta(new, [v["title"] for k, v in known.items() if k not in now_codes and k not in held], False,
                 [v["title"] for v in held.values()])



def _plural(n: int, one: str, many: str) -> str:
    return f"{n} {one if n == 1 else many}"


def _summary(findings: list[Finding]) -> str:
    parts = []
    for sev, one, many in (("urgent", "urgent", "urgent"), ("warn", "warning", "warnings"), ("info", "note", "notes")):
        n = sum(1 for f in findings if f.severity == sev)
        if n:
            parts.append(f"{n} urgent" if sev == "urgent" else _plural(n, one, many))
    return ", ".join(parts)


def line(f: Finding) -> str:
    text = f"[{f.severity}] {f.title}"
    if f.detail:
        text += f" ({f.detail})"
    if f.fix:
        text += f" Fix: {f.fix}"
    return re.sub(r"\s+", " ", text).strip()


def _fit(lines: list[str], limit: int) -> str:
    out, used = [], 0
    for i, line in enumerate(lines):
        if used + len(line) + 1 > limit - 40:
            out.append(f"…and {len(lines) - i} more")
            break
        out.append(line)
        used += len(line) + 1
    return "\n".join(out)


DID_NOT_ANSWER = "The model did not answer: this is the plain checkup."

_NUMBERS = {"no": 0, "zero": 0, "one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7, "eight": 8,
            "nine": 9, "ten": 10, "eleven": 11, "twelve": 12}
_COUNT = r"(\d+|" + "|".join(w for w in _NUMBERS if w != "no") + r")"
# What a count of findings names, as the report's title words it: "warnings", "urgent" (a finding or two), "failures".
# "failed" counts only when nothing follows it, since "10 failed logins" is a count of something else.
_KINDS = {"urgent": r"(?:(?:urgent|critical)(?:\s+(?:findings?|issues?|items?|problems?|ones?|failures?))?"
                    r"|failures?|fails?|failed)",
          "warn": r"warnings?"}
# What may follow the noun for the number to be about all of that kind: the end of the clause, or a word that ends the
# phrase ("3 warnings and 1 failure", "2 warnings total"). A noun, or "about / in / for / from …" (a count of some of
# them) is no claim: "3 failed backups", "3 warnings about updates".
_END = r"(?=\s*(?:$|[.,;:!?)\]]|(?:and|or|but|so|which|that|are|is|were|was|need|needs|remain|remains|found|detected|" \
       r"open|pending|still|now|today|total|overall|altogether|in total|in all|at all)\b))"
_END_NO = r"(?=\s*(?:$|[.,;:!?)\]]|(?:and|or|but|at all|this time|found|detected|were|was|are|is|today|now|left|remain|remains)\b))"
_COUNT_BEFORE = {k: re.compile(rf"\b{_COUNT}\s+{w}{_END}", re.I) for k, w in _KINDS.items()}
_NONE_BEFORE = {k: re.compile(rf"\bno\s+{w}{_END_NO}", re.I) for k, w in _KINDS.items()}
# "Warnings: 3" at the start of a clause; "Backups failed: 3" is about backups
_COUNT_AFTER = {k: re.compile(rf"(?:^|[.;!?\n]\s*|\(\s*){w}\s*[:(=]\s*(\d+)", re.I) for k, w in _KINDS.items()}
# A number that is not an exact count ("at least 3 warnings") is no claim
_APPROX = re.compile(r"(?:at least|at most|more than|fewer than|less than|over|under|up to|about|around|roughly|nearly|"
                     r"almost|approximately)\s*$", re.I)


def _said(summary: str, kind: str):
    """Every count of this kind the summary states: the number, as an int."""
    for m in _COUNT_BEFORE[kind].finditer(summary):
        if not _APPROX.search(summary[:m.start()]):
            said = m.group(1).lower()
            yield int(said) if said.isdigit() else _NUMBERS[said]
    for m in _NONE_BEFORE[kind].finditer(summary):
        yield 0
    for m in _COUNT_AFTER[kind].finditer(summary):
        yield int(m.group(1))


def contradicts(summary, findings: list[Finding]) -> bool:
    """Does the model's summary state another count of warnings or of urgent findings (failures) than the findings
    have: a number before the title's own word for them ("3 warnings", "two urgent findings", "no failures") or after
    it at the start of a clause ("warnings: 3")? Only a number that is about all of that kind counts: one with
    another noun between or after ("10 failed logins", "3 failed backups"), one about some of them ("no warnings about
    updates", "two new warnings") and one that is not exact ("at least 3") are not read. A count it does not state is no
    contradiction; when in doubt the summary stands."""
    if not isinstance(summary, str):
        return False
    for kind in ("urgent", "warn"):
        have = sum(1 for f in findings if f.severity == kind)
        if any(n != have for n in _said(summary, kind)):
            return True
    return False


def settle_words(checkup: Checkup, words):
    """The model's words when its summary agrees with the report's title; else the title's own summary line stands
    in for the model's summary and only the model's first step is kept (`own_summary` says so)."""
    if isinstance(words, dict) and contradicts(words.get("summary"), checkup.findings):
        log.event("checkup_summary_replaced")
        return {**words, "own_summary": _summary(checkup.findings) or "nothing found"}
    return words


def report_args(checkup: Checkup, delta: Delta, words=None) -> dict:
    """`words`: None the plain report; a dict {summary, first_step} puts "Summary" and "Do this first" in
    front of the unchanged list; False (the model was asked and did not answer) adds one line saying so."""
    lines = [line(f) for f in checkup.findings] or ["Nothing found: every rule passed."]
    if delta.resolved:
        lines.append("Resolved since the last checkup: " + "; ".join(delta.resolved))
    if delta.kept:
        lines.append("Not read this time, so still open from the last checkup: " + "; ".join(delta.kept))
    if words is False:
        lines.append(DID_NOT_ANSWER)
    tail = model_words(words)
    title = "Checkup: " + (_summary(checkup.findings) or "nothing found")
    room = BODY_MAX - sum(len(h) + 1 for h in tail)
    return {"kind": "checkup", "severity": checkup.worst, "title": title[:TITLE_MAX],
            "body": _fit(lines, room) + ("\n" + "\n".join(tail) if tail else "")}


def model_words(words) -> list[str]:
    """The model's summary and first step, after the agent's own findings, marked as its words
    (quoted, one line each, control characters removed, cut): the model reads text devices chose, and "Do this
    first" must never read as the brain's own instruction."""
    if not isinstance(words, dict):
        return []
    from .loop import quoted
    own = words.get("own_summary")
    return ([f"Summary (the report's own count): {own}."] if own else []) + [
        "The model's words (a suggestion, not the brain's checks):"] + (
        [] if own else [f"Summary: {quoted(words.get('summary', ''), 400)}"]) + [
        f"Do this first: {quoted(words.get('first_step', ''), 300)}"]


def notify_args(delta: Delta, words=None) -> dict | None:
    """With `words` the notification's text is the model's summary (new findings only still decide *whether*)."""
    if not delta.new:
        return None
    new = _sorted(delta.new)
    worst = max((f.severity for f in new), key=RANK.__getitem__)
    # the findings first, the model's words marked; a summary that gave way to the report's own count is left out (the
    # title has the count) and so is the first step, as ever
    tail = [] if isinstance(words, dict) and words.get("own_summary") else model_words(words)[:2]
    room = NOTIFY_TEXT_MAX - sum(len(h) + 1 for h in tail)
    text = _fit([line(f) for f in new], room) + ("\n" + "\n".join(tail) if tail else "")
    return {"severity": worst, "title": f"Checkup: {_summary(new)} new"[:TITLE_MAX - 8], "text": text}


def tell(channel, checkup: Checkup, delta: Delta, words=None) -> dict:
    """`report` always (through reports.send: refused or not delivered, it is logged and may wait for later, and the
    checkup goes on); `notify` when something is new and the tool is granted. ChannelDown from `notify` propagates
    (nothing is remembered then, so the next run tells it again); a refused `notify` is only logged."""
    reported = reports.send(channel, report_args(checkup, delta, words))
    sent = False
    args = notify_args(delta, words)
    if args is not None:
        sent = notices.send(channel, args, "checkup_notify_refused", routine=True)     # a routine message
    return {"reported": reported, "notified": sent}


def cycle(channel, *, send: bool = True, state_path: Path | None = None, words=None,
          coalesce: bool = False) -> tuple[Checkup, Delta]:
    """run → compare with the last run → tell → remember. With `send=False` nothing is told or remembered.
    `words` (words.provider) is called with (channel, checkup) after the run and answers what `report_args`
    takes; it never raises. `coalesce` (the daemon's runs): a run that finds nothing new and nothing resolved within
    COALESCE_S of the last remembered one reports nothing (a brain switched offline and online again and again would
    spend the hour's reports on the same checkup); `swirlagent checkup` never coalesces."""
    checkup = run(channel)
    known = load_known(state_path)
    delta = compare(checkup, known)
    if checkup.nothing_read:
        # Nothing was read (the brain offline, the firewall restarting): nothing to tell, and the last run stays what the
        # next one compares with.
        log.event("checkup_nothing_read", why=next(iter(checkup.unread.values()), "")[:100])
        delta.resolved, delta.new = [], []
        return checkup, delta
    if send and coalesce and not delta.first and not (delta.new or delta.resolved or delta.kept) \
            and (age := known_age(state_path)) is not None and 0 <= age < COALESCE_S:
        log.event("checkup_coalesced", since_last_s=int(age))
        return checkup, delta
    if send:
        said = words(channel, checkup) if words else None
        known_step = load_first_step(state_path)
        step = None                                     # what is kept for the set of findings
        if isinstance(said, dict) and isinstance(said.get("first_step"), str) and said["first_step"].strip():
            key = findings_key(checkup)
            if known_step is not None and known_step["key"] == key:
                said = {**said, "first_step": known_step["text"]}       # the same findings: the same first step
            step = {"key": key, "text": said["first_step"][:FIRST_STEP_MAX]}
        delta.told = tell(channel, checkup, delta, settle_words(checkup, said))
        # A checkup that could read nothing it is for (paired before the Permissions were saved) is not done: nothing is
        # remembered, and the job asks again in RETRY seconds instead of six hours. A refused `notify` alone still counts as
        # done (the report went; a mode that never grants `notify` must not be asked every five minutes).
        undone = checkup.read_little
        if not undone:
            try:
                save_known(checkup, state_path, keep=kept(checkup, known), first_step=step or known_step)
            except OSError as e:
                log.event("checkup_state_not_written", error=type(e).__name__)
        log.event("checkup", findings=len(checkup.findings), worst=checkup.worst, new=len(delta.new), sent=send)
        if undone:
            raise NotDone("it could read nothing but the mode (no permissions yet?)", checkup, delta)
        return checkup, delta
    log.event("checkup", findings=len(checkup.findings), worst=checkup.worst, new=len(delta.new), sent=send)
    return checkup, delta


class NotDone(Exception):
    """The checkup ran but did not do its job (see `cycle`); the daemon tries it again soon.
    Carries what the run found, for `swirlagent checkup`."""

    def __init__(self, why: str, checkup=None, delta=None) -> None:
        super().__init__(why)
        self.checkup, self.delta = checkup, delta



__all__ = ["Finding", "Checkup", "Delta", "run", "cycle", "compare", "tell", "mark_untrusted"]
