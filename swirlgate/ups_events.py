"""What happened to the UPS → notifications (swirlgate-ups-event.service, started by its .path unit).

NUT's monitor runs as the user `nut` and may not reach the notification spool: whoever can write there can put any text
in front of the owner, and the spool's group is the console's, which is the way to root. So the monitor's hook
(/usr/lib/swirlgate/ups-notify) leaves an empty file in /run/swirlgate-ups-events whose name is a time and one of a few
words, and this program, as the user `swirlgate`, turns the words into fixed messages.

The names are input from another user:
  * only a name of that form counts, and no file is ever opened;
  * every entry is deleted, known or not, or systemd would start this again and again;
  * one run tells each word once, in its last place;
  * an hour has room for LIMITS messages of each kind, and the end of a problem is told only when the problem was, so a
    UPS that flaps (or a hostile monitor) cannot fill the spool against the box's other messages.

A kind that has used up its hour says so once, with the state at that moment, and is then quiet about ends too: the last
thing the owner heard must not be "the power is back" while the box is on battery. The first run in another hour
(swirlgate-ups-event.timer sees to one) asks the UPS and tells how it stands.

The end of a problem is `info`; the sender brings it to every channel it told of the problem (`opens` and `answers` in
notify.emit). Which problems are open is kept on disk: a power cut long enough to switch the box off ends while no monitor
runs. NUT's monitor says nothing about a UPS that is on mains power at its first look, so swirlgate/ups_files.py leaves
that event at every start of the monitor, and here it counts only when there is something to end.

The battery's figures in a message are asked of the UPS here; a UPS that does not answer leaves them out."""
from __future__ import annotations

import json
import os
import re
import sys
import time
from collections.abc import Callable
from pathlib import Path

from swirlgate import bootclock, fsio, notify
from swirlgate.modules import ups

EVENTS = Path(ups.EVENTS)
RATE = Path("/var/lib/swirlgate/notify/ups-rate.json")
OPEN = Path("/var/lib/swirlgate/notify/ups-open.json")
SOURCE = "ups"
NAME_RE = re.compile(r"([0-9]{1,20})-[0-9]{1,10}\.([A-Z]{4,8})")
MAX_ENTRIES = 1000                 # looked at in one run; systemd starts the next one for the rest

POWER, COMM = "ups-power", "ups-comm"
# Messages in an hour by kind. A loose cable must not use up the room of a power cut. All that is not urgent together stays
# below the 30 an hour a channel takes (notify.HOURLY_CAP).
LIMITS = {POWER: 10, COMM: 10, "battery": 2, "urgent": 10}
KIND = {"ONBATT": POWER, "COMMBAD": COMM, "HELD": COMM, "REPLBATT": "battery", "LOWBATT": "urgent", "SHUTDOWN": "urgent"}
QUIET_HOURLY = 3                   # how often in an hour a kind may say that it goes quiet: an urgent message ends the quiet
OPENS = {"ONBATT": POWER, "LOWBATT": POWER, "SHUTDOWN": POWER, "COMMBAD": COMM, "HELD": COMM}
ANSWERS = {"ONLINE": POWER, "COMMOK": COMM}
# event -> (severity, title, text)
MESSAGES = {
    "ONBATT": ("warn", "The power is out: the box runs on the UPS", "The UPS has lost mains power and runs on its battery."),
    "ONLINE": ("info", "The power is back", "The UPS is on mains power again."),
    "LOWBATT": ("urgent", "The UPS battery is low", "The battery of the UPS is almost empty. Without mains power the box shuts "
                                                  "down now."),
    "SHUTDOWN": ("urgent", "The box is shutting down: the UPS cannot carry it any longer",
                 "The battery is low, the time on battery that [ups] shutdown_after allows is over, or the UPS was lost "
                 "while it ran on battery. Routing, DNS and DHCP stop with the box."),
    "COMMBAD": ("warn", "The UPS does not answer", "The box cannot read the UPS: a cable, the driver, or the machine that "
                                                 "runs the NUT server. Until it answers, a power cut is not noticed."),
    "COMMOK": ("info", "The UPS answers again", "The box can read the UPS again."),
    # not NUT's word: swirlgate/ups_files.py, for a UPS on another machine
    "HELD": ("warn", "The NUT server still tells the box to shut down",
             "The UPS is on mains power, but its server has not taken back an earlier order to shut down. The box stays on and "
             "does not follow the order; while the power is on it does not watch the UPS either. Restart the NUT server on "
             "that machine: the box then watches the UPS again by itself."),
    "REPLBATT": ("warn", "The UPS asks for a new battery", "The UPS says that its battery has to be replaced. It may not "
                                                         "carry the box through a power cut."),
}
WITH_FIGURES = ("ONBATT", "ONLINE", "LOWBATT")
# NUT says that the battery is low on mains power too, as after a long power cut. No shutdown follows and no end is told.
LOW_ON_MAINS = ("warn", "The UPS battery is low, with the power on",
                "The UPS is on mains power, but its battery is almost empty: it is still charging, or it is worn out. A power "
                "cut before it is charged shuts the box down at once.")
# kind -> (severity, title, text) of the message that is the last one of its kind in this hour
QUIET = {
    POWER: ("warn", "The UPS keeps switching between mains and battery",
            f"That was more than {LIMITS[POWER]} times in this hour. The next message about it comes when the next hour begins "
            "and says how it stands. Right now the UPS runs on its battery."),
    COMM: ("warn", "The box keeps losing the UPS",
           f"That was more than {LIMITS[COMM]} times in this hour: look at the cable, the driver, or the machine that runs the "
           "NUT server. The next message about it comes when the next hour begins and says how it stands. Right now the UPS "
           "is not watched, and a power cut is not noticed."),
}


def take(directory: Path = EVENTS) -> list[str]:
    """The events waiting, oldest first, each word once; the directory is empty afterwards."""
    try:
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return []
    try:
        found = []
        with os.scandir(fd) as entries:
            names = [e.name for _, e in zip(range(MAX_ENTRIES), entries)]
        for name in names:
            m = NAME_RE.fullmatch(name)
            if m and m[2] in MESSAGES:
                found.append((int(m[1]), m[2]))
            try:
                os.unlink(name, dir_fd=fd)
            except IsADirectoryError:
                try:
                    os.rmdir(name, dir_fd=fd)
                except OSError:
                    pass
            except OSError:
                pass
        last = {word: at for at, word in sorted(found)}
        return sorted(last, key=lambda w: last[w])
    finally:
        os.close(fd)


def _rate(path: Path, hour: int) -> tuple[dict[str, int], dict[str, int]]:
    """(what this hour has used: kind -> messages, the kinds that went quiet: kind -> in which hour)."""
    try:
        doc = json.loads(path.read_text())
        counts = {str(k): int(n) for k, n in doc["counts"].items()} if doc["hour"] == hour else {}
        return counts, {k: int(doc["quiet"][k]) for k in QUIET if k in doc["quiet"]}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return {}, {}


def _now_word(kind: str, status: dict) -> str | None:
    """The event that says how it stands with `kind`, from what the UPS says now; None when that cannot be told."""
    if status.get("told_to_stop"):
        return None
    if kind == COMM:
        return "COMMBAD" if status.get("error") else "COMMOK" if status.get("state") else None
    return {"online": "ONLINE", "battery": "ONBATT", "battery-low": "ONBATT"}.get(status.get("state", ""))


def figures(status: dict) -> str:
    """"The battery is at 96 %, enough for about 35 minutes." from what the UPS says, or nothing."""
    charge, runtime = status.get("charge"), status.get("runtime")
    parts = []
    if charge is not None:
        parts.append(f"The battery is at {charge:.0f} %")
    if runtime is not None:
        minutes = int(runtime // 60)
        lasts = f"about {minutes} minute{'' if minutes == 1 else 's'}" if minutes else "less than a minute"
        parts.append(f"enough for {lasts}" if parts else f"The battery lasts {lasts}")
    return ", ".join(parts) + "." if parts else ""


def ask() -> dict:
    """The UPS's figures now, for the configuration that runs (a change on trial included: its rendered file)."""
    from swirlgate.addons import ups_status
    from swirlgate.ups_files import monitor_line
    try:
        target, _ = monitor_line(ups.UPSMON_CONF.read_text())
    except OSError:
        return {}
    return ups_status.read(target, ups_status.system_run) if target else {}


def _open(path: Path, now: float, boot: str) -> dict[str, list]:
    """The problems told of and not yet of their end: key -> [when, boot id]. As long-lived as the sender's record of them."""
    try:
        doc = json.loads(path.read_text())
    except (OSError, ValueError):
        return {}
    return {k: v for k, v in notify.still_open(doc, now, boot).items() if k in (POWER, COMM)}


def send(words: list[str], status: Callable[[], dict] = ask, emit: Callable[..., bool] = notify.emit,
         now: float | None = None, rate: Path = RATE, state: Path = OPEN, boot: str | None = None) -> int:
    now = time.time() if now is None else now
    boot = bootclock.boot_id() if boot is None else boot
    hour = int(now // 3600)
    known: dict | None = None
    sent, problems = 0, _open(state, now, boot)
    counts, quiet = _rate(rate, hour)
    words = list(words)

    def asked() -> dict:
        nonlocal known
        known = status() if known is None else known
        return known

    def keep(path: Path, doc: dict, what: str) -> None:
        try:
            fsio.atomic_write(path, json.dumps(doc), mode=0o660)
        except OSError as e:
            print(f"{what} could not be kept: {e.strerror or e}", file=sys.stderr)

    def tell(message: tuple[str, str, str], figures_too: bool, opens: str | None, answers: str | None) -> None:
        nonlocal sent
        severity, title, text = message
        if figures_too:
            text = f"{text} {figures(asked())}".strip()
        if not emit("system", severity, title, text, source=SOURCE, opens=opens, answers=answers):
            return
        sent += 1
        if opens or answers:
            problems.pop(answers, None)
            if opens:
                problems[opens] = [int(now), boot]
            keep(state, problems, "which problems are open")

    for kind in [k for k, since in quiet.items() if since != hour]:
        # Its hour is over: what happened since says how it stands, or else the UPS does.
        if not any(kind in (KIND.get(w), ANSWERS.get(w)) for w in words):
            word = _now_word(kind, asked())
            if word is None:
                continue                                   # asked again at the next run
            words.append(word)
        del quiet[kind]
    if "COMMOK" in words and "ONLINE" not in words and POWER in problems and asked().get("state") == "online":
        # The UPS took longer to answer than the monitor's start waits, and the monitor does not tell this either.
        words.append("ONLINE")
    for word in words:
        message, opens, answers = MESSAGES[word], OPENS.get(word), ANSWERS.get(word)
        if answers:
            if answers in problems and quiet.get(answers) != hour:
                tell(message, word in WITH_FIGURES, None, answers)
            continue
        kind = KIND[word]
        if word == "LOWBATT" and asked().get("state") == "online":
            message, opens, kind = LOW_ON_MAINS, None, "battery"
        if counts.get(kind, 0) < LIMITS[kind]:
            counts[kind] = counts.get(kind, 0) + 1
            tell(message, word in WITH_FIGURES, opens, None)
            if kind == "urgent" and counts.get(f"quiet {POWER}", 0) < QUIET_HOURLY:
                quiet.pop(POWER, None)                     # the owner is alarmed now: the end is told when it comes
            continue
        print(f"{word}: not sent, this hour's messages of its kind are used up", file=sys.stderr)
        if kind in QUIET and quiet.get(kind) != hour:
            quiet[kind] = hour
            if counts.get(f"quiet {kind}", 0) < QUIET_HOURLY:
                counts[f"quiet {kind}"] = counts.get(f"quiet {kind}", 0) + 1
                tell(QUIET[kind], word in WITH_FIGURES, kind, None)
    if counts or quiet:
        keep(rate, {"hour": hour, "counts": counts, "quiet": quiet}, "this hour's count")
    return sent


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv:
        print("usage: python3 -I -m swirlgate.ups_events", file=sys.stderr)
        return 2
    send(take())
    return 0


if __name__ == "__main__":
    sys.exit(main())
