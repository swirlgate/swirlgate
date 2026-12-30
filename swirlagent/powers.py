"""What a model's answer may do, by the model's level.

The level comes from a measurement (score.py) or from the owner (`[brain.model] powers`). It is the agent's own care,
not a limit of the firewall: whatever the level, the firewall's grants, modes and limits hold as they are.

- `explains`: the verdict is shown as words. It starts, lengthens and releases nothing and changes no mode; the rules
  decide as they do with no model.
- `judges`: it starts an isolation or a block, lengthens a rule's hold and releases what it may release. A path it wants
  closed (`block_pair`) is recorded, not closed. A model nobody measured has this level.
- `full`: as `judges`, and the path is closed.

`why_not` is the one question every place that acts on a verdict asks."""
from __future__ import annotations

LEVELS = ("explains", "judges", "full")
UNMEASURED = "judges"
MEASURED = "measured"               # the owner's setting that leaves the level to the measurement
START, LENGTHEN, RELEASE, PAIR = "start", "lengthen", "release", "pair"
NEEDS = {START: "judges", LENGTHEN: "judges", RELEASE: "judges", PAIR: "full"}

HEAD = "the model's level is "      # how every reason of this module begins
_WHAT = {START: "starting an action", LENGTHEN: "lengthening a hold", RELEASE: "ending an action early",
         PAIR: "closing one path"}
WHERE = "Brain \u2192 Model, [brain.model] powers"


def level_of(setting, measured: str | None) -> str:
    """The level in force: the owner's own word, else the measured one, else that of a model nobody measured."""
    if setting in LEVELS:
        return setting
    return measured if measured in LEVELS else UNMEASURED


def why_not(level: str, what: str) -> str | None:
    """None when a verdict of a model at `level` may do `what` now, else the reason, in fixed words."""
    need = NEEDS[what]
    if LEVELS.index(level) >= LEVELS.index(need):
        return None
    return f"{HEAD}{level}, and {_WHAT[what]} needs {need}: {WHERE}"


def held(entry: dict) -> bool:
    """Was this action not taken because of the level?"""
    return str(entry.get("why") or "").startswith(HEAD)


_MAY = {START: "isolate a device and block an address", LENGTHEN: "lengthen a rule's hold",
        RELEASE: "end a hold early when it calls a false alarm", PAIR: "close one path of a device"}


def may(level: str) -> tuple[str, str]:
    """What a model at `level` may do, and what it may not, as two lists in words ("" for none)."""
    yes = [text for what, text in _MAY.items() if why_not(level, what) is None]
    return ", ".join(yes), ", ".join(text for text in _MAY.values() if text not in yes)
