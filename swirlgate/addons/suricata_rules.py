"""What a Suricata rule's name, class and severity say about it.

`rule_kind` is the Suricata page's "What it is" column. `severe` is the line the brain's proposals may not cross: a
rule it calls severe is only ever judged by a person (swirlgate/brain_proposals.py). It errs on the side of severe: a
rule nothing is known about is one."""
from __future__ import annotations

import re

# ET's and Suricata's own naming (ET INFO, ET HUNTING, …; SURICATA … for the engine's protocol checks). The first match
# wins.
SCAN = "Scan: something probing for open services"
HUNTING = "Hunting: worth a look only if you did not expect it"
KINDS = (
    ("SURICATA ", "Suricata's own protocol check: on a typical network usually noise"),
    ("ET INFO ", "Information: not a threat by itself"),
    ("ET HUNTING ", HUNTING),
    ("ET POLICY ", "Policy: something a network's owner may or may not allow"),
    ("ET GAMES ", "Policy: something a network's owner may or may not allow"),
    ("ET P2P ", "Policy: something a network's owner may or may not allow"),
    ("ET USER_AGENTS ", "Information: not a threat by itself"),
    ("ET SCAN ", SCAN),
)
THREAT = "Look at it: the rule is written for real attacks or malware"

# The next three are the brain's own (swirlagent/signals.py `informational`): the agent is a separate package that
# shares no code with this one. A test holds the two together.
INFO_CATEGORIES = frozenset({
    "potential corporate privacy violation", "not suspicious traffic", "unknown traffic", "misc activity",
    "generic protocol command decode", "generic icmp event", "detection of a non-standard protocol or event",
    "device retrieving external ip address detected"})
INFO_PREFIXES = ("ET INFO ", "ET POLICY ")
ATTACK_WORDS = ("trojan", "exploit", "attack", "privilege", "denial of service", "shellcode", "executable code", "malware",
                "command and control", "scan", "successful")
# Classes the agent's list does not need, because severity 1 already covers them there
MORE_ATTACK_WORDS = ("malicious", "credential", "phishing", "ransom", "backdoor", "botnet", "coin miner", "mining activity",
                     "social engineering")
_SHORT = re.compile(r"\b(?:c2|cnc|c&c)\b")


def rule_kind(signature: str) -> str:
    return next((k for prefix, k in KINDS if signature.startswith(prefix)), THREAT)


def _flat(value) -> str:
    return " ".join(str(value or "").split())


def _attack(text: str) -> bool:
    text = text.casefold()
    return any(w in text for w in ATTACK_WORDS + MORE_ATTACK_WORDS) or _SHORT.search(text) is not None


def informational(category, signature) -> bool:
    """An informational or policy class, whose severity 1 says nothing about an attack."""
    cat = _flat(category).casefold()
    if cat in INFO_CATEGORIES:
        return True
    return _flat(signature).startswith(INFO_PREFIXES) and cat in ("", "potentially bad traffic")


def severe(row: dict) -> bool:
    """Is this rule (`signature`, `category`, `severity`) one only a person may turn off?"""
    signature = _flat(row.get("signature"))
    if _attack(_flat(row.get("category"))) or _attack(signature):
        return True
    # Hunting rules look for the traces of attack tools, and their names are the tools': no word list knows them all.
    if rule_kind(signature + " ") in (THREAT, SCAN, HUNTING):
        return True
    return row.get("severity") not in (2, 3) and not informational(row.get("category"), signature)
