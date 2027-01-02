"""The tree reads the same to a stranger as to its authors.

Comments, messages, test names and notes say what the code does and why. They do not carry references that
only the people who wrote them can resolve: ticket-like ids, release-candidate numbers used as points in
time, who decided something and when. AGENTS.md ("Comments") has the rule; this test keeps it.
"""
from __future__ import annotations

import functools
import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent

# Text files worth reading. Data a test compares byte for byte, pictures and catalogues' compiled forms are not.
SUFFIXES = {".py", ".sh", ".toml", ".md", ".html", ".css", ".js", ".po", ".service", ".timer", ".socket",
            ".path", ".conf", ".cfg", ".rules", ".yml", ".yaml", ".nft", ".j2", ".in", ""}
SKIP_DIRS = ("tests/fixtures/", "tests/golden/", "dev/sizing/runs/", "docs/images/", "docs/brand/",
             "website/console/shots/", "site/", "site-box/", "public/")
# Release notes name versions and candidates on purpose.
SKIP_FILES = {"tests/test_tree_hygiene.py", "LICENSE"}
SKIP_PREFIXES = ("docs/releases/",)

RULES = {
    "an id only its authors can resolve": re.compile(
        r"\b(?i:brief|lab finding|finding|review|bench case)\s+(?:rc)?[A-Z]{0,3}\d+[a-z]?\b"
        r"|(?<![\w/.-])(?:BR|AG|SA|OV|OB|AP)\d{1,2}[a-z]?\b"),
    "a work-item label": re.compile(
        r"^\s*(?:#+|\"\"\"|--|//|\{#)\s*(?:-+ )?[A-Z]{1,3}\d{1,3}[a-z]?[:)]"      # "AC1: ...", "X2) ..." opening a comment
        r"|\b[Ss]teps?\s\d{2,3}\b|\b[Rr]equirement\s\d+\b|\bthe brief(?:'s)?\b"),
    "a release candidate used as a point in time": re.compile(
        r"\b(?:since|before|until|from|in|on|by|after|with|of)\s+rc\d{1,3}\b|\(rc\d{1,3}\)|\brc\d{1,3}:", re.IGNORECASE),
    "who decided, and when": re.compile(
        r"\b(?:user|owner|maintainer)(?:'s)?(?:\s+decision)?[,:]?\s+\(?20\d\d-\d\d-\d\d"
        r"|\((?:user|owner)(?:'s)?(?:\s+decision)?[,:]\s*20\d\d", re.IGNORECASE),
    "a test named or grouped by a label": re.compile(
        r"^\s*(?:async\s+)?def test_(?!ipv[46]_|v[46]_|nic\d_)[a-z]{1,3}\d{1,3}_"       # test_r12_..., not test_ipv6_...
        r"|^\s*(?:async\s+)?def test_(?:review|cloud\d*|delta|case_[a-z]|rh|claim_\d)_"
        r"|\bclass\s+[A-Z][A-Za-z]*\d{2,}\b|[\"']case_[a-z0-9]+[\"']"),            # TestCase12, ids=["case_a"]
    "a comment that opens with a label or a number": re.compile(
        r"(?:\"\"\"|#)\s*(?:Review|Reviewer|Finding|Fix|Now|Before)\s*:"
        r"|\"\"\"\s*-?\d{2,3}[a-z]?:\s|\"\"\"\s*(?:-\d{2,3}|\d{2,3}[a-z])[ .]"      # '"""104a ...', '"""-12 ...'
        r"|#\s*-+\s*\d+[a-z]?[:. ]|^\s*[#;]\s*\d+[a-z]:\s"),
    "a version used as a point in time": re.compile(
        r"\b(?:since|before|until|up to|from)\s+0\.0\.\d+\b(?!\.\d)"                    # 0.0.0.0 is an address
        r"|\b0\.0\.\d+\s+(?:firewall|agent|or (?:older|earlier))\b"
        r"|\b(?:before|from) this (?:version|feature|release|change)(?: on)?\b"
        r"|\b0\.0\.\d+~rc\d+"),
    "history told in a comment": re.compile(r"\b(?:used to|as before|once sent|kept writing|turned out)\b"),
    "a measurement told as a story": re.compile(
        r"\b(?:seen|found) on (?:a|the|an) (?:test|dev|lab|real)\b|\bin the lab\b"),
    "a label nothing defines": re.compile(r"\bthe (?:matrix|funnel)\b"),
    "a date or id from one of our own runs": re.compile(
        r"#\s*\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} local\b|\b2026\d{4}-\d{3}\b"),
    "a roadmap label in a comment": re.compile(r"^\s*(?:#|//|--).*\([A-Z]{1,3}\d[a-z]?(?: \+ [A-Z]{1,3}\d[a-z]?)?\)"),
    "a roadmap label in a page": re.compile(r"\([A-Z]{1,2}\d[a-z]?(?: \+ [A-Z]{1,2}\d[a-z]?)?\)(?=[ ,.;:]|$)"),
    "a debug print in a test": re.compile(r"^\s+print\("),
    "a MAC address that looks like a real device": re.compile(
        # first octet even without the local bit: a vendor (universally administered) unicast address.
        r"(?i)(?<![0-9a-f:])(?!00(?::00){5})[0-9a-f][048c](?::[0-9a-f]{2}){5}(?![0-9a-f:])"),
}
# Rules that apply to part of the tree only: name -> (path prefixes, suffixes); a missing rule applies everywhere.
ONLY = {
    "a test named or grouped by a label": (("tests/",), (".py",)),
    "history told in a comment": (
        ("swirlgate/", "swirlagent/", "tests/", "tools/", "installer/", "packaging/", "dev/", "website/"), None),
    "a date or id from one of our own runs": (("tests/", "docs/guides/", "docs/explanation/", "docs/reference/"), None),
    "a roadmap label in a page": ((), (".md",)),            # in code the same shape is a call such as `round(T0)`
    "a debug print in a test": (("tests/",), (".py",)),
    "a MAC address that looks like a real device": (("tests/",), (".py", ".sh", ".toml", ".json")),
}
# What looks like a hit and is not: (path prefix, pattern). Each line needs its reason.
ALLOWED = [
    ("docs/explanation/hardware.md", re.compile(r"dev/sizing/runs/\S*~rc")),   # the page cites recorded run files by their real names
    ("tests/agent/test_told.py", re.compile(r"duid 00:02:00:00:ab:11")),      # a DHCPv6 client id that happens to be six octets, not a MAC
    ("tests/vm/", re.compile(r"^\s+print\(")),                             # helpers the bench runs on the box: what they print is their answer
    ("dev/APT-REPOSITORY.md", re.compile(r"\bthe matrix\b")),               # the page names it (`tools/apt-repo-matrix.sh`) in the same section
    ("dev/APT-REPOSITORY.md", re.compile(r"\brc\b|~rc|<rc>", re.I)),   # the publish path for candidates
    ("tools/config-keys.toml", re.compile(r"^docs_public = ")),             # user documentation: the page generated from it says the same
    ("pyproject.toml", re.compile(r'^version = "')),                       # a candidate build stamps its own version here
]

TEST_FILE = re.compile(r"^test_(?:rc\d|lab_|bench_|review_|r\d+_|b\d+_|(?!ipv[46]_|v[46]_|nic\d_)[a-z]{1,3}\d{1,3}_)")
TEST_FUNC = re.compile(r"^\s*(?:async\s+)?def\s+(test_(?:rc\d\w*|lab_\d\w*|bench_b?\d\w*|b\d+_\w*|r\d+_\d\w*|review_rc\w*))\s*\(",
                       re.MULTILINE)


@functools.cache
def tracked() -> tuple[str, ...]:
    try:
        out = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True).stdout
        names = out.splitlines()
    except (OSError, subprocess.CalledProcessError):
        names = []
    if not names:                                   # a source archive: no git, read the directories
        names = [str(p.relative_to(ROOT)) for p in ROOT.rglob("*")
                 if p.is_file() and not any(part.startswith(".") for part in p.relative_to(ROOT).parts)]
    return tuple(sorted(names))


@functools.cache
def text_of(name: str) -> str:
    try:
        return (ROOT / name).read_text(encoding="utf-8")
    except (UnicodeDecodeError, OSError):
        return ""


@functools.cache
def lines_of(name: str) -> tuple[str, ...]:
    return tuple(text_of(name).splitlines())


def readable(name: str) -> bool:
    if name in SKIP_FILES or name.startswith(SKIP_PREFIXES) or any(d in name for d in SKIP_DIRS):
        return False
    return Path(name).suffix in SUFFIXES


def applies(rule_name: str, name: str) -> bool:
    prefixes, suffixes = ONLY.get(rule_name, ((), None))
    return (not prefixes or name.startswith(prefixes)) and (suffixes is None or name.endswith(suffixes))


def allowed(name: str, line: str) -> bool:
    return any(name.startswith(prefix) and pattern.search(line) for prefix, pattern in ALLOWED)


@pytest.mark.parametrize("what", sorted(RULES))
def test_no_reference_only_the_authors_can_resolve(what):
    rule, hits = RULES[what], []
    for name in tracked():
        if not readable(name) or not applies(what, name):
            continue
        for number, line in enumerate(lines_of(name), 1):
            if rule.search(line) and not allowed(name, line):
                hits.append(f"{name}:{number}: {line.strip()[:120]}")
    assert not hits, f"{what} ({len(hits)}):\n" + "\n".join(hits[:40])


def test_a_test_is_named_for_what_it_checks():
    files = [n for n in tracked() if n.startswith("tests/") and TEST_FILE.match(Path(n).name)]
    functions = []
    for name in tracked():
        if name.startswith("tests/") and name.endswith(".py") and name not in SKIP_FILES:
            for found in TEST_FUNC.findall(text_of(name)):
                functions.append(f"{name}::{found}")
    assert not files, "test files named after an id:\n" + "\n".join(files[:40])
    assert not functions, f"tests named after an id ({len(functions)}):\n" + "\n".join(functions[:40])


# One line each rule must catch, so a rule that stops matching (a typo in a regex) is noticed.
SAMPLES = {
    "a test named or grouped by a label": "def test_r12_the_thing():",
    "a comment that opens with a label or a number": '    """104a the thing',
    "a version used as a point in time": "# before 0.0.55 the field was ignored",
    "history told in a comment": "# the latch stands as before",
    "a measurement told as a story": "# seen on a test box",
    "a label nothing defines": "# see the matrix",
    "a date or id from one of our own runs": 'inc = Incident("20261118-001")',
    "a roadmap label in a comment": "# the retry slot (X2)",
    "a roadmap label in a page": "The slot is per incident (X2).",
    "a debug print in a test": "    print(result)",
    "a MAC address that looks like a real device": 'mac = "b8:27:eb:12:34:56"',
}


@pytest.mark.parametrize("what", sorted(SAMPLES))
def test_each_rule_catches_its_own_shape(what):
    assert RULES[what].search(SAMPLES[what])
