"""Write the generated reference pages of the documentation from the code.

  python3 tools/gen_docs.py            write docs/reference/configuration.md, cli.md and doctor.md
  python3 tools/gen_docs.py --check    exit 1 if any of them is not what the code would write

The configuration reference takes each key's name, type and default from the code (the dataclasses in
swirlgate/config.py, the KEYS of each add-on module) and its description from tools/config-keys.toml.
tests/test_docs_reference.py fails when a key has no description, a description has no key, or a
committed page is out of date: the reference cannot drift from what the config accepts.
"""
from __future__ import annotations

import argparse
import dataclasses
import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from swirlagent import cli as agent_cli  # noqa: E402
from swirlgate import cli, config  # noqa: E402
from swirlgate.modules import crowdsec, metrics, openvpn, suricata, unbound, ups, zeek  # noqa: E402

KEYS_FILE = ROOT / "tools" / "config-keys.toml"
CONFIG_PAGE = ROOT / "docs" / "reference" / "configuration.md"
CLI_PAGE = ROOT / "docs" / "reference" / "cli.md"
DOCTOR_PAGE = ROOT / "docs" / "reference" / "doctor.md"
DOCTOR_FILE = ROOT / "tools" / "doctor-checks.toml"

# The sections in the order the page shows them: (id, how it is written, dataclass or add-on KEYS).
# "table" is [name], "array" is [[name]] (any number), "keyed" is [name.<network>].
CORE = [
    ("system", "table", config.System),
    ("port", "array", config.Port),
    ("vlan", "array", config.Vlan),
    ("network", "array", config.Network),
    ("route", "array", config.Route),
    ("dhcp", "keyed", config.Dhcp),
    ("host", "array", config.Host),
    ("zone", "array", config.Zone),
    ("forwarding", "array", config.Forwarding),
    ("rule", "array", config.Rule),
    ("redirect", "array", config.Redirect),
    ("quarantine", "array", config.Quarantine),
    ("block_feed", "array", config.BlockFeed),
    ("notify", "array", config.Notify),
    ("geoip", "table", config.Geoip),
    ("actions", "table", config.Actions),
    ("actions.expected", "array", config.ExpectedFlow),
    ("dns", "table", config.Dns),
    ("dns.feed", "array", config.Feed),
    ("dns.doh", "array", config.DohServer),
    ("dns.policy", "array", config.DnsPolicy),
    ("dns_record", "array", config.DnsRecord),
    ("ipv6", "table", config.Ipv6),
    ("ntp", "table", config.Ntp),
    ("sqm", "table", config.Sqm),
    ("sqm.also", "array", config.SqmLine),
    ("wireguard", "array", config.Wireguard),
    ("wireguard_peer", "array", config.WireguardPeer),
    ("ipsec", "array", config.Ipsec),
    ("ssh_key", "array", config.SshKey),
    ("mdns", "table", config.Mdns),
    ("canary", "table", config.Canary),
    ("upnp", "table", config.Upnp),
    ("netflow", "table", config.Netflow),
    ("journal_export", "table", config.JournalExport),
    ("backup", "table", config.Backup),
    ("console", "table", config.Console),
    ("ddns", "table", config.Ddns),
    ("multiwan", "table", config.Multiwan),
    ("multiwan.rule", "array", config.MultiwanRule),
    ("brain", "table", config.Brain),
    ("brain.grants", "table", config.BrainGrants),
    ("brain.model", "table", config.BrainModel),
    ("brain.thresholds", "table", config.BrainThresholds),
]
ADDONS = [
    ("openvpn", openvpn.KEYS),
    ("crowdsec", crowdsec.KEYS),
    ("suricata", suricata.KEYS),
    ("zeek", zeek.KEYS - {"intel"}),
    ("ups", ups.KEYS),
    ("unbound", unbound.KEYS),
    ("metrics", metrics.KEYS),
]
# Tables inside an add-on's section, each documented below it as a section of its own.
ADDON_TABLES = {"zeek": [("zeek.intel", "array", config.IntelFeed)]}
# Fields that are not keys of their own section: sub-tables documented as their own sections, and
# `dns.blocklists`, an older spelling the loader still accepts, turns into [[dns.feed]] and never writes back.
NOT_KEYS = {"dns.feed", "dns.doh", "dns.policy", "dns.blocklists", "brain.grants", "brain.model", "brain.thresholds"}

TYPES = {"str": "string", "int": "integer", "float": "number", "bool": "boolean", "list[str]": "list of strings", "dict": "table",
         "str | list[str]": "string or list of strings"}


def type_name(annotation: str) -> tuple[str, bool]:
    """('string', optional?) from a dataclass annotation such as 'str | None'."""
    optional = annotation.endswith("| None")
    base = annotation.removesuffix("| None").strip()
    if base.startswith("list[") and base not in TYPES:          # a list of the tables documented as their own section
        return "list of tables", optional
    return TYPES.get(base, base), optional


def toml_value(value) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        return f'"{value}"'
    if isinstance(value, list):
        return "[" + ", ".join(toml_value(v) for v in value) + "]"
    return str(value)


def core_keys(section: str, cls) -> list[tuple[str, str, str]]:
    """(key, type, default) for each field: 'required' when it has no default, '—' when unset."""
    out = []
    for f in dataclasses.fields(cls):
        if f"{section}.{f.name}" in NOT_KEYS:
            continue
        kind, optional = type_name(str(f.type))
        if f.default is not dataclasses.MISSING:
            default = "—" if f.default is None else f"`{toml_value(f.default)}`"
        elif f.default_factory is not dataclasses.MISSING:
            default = f"`{toml_value(f.default_factory())}`"
        else:
            default = "required"
        out.append((f.name, kind, default))
    return out


def heading(section: str, shape: str) -> str:
    if shape == "array":
        return f"`[[{section}]]`"
    if shape == "keyed":
        return f"`[{section}.<network>]`"
    return f"`[{section}]`"


def anchor(section: str) -> str:
    return section.replace(".", "-").replace("_", "-")


def section_heading(text: str, section: str) -> str:
    """A `##` heading both GitHub and the site link to by `anchor(section)`. Neither knows the other's `{#id}`
    syntax (GitHub prints it), so a heading whose own slug is not the anchor carries a plain `<a id>`."""
    own = re.sub(r"[^\w-]", "", text.lower())
    return f"## {text}" if own == anchor(section) else f'## <a id="{anchor(section)}"></a>{text}'


def load_keys() -> dict:
    with KEYS_FILE.open("rb") as f:
        return tomllib.load(f)


def inner_table(texts: dict, section: str) -> dict:
    """The descriptions of `[zeek.intel]`, which TOML nests in `[zeek]`'s."""
    addon, _, name = section.partition(".")
    return texts.get(addon, {}).get(name, {})


def missing_and_stale(texts: dict) -> tuple[list[str], list[str]]:
    """Keys the code has and the descriptions lack, and descriptions for keys the code does not have."""
    wanted = set()
    for section, _shape, cls in CORE + [t for tables in ADDON_TABLES.values() for t in tables]:
        wanted.add(f"{section}._")
        wanted |= {f"{section}.{k}" for k, _t, _d in core_keys(section, cls)}
    for section, keys in ADDONS:
        wanted.add(f"{section}._")
        wanted |= {f"{section}.{k}" for k in keys}
    inner = {s for tables in ADDON_TABLES.values() for s, _shape, _c in tables}      # a table within its add-on's, in TOML too
    have = {f"{s}.{k}" for s, table in texts.items() if s != "_page" for k in table if f"{s}.{k}" not in inner}
    have |= {f"{s}.{k}" for s in inner for k in inner_table(texts, s)}
    return sorted(wanted - have), sorted(have - wanted)


def entry(raw) -> tuple[str, str | None, str | None]:
    """A description is a string, or {text, type, default} for an add-on key (no dataclass there)."""
    if isinstance(raw, str):
        return raw, None, None
    return raw["text"], raw.get("type"), raw.get("default")


def angle(text: str) -> str:
    """`<host>` outside a code span is an HTML tag to GitHub (it vanishes) and to the site's HTML: write it as text."""
    parts = re.split(r"(`[^`]*`)", text)
    return "".join(p if p.startswith("`") else re.sub(r"<([A-Za-z][^<>]*)>", r"&lt;\1&gt;", p) for p in parts)


def cell(text: str) -> str:
    return angle(" ".join(text.split())).replace("|", "\\|")


def dataclass_section(section: str, shape: str, cls, table: dict) -> list[str]:
    out = ["", section_heading(heading(section, shape), section), "", table["_"].strip(), "",
           "| Key | Type | Default | Meaning |", "|---|---|---|---|"]
    for key, kind, default in core_keys(section, cls):
        text, _t, _d = entry(table[key])
        out.append(f"| `{key}` | {kind} | {default} | {cell(text)} |")
    return out


def configuration_page(texts: dict) -> str:
    out = ["<!-- Generated by tools/gen_docs.py from swirlgate/config.py, the add-on modules and",
           "     tools/config-keys.toml. Do not edit: change those and run the tool. -->",
           "", "# Configuration reference", "",
           cell(texts["_page"]["intro"]), "",
           "Built-in sections:", ""]
    out += [f"[{heading(s, shape)}](#{anchor(s)}) ·" for s, shape, _c in CORE]
    out[-1] = out[-1].removesuffix(" ·")
    out += ["", "Add-on sections (each needs its add-on installed):", ""]
    for s, _k in ADDONS:
        out.append(f"[`[{s}]`](#{anchor(s)}) ·")
        out += [f"[{heading(t, shape)}](#{anchor(t)}) ·" for t, shape, _c in ADDON_TABLES.get(s, [])]
    out[-1] = out[-1].removesuffix(" ·")
    for section, shape, cls in CORE:
        out += dataclass_section(section, shape, cls, texts[section])
    for section, keys in ADDONS:
        table = texts[section]
        out += ["", section_heading(f"`[{section}]`", section), "", table["_"].strip(), "",
                "| Key | Type | Default | Meaning |", "|---|---|---|---|"]
        for key in keys if isinstance(keys, tuple) else sorted(keys):
            text, kind, default = entry(table[key])
            out.append(f"| `{key}` | {kind or ''} | {default or '—'} | {cell(text)} |")
        for name, shape, cls in ADDON_TABLES.get(section, []):
            out += dataclass_section(name, shape, cls, inner_table(texts, name))
    return "\n".join(out) + "\n"


def sentence(text: str, words=()) -> str:
    """argparse help is lower case; a page wants a capital, after a leading "(root) " too. Not on a word one types as it
    stands: a file name, a flag or a key (a dot, a digit or a sign in it), or one of `words`, the values the command takes."""
    head = "(root) " if text.startswith("(root) ") else ""
    rest = text[len(head):]
    first = (rest.split() or [""])[0].rstrip(":;,.")
    if not first.replace("'", "").isalpha() or first in words:
        return text
    return head + rest[:1].upper() + rest[1:]


def cli_sections(ap: argparse.ArgumentParser, prefix: str = "") -> list[str]:
    """One `##` section per subcommand of a parser; `prefix` ("swirlagent ") keeps the headings of a second
    program apart from the first's (`status` exists in both)."""
    sub = next(a for a in ap._actions if isinstance(a, argparse._SubParsersAction))
    helps = {a.dest: a.help or "" for a in sub._choices_actions}
    out: list[str] = []
    for name, parser in sub.choices.items():
        usage = " ".join(parser.format_usage().split()).removeprefix("usage: ")
        h = cell(helps.get(name, ""))
        out += [f"## `{prefix}{name}`", "", sentence(h), "", "```", usage, "```"]
        args = [a for a in parser._actions if not isinstance(a, argparse._HelpAction)]
        if args:
            out += [""]
            values = {str(c) for a in args for c in a.choices or ()}
            for a in args:
                flag = ", ".join(a.option_strings) or a.dest
                h = cell(a.help or "")
                if h and a.option_strings and type(a.default) in (int, float) and "default" not in h:
                    h += f" (default {a.default})"
                out.append(f"- `{flag}`: {sentence(h, values)}" if h else f"- `{flag}`")
        out.append("")
    return out


def cli_page() -> str:
    out = ["<!-- Generated by tools/gen_docs.py from swirlgate/cli.py and swirlagent/cli.py. Do not edit. -->", "",
           "# Command line", "",
           "`swirlgate` (also `swg`) works on the config from a shell. Commands marked *(root)* need "
           "`sudo`; the others run as any user. Every command prints `--help`.", ""]
    out += cli_sections(cli.build_parser())
    out += ["# The agent's command line", "",
            "`swirlagent` is the agent of the [brain](../guides/brain.md), on the box while the brain is switched on (Brain → "
            "Status). `checkup` and `score` need `sudo` (`score --url` does not); `status` runs as any user in "
            "the group `swirlagent` (`sudo adduser <you> swirlagent`, effective at the next login) or with `sudo`; `run` is what the systemd unit starts.", ""]
    out += cli_sections(agent_cli.build_parser(), "swirlagent ")
    return "\n".join(out).rstrip() + "\n"


def doctor_names() -> list[str]:
    """Every check `swirlgate doctor` can print, by name, in the order the code defines them."""
    import re
    src = (ROOT / "swirlgate" / "doctor.py").read_text()
    return list(dict.fromkeys(re.findall(r'Check\("([a-z0-9-]+)"', src)))


def doctor_page() -> str:
    import tomllib
    texts = tomllib.loads(DOCTOR_FILE.read_text())
    out = ["<!-- Generated by tools/gen_docs.py from swirlgate/doctor.py and tools/doctor-checks.toml.",
           "     Do not edit: change those and run the tool. -->", "",
           "# Health checks (doctor)", "",
           "`sudo swirlgate doctor` (and Status → Health in the console) runs these checks and prints one line "
           "each: **OK**, **WARN** (works, but look at it), **FAIL** (something is wrong) or **SKIP** (does not "
           "apply to this box, or needs root to look). Each line that is not OK carries the fix for that case. "
           "Run without `sudo`, the checks that need root say so and skip.", "",
           "![Status → Health](../images/console/health.png#gh-light-mode-only)",
           "![Status → Health](../images/console/health-dark.png#gh-dark-mode-only)", "",
           "A warning you have read and decided to live with can be **accepted** (`sudo swirlgate doctor accept CHECK "
           "--reason TEXT`, or **Accept** on Status → Health): it is listed as **ACCEPT** with who accepted it and when, "
           "and is a warning again when what the check finds changes. A failing check cannot be accepted. "
           "`sudo swirlgate doctor withdraw CHECK` takes it back. The exit code is 1 when a check fails and 0 "
           "otherwise, an accepted warning included; `--json` keeps the level `warn` and adds `key` and "
           "`accepted`. [Accepted warnings](../explanation/hardening.md#in-place-accepted-warnings).", "",
           "**Status → Overview** has the result in one line at the top: how many checks looked (a skipped one is not "
           "counted), and below it each failure and each warning that is not accepted, with its fix. The Overview does "
           "not run the checks each time it reloads: it asks for new ones when its answer is a minute old, and says how old the "
           "answer is until they are done. Opening **Status → Health** always runs them. *The checks could not run* is no "
           "result: the reason is behind it.", ""]
    for name in doctor_names():
        t = texts[name]
        out += [f"## `{name}`", "", cell(t["what"]), "", f"**Why it matters:** {cell(t['why'])}", "",
                f"**Usual fix:** {cell(t['fix'])}", ""]
    return "\n".join(out).rstrip() + "\n"


def pages() -> dict[Path, str]:
    return {CONFIG_PAGE: configuration_page(load_keys()), CLI_PAGE: cli_page(), DOCTOR_PAGE: doctor_page()}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    missing, stale = missing_and_stale(load_keys())
    if missing or stale:
        for k in missing:
            print(f"no description in {KEYS_FILE.name}: {k}", file=sys.stderr)
        for k in stale:
            print(f"described but not a key: {k}", file=sys.stderr)
        return 1
    bad = 0
    for path, text in pages().items():
        if args.check:
            if not path.exists() or path.read_text() != text:
                print(f"{path.relative_to(ROOT)} is out of date: run tools/gen_docs.py", file=sys.stderr)
                bad = 1
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
    return bad


if __name__ == "__main__":
    sys.exit(main())
