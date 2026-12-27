"""The documentation's reference pages are made from the code (tools/gen_docs.py).

Every key the config accepts has a description in tools/config-keys.toml, nothing is described that
the config no longer accepts, and the committed pages are what the generator writes now: change a
key or a command and this fails until `python3 tools/gen_docs.py` has been run.
"""
import importlib.util
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("gen_docs", ROOT / "tools" / "gen_docs.py")
gen_docs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gen_docs)


def test_every_config_key_has_a_description_and_none_is_stale():
    missing, stale = gen_docs.missing_and_stale(gen_docs.load_keys())
    assert missing == [], f"describe these in tools/config-keys.toml: {missing}"
    assert stale == [], f"no longer config keys: {stale}"


def test_every_core_section_the_parser_knows_is_in_the_reference():
    from swirlgate import config
    documented = {s.split(".")[0] for s, _shape, _cls in gen_docs.CORE}
    assert config._KNOWN <= documented


def test_every_addon_section_is_in_the_reference():
    from swirlgate.addons import SECTIONS
    documented = {s for s, _k in gen_docs.ADDONS} | {s for s, _shape, _c in gen_docs.CORE}
    assert SECTIONS <= documented


def test_the_committed_reference_pages_are_up_to_date():
    for path, text in gen_docs.pages().items():
        assert path.read_text() == text, f"{path.name} is stale: run python3 tools/gen_docs.py"


def test_every_cli_command_is_in_the_cli_page():
    text = gen_docs.CLI_PAGE.read_text()
    for name in ("validate", "apply", "confirm", "rollback", "doctor", "ipsec-psk", "backup"):
        assert f"## `{name}`" in text


def test_every_cli_argument_has_a_description():
    bare = [line for line in gen_docs.cli_page().splitlines() if line.startswith("- `") and "`: " not in line]
    assert bare == [], f"give these a help= in swirlgate/cli.py or swirlagent/cli.py: {bare}"


def test_the_site_nav_names_only_pages_that_exist():
    with (ROOT / "zensical.toml").open("rb") as f:
        nav = tomllib.load(f)["project"]["nav"]

    def pages(items):
        for item in items:
            for value in item.values():
                yield from (pages(value) if isinstance(value, list) else [value])

    found = list(pages(nav))
    assert "reference/configuration.md" in found
    for page in found:
        assert (ROOT / "docs" / page).is_file(), page


def test_the_keys_file_is_valid_toml():
    with (ROOT / "tools" / "config-keys.toml").open("rb") as f:
        assert "_page" in tomllib.load(f)



def test_every_doctor_check_is_described_and_nothing_else():
    import tomllib
    from tools import gen_docs
    names = set(gen_docs.doctor_names())
    described = set(tomllib.loads(gen_docs.DOCTOR_FILE.read_text()))
    assert names == described, (names - described, described - names)
    assert "boot-entries" in names and len(names) >= 20


# Markdown that reads the same on GitHub and on the docs site (AGENTS.md, "Markdown that works on GitHub").
_SITE_ONLY = {
    "an admonition (!!!) or details (???) block": r"^\s*(!!!|\?\?\?)\s",
    "a content tab (===)": r'^===\s+"',
    "a snippet include (--8<--)": r"--8<--",
    "an icon shortcode (:material-)": r":(material|octicons|fontawesome)-",
    "an attr_list after an image or a link": r"\]\([^)]*\)\{[:\s#.\w]",
    "a heading id ({#id})": r"^#{1,6}\s.*\{#[\w-]+\}\s*$",
    "an only-light/only-dark picture (use #gh-light-mode-only / #gh-dark-mode-only)": r"#only-(light|dark)\b",
}


def _prose_lines(path):
    fenced = False
    for n, line in enumerate(path.read_text().splitlines(), 1):
        if line.lstrip().startswith(("```", "~~~")):
            fenced = not fenced
        elif not fenced:
            yield n, line


def test_markdown_has_no_site_only_syntax():
    import re
    found = []
    paths = [p for p in sorted(ROOT.rglob("*.md"))
             if not {"site", "node_modules", "build", ".venv", ".venv-docs", ".git"} & set(p.relative_to(ROOT).parts)]
    assert paths, "no markdown found"
    for p in paths:
        for n, line in _prose_lines(p):
            line = re.sub(r"`[^`]*`", "``", line)   # a rule that names a construct in code is fine
            for what, rx in _SITE_ONLY.items():
                if re.search(rx, line):
                    found.append(f"{p.relative_to(ROOT)}:{n}: {what}")
    assert found == [], "GitHub shows these as raw text:\n" + "\n".join(found)


def test_a_generated_sentence_keeps_the_case_of_a_word_one_types():
    s = gen_docs.sentence
    assert s("(root) swirlgate.toml, history and secrets") == "(root) swirlgate.toml, history and secrets"
    assert s("wg0 or another interface") == "wg0 or another interface" and s("--json: as JSON") == "--json: as JSON"
    assert s("clear: the address to let in", {"list", "clear"}) == "clear: the address to let in"
    assert s("(root) list the accounts") == "(root) List the accounts" and s("the peer's name") == "The peer's name"
