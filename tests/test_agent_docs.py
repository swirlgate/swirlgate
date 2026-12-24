"""The documentation as text for agents on the public site: /llms.txt, a markdown copy of every page, and the page
"For AI agents". tools/gen_llms.py makes the first two from docs/ and the navigation; these tests read what it
writes and check it against the source tree, with no browser and no docs build."""
import importlib.util
import re
import tomllib
from pathlib import Path

import pytest

from swirlgate import mcp, mcp_tokens
from tests.test_website_root_files import SCRIPT, header_blocks

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"
spec = importlib.util.spec_from_file_location("gen_llms", ROOT / "tools" / "gen_llms.py")
gen = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gen)

ENTRY = re.compile(r"^- \[([^\]]+)\]\((https://swirlgate\.org/docs/[^)\s]*)\)(?:: (.+))?$")


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    """The public tree as tools/gen_llms.py leaves it."""
    public = tmp_path_factory.mktemp("public")
    gen.build(public)
    return public


def pages():
    return gen.nav_pages()


def url_to_file(public: Path, url: str) -> Path:
    assert url.startswith("https://swirlgate.org/")
    return public / url[len("https://swirlgate.org/"):]


# --- llms.txt ------------------------------------------------------------------------------------------------------

def test_llms_txt_has_the_conventions_shape(built):
    lines = (built / "llms.txt").read_text().splitlines()
    assert lines[0] == "# swirlgate" and lines[1] == ""
    assert lines[2].startswith("> ") and lines[3] == ""
    assert len(re.findall(r"[.!?](?:\s|$)", lines[2])) <= 3
    for line in lines[4:]:
        assert not line or line.startswith("## ") or ENTRY.match(line), line
    names = [line[3:] for line in lines if line.startswith("## ")]
    assert names[-1] == "Optional" and len(names) == len(set(names))
    for first in ("Start here", "Guides", "Models and agents (MCP)", "The brain", "Reference", "Release notes"):
        assert first in names


def test_the_summary_is_the_landing_pages_own_words():
    meta = re.search(r'<meta name="description" content="([^"]+)"', (ROOT / "website" / "index.html").read_text())
    assert gen.llms_text().splitlines()[2].startswith("> " + meta.group(1).rstrip("."))


def test_every_page_in_the_navigation_is_listed_exactly_once(built):
    listed = []
    for line in (built / "llms.txt").read_text().splitlines():
        m = ENTRY.match(line)
        if m:
            listed.append(m.group(2))
    assert sorted(listed) == sorted(gen.md_url(p) for p in pages())
    assert len(listed) == len(set(listed))


def test_every_link_in_llms_txt_exists_in_the_build(built):
    for url in re.findall(r"\]\((https://[^)]+)\)", (built / "llms.txt").read_text()):
        assert url_to_file(built, url).is_file(), url


def test_the_optional_section_holds_what_an_agent_can_skip():
    sections = dict(gen.sections())
    skipped = {p for _t, p in sections["Optional"]}
    assert {"brand/README.md", "explanation/third-party.md"} <= skipped
    newest, *older = [p for p in pages() if p.startswith("releases/")]
    assert set(older) <= skipped and newest not in skipped
    assert not {p for name, rows in sections.items() if name != "Optional" for _t, p in rows} & skipped


def test_the_output_is_the_same_every_time(tmp_path):
    gen.build(tmp_path / "a")
    gen.build(tmp_path / "b")
    first = sorted(p.relative_to(tmp_path / "a") for p in (tmp_path / "a").rglob("*") if p.is_file())
    assert first == sorted(p.relative_to(tmp_path / "b") for p in (tmp_path / "b").rglob("*") if p.is_file())
    for rel in first:
        assert (tmp_path / "a" / rel).read_bytes() == (tmp_path / "b" / rel).read_bytes(), rel


def test_every_page_has_a_description_that_is_one_line():
    for page in pages():
        text = gen.describe((DOCS / page).read_text())
        assert text and "\n" not in text and len(text) <= gen.MAX_DESCRIPTION + 1, page


@pytest.mark.parametrize("text, want", [
    ("# T\n\nFirst one. Second one.\n", "First one."),
    ("# T\n\nUse it, e.g. like this. Then more.\n", "Use it, e.g. like this."),
    ("# T\n\n**Install it first.** The rest.\n\nThe real start. More.\n", "The real start."),
    ("# T\n\nIt has a [link](x.md) and `code`.\n", "It has a link and `code`."),
    ("# T\n\n<!-- a\n comment -->\n\n![pic](x.png)\n\n| a | b |\n|---|---|\n\nAfter the table.\n", "After the table."),
    ("# T\n\nWhat it never does:\n\n- one\n  continued\n", "What it never does"),
    ("# T\n\n## H\n\n- item\n  more\n\nProse after the list.\n", "Prose after the list."),
    ("# T\n\n<div class=\"admonition abstract\" markdown>\n<p class=\"admonition-title\"><strong>In short</strong></p>\n\nInside the note. Next.\n\n</div>\n", "Inside the note."),
    ("# T\n\nUse <host> here.\n", "Use <host> here."),
])
def test_describe_takes_the_first_sentence_of_the_first_prose(text, want):
    assert gen.describe(text) == want


def test_a_long_first_sentence_is_cut_at_a_word():
    text = "# T\n\n" + "word " * 80 + ".\n"
    out = gen.describe(text)
    assert out.endswith("…") and len(out) <= gen.MAX_DESCRIPTION + 1 and " …" not in out


def test_a_page_without_prose_has_its_title_only():
    assert gen.describe("# T\n\n| a |\n|---|\n") == ""


# --- the markdown pages --------------------------------------------------------------------------------------------

def test_the_markdown_set_is_the_navigations_and_nothing_else(built):
    found = sorted(p.relative_to(built / "docs").as_posix() for p in (built / "docs").rglob("*.md"))
    assert found == sorted(gen.md_path(p) for p in pages())


def test_a_pages_markdown_sits_in_its_html_directory():
    assert gen.md_path("index.md") == "index.md"
    assert gen.md_path("guides/mcp.md") == "guides/mcp/index.md"
    assert gen.md_path("brand/README.md") == "brand/index.md"
    assert gen.md_url("guides/mcp.md") == "https://swirlgate.org/docs/guides/mcp/index.md"


def test_every_link_and_picture_in_the_markdown_resolves(built):
    link = re.compile(r"\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)|(?:src|href)=\"([^\"]+)\"")
    for md in sorted((built / "docs").rglob("*.md")):
        body = re.sub(r"```.*?```", "", md.read_text(), flags=re.S)
        body = re.sub(r"`[^`\n]*`", "", body)
        for m in link.finditer(body):
            target = m.group(1) or m.group(2)
            if target.startswith(("#", "mailto:")) or re.match(r"https?://(?!swirlgate\.org/)", target):
                continue
            where = f"{md.relative_to(built)}: {target}"
            path = target.split("#")[0]
            if path.startswith("https://swirlgate.org/docs/"):         # a picture or a download: in docs/
                rel = path[len("https://swirlgate.org/docs/"):]
                assert (built / "docs" / rel).is_file() or (DOCS / rel).is_file() or rel.endswith("/") or not rel, where
            elif path == "https://swirlgate.org/llms.txt":
                assert (built / "llms.txt").is_file(), where
            elif path:
                assert not path.startswith(("/", "https://")), where
                assert (md.parent / path).resolve().is_file(), where
                assert path.endswith("index.md"), where


def test_pictures_are_absolute_and_the_dark_copies_are_gone(built):
    for md in (built / "docs").rglob("*.md"):
        text = md.read_text()
        assert "gh-dark-mode-only" not in text and "gh-light-mode-only" not in text, md
        for target in re.findall(r"!\[[^\]]*\]\(([^)\s]+)\)", re.sub(r"```.*?```", "", text, flags=re.S)):
            assert target.startswith("https://"), f"{md}: {target}"


def test_the_markdown_is_the_page_with_its_links_made_to_work(built):
    text = (built / "docs/guides/mcp-quick/index.md").read_text()
    assert text.startswith("# Models and agents (MCP): quick start")
    assert "[full guide](../mcp/index.md)" in text
    assert "(https://swirlgate.org/docs/images/console/mcp-tokens.png)" in text
    assert "<div class=\"admonition abstract\" markdown>" in text and "!!!" not in text


def test_a_generated_page_has_no_generator_banner(built):
    for rel in ("reference/cli", "reference/configuration", "reference/doctor"):
        assert not (built / "docs" / rel / "index.md").read_text().startswith("<!--")


def test_a_link_to_a_page_outside_the_navigation_goes_to_its_html():
    published = frozenset(pages())
    out = gen._rewrite_target("guides/mcp.md", "../unlisted.md#x", published)
    assert out == "https://swirlgate.org/docs/unlisted/#x"
    assert gen._rewrite_target("guides/mcp.md", "https://example.org/a.md", published) == "https://example.org/a.md"
    assert gen._rewrite_target("guides/mcp.md", "#groups", published) == "#groups"


def test_code_is_left_as_written(tmp_path):
    root = tmp_path / "r"
    (root / "docs").mkdir(parents=True)
    (root / "docs" / "a.md").write_text("# A\n\n`[x](b.md)` and [y](b.md)\n\n```\n[z](b.md)\n```\n")
    out = gen.markdown_for("a.md", frozenset({"a.md", "b.md"}), root)
    assert "`[x](b.md)`" in out and "[y](../b/index.md)" in out and "[z](b.md)" in out


# --- the build and the headers -------------------------------------------------------------------------------------

def test_the_build_runs_the_generator_after_the_docs_are_in_public():
    assert SCRIPT.index("cp -r site public/docs") < SCRIPT.index("tools/gen_llms.py public")


def test_the_headers_give_the_text_files_their_content_type():
    blocks = header_blocks()
    assert "Content-Type: text/plain; charset=utf-8" in blocks["/llms.txt"]
    assert not [k for k in blocks if k.endswith("*.md") or k == "/docs/*"]     # no pattern: it would label the 404 too


def test_the_built_headers_label_each_markdown_page_by_name_and_nothing_else(built):
    rules = {}
    key = None
    for line in (built / "_headers").read_text().splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        if not line[0].isspace():
            key = line.strip()
            rules[key] = []
        else:
            rules[key].append(line.strip())
    on_disk = {"/" + p.relative_to(built).as_posix() for p in (built / "docs").rglob("*.md")}
    labelled = {k for k, v in rules.items() if "Content-Type: text/markdown; charset=utf-8" in v}
    assert labelled == on_disk and on_disk
    assert not [k for k in rules if "*" in k and "markdown" in " ".join(rules[k])]
    assert gen._headers_rules((built / "_headers").read_text()) <= gen.HEADERS_MAX_RULES


def test_too_many_markdown_pages_for_the_hosts_rule_limit_fail_the_build(tmp_path):
    (tmp_path / "_headers").write_text("/\n  X: y\n")
    with pytest.raises(SystemExit, match="Cloudflare Pages"):
        gen.add_markdown_headers(tmp_path, [f"p{i}.md" for i in range(gen.HEADERS_MAX_RULES)])


def test_the_markdown_rules_are_written_again_not_added_twice(tmp_path):
    (tmp_path / "_headers").write_text("/\n  X: y\n")
    gen.add_markdown_headers(tmp_path, ["guides/mcp.md"])
    once = (tmp_path / "_headers").read_text()
    gen.add_markdown_headers(tmp_path, ["guides/mcp.md"])
    assert (tmp_path / "_headers").read_text() == once and once.count("text/markdown") == 1


def test_robots_txt_does_not_mention_llms_txt():
    assert "llms" not in (ROOT / "website" / "robots.txt").read_text()


def test_every_page_of_the_site_names_its_markdown_form(built_docs):
    config = tomllib.loads((ROOT / "zensical.toml").read_text())["project"]
    theme = ROOT / config["theme"]["custom_dir"] / "main.html"
    text = theme.read_text()
    assert 'rel="alternate" type="text/markdown"' in text and '{{ page.canonical_url }}index.md' in text
    page = (built_docs / "guides" / "mcp" / "index.html").read_text()
    assert 'rel="alternate" type="text/markdown" href="https://swirlgate.org/docs/guides/mcp/index.md"' in page


def test_the_box_build_does_not_carry_the_markdown_hook():
    box_spec = importlib.util.spec_from_file_location("docs_box", ROOT / "tools" / "docs_box.py")
    docs_box = importlib.util.module_from_spec(box_spec)
    box_spec.loader.exec_module(docs_box)
    box = tomllib.loads(docs_box.derive((ROOT / "zensical.toml").read_text()))
    assert "custom_dir" not in box["project"]["theme"]


# --- the page "For AI agents" --------------------------------------------------------------------------------------

def test_the_agents_page_is_in_the_navigation_under_models_and_agents():
    entries = gen.nav_entries()
    assert [(t, title) for t, title, p in entries if p == "guides/agents.md"] == [(("Guides", "Models and agents (MCP)"),
                                                                                   "For AI agents")]
    assert "guides/agents.md" in {p for _t, p in dict(gen.sections())["Models and agents (MCP)"]}


def test_the_agents_page_is_linked_from_the_guide_the_readme_and_the_landing_page():
    assert "(agents.md)" in (DOCS / "guides" / "mcp.md").read_text()
    readme = (ROOT / "README.md").read_text()
    assert readme.count("docs/guides/agents.md") == 2
    landing = (ROOT / "website" / "index.html").read_text()
    assert 'href="docs/guides/agents/"' in landing
    assert "<script" not in landing.split('href="docs/guides/agents/"')[0].rsplit("<dd>", 1)[1]


def test_the_agents_page_points_to_the_text_forms_and_to_the_contributors_files():
    text = (DOCS / "guides" / "agents.md").read_text()
    for want in ("https://swirlgate.org/llms.txt", "index.md", "AGENTS.md", "CONTRIBUTING.md", "mcp-quick.md", "(mcp.md#groups)"):
        assert want in text, want


def test_the_agents_page_says_what_a_token_can_never_have():
    text = (DOCS / "guides" / "agents.md").read_text()
    never = {"notify", "propose", "maintain", "block", "isolate", "brain"}
    for group in never:
        assert not any(group in groups for groups in mcp_tokens.SCOPE_GROUPS.values())
    for group in ("notify", "propose", "maintain", "block", "isolate"):
        assert f"`{group}`" in text
    for scope in mcp_tokens.SCOPES:
        assert f"| `{scope}` |" in text


@pytest.mark.parametrize("scope", mcp_tokens.SCOPES)
def test_every_tool_a_token_can_call_only_reads(scope):
    client = mcp_tokens.Client(1, "t", scope)
    tools = mcp.tools_for(client)
    assert tools and all(not t.writes and t.annotations["readOnlyHint"] is True for t in tools)
