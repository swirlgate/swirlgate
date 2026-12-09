"""The documentation as text for agents on the public site: /llms.txt and a markdown copy of every page.

Run by tools/build-website.sh after the docs build, into public/. Output is a function of docs/, zensical.toml and
website/index.html only: the same tree gives the same bytes.

The markdown of a page is published inside the page's own directory: the HTML of docs/guides/mcp.md is
/docs/guides/mcp/ and its markdown is /docs/guides/mcp/index.md. The shape is the one the documentation toolchain's own
llms.txt support writes, it is derived from the page's address alone (so the page's head can name it:
tools/docs-theme/main.html), and a static host serves it as it is. Relative links between pages are rewritten to the
other page's `index.md`; links to anything that is not another published page (pictures, downloads, a page outside the
navigation) become absolute addresses on the site. The set of pages is the navigation's: nothing the HTML site does
not publish is published.

/llms.txt follows the llms.txt convention (https://llmstxt.org): an H1, a blockquote summary, then H2 sections with
one link per line. Sections follow the navigation; a page's description is the first sentence of its first
paragraph of prose.
"""
from __future__ import annotations

import posixpath
import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SITE = "https://swirlgate.org"
DOCS_URL = f"{SITE}/docs"
REPO_BLOB = "https://github.com/swirlgate/swirlgate/blob/main"

# Sub-groups of "Guides" that are sections of their own in llms.txt.
OWN_SECTIONS = ("Models and agents (MCP)", "The brain")
# What an agent can skip. Release notes after the newest are added by `sections`.
OPTIONAL_PAGES = ("brand/README.md", "explanation/third-party.md")
SECTION_NAMES = {"Get started": "Start here"}
MAX_DESCRIPTION = 200
MIN_CLAUSE = 80          # a description cut at a clause end keeps at least this much


# --- the navigation ---------------------------------------------------------------------------------------------

def _entries(nav: list, trail: tuple[str, ...] = ()):
    """(trail of group titles, title, page) for every leaf of the navigation, in order."""
    for item in nav:
        for title, target in item.items():
            if isinstance(target, list):
                yield from _entries(target, trail + (title,))
            else:
                yield trail, title, target


def nav_entries(root: Path = ROOT) -> list[tuple[tuple[str, ...], str, str]]:
    nav = tomllib.loads((root / "zensical.toml").read_text())["project"]["nav"]
    return list(_entries(nav))


def nav_pages(root: Path = ROOT) -> list[str]:
    return [page for _trail, _title, page in nav_entries(root)]


# --- one page as markdown -----------------------------------------------------------------------------------------

def html_url(page: str) -> str:
    """Where the HTML of a docs page is (the site builds every page into a directory)."""
    folder, name = posixpath.split(page[:-3])
    stem = folder if name in ("index", "README") else posixpath.join(folder, name)
    return f"{DOCS_URL}/{stem}/" if stem else f"{DOCS_URL}/"


def md_path(page: str) -> str:
    """Where the markdown of a docs page is, relative to /docs/."""
    return posixpath.join(html_url(page)[len(DOCS_URL) + 1:], "index.md")


def md_url(page: str) -> str:
    return f"{DOCS_URL}/{md_path(page)}"


def _rewrite_target(page: str, target: str, published: frozenset[str]) -> str:
    """One link target of `page`, as it must read from the published copy."""
    if re.match(r"^([a-z][a-z0-9+.-]*:|//|/|#)", target, re.I):
        return target
    path, hash_, frag = target.partition("#")
    if not path:
        return target
    resolved = posixpath.normpath(posixpath.join(posixpath.dirname(page), path))
    if resolved.startswith(".."):                       # a file of the repository, not of the docs
        return f"{REPO_BLOB}/{posixpath.normpath(posixpath.join('docs', posixpath.dirname(page), path))}" \
               + (hash_ + frag if hash_ else "")
    if resolved in published:
        there = posixpath.relpath(md_path(resolved), posixpath.dirname(md_path(page)))
        return there + (hash_ + frag if hash_ else "")
    if resolved.endswith(".md"):                         # a page the site has as HTML only
        return html_url(resolved) + (hash_ + frag if hash_ else "")
    return f"{DOCS_URL}/{resolved}" + (hash_ + frag if hash_ else "")


_MD_LINK = re.compile(r"(\]\()([^)\s]+)((?:\s+\"[^\"]*\")?\))")
_HTML_ATTR = re.compile(r"""\b((?:src|href)=")([^"]+)(")""")
_DARK_PICTURE = re.compile(r"!\[[^\]\n]*\]\([^)\n]*#gh-dark-mode-only\)")


def _rewrite_line(page: str, line: str, published: frozenset[str]) -> str:
    def md(m: re.Match) -> str:
        return m.group(1) + _rewrite_target(page, m.group(2), published) + m.group(3)

    def attr(m: re.Match) -> str:
        return m.group(1) + _rewrite_target(page, m.group(2), published) + m.group(3)

    parts = line.split("`")                              # code spans stay as written
    for i in range(0, len(parts), 2):
        parts[i] = _HTML_ATTR.sub(attr, _MD_LINK.sub(md, parts[i]))
    return "`".join(parts)


def markdown_for(page: str, published: frozenset[str], root: Path = ROOT) -> str:
    """The page as a reader of the HTML sees it, as markdown: the generated-file banner is left off, the dark
    copy of each picture is left out (the light one stays, without its theme marker), and links are made to work from
    /docs/<page>."""
    text = (root / "docs" / page).read_text()
    text = re.sub(r"\A<!--.*?-->\s*", "", text, count=1, flags=re.S)
    out, fenced = [], False
    for line in text.splitlines():
        if line.lstrip().startswith("```"):
            fenced = not fenced
            out.append(line)
            continue
        if fenced:
            out.append(line)
            continue
        light = _DARK_PICTURE.sub("", line)
        if light != line and not light.strip():
            continue
        out.append(_rewrite_line(page, light.replace("#gh-light-mode-only", ""), published))
    return "\n".join(out) + "\n"


# --- a page's description -----------------------------------------------------------------------------------------

def _plain(text: str) -> str:
    text = re.sub(r"!\[[^\]]*\]\([^)]*\)", "", text)
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"</?(?:div|p|br|img|a|strong|em|b|i|span|small|code|details|summary)\b[^>]*>", "", text)
    text = re.sub(r"(\*\*|__)(.+?)\1", r"\2", text)
    text = re.sub(r"(?<![\w*])\*(?!\s)(.+?)(?<!\s)\*(?![\w*])", r"\1", text)
    return " ".join(text.split())


def _first_sentence(text: str) -> str:
    for m in re.finditer(r"[.!?](?:\*\*)?(?=\s|$)", text):
        before = text[: m.end()]
        if re.search(r"(?:\be\.g|\bi\.e|\betc|\bvs)\.$", before):
            continue
        return before
    return text


def _shorten(sentence: str) -> str:
    """A sentence longer than MAX_DESCRIPTION, cut where a reader can stop: at the last clause end (a comma, semicolon,
    colon or dash) outside parentheses and code spans, when that keeps at least MIN_CLAUSE characters, else at the
    last word outside them. Never inside an open parenthesis or backtick."""
    if len(sentence) <= MAX_DESCRIPTION:
        return sentence
    depth, code, clause, word = 0, False, None, None
    for i, ch in enumerate(sentence[:MAX_DESCRIPTION + 1]):
        if ch == "`":
            code = not code
        elif code:
            continue
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        elif depth == 0 and i <= MAX_DESCRIPTION:
            if ch in ",;:" and sentence[i + 1: i + 2] == " ":
                clause = i
            elif ch == " " and sentence[i: i + 3] == " \u2014 ":
                clause = i
            if ch == " ":
                word = i
    cut = clause if clause is not None and clause >= MIN_CLAUSE else word
    if cut is None:
        cut = sentence[:MAX_DESCRIPTION].rfind(" ")
    return sentence[:cut].rstrip(" ,;:\u2014") + "\u2026"


def describe(text: str) -> str:
    """The first sentence of the first paragraph of prose after the page's title. Left out: comments, pictures,
    tables, lists, code, admonition frames and a paragraph that opens with a bold sentence (a notice before the page
    begins). A trailing colon is dropped. Longer than MAX_DESCRIPTION: see _shorten."""
    text = re.sub(r"<!--.*?-->", "", text, flags=re.S)
    paragraph: list[str] = []
    fenced = skipping = False
    paragraphs: list[str] = []
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("```"):
            fenced = not fenced
            continue
        if fenced:
            continue
        if not line:
            skipping = False
            if paragraph:
                paragraphs.append(" ".join(paragraph))
                paragraph = []
            continue
        if skipping:
            continue
        if not paragraph and re.match(r"(#|<|!\[|\||[-*+]\s|\d+\.\s|\{)", line):
            skipping = True                              # the block (a list, a table) up to the next blank line
            continue
        paragraph.append(line)
    if paragraph:
        paragraphs.append(" ".join(paragraph))
    for p in paragraphs:
        sentence = _first_sentence(p.rstrip(":"))
        if re.fullmatch(r"\*\*[^*]+\*\*", sentence.rstrip(".")) or re.fullmatch(r"\*\*[^*]+\.\*\*", sentence):
            continue
        sentence = _plain(sentence)
        if not sentence:
            continue
        return _shorten(sentence)
    return ""


# --- llms.txt -----------------------------------------------------------------------------------------------------

def _summary(root: Path) -> str:
    landing = (root / "website" / "index.html").read_text()
    meta = re.search(r'<meta name="description" content="([^"]+)"', landing)
    index = (root / "docs" / "index.md").read_text()
    confirm = re.search(r"Every change is applied with a confirm window[^.]*\.", " ".join(index.split()))
    if not meta or not confirm:
        raise SystemExit("gen_llms: the landing page's description or the docs' start page no longer has the "
                         "sentences llms.txt is made from")
    return (f"{meta.group(1).rstrip('.')}. {confirm.group(0)} "
            "Every link below is a page of the documentation as markdown.")


def sections(root: Path = ROOT) -> list[tuple[str, list[tuple[str, str]]]]:
    """[(section title, [(link title, page)])] in llms.txt order: the navigation's, with the MCP and brain pages
    as sections of their own and what an agent can skip last."""
    entries = nav_entries(root)
    releases = [p for _t, _n, p in entries if p.startswith("releases/")]
    optional = list(OPTIONAL_PAGES) + releases[1:]
    out: dict[str, list[tuple[str, str]]] = {}
    for trail, title, page in entries:
        if page in optional:
            continue
        top = trail[0] if trail else "Get started"
        if top == "Guides" and len(trail) > 1 and trail[1] in OWN_SECTIONS:
            section = trail[1]
        else:
            section = SECTION_NAMES.get(top, top)
        group = trail[1:]
        out.setdefault(section, []).append((": ".join((group[-1], title)) if group else title, page))
    titles = {p: (": ".join((trail[-1], title)) if len(trail) > 1 else title) for trail, title, p in entries}
    out["Optional"] = [(titles[p], p) for p in optional]
    return list(out.items())


def llms_text(root: Path = ROOT) -> str:
    lines = ["# swirlgate", "", "> " + _summary(root), ""]
    for section, pages in sections(root):
        lines += [f"## {section}", ""]
        for title, page in pages:
            description = describe((root / "docs" / page).read_text())
            lines.append(f"- [{title}]({md_url(page)})" + (f": {description}" if description else ""))
        lines.append("")
    return "\n".join(lines)


def build(public: Path, root: Path = ROOT) -> int:
    """Write llms.txt and the markdown pages into the built site `public`; the number of pages."""
    published = frozenset(nav_pages(root))
    public.mkdir(parents=True, exist_ok=True)
    (public / "llms.txt").write_text(llms_text(root))
    for page in sorted(published):
        dest = public / "docs" / md_path(page)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(markdown_for(page, published, root))
    return len(published)


def main(argv: list[str]) -> int:
    public = Path(argv[1] if len(argv) > 1 else "public")
    n = build(public)
    print(f"llms.txt and {n} markdown pages → {public}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
