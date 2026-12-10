"""The public site's root carries a 404 page, a robots.txt and a sitemap, and the headers leave the 404 page's inline script alone."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = (ROOT / "tools" / "build-website.sh").read_text()


def header_blocks():
    """`_headers` as {path pattern: [header lines]}."""
    out, key = {}, None
    for line in (ROOT / "website" / "_headers").read_text().splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line[0].isspace():
            key = line.strip()
            out[key] = []
        else:
            out[key].append(line.strip())
    return out


def test_the_build_copies_the_docs_404_page_to_the_root_after_building_the_docs():
    assert SCRIPT.index("make docs") < SCRIPT.index("cp site/404.html public/404.html")
    assert re.search(r"^cp site/404\.html public/404\.html$", SCRIPT, re.M)


def test_the_build_copies_robots_txt_to_the_root():
    assert re.search(r"^cp website/robots\.txt public/robots\.txt$", SCRIPT, re.M)


def test_robots_txt_allows_everything_signals_all_three_uses_and_names_the_site_sitemap():
    text = (ROOT / "website" / "robots.txt").read_text()
    assert text == "User-agent: *\nContent-Signal: search=yes, ai-input=yes, ai-train=yes\nAllow: /\n\nSitemap: https://swirlgate.org/sitemap.xml\n"


def test_the_404_page_is_under_no_content_security_policy():
    """The docs' 404 page runs the theme's inline scripts: only `/`, `/index.html` and the tour carry a policy."""
    blocks = header_blocks()
    assert not [h for h in blocks.get("/*", []) if h.lower().startswith("content-security-policy")]
    assert "/404.html" not in blocks


def test_the_docs_404_page_works_from_any_path():
    """It is served for an unknown address anywhere, so every link and asset it loads is absolute."""
    page = ROOT / "site" / "404.html"
    if not page.is_file():
        import pytest
        pytest.skip("the docs are not built")
    refs = re.findall(r'(?:href|src)="([^"]*)"', page.read_text())
    assert refs and all(r.startswith(("/", "https://", "#")) for r in refs)


def test_the_build_writes_a_root_sitemap_of_the_landing_page_and_the_docs_pages():
    assert re.search(r"^\} > public/sitemap\.xml$", SCRIPT, re.M)
    assert SCRIPT.index("make docs") < SCRIPT.index("> public/sitemap.xml")
    assert "<loc>https://swirlgate.org/</loc>" in SCRIPT
    assert "site/sitemap.xml" in SCRIPT


def test_the_built_sitemap_lists_the_front_page_and_only_swirlgate_org_addresses():
    page = ROOT / "public" / "sitemap.xml"
    if not page.is_file():
        import pytest
        pytest.skip("the website is not built")
    locs = re.findall(r"<loc>([^<]+)</loc>", page.read_text())
    assert locs[0] == "https://swirlgate.org/"
    assert len(locs) > 10 and all(u.startswith("https://swirlgate.org/") for u in locs)
    assert len(locs) == len(set(locs))


def test_the_landing_page_links_the_project_mastodon_account_for_verification():
    head = (ROOT / "website" / "index.html").read_text().split("</head>")[0]
    assert '<link rel="me" href="https://mastodon.social/@swirlgate">' in head
