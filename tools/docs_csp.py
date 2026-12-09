"""List the hashes of the inline scripts and styles in a built docs site.

site/csp-hashes.txt holds the inline <script> blocks of the pages; site/csp-style-hashes.txt the
stylesheets the theme's bundle puts inline at run time (Zensical draws the search dialog in a shadow
root with a <style> made from a string in the bundle). The console serves the docs with
`script-src 'self'` and `style-src 'self'` plus exactly these hashes (swirlgate/web/app.py docs_csp),
so the theme's own inline code runs and nothing else inline can. Run after `zensical build` (make
docs does).

A bundle that makes a <style> this script cannot read fails the build: the search would otherwise
ship unstyled, and only a browser would notice.
"""
from __future__ import annotations

import base64
import hashlib
import re
import sys
from pathlib import Path

SCRIPT = re.compile(r"<script>(.*?)</script>", re.S)
# C("style",{},Tc.toString()) — the bundle's element helper, with a stylesheet held in a variable
STYLE_CALL = re.compile(r'\("style",\{\},([A-Za-z_$][\w$]*)(?:\.toString\(\))?\)')
STYLE_MENTION = re.compile(r'\("style",')


def _sha(text: str) -> str:
    return "sha256-" + base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode()


def hashes(site: Path) -> list[str]:
    out = set()
    for page in site.rglob("*.html"):
        for m in SCRIPT.finditer(page.read_text(encoding="utf-8")):
            out.add(_sha(m.group(1)))
    return sorted(out)


def style_hashes(site: Path) -> list[str]:
    out = set()
    for bundle in (site / "assets" / "javascripts").glob("bundle.*.js"):
        js = bundle.read_text(encoding="utf-8")
        names = STYLE_CALL.findall(js)
        if len(names) != len(STYLE_MENTION.findall(js)):
            raise SystemExit(f"{bundle.name}: an inline <style> not made from a plain variable")
        for name in names:
            lit = re.search(r"[,;\s]" + re.escape(name) + r"""=(['"`])((?:(?!\1)[^\\])*)\1""", js)
            if not lit:
                raise SystemExit(f"{bundle.name}: the stylesheet {name} is not a plain string literal")
            out.add(_sha(lit.group(2)))
    return sorted(out)


def main(argv: list[str]) -> int:
    site = Path(argv[1] if len(argv) > 1 else "site")
    scripts, styles = hashes(site), style_hashes(site)
    (site / "csp-hashes.txt").write_text("".join(h + "\n" for h in scripts))
    (site / "csp-style-hashes.txt").write_text("".join(h + "\n" for h in styles))
    print(f"{len(scripts)} inline script and {len(styles)} inline style hashes → {site}/csp-*.txt")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
