#!/bin/sh
# swirlgate.org: the landing page at the root, the docs site (make docs) under /docs.
# Output: public/ (with a root 404.html, robots.txt, sitemap.xml and .well-known/security.txt) — a static tree for Cloudflare Pages. Brand files and the console screenshots
# are copied from docs/, so there is one copy of each in the repo.
#
# The landing page (website/index.html) is dark only, with motion (reveal on scroll, a ticker, a tilting
# screen). The rules: no framework, nothing from another host, no inline style or script (the
# Content-Security-Policy in website/_headers), one font file served from this site (Montserrat for headings).
# The console tour keeps its own style.css and theme.js (light and dark).
set -eu
cd "$(dirname "$0")/.."

make docs

rm -rf public
mkdir -p public/assets/brand public/assets/console
cp website/_headers public/
cp website/index.html public/
# style.css and theme.js are the console tour's; v2.css and v2.js the landing page's
cp website/assets/style.css website/assets/theme.js website/assets/og-cover.png public/assets/
cp website/assets/v2.css website/assets/v2.js public/assets/
# the one font file and its licence (SIL OFL 1.1 asks that the licence travels with the font)
cp website/assets/montserrat-600-800.woff2 website/assets/OFL-Montserrat.txt public/assets/
cp -r website/console public/console
cp docs/brand/swirlgate-mark.svg public/assets/brand/
# The horizontal logos carry their own background rectangle; the header has its own colour.
for s in dark light; do
  sed 's|<rect width="760" height="190" fill="#[0-9A-Fa-f]*"/>||' \
    "docs/brand/swirlgate-horizontal-$s.svg" > "public/assets/brand/swirlgate-horizontal-$s.svg"
done
for p in status brain-reports firewall brain changes suricata snapshots; do
  cp "docs/images/console/$p-dark.png" public/assets/console/
done
cp -r site public/docs
# Cloudflare Pages answers an unknown address with the front page and status 200 unless there is a top-level 404.html.
# The docs' own 404 page serves: its links and its stylesheets are absolute, so it works from any path; the headers
# for `/*` carry no Content-Security-Policy, which its inline script would not pass.
cp site/404.html public/404.html
cp website/robots.txt public/robots.txt
# /.well-known/security.txt (RFC 9116) carries the date it is good until, which should be less than a year ahead:
# every build sets it anew. The directory's name starts with a dot, so whatever packs or uploads public/ must not leave dot-names out.
expires=$(date -u -d '+180 days' +%Y-%m-%dT%H:%M:%SZ)
mkdir -p public/.well-known
{ cat website/security.txt.in; printf 'Expires: %s\n' "$expires"; } > public/.well-known/security.txt
# /sitemap.xml: the landing page and the console tour, then every page of the docs' own sitemap (built by zensical from site_url).
{
  printf '<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
  printf '      <url>\n        <loc>https://swirlgate.org/</loc>\n      </url>\n'
  printf '      <url>\n        <loc>https://swirlgate.org/console/</loc>\n      </url>\n'
  sed -n '/<url>/,/<\/url>/p' site/sitemap.xml
  printf '</urlset>\n'
} > public/sitemap.xml
# /llms.txt and every docs page as markdown (/docs/<page>/index.md), for agents
.venv/bin/python tools/gen_llms.py public

echo "public/ ready: $(du -sh public | cut -f1)"
