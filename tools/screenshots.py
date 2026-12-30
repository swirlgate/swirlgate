#!/usr/bin/env python3
"""Console screenshots for the documentation, taken with Playwright from a running console
— a test box, never a real one: its example networks are what the pictures show.

USER is a console account whose appearance is Auto (the browser's scheme decides): a throwaway admin
is best, so the box's own `admin` is left alone. Needs `pip install playwright` and its Chromium.
1280x860, two pictures per page: NAME.png (light) and NAME-dark.png (dark); the docs show the one
that matches the reader's theme (`#gh-light-mode-only` / `#gh-dark-mode-only`, which GitHub and the docs theme both follow).

  SHOTS_PASSWORD=... python3 tools/screenshots.py https://HOST:8443 USER [docs/images/console]"""
import argparse
import os
import sys
from pathlib import Path

USAGE = (__doc__ or "").strip().splitlines()[-1].strip()

parser = argparse.ArgumentParser(
    prog="tools/screenshots.py",
    usage=USAGE,
)
parser.add_argument("base", help="Console base URL, e.g. https://HOST:8443")
parser.add_argument("user", help="Console username")
parser.add_argument("out", nargs="?", default="docs/images/console", help="Output directory")
args = parser.parse_args()

pw = os.environ.get("SHOTS_PASSWORD")
if not pw:
    print(f"error: SHOTS_PASSWORD environment variable is required\nusage: {USAGE}", file=sys.stderr)
    sys.exit(2)

from playwright.sync_api import sync_playwright  # noqa: E402

base, user = args.base, args.user
out = Path(args.out)
out.mkdir(parents=True, exist_ok=True)
PAGES = {"status": "/", "networks": "/networks", "firewall": "/firewall", "dns": "/dns",
         "adblock": "/adblock", "adblock-policy-edit": "/adblock?edit=kids",
         "multiwan": "/multiwan", "upnp": "/upnp", "ddns": "/ddns", "canary": "/firewall/canary",
         "sqm": "/networks/sqm", "wireguard": "/wireguard", "changes": "/changes", "updates": "/updates",
         "snapshots": "/snapshots", "wizard": "/welcome/3", "feeds": "/firewall/feeds", "brain": "/brain",
         "mcp-tokens": "/mcp-tokens", "notifications": "/notifications", "actions": "/firewall/actions",
         "crowdsec": "/crowdsec", "certificate": "/certificate", "logs": "/logs",
         "suricata": "/suricata", "zeek": "/zeek", "health": "/health", "devices": "/devices",
         "brain-model": "/brain/model", "brain-permissions": "/brain/permissions"}
# Pictures of a part further down a page: name -> the heading scrolled to the top (DOCS_SCROLL in tools/devserver.py).
SCROLL = {"adblock-policy-edit": "h2:text-is('Policies')", "upnp": "h2:text-is('Open mappings')"}
# The same list as DOCS_PAGES in tools/devserver.py (tests/test_devserver.py checks it). countries.png
# is not in it: a test console blocks no country, and an empty list shows nothing; tools/website-shots.py
# takes it from the demo console, which blocks "RU CN KP".
with sync_playwright() as p:
    b = p.chromium.launch()
    for scheme, suffix in (("light", ""), ("dark", "-dark")):
        ctx = b.new_context(ignore_https_errors=True, viewport={"width": 1280, "height": 860},
                            color_scheme=scheme, device_scale_factor=1)
        pg = ctx.new_page()
        pg.goto(base + "/login"); pg.fill("input[name=username]", user); pg.fill("input[name=password]", pw)
        pg.click("form button"); pg.wait_for_load_state("networkidle")
        for name, path in PAGES.items():
            r = pg.goto(base + path); pg.wait_for_load_state("networkidle")
            h1 = pg.locator("h1").first.inner_text() if pg.locator("h1").count() else "?"
            if name in SCROLL:
                pg.locator(SCROLL[name]).first.evaluate(
                    "e => window.scrollTo(0, e.getBoundingClientRect().top + scrollY - 84)")
                pg.wait_for_timeout(150)
            pg.screenshot(path=str(out / f"{name}{suffix}.png"))
            print(scheme, name, r.status, h1)
        ctx.close()
    b.close()
