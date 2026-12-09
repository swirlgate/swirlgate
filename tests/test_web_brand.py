"""The Swirlgate mark in the console: the static copy and the favicon.

docs/brand/swirlgate-mark.svg is copied byte for byte into the package's static folder (a drift
test so the two never diverge), the file is served as image/svg+xml, and every page built on
base.html — the status page and the pages reached before signing in — carries the favicon link
in its <head>. The header and form marks are tests/test_web_brand_mark.py.
"""
import os
from pathlib import Path

import pytest

if os.environ.get("SWIRLGATE_REQUIRE_WEB"):
    import fastapi  # noqa: F401  (WEB=1: a missing console dependency is a failure, not a skip)
else:
    pytest.importorskip("fastapi")

from tests.web_util import env  # noqa: E402,F401

ROOT = Path(__file__).resolve().parent.parent
BRAND = ROOT / "docs" / "brand" / "swirlgate-mark.svg"
STATIC = ROOT / "swirlgate" / "web" / "static" / "brand" / "swirlgate-mark.svg"

ICON_LINK = '<link rel="icon" type="image/svg+xml" href="/static/brand/swirlgate-mark.svg">'


def test_static_copy_matches_the_brand_folder():
    """The console's copy is byte for byte the mark in docs/brand; no drift."""
    assert STATIC.read_bytes() == BRAND.read_bytes()


def test_mark_is_served_as_svg(env):
    """The favicon link points at /static, so the file must be served with its real type."""
    client, *_ = env
    r = client.get("/static/brand/swirlgate-mark.svg")
    assert r.status_code == 200
    assert r.headers["content-type"] == "image/svg+xml"
    assert r.content == BRAND.read_bytes()


def test_status_page_head_has_the_icon_link(env):
    """The tab shows the mark on every page; base.html's <head> carries the link."""
    client, *_ = env
    page = client.get("/").text
    head = page.split("</head>")[0]
    assert ICON_LINK in head


def test_sign_in_head_has_the_icon_link(env):
    """The pages a visitor reaches before signing in extend base.html too, so /login has it."""
    client, csrf, *_ = env
    client.post("/logout", data={"csrf": csrf})
    page = client.get("/login").text
    head = page.split("</head>")[0]
    assert ICON_LINK in head
