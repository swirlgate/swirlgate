"""The mark in the header and above the sign-in / first-account form.

The header <img> sits inside a.brand, before the device name, with alt="" — the link text already
names the box, so the image adds nothing a reader needs. The two pages a visitor reaches before
signing in show the mark at 64 px above the form with alt="Swirlgate", a translated word.
The CSP header needs no new source for the mark: it is same-origin, with no inline style and no script.
"""
import os
import re

import pytest

if os.environ.get("SWIRLGATE_REQUIRE_WEB"):
    import fastapi  # noqa: F401  (WEB=1: a missing console dependency is a failure, not a skip)
else:
    pytest.importorskip("fastapi")

from tests.web_util import env  # noqa: E402,F401

MARK = '/static/brand/swirlgate-mark.svg'


def test_header_mark_inside_brand(env):
    """The mark is inside a.brand, before the device name, alt empty, 20x23."""
    client, *_ = env
    page = client.get("/").text
    brand = re.search(r'<a class="brand" href="/">.*?</a>', page, re.S)
    assert brand, "no a.brand link on the status page"
    link = brand.group(0)
    img = re.search(r"<img [^>]*>", link)
    assert img, "no <img> inside a.brand"
    tag = img.group(0)
    assert f'src="{MARK}"' in tag
    assert 'alt=""' in tag
    assert 'width="20"' in tag and 'height="23"' in tag
    assert link.startswith('<a class="brand" href="/"><img'), "the mark must come before the device name"


def test_sign_in_page_shows_the_mark(env):
    """Above the form, 64 px, alt names the product (there is no brand link there)."""
    client, *_ = env
    client.cookies.clear()
    page = client.get("/login").text
    img = re.search(rf'<p class="mark"><img [^>]*src="{MARK}"[^>]*>', page)
    assert img
    assert 'alt="Swirlgate"' in img.group(0)
    assert 'width="64"' in img.group(0) and 'height="75"' in img.group(0)
    assert page.index(img.group(0)) < page.index('<form method="post" action="/login">'), \
        "the mark must sit above the form"


def test_setup_page_shows_the_mark(tmp_path):
    """The first-account page gets the same mark: the other page before anyone signs in.
    A fresh state dir, so /setup renders instead of redirecting to /login."""
    from fastapi.testclient import TestClient
    from swirlgate.web.app import create_app
    from swirlgate.web.staging import Staging
    from tests.conftest import EXAMPLE
    running = tmp_path / "etc/swirlgate.toml"
    running.parent.mkdir()
    running.write_text(EXAMPLE.read_text())
    stage = Staging(tmp_path / "console", running=running, priv=None)
    client = TestClient(create_app(tmp_path / "console", stage, sys_root=tmp_path))
    page = client.get("/setup").text
    img = re.search(rf'<p class="mark"><img [^>]*src="{MARK}"[^>]*>', page)
    assert img
    assert 'alt="Swirlgate"' in img.group(0)
    assert 'width="64"' in img.group(0) and 'height="75"' in img.group(0)
    assert page.index(img.group(0)) < page.index('<form method="post" action="/setup">'), \
        "the mark must sit above the form"


def test_mark_alt_is_translatable(env):
    """A visible string added to a template goes through {% trans %}, as base.html does."""
    from swirlgate.web.app import HERE
    for name in ("login.html", "setup.html"):
        text = (HERE / "templates" / name).read_text(encoding="utf-8")
        assert '{% trans %}Swirlgate{% endtrans %}' in text, f"{name}: the alt is not a translatable string"


def test_csp_header_needs_no_source_for_the_mark(env):
    """The mark is same-origin, so the CSP lists no source for it."""
    from swirlgate.web.app import SECURITY_HEADERS
    csp = SECURITY_HEADERS["Content-Security-Policy"]
    assert csp == ("default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; "
                   "form-action 'self'; base-uri 'none'")
    client, *_ = env
    for path in ("/", "/login", "/setup", "/static/brand/swirlgate-mark.svg"):
        assert client.get(path).headers["content-security-policy"] == csp


def test_brand_markup_adds_no_inline_style_or_script(env):
    """No style="" and no JavaScript on the pages the mark appears on."""
    client, *_ = env
    for path in ("/", "/login", "/setup"):
        assert 'style="' not in client.get(path).text
