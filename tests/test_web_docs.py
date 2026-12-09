"""/docs: the documentation site, served by the console without a sign-in, with its own CSP.

The console's pages allow no inline script or style; the docs allow 'self' plus the hashes of the
inline scripts and styles the build listed (tools/docs_csp.py), and nothing else.
"""
import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from swirlgate.web.app import SECURITY_HEADERS, create_app, docs_csp  # noqa: E402
from swirlgate.web.staging import Staging  # noqa: E402


def site(tmp_path):
    d = tmp_path / "docs"
    (d / "guides" / "uplink").mkdir(parents=True)
    (d / "index.html").write_text("<!doctype html><title>swirlgate</title><p>Docs home</p>")
    (d / "guides" / "uplink" / "index.html").write_text("<p>Internet uplink</p>")
    (d / "csp-hashes.txt").write_text("sha256-AAAA\nsha256-BBBB\n")
    (d / "csp-style-hashes.txt").write_text("sha256-CCCC\n")
    return d


def client(tmp_path, docs_dir):
    running = tmp_path / "etc/swirlgate.toml"
    running.parent.mkdir(exist_ok=True)
    running.write_text("")
    app = create_app(tmp_path / "console", Staging(tmp_path / "console", running=running),
                     sys_root=tmp_path, docs_dir=docs_dir)
    return TestClient(app, base_url="https://swirlgate.test")


def test_docs_are_served_without_signing_in(tmp_path):
    c = client(tmp_path, site(tmp_path))
    r = c.get("/docs/")
    assert r.status_code == 200 and "Docs home" in r.text
    assert "Internet uplink" in c.get("/docs/guides/uplink/").text


def test_docs_get_their_own_csp_with_exactly_the_listed_hashes(tmp_path):
    c = client(tmp_path, site(tmp_path))
    csp = c.get("/docs/").headers["content-security-policy"]
    assert "script-src 'self' 'sha256-AAAA' 'sha256-BBBB';" in csp
    assert "style-src 'self' 'sha256-CCCC';" in csp
    assert "unsafe-inline" not in csp and "frame-ancestors 'none'" in csp


def test_the_console_pages_keep_the_strict_policy(tmp_path):
    c = client(tmp_path, site(tmp_path))
    r = c.get("/login")
    assert r.headers["content-security-policy"] == SECURITY_HEADERS["Content-Security-Policy"]
    assert "script-src" not in r.headers["content-security-policy"]


def test_no_path_outside_the_docs_is_served(tmp_path):
    d = site(tmp_path)
    (tmp_path / "secret.txt").write_text("nope")
    c = client(tmp_path, d)
    r = c.get("/docs/../secret.txt")
    assert "nope" not in r.text


def test_a_box_without_docs_says_so(tmp_path):
    c = client(tmp_path, tmp_path / "missing")
    r = c.get("/docs/")
    assert r.status_code == 404 and "not installed" in r.text


def test_a_missing_hash_file_means_no_inline_script(tmp_path):
    csp = docs_csp(tmp_path / "nowhere")
    assert "script-src 'self';" in csp and "style-src 'self';" in csp
