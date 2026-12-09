"""tools/docs_csp.py: the hashes of the docs' inline scripts and of the stylesheet the theme's
bundle puts inline (the search dialog), so the console's docs CSP allows exactly those."""
import base64
import hashlib
import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("docs_csp", ROOT / "tools" / "docs_csp.py")
docs_csp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(docs_csp)


def sha(text):
    return "sha256-" + base64.b64encode(hashlib.sha256(text.encode()).digest()).decode()


def site(tmp_path, bundle):
    js = tmp_path / "assets" / "javascripts"
    js.mkdir(parents=True)
    (js / "bundle.abc.min.js").write_text(bundle)
    (tmp_path / "index.html").write_text("<script>var a=1</script><script src=x.js></script>"
                                         '<script type="application/json">{}</script>')
    return tmp_path


def test_inline_scripts_and_the_bundle_stylesheet_are_hashed(tmp_path):
    s = site(tmp_path, "var x=1, Tc='.m{color:red}';o.appendChild(C(\"style\",{},Tc.toString()))")
    assert docs_csp.hashes(s) == [sha("var a=1")]
    assert docs_csp.style_hashes(s) == [sha(".m{color:red}")]
    assert docs_csp.main(["docs_csp", str(s)]) == 0
    assert (s / "csp-style-hashes.txt").read_text() == sha(".m{color:red}") + "\n"


def test_a_bundle_without_an_inline_style_needs_no_hash(tmp_path):
    assert docs_csp.style_hashes(site(tmp_path, "var x=1")) == []


def test_a_stylesheet_it_cannot_read_fails_the_build(tmp_path):
    s = site(tmp_path, "o.appendChild(C(\"style\",{},make()))")
    with pytest.raises(SystemExit):
        docs_csp.style_hashes(s)
    s2 = site(tmp_path / "b", "var Tc=load();o.appendChild(C(\"style\",{},Tc.toString()))")
    with pytest.raises(SystemExit):
        docs_csp.style_hashes(s2)
