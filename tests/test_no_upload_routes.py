"""The console's body guard refuses multipart bodies because the multipart parser library has open advisories in
Debian. These tests tie the guard to the routes: no route may declare an upload or a multipart form, and no
source file may import the parser or declare an upload type."""
import re
from pathlib import Path

from swirlgate.web.staging import Staging
from fastapi.routing import APIRoute

from tests.web_util import FakePriv  # noqa: F401

ROOT = Path(__file__).resolve().parent.parent

WHAT_TO_DO = ("A console route takes an upload or a multipart body, but the body guard (swirlgate/web/bodyguard.py) "
              "refuses multipart with 415, so the route cannot work, and lifting the guard reopens the parser's "
              "advisories. First check whether the advisories for python-multipart are fixed in Debian. Otherwise "
              "parse the upload without that library, or bound it, and change the guard and this test together.")


def test_the_guard_still_refuses_multipart():
    src = (ROOT / "swirlgate" / "web" / "bodyguard.py").read_text()
    assert 'startswith(b"multipart/")' in src and "415" in src


def test_no_route_declares_an_upload_or_multipart_parameter(tmp_path):
    from swirlgate.web.app import create_app
    app = create_app(tmp_path / "console", Staging(tmp_path / "console", running=tmp_path / "running.toml", priv=FakePriv()),
                     sys_root=tmp_path)
    bad = []
    for route in app.routes:
        if not isinstance(route, APIRoute):
            continue
        dep = route.dependant
        form_params = [*dep.body_params]
        if any(getattr(p.field_info, "media_type", "") == "multipart/form-data" or
               type(p.field_info).__name__ == "File" for p in form_params):
            bad.append(route.path)
        if "multipart/form-data" in str(getattr(route, "body_field", "")) and route.path not in bad:
            bad.append(route.path)
    assert not bad, f"{WHAT_TO_DO} Routes: {bad}"


def test_no_source_file_declares_an_upload_or_imports_the_parser():
    pattern = re.compile(r"\bUploadFile\b|\bFile\(|^\s*(?:import|from)\s+(?:python_)?multipart\b", re.M)
    hits = [f"{p.relative_to(ROOT)}: {m.group(0).strip()}"
            for p in (ROOT / "swirlgate").rglob("*.py")
            for m in pattern.finditer(p.read_text())]
    assert not hits, f"{WHAT_TO_DO} Found: {hits}"
