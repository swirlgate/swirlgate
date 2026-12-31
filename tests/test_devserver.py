"""The demo console (tools/devserver.py) seeds a full box, and every page the docs' pictures show
renders from it. The pictures are taken from this state (tools/website-shots.py), so a page that fails
here is a broken picture there."""
import os
import sys

import pytest

if os.environ.get("SWIRLGATE_REQUIRE_WEB"):
    import fastapi  # noqa: F401
else:
    pytest.importorskip("fastapi")

from fastapi.testclient import TestClient  # noqa: E402

from swirlgate import config  # noqa: E402
from tests.conftest import ROOT  # noqa: E402

sys.path.insert(0, str(ROOT / "tools"))
import devserver as dev  # noqa: E402


@pytest.fixture
def demo(tmp_path, monkeypatch):
    """The seeded demo under tmp_path, signed in as the demo admin. use_dir is put back afterwards."""
    before = dev.DEV
    dev.use_dir(tmp_path / "demo")
    dev.RUNNING.parent.mkdir(parents=True)
    dev.RUNNING.write_text(dev.DEMO_CONFIG.read_text())
    cfg, errors = config.loads(dev.RUNNING.read_text())
    assert errors == []
    from swirlgate.web import app as web_app
    monkeypatch.setattr(web_app, "ADDONS_CACHE_SECS", 0)
    dev.seed_all(cfg, dev.RUNNING.read_text())
    conn = dev.db.connect(dev.CONSOLE)
    conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?, '1')", (dev.db.WELCOME_DONE,))
    conn.close()
    stage = dev.Staging(dev.CONSOLE, running=dev.RUNNING, priv=dev.DemoPriv(cfg))
    app = dev.create_app(dev.CONSOLE, stage, sys_root=dev.SYSROOT, sampler=dev.DemoSampler(dev.SYSROOT))
    client = TestClient(app, base_url="https://swirlgate.test")
    r = client.post("/login", data={"username": dev.ADMIN, "password": dev.PASSWORD}, follow_redirects=False)
    assert r.status_code == 303
    yield client
    dev.use_dir(before)


def test_demo_config_validates():
    cfg, errors = config.loads(dev.DEMO_CONFIG.read_text())
    assert errors == []
    assert cfg.brain is not None and "crowdsec" in cfg.extra and cfg.console.tls == "acme"


def test_bench_tool_takes_the_same_pictures():
    """tools/screenshots.py (the bench variant) keeps its page list equal to DOCS_PAGES."""
    import ast
    tree = ast.parse((ROOT / "tools/screenshots.py").read_text())
    pages = next(ast.literal_eval(n.value) for n in ast.walk(tree)
                 if isinstance(n, ast.Assign) and getattr(n.targets[0], "id", "") == "PAGES")
    assert pages == dev.DOCS_PAGES
    scroll = next(ast.literal_eval(n.value) for n in ast.walk(tree)
                  if isinstance(n, ast.Assign) and getattr(n.targets[0], "id", "") == "SCROLL")
    assert scroll == dev.DOCS_SCROLL
    assert set(scroll) <= set(pages)


def test_every_docs_page_renders(demo):
    for name, path in dev.DOCS_PAGES.items():
        r = demo.get(path, follow_redirects=False)
        assert r.status_code == 200, (name, path, r.status_code)


def test_no_page_lacks_a_verb(demo):
    """Every page the menus reach: DemoPriv answers each verb it reads (no "dev: no verb" on a picture)."""
    import re
    queue, seen, missing = ["/"], {"/"}, []
    while queue:
        path = queue.pop(0)
        r = demo.get(path)
        assert r.status_code == 200, (path, r.status_code)
        missing += [(path, v) for v in re.findall(r"dev: no verb [^<]*|root helper did not answer|"
                                                  r"could not be read|no figures yet", r.text)]
        nav = r.text.split("<main>")[0]
        for href in re.findall(r'<a href="(/[^"#?]*)"', nav):
            if href not in seen and not href.startswith("/docs"):
                seen.add(href)
                queue.append(href)
    assert missing == []
    assert {"/brain", "/brain/model", "/brain/permissions", "/brain/schedule", "/brain/reports", "/mcp-tokens", "/crowdsec", "/logs", "/firewall/actions"} <= seen


def test_seeded_box_is_full(demo):
    """What the pictures must not show: an add-on page sent back to Install, an empty card, an error."""
    st = demo.get("/").text
    assert "no figures yet" not in st
    assert 'href="/crowdsec">CrowdSec' in st and "26080 banned" in st
    assert 'href="/brain"' in st
    brain = demo.get("/brain", follow_redirects=False)
    assert brain.status_code == 200 and "Online" in brain.text and "monitoring" in brain.text
    reports = demo.get("/brain/reports").text
    assert "Done: isolate_device 02:00:00:00:30:12" in reports and "Checkup:" in reports
    mcp = demo.get("/mcp-tokens", follow_redirects=False)
    assert mcp.status_code == 200 and "laptop-agent" in mcp.text and "status-board" in mcp.text
    cs = demo.get("/crowdsec", follow_redirects=False)
    assert cs.status_code == 200 and "203.0.113.45" in cs.text and "not running" not in cs.text
    acts = demo.get("/firewall/actions").text
    assert "198.51.100.23" in acts and "02:00:00:00:30:12" in acts
    notify = demo.get("/notifications").text
    assert "phone" in notify and "ops-hook" in notify
    cert = demo.get("/certificate").text
    assert "gateway.example.net" in cert and "64 day(s) left" in cert
    logs = demo.get("/logs").text
    assert "login failed" in logs and "The journal could not be read" not in logs


def test_brain_stays_online(demo):
    """The samplers' heartbeat: a brain row last seen long ago is brought back to now."""
    conn = dev.db.connect(dev.CONSOLE)
    conn.execute("UPDATE brain SET last_seen_at = 0")
    conn.close()
    dev.touch_brain()
    assert "Online" in demo.get("/brain").text
