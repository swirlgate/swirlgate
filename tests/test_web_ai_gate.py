"""The console's gate. With the AI add-on off, every /mcp-tokens page and every form of the Brain pages goes back to
Add-ons like a missing add-on's page, the Brain pages say what is missing, and POST /mcp answers 404 before any token is
looked at (no brain.refused row). With it on, they are what they were (tests/test_web_mcp.py and the
brain tests run with it on)."""
import pytest

from swirlgate import db
from tests.test_brain import LINK
from tests.test_web_brain import agent_client
from tests.web_util import env, viewer  # noqa: F401

BRAIN = ("/brain", "/brain/model", "/brain/permissions", "/brain/schedule", "/brain/reports")
POSTS = ("/mcp-tokens/add", "/mcp-tokens/1/revoke", "/brain/mode", "/brain/grants",
         "/brain/model", "/brain/model/remove", "/brain/model/key", "/brain/on", "/brain/off",
         "/brain/online", "/brain/schedule", "/brain/model/measure")                     # the switch and Schedule form too
RPC = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}


@pytest.mark.parametrize("path", BRAIN)
def test_the_brain_pages_say_what_is_missing_when_off(env, ai_addon, path):
    client, *_ = env
    assert 'id="brain-absent"' not in client.get(path).text
    ai_addon.on = False
    r = client.get(path, follow_redirects=False)
    body = r.text.split("<main>")[1].split("</main>")[0]
    assert r.status_code == 200 and 'id="brain-absent"' in body and "<form" not in body
    assert ('href="/addons"' if path == "/brain" else 'href="/brain"') in body


def test_the_mcp_page_goes_back_to_addons_when_off(env, ai_addon):
    client, *_ = env
    assert client.get("/mcp-tokens").status_code == 200
    ai_addon.on = False
    r = client.get("/mcp-tokens", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/addons"


def test_every_page_post_goes_back_to_addons_when_off(env, ai_addon):
    client, csrf, stage, priv, running = env
    ai_addon.on = False
    before = stage.load()[0]
    for path in POSTS:
        r = client.post(path, data={"csrf": csrf, "name": "x", "scope": "status"}, follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == "/addons", path
    assert stage.load()[0] == before                              # nothing was staged


def test_when_off_a_viewer_reads_the_brain_page_and_a_signed_out_visitor_signs_in_first(viewer, ai_addon):
    client, csrf, stage = viewer
    ai_addon.on = False
    assert client.get("/mcp-tokens", follow_redirects=False).headers["location"] == "/addons"
    assert 'id="brain-absent"' in client.get("/brain").text
    client.cookies.clear()
    assert client.get("/brain", follow_redirects=False).headers["location"] == "/login"


def test_mcp_is_404_before_any_token_check_when_off(env, ai_addon):
    client, *_ = env
    r = client.post("/mcp", json=RPC, headers={"Authorization": "Bearer swirlgate_mcp_nothing"})
    assert r.status_code == 401                                   # on: an unknown token
    ai_addon.on = False
    for auth in ("Bearer swirlgate_mcp_nothing", "Bearer swirlgate_brain_nothing", None):
        r = client.post("/mcp", json=RPC, headers={"Authorization": auth} if auth else {})
        assert r.status_code == 404 and "WWW-Authenticate" not in r.headers
    assert client.get("/mcp").status_code == 404


def test_a_brain_token_is_404_and_audits_nothing_when_off(env, ai_addon):
    admin, csrf, stage, priv, running = env
    running.write_text(running.read_text() + LINK)
    bc = agent_client(admin)
    assert bc.post("/mcp", json=RPC, headers={"Authorization": "Bearer swirlgate_brain_x"}).status_code == 401
    ai_addon.on = False
    conn = db.connect(running.parent.parent / "console")
    rows = conn.execute("SELECT COUNT(*) FROM audit").fetchone()[0]
    assert bc.post("/mcp", json=RPC, headers={"Authorization": "Bearer swirlgate_brain_x"}).status_code == 404
    assert conn.execute("SELECT COUNT(*) FROM audit").fetchone()[0] == rows   # no brain.refused
    conn.close()


def test_installing_the_addon_opens_the_pages_at_once(env, ai_addon):
    client, csrf, *_ = env
    ai_addon.on = False
    assert client.get("/mcp-tokens", follow_redirects=False).status_code == 303
    client.post("/addons/ai/install", data={"csrf": csrf})
    assert client.get("/mcp-tokens").status_code == 200 and client.get("/brain").status_code == 200


# --- the gate stats the marker, it never asks the root helper ----------------------------------

@pytest.fixture
def real_marker(env, monkeypatch):
    """The real ai.installed (a stat of the marker under the console's sys_root) and a helper whose
    `addons` call fails, as after a console restart with a slow or broken helper."""
    from swirlgate.addons import ai, marker
    from swirlgate.web import app as web_app
    from tests.ai_switch import REAL_INSTALLED
    client, csrf, stage, priv, running = env
    monkeypatch.setattr(ai, "installed", REAL_INSTALLED)
    monkeypatch.setattr(web_app, "ADDONS_CACHE_SECS", -1)
    real = stage.priv
    monkeypatch.setattr(stage, "priv", lambda verb, *a, **k:
                        (2, {"error": "helper down"}) if verb == "addons" else real(verb, *a, **k))
    m = marker("ai", client.app.state.sys_root)
    m.parent.mkdir(parents=True, exist_ok=True)
    m.write_text("")
    return client, m


def test_the_gate_answers_from_the_marker_when_the_helper_fails(real_marker):
    client, m = real_marker
    r = client.post("/mcp", json=RPC, headers={"Authorization": "Bearer swirlgate_mcp_nothing"})
    assert r.status_code == 401                          # through the gate to the token check, not a 404
    assert 'id="brain-absent"' not in client.get("/brain").text
    m.unlink()                                           # and without the marker it is off, whatever else
    assert client.post("/mcp", json=RPC).status_code == 404
    assert 'id="brain-absent"' in client.get("/brain").text


def test_mcp_never_calls_the_helper(env):
    client, csrf, stage, priv, running = env
    asked = []
    real = stage.priv
    stage.priv = lambda verb, *a, **k: asked.append(verb) or real(verb, *a, **k)
    try:
        for auth in ("Bearer swirlgate_mcp_nothing", "Bearer swirlgate_brain_nothing"):
            client.post("/mcp", json=RPC, headers={"Authorization": auth})
    finally:
        stage.priv = real
    assert asked == []


def test_the_marker_is_readable_by_the_console(tmp_path):
    """root's, 0755 directory and 0644 file, from the console's install and from the upgrade alike."""
    from swirlgate.addons import ai, install, marker
    from tests.test_addons import Runner as AddonRunner
    install.install("ai", AddonRunner(), root=tmp_path)
    m = marker("ai", tmp_path)
    assert (m.parent.stat().st_mode & 0o777, m.stat().st_mode & 0o777) == (0o755, 0o644)
    other = tmp_path / "upgraded"
    p = other / "etc/swirlgate/swirlgate.toml"
    p.parent.mkdir(parents=True)
    p.write_text('[brain]\n')
    ai.upgrade(other)
    m = marker("ai", other)
    assert (m.parent.stat().st_mode & 0o777, m.stat().st_mode & 0o777) == (0o755, 0o644)

