"""The History page. Confirmed configs live in /var/lib/swirlgate/history/<YYYYmmdd-HHMMSS>.toml
(written by apply.confirm). Routes:
  GET  /history                       newest first: timestamp, link to view, "diff to running"
  GET  /history/{name}                 one version: its TOML and the diff from it to the running config
  POST /history/{name}/stage           copy that version into the staged config (admin); then /changes shows it
Names must match ^\\d{8}-\\d{6}$ — anything else is 404 (no path traversal).
"""
from tests.web_util import env, viewer  # noqa: F401
from tests.conftest import EXAMPLE

OLD = EXAMPLE.read_text().replace("192.168.30.1/24", "192.168.33.1/24")


def hist(tmp_path):
    d = tmp_path / "var/lib/swirlgate/history"
    d.mkdir(parents=True)
    (d / "20251119-120000.toml").write_text(OLD)
    (d / "20251119-130000.toml").write_text(EXAMPLE.read_text())
    (d / "notes.txt").write_text("ignored")
    return d


def test_list_newest_first(env, tmp_path):
    client, *_ = env
    hist(tmp_path)
    r = client.get("/history")
    assert r.status_code == 200
    assert r.text.index("20251119-130000") < r.text.index("20251119-120000")
    assert "notes.txt" not in r.text


def test_view_shows_toml_and_diff(env, tmp_path):
    client, *_ = env
    hist(tmp_path)
    r = client.get("/history/20251119-120000")
    assert r.status_code == 200 and "192.168.33.1/24" in r.text and "192.168.30.1/24" in r.text


def test_bad_names_are_404(env, tmp_path):
    client, *_ = env
    hist(tmp_path)
    for name in ("notes", "..%2F..%2Fetc%2Fpasswd", "20251119-12000", "20251119-120000.toml"):
        assert client.get(f"/history/{name}").status_code == 404, name
    assert client.get("/history/20201010-101010").status_code == 404


def test_stage_old_version(env, tmp_path):
    client, csrf, stage, *_ = env
    hist(tmp_path)
    r = client.post("/history/20251119-120000/stage", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/changes"
    assert stage.text() == OLD and stage.has_changes()


def test_no_history_dir(env):
    client, *_ = env
    r = client.get("/history")
    assert r.status_code == 200 and "No confirmed changes yet" in r.text


def test_viewer_cannot_stage(viewer, tmp_path):
    client, csrf, stage = viewer
    hist(tmp_path)
    assert client.get("/history").status_code == 200
    assert client.post("/history/20251119-120000/stage", data={"csrf": csrf}).status_code == 403
    assert not stage.staged_path.exists()
