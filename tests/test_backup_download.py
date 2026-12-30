"""System → Maintenance → Backup → "Download a backup".

The archive is made by the root helper (`swirlgate-priv backup-download`, one verb, no argument) in
memory, travels to the console as one base64 line, and goes to the browser as an attachment. Tested here:
the verb and its sockets, the archive's content, no copy on a disk, POST only, CSRF, origin, admins only,
the password asked again with the sign-in's throttle, an audit row for each download and each refusal,
the headers, and MCP never offering it."""
import base64
import io
import json
import re
import sqlite3
import tarfile
import tempfile
from pathlib import Path

import pytest

from swirlgate import apply, backup, mcp, priv, privsock, verbs
from swirlgate.web.app import FAIL_LIMIT
from tests.test_web_brain_page import nav_free
from tests.test_mcp_tools import Priv as McpPriv, ctx as mcp_ctx
from tests.web_util import PASSWORD, env, viewer  # noqa: F401

NAME = re.compile(r"swirlgate-[A-Za-z0-9.-]+-\d{8}-\d{6}\.tar\.gz")


def box(tmp_path: Path) -> Path:
    """A little root: the config and its secret, history, the console database."""
    root = tmp_path / "root"
    (root / "etc/swirlgate/notify").mkdir(parents=True)
    (root / "etc/swirlgate/swirlgate.toml").write_text("# config\n")
    (root / "etc/swirlgate/notify/telegram.secret").write_text("TEST-TOKEN\n")
    (root / "etc/swirlgate/notify/telegram.secret").chmod(0o600)
    (root / "var/lib/swirlgate/history").mkdir(parents=True)
    (root / "var/lib/swirlgate/history/1.toml").write_text("# first\n")
    (root / "var/lib/swirlgate/console").mkdir(parents=True)
    db = sqlite3.connect(root / "var/lib/swirlgate/console/swirlgate.db")
    db.execute("create table t (x)")
    db.execute("insert into t values ('row')")
    db.commit()
    db.close()
    return root


def members(data: bytes) -> dict[str, tuple[int, int, int]]:
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        return {m.name: (m.uid, m.gid, m.mode) for m in tar.getmembers()}


def hashes(data: bytes, prefix: str = "etc/swirlgate/") -> dict[str, str]:
    """sha256 of each regular member under `prefix`: the config and the secrets, byte for byte."""
    import hashlib
    out = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        for m in tar.getmembers():
            if m.isfile() and m.name.startswith(prefix):
                out[m.name] = hashlib.sha256(tar.extractfile(m).read()).hexdigest()
    return out


def run_verb(root: Path, capsys) -> tuple[int, dict]:
    code = priv.main(["backup-download"], apply.Paths(root=root))
    out = capsys.readouterr().out.strip()
    return code, json.loads(out)


# --- the verb --------------------------------------------------------------------------------------

def test_the_verb_is_an_admin_console_verb_without_an_argument():
    v = verbs.VERBS["backup-download"]
    assert v.console and not v.read_only and v.args == 0
    assert "backup-download" in privsock.SIMPLE_VERBS and "backup-download" not in privsock.NAMED_VERBS
    assert privsock.socket_for("backup-download") == privsock.SOCKET
    assert verbs.timeout_for("backup-download") <= 120          # bounded like the other helper calls


def test_the_read_only_socket_does_not_offer_it():
    raw = json.dumps({"argv": ["backup-download"]}).encode()
    with pytest.raises(privsock.Refused):
        privsock.check_request(raw, read_only=True)
    assert privsock.check_request(raw)[0] == ["backup-download"]      # only the full helper takes it


@pytest.mark.parametrize("argv", [["backup-download", "/etc/shadow"], ["backup-download", "x"],
                                  ["backup-download", "--out"]])
def test_no_caller_controlled_argument(argv):
    with pytest.raises(privsock.Refused):
        privsock.check_request(json.dumps({"argv": argv}).encode())
    assert priv.main(argv) == 2


def test_the_archive_is_the_one_swirlgate_backup_makes(tmp_path, capsys):
    root = box(tmp_path)
    code, out = run_verb(root, capsys)
    assert code == 0 and NAME.fullmatch(out["name"])
    data = base64.b64decode(out["data"], validate=True)
    assert out["size"] == len(data)
    cli = backup.make(root, tmp_path / "cli.tar.gz")
    assert members(data) == members(cli.read_bytes())
    mine = hashes(data)
    assert mine == hashes(cli.read_bytes()) and set(mine) >= {"etc/swirlgate/swirlgate.toml",
                                                               "etc/swirlgate/notify/telegram.secret"}
    assert mine["etc/swirlgate/notify/telegram.secret"] == __import__("hashlib").sha256(b"TEST-TOKEN\n").hexdigest()
    assert hashes(data, "var/lib/swirlgate/history/") == hashes(cli.read_bytes(), "var/lib/swirlgate/history/") != {}
    assert set(members(data)) >= {"etc/swirlgate", "etc/swirlgate/swirlgate.toml",
                                  "etc/swirlgate/notify/telegram.secret",
                                  "var/lib/swirlgate/history/1.toml",
                                  "var/lib/swirlgate/console/swirlgate.db", "swirlgate-backup.json"}
    # the documented restore works on it unchanged: the database comes back readable
    dest = tmp_path / "restore"
    dest.mkdir()
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        tar.extractall(dest, filter="tar")
    db = sqlite3.connect(dest / "var/lib/swirlgate/console/swirlgate.db")
    assert db.execute("select x from t").fetchall() == [("row",)]
    db.close()
    assert (dest / "etc/swirlgate/notify/telegram.secret").read_text() == "TEST-TOKEN\n"


def test_the_helper_leaves_no_file_anywhere(tmp_path, capsys, monkeypatch):
    root = box(tmp_path)
    watched = tmp_path / "tmpdir"
    watched.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(watched))
    monkeypatch.chdir(watched)

    def no_temp(*a, **k):
        raise AssertionError("a temporary file was asked for")
    monkeypatch.setattr(tempfile, "mkstemp", no_temp)
    monkeypatch.setattr(tempfile, "NamedTemporaryFile", no_temp)
    before = sorted(p for p in tmp_path.rglob("*"))
    code, _ = run_verb(root, capsys)
    assert code == 0
    assert sorted(p for p in tmp_path.rglob("*")) == before      # not one new file, nor a directory
    assert list(watched.iterdir()) == []


def test_a_too_large_archive_is_refused_with_the_reason(tmp_path, capsys, monkeypatch):
    root = box(tmp_path)
    monkeypatch.setattr(backup, "MAX_DOWNLOAD", 2048)
    (root / "etc/swirlgate/big").write_bytes(__import__("os").urandom(64 * 1024))
    code, out = run_verb(root, capsys)
    assert code == 2 and "swirlgate backup" in out["error"] and "data" not in out


def test_a_sqlite_failure_is_an_answer_not_a_traceback(tmp_path, capsys):
    root = box(tmp_path)
    (root / "var/lib/swirlgate/console/swirlgate.db").write_bytes(b"not a database" * 100)
    code, out = run_verb(root, capsys)
    assert code == 2 and out["error"].startswith("the backup could not be made")


def test_the_cap_is_inside_the_socket_answer_limit():
    # 4/3 for base64 plus the JSON around it
    assert backup.MAX_DOWNLOAD * 4 // 3 + 4096 < privsock.MAX_ANSWER


# --- the page --------------------------------------------------------------------------------------

def audit_rows(tmp_path):
    db = sqlite3.connect(tmp_path / "console/swirlgate.db")
    try:
        return db.execute("select actor, action, detail from audit order by id").fetchall()
    finally:
        db.close()


def only(rows, action):
    return [r for r in rows if r[1] == action]


def test_the_page_shows_the_form_the_warning(env):
    client, csrf, *_ = env
    page = client.get("/backup").text
    assert 'action="/backup/download"' in page and 'name="password"' in page
    assert "Download a backup" in page and "WireGuard keys" in page and "brain" not in nav_free(page).lower() and "javascript" not in page.lower()
    assert "<script" not in page


def test_a_download_with_the_right_password(env, tmp_path):
    client, csrf, stage, priv_, _ = env
    r = client.post("/backup/download", data={"csrf": csrf, "password": PASSWORD})
    assert r.status_code == 200
    assert r.headers["content-disposition"] == f'attachment; filename="{priv_.backup["name"]}"'
    assert NAME.fullmatch(priv_.backup["name"])
    assert r.headers["cache-control"] == "no-store"
    assert r.headers["x-content-type-options"] == "nosniff" and "frame-ancestors" in r.headers["content-security-policy"]
    assert r.content == base64.b64decode(priv_.backup["data"])
    assert "backup-download" in priv_.calls
    row, = only(audit_rows(tmp_path), "backup.download")
    assert row[0] == "admin" and priv_.backup["name"] in row[2]
    assert PASSWORD not in repr(audit_rows(tmp_path)) and priv_.backup["data"][:20] not in repr(audit_rows(tmp_path))
    # the console's own state directory holds nothing new
    assert not list((tmp_path / "console").glob("*.tar*")) and not list(tmp_path.rglob("*.tar.gz"))


def test_get_is_refused_and_leaves_no_audit_row(env, tmp_path):
    # no row: anyone signed in (or a cross-site <img>) could flood the audit table with GETs
    client, csrf, _, priv_, _ = env
    before = audit_rows(tmp_path)
    for _ in range(3):
        r = client.get("/backup/download")
    assert r.status_code == 405 and r.headers["allow"] == "POST" and r.headers["cache-control"] == "no-store"
    assert "backup-download" not in priv_.calls
    assert audit_rows(tmp_path) == before


def test_no_other_method_gets_it(env):
    client, csrf, _, priv_, _ = env
    for m in ("put", "delete", "patch"):
        assert client.request(m.upper(), "/backup/download").status_code == 405
    assert "backup-download" not in priv_.calls


def test_a_missing_or_wrong_csrf_token_is_refused_and_audited(env, tmp_path):
    client, csrf, _, priv_, _ = env
    for data in ({"password": PASSWORD}, {"csrf": "nope", "password": PASSWORD}):
        r = client.post("/backup/download", data=data)
        assert r.status_code == 403
    assert "backup-download" not in priv_.calls
    assert [r[2] for r in only(audit_rows(tmp_path), "backup.download.refused")] == ["csrf token"] * 2


def test_a_foreign_origin_is_refused_and_audited(env, tmp_path):
    client, csrf, _, priv_, _ = env
    r = client.post("/backup/download", data={"csrf": csrf, "password": PASSWORD},
                    headers={"Origin": "https://evil.example"})
    assert r.status_code == 403 and "backup-download" not in priv_.calls
    assert only(audit_rows(tmp_path), "backup.download.refused")[-1][2] == "origin"
    ok = client.post("/backup/download", data={"csrf": csrf, "password": PASSWORD},
                     headers={"Origin": "https://swirlgate.test"})
    assert ok.status_code == 200


def test_a_viewer_gets_what_other_admin_posts_give(viewer, env, tmp_path):
    client, csrf, stage = viewer
    priv_ = stage.priv
    r = client.post("/backup/download", data={"csrf": csrf, "password": PASSWORD})
    other = client.post("/backup", data={"csrf": csrf, "dir": "/x", "keep": "3", "enabled": "on"})
    assert r.status_code == other.status_code == 403
    assert "backup-download" not in priv_.calls
    assert only(audit_rows(tmp_path), "backup.download.refused")[-1][:3] == ("eve", "backup.download.refused",
                                                                          "not an admin")
    assert "Download a backup" not in client.get("/backup").text        # the form is not even shown


def test_not_signed_in_goes_to_the_sign_in(env):
    client, csrf, _, priv_, _ = env
    client.cookies.clear()
    r = client.post("/backup/download", data={"csrf": csrf, "password": PASSWORD}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login"
    assert "backup-download" not in priv_.calls


def test_a_wrong_password_gives_the_page_back_and_is_counted(env, tmp_path, capsys):
    client, csrf, _, priv_, _ = env
    r = client.post("/backup/download", data={"csrf": csrf, "password": "not it"})
    assert r.status_code == 401 and "Wrong password." in r.text and "Download a backup" in r.text
    assert "backup-download" not in priv_.calls and "attachment" not in r.headers.get("content-disposition", "")
    assert "not it" not in repr(audit_rows(tmp_path)) and "not it" not in r.text
    assert only(audit_rows(tmp_path), "backup.download.refused")[-1][2] == "wrong password"
    assert "login failed src=" in capsys.readouterr().err       # the line CrowdSec reads


def test_wrong_passwords_are_throttled_like_the_sign_in(env, tmp_path):
    client, csrf, _, priv_, _ = env
    for _ in range(FAIL_LIMIT):
        assert client.post("/backup/download", data={"csrf": csrf, "password": "no"}).status_code == 401
    # the limit is reached: even the right password waits now
    r = client.post("/backup/download", data={"csrf": csrf, "password": PASSWORD})
    assert r.status_code == 429 and "Too many failed attempts" in r.text
    assert "backup-download" not in priv_.calls
    assert only(audit_rows(tmp_path), "backup.download.refused")[-1][2] == "too many wrong passwords"


def test_a_right_password_clears_the_count(env):
    client, csrf, *_ = env
    for _ in range(FAIL_LIMIT - 1):
        client.post("/backup/download", data={"csrf": csrf, "password": "no"})
    assert client.post("/backup/download", data={"csrf": csrf, "password": PASSWORD}).status_code == 200
    for _ in range(FAIL_LIMIT - 1):
        assert client.post("/backup/download", data={"csrf": csrf, "password": "no"}).status_code == 401


@pytest.mark.parametrize("answer", [
    (2, {"error": "the backup could not be made: boom"}),
    (0, {"name": "swirlgate-box-20251207-101500.tar.gz", "size": 3, "data": "!!!notbase64"}),
    (0, {"name": "../../etc/x", "size": 2, "data": base64.b64encode(b"\x1f\x8b").decode()}),
    (0, {"name": "swirlgate-box-20251207-101500.tar.gz", "size": 9, "data": base64.b64encode(b"\x1f\x8b").decode()}),
    (0, {"name": "swirlgate-box-20251207-101500.tar.gz", "size": 2, "data": base64.b64encode(b"PK").decode()}),
])
def test_a_failing_or_odd_helper_answer_is_a_page_and_an_audit_row(env, tmp_path, answer):
    client, csrf, _, priv_, _ = env
    priv_.backup_answer = answer
    r = client.post("/backup/download", data={"csrf": csrf, "password": PASSWORD})
    assert r.status_code == 500 and "could not be made" in r.text
    assert "content-disposition" not in r.headers
    assert only(audit_rows(tmp_path), "backup.download.refused")[-1][2].startswith("helper:")
    assert not only(audit_rows(tmp_path), "backup.download")


# --- MCP -------------------------------------------------------------------------------------------

def test_no_mcp_tool_offers_the_archive(tmp_path):
    names = [t.name for t in mcp.TOOLS]
    # the one `backup` tool is the nightly run's status (counts and ages); none downloads or archives
    assert not [n for n in names if "download" in n or "archive" in n]
    assert [n for n in names if "backup" in n] == ["backup"]
    directory = tmp_path / "srv/backup"
    directory.mkdir(parents=True)
    (directory / "swirlgate-box-20251207-030000.tar.gz").write_bytes(b"\x1f\x8bSECRET-ARCHIVE")
    answer = mcp_ctx(tmp_path, McpPriv(), extra='\n[backup]\ndir = "/srv/backup"\nkeep = 7\n')
    out = next(t for t in mcp.TOOLS if t.name == "backup").run(answer, {})
    assert set(out) <= {"configured", "keep", "readable", "kept", "last_success_at", "last_success_age_s",
                        "last_error"} and "SECRET-ARCHIVE" not in json.dumps(out)
    # every tool, run against a helper that records the verbs it is asked for: never this one
    priv_ = McpPriv()
    for tool in mcp.TOOLS:
        try:
            tool.run(mcp_ctx(tmp_path, priv_), {})
        except Exception:
            pass
    assert all(call[0] != "backup-download" for call in priv_.calls)
    # and no code path in the MCP, brain or action modules names the verb
    for mod in ("mcp.py", "brain.py", "brain_act.py", "actions.py"):
        assert "backup-download" not in (Path(mcp.__file__).parent / mod).read_text()


def test_an_mcp_token_does_not_open_the_download(env, tmp_path):
    client, csrf, _, priv_, _ = env
    client.cookies.clear()
    r = client.post("/backup/download", data={"csrf": csrf, "password": PASSWORD},
                    headers={"Authorization": "Bearer swg_whatever"}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login"
    assert "backup-download" not in priv_.calls


def test_the_read_only_priv_of_the_console_never_asked(env):
    # the console's own socket choice: the verb goes to the full helper only
    assert "backup-download" not in verbs.READ_ONLY_VERBS


# --- the name the helper makes and the page accepts ------------------------------------------------

@pytest.mark.parametrize("host", ["my_host", "x" * 80, "höst", "a b", ""])
def test_an_odd_hostname_still_gives_a_name_the_page_accepts(tmp_path, capsys, monkeypatch, host):
    import socket
    from swirlgate.web.pages_backup import FILE_NAME
    monkeypatch.setattr(socket, "gethostname", lambda: host)
    code, out = run_verb(box(tmp_path), capsys)
    assert code == 0 and FILE_NAME.fullmatch(out["name"]), out["name"]


def test_a_valid_hostname_keeps_the_cli_name():
    assert backup.name("box-1.lan", 0).startswith("swirlgate-box-1.lan-")
    assert backup.safe_host("fw01") == "fw01"


# --- a near-cap archive through the real socket framing and the page's parsing ----------------------

def test_a_near_cap_archive_travels_through_the_real_socket_and_the_page(env, tmp_path, monkeypatch):
    import contextlib
    import hashlib
    import os
    import socket
    import subprocess
    import threading

    root = box(tmp_path)
    big = os.urandom(backup.MAX_DOWNLOAD - 40_000)
    (root / "etc/swirlgate/big.bin").write_bytes(big)
    direct = backup.make_bytes(root)
    assert backup.MAX_DOWNLOAD - 200_000 < len(direct) <= backup.MAX_DOWNLOAD

    def run(argv, input="", capture_output=True, text=True, timeout=None):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = priv.main(argv[1:], apply.Paths(root=root))
        return subprocess.CompletedProcess(argv, rc, buf.getvalue(), "")

    path = tmp_path / "priv.sock"
    srv = socket.socket(socket.AF_UNIX)
    srv.bind(str(path))
    srv.listen(4)

    def loop():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            with conn:
                privsock.serve(conn, allowed={os.getuid()}, run=run, log=lambda s: None)
    threading.Thread(target=loop, daemon=True).start()
    monkeypatch.setattr(privsock, "SOCKET", path)
    client, csrf, stage, priv_, _ = env
    from swirlgate.web import staging
    stage.priv = staging.root_priv                 # the real client side of the socket
    try:
        r = client.post("/backup/download", data={"csrf": csrf, "password": PASSWORD})
    finally:
        srv.close()
    assert r.status_code == 200 and r.headers["content-disposition"].startswith("attachment")
    assert backup.MAX_DOWNLOAD - 200_000 < len(r.content) <= backup.MAX_DOWNLOAD
    with tarfile.open(fileobj=io.BytesIO(r.content), mode="r:gz") as tar:
        assert hashlib.sha256(tar.extractfile("etc/swirlgate/big.bin").read()).digest() == hashlib.sha256(big).digest()


# --- the wrong-password counter cannot be raced ----------------------------------------------------

def _race(post, counted, n=20):
    """`n` wrong passwords at once, each hash check slow enough that all of them overlap."""
    import threading
    import time
    from swirlgate import passwords
    calls = []
    real = passwords.verify_password

    def slow(pw, h):
        calls.append(pw)
        time.sleep(0.15)
        return False
    passwords.verify_password = slow
    try:
        gate = threading.Barrier(n)
        codes = []

        def one(i):
            gate.wait()
            codes.append(post(i).status_code)
        threads = [threading.Thread(target=one, args=(i,)) for i in range(n)]
        [t.start() for t in threads]
        [t.join() for t in threads]
    finally:
        passwords.verify_password = real
    return calls, codes


def test_parallel_wrong_passwords_on_the_download_get_at_most_fail_limit_checks(env):
    client, csrf, *_ = env
    calls, codes = _race(lambda i: client.post("/backup/download", data={"csrf": csrf, "password": f"no{i}"}), 0)
    assert len(calls) <= FAIL_LIMIT and codes.count(429) >= 20 - FAIL_LIMIT


def test_parallel_wrong_passwords_on_the_sign_in_get_at_most_fail_limit_checks(env):
    from fastapi.testclient import TestClient
    client, *_ = env
    other = TestClient(client.app, base_url=str(client.base_url))
    calls, codes = _race(lambda i: other.post("/login", data={"username": "admin", "password": f"no{i}"}), 0)
    assert len(calls) <= FAIL_LIMIT and codes.count(429) >= 20 - FAIL_LIMIT


def test_parallel_wrong_passwords_on_the_account_form_get_at_most_fail_limit_checks(env):
    client, csrf, *_ = env
    calls, codes = _race(lambda i: client.post("/account/password", data={
        "csrf": csrf, "current_password": f"no{i}", "new_password": "a fresh long pass1",
        "new_password2": "a fresh long pass1"}), 0)
    assert len(calls) <= FAIL_LIMIT and codes.count(429) >= 20 - FAIL_LIMIT


def test_a_correct_password_is_not_penalised_by_its_own_slot(env):
    client, csrf, *_ = env
    for _ in range(FAIL_LIMIT - 1):
        assert client.post("/backup/download", data={"csrf": csrf, "password": "no"}).status_code == 401
    for _ in range(3):             # right ones clear the count and never fill it
        assert client.post("/backup/download", data={"csrf": csrf, "password": PASSWORD}).status_code == 200


# --- prune never touches another host, a failing check is not a wrong password ---------------------

def _stamp(i):
    return f"2026120{i}-030000"


def _touch(d, host, *days):
    for i in days:
        (d / f"swirlgate-{host}-{_stamp(i)}.tar.gz").write_bytes(b"x")


@pytest.fixture
def night(tmp_path, monkeypatch):
    """night(host, keep): one run of `host` into the directory `night.dir`, later than every _stamp; what it pruned."""
    root = box(tmp_path)
    (root / "run/swirlgate").mkdir(parents=True)

    def run(host, keep):
        (root / "run/swirlgate/backup.json").write_text(json.dumps({"dir": str(run.dir), "keep": keep}))
        monkeypatch.setattr(backup.socket, "gethostname", lambda: host)
        return sorted(Path(p).name for p in backup.scheduled(root, now=1_800_000_000)["pruned"])
    run.dir = tmp_path / "dest"
    run.dir.mkdir()
    return run


def test_a_run_prunes_only_this_hosts_archives(night):
    _touch(night.dir, "box", 1, 2, 3)
    _touch(night.dir, "box-2", 1, 2)
    _touch(night.dir, "box-2-old", 1)
    (night.dir / "swirlgate-box-notes.tar.gz").write_bytes(b"x")
    assert night("box", 2) == [f"swirlgate-box-{_stamp(1)}.tar.gz", f"swirlgate-box-{_stamp(2)}.tar.gz"]
    left = sorted(p.name for p in night.dir.iterdir())
    assert len(left) == 2 + 2 + 1 + 1 and f"swirlgate-box-{_stamp(3)}.tar.gz" in left
    assert night("box-2", 5) == []


def test_an_odd_hostname_prunes_its_new_and_its_old_raw_names_only(night):
    _touch(night.dir, "my_host", 1, 2)       # written by an older version under the raw name
    _touch(night.dir, "my-host", 3, 4)       # the sanitised name: shared with a host called my-host
    _touch(night.dir, "my-hos", 1)
    assert night("my_host", 3) == [f"swirlgate-my_host-{_stamp(1)}.tar.gz", f"swirlgate-my_host-{_stamp(2)}.tar.gz"]
    assert (night.dir / f"swirlgate-my-hos-{_stamp(1)}.tar.gz").exists()
    # a host named my-host sees the same set (stated in docs/guides/backup.md): the newest two stay
    assert night("my-host", 2) == [f"swirlgate-my-host-{_stamp(3)}.tar.gz"]


def test_the_nightly_run_names_what_it_pruned_by_its_full_path(tmp_path, monkeypatch):
    import socket
    root = box(tmp_path)
    d = tmp_path / "dest"
    d.mkdir()
    (root / "run/swirlgate").mkdir(parents=True)
    (root / "run/swirlgate/backup.json").write_text(json.dumps({"dir": str(d), "keep": 1}))
    monkeypatch.setattr(socket, "gethostname", lambda: "box")
    _touch(d, "box", 1)
    _touch(d, "box-2", 1, 2)
    out = backup.scheduled(root, now=1_800_000_000)
    assert out["pruned"] == [str(d / f"swirlgate-box-{_stamp(1)}.tar.gz")]
    assert len(list(d.iterdir())) == 2 + 1          # box-2's two, and the new box archive


def test_a_failing_check_gives_its_slot_back(env, monkeypatch):
    from fastapi.testclient import TestClient
    from swirlgate import users
    client, csrf, *_ = env
    other = TestClient(client.app, base_url=str(client.base_url), raise_server_exceptions=False)
    real_auth, real_is = users.authenticate, users.password_is

    def boom(*a, **k):
        raise sqlite3.OperationalError("database is locked")
    monkeypatch.setattr(users, "authenticate", boom)
    monkeypatch.setattr(users, "password_is", boom)
    for _ in range(FAIL_LIMIT):
        assert other.post("/login", data={"username": "admin", "password": PASSWORD}).status_code == 500
        with pytest.raises(sqlite3.OperationalError):
            client.post("/backup/download", data={"csrf": csrf, "password": PASSWORD})
    monkeypatch.setattr(users, "authenticate", real_auth)
    monkeypatch.setattr(users, "password_is", real_is)
    # the sixth, correct attempt is not throttled; and wrong ones still count
    assert other.post("/login", data={"username": "admin", "password": PASSWORD}, follow_redirects=False).status_code == 303
    assert client.post("/backup/download", data={"csrf": csrf, "password": PASSWORD}).status_code == 200
    for _ in range(FAIL_LIMIT):
        assert client.post("/backup/download", data={"csrf": csrf, "password": "no"}).status_code == 401
    assert client.post("/backup/download", data={"csrf": csrf, "password": "no"}).status_code == 429
