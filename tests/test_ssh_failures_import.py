"""The console's read of sshd's journal for inside SSH failures goes through the read-only helper's socket, with
the cursor on stdin (the socket refuses an argument that starts with `-`, and "no cursor yet" is `-`). Here: (1) 15
invalid users and one forged user name that carries another address, with a journal cursor of the real format and
length, through the real socket end to end; (2) a read that fails is not silent: the console stores its outcome for
doctor `ssh-failures`, writes one `ssh.unread` audit row an hour, and warns the owner once a day. Addresses and
cursor values are invented."""
import io
import json
import os
import socket
import subprocess
import sys
import threading
from contextlib import redirect_stdout
from pathlib import Path

import pytest

from swirlgate import apply, db, doctor, mcp, priv, privsock
from swirlgate.mcp_tokens import Client
from swirlgate.web import staging
from tests.conftest import EXAMPLE

ATTACKER = "192.168.40.109"
FORGED = "192.168.40.205"
# the cursor format at its length (124 characters), invented values
CURSOR = ("s=" + "4c4566716c094e49a278134caeefd020" + ";i=58f38;b=" + "a147ad84eaa2499a9579a2d6280f1828"
          + ";m=2f7a730e4;t=66170fd836ddf;x=" + "6176e8abe2375da6")


def brute_force_lines() -> list[str]:
    """What sshd writes for 15 `ssh guess-N@box` and one `ssh 'x from <other> port 1'@box`."""
    out = []
    for i in range(1, 16):
        port = 39000 + i
        out += [f"Invalid user guess-{i} from {ATTACKER} port {port}",
                f"Connection closed by invalid user guess-{i} {ATTACKER} port {port} [preauth]"]
    out += [f"Invalid user x from {FORGED} port 1 from {ATTACKER} port 37969",
            f"Connection closed by invalid user x from {FORGED} port 1 {ATTACKER} port 37969 [preauth]",
            "Accepted publickey for admin from 192.168.40.131 port 36014 ssh2: ED25519 SHA256:abc",
            "pam_unix(sshd:session): session opened for user admin(uid=1000) by admin(uid=0)"]
    return out


class Journal:
    def __init__(self):
        self.calls = []

    def __call__(self, argv, input=None):
        self.calls.append(argv)
        lines = brute_force_lines() if "--since" in argv else []
        return subprocess.CompletedProcess(argv, 0, "\n".join(lines + [f"-- cursor: {CURSOR}"]) + "\n", "")


@pytest.fixture
def helper(tmp_path, monkeypatch):
    root = tmp_path / "root"
    (root / "etc/swirlgate").mkdir(parents=True)
    (root / "etc/swirlgate/swirlgate.toml").write_text(EXAMPLE.read_text())
    journal = Journal()

    def run_priv(argv, input="", **kw):
        out = io.StringIO()
        old = sys.stdin
        sys.stdin = io.StringIO(input)
        try:
            with redirect_stdout(out):
                code = priv.main(argv[1:], paths=apply.Paths(root=root), run=journal)
        finally:
            sys.stdin = old
        return subprocess.CompletedProcess(argv, code, out.getvalue(), "")

    path = tmp_path / "ro.sock"
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(path))
    srv.listen(8)
    refused = []

    def loop():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            with conn:
                privsock.serve(conn, allowed={os.getuid()}, run=run_priv, log=refused.append, read_only=True)
    threading.Thread(target=loop, daemon=True).start()
    monkeypatch.setattr(privsock, "SOCKET_RO", path)
    yield journal, refused
    srv.close()


def brain_ctx(conn, priv_=staging.root_priv):
    return mcp.Context(running_text=EXAMPLE.read_text, priv=priv_, sys_root=Path("/"), conn=conn,
                       client=Client(1, "test", "brain", kind="brain", mode="management",
                                     groups=frozenset({"brain", "alerts"})))


def events(ctx):
    return next(t for t in mcp.TOOLS if t.name == "events").run(ctx, {"since_id": 0})


@pytest.fixture
def told(monkeypatch):
    sent = []
    monkeypatch.setattr(mcp.notify, "emit", lambda *a, **k: sent.append((a, k)) or True)
    return sent


def test_a_brute_force_with_a_forged_user_name_end_to_end_through_the_socket(tmp_path, helper, told):
    journal, refused = helper
    assert len(CURSOR) == 124 and len(CURSOR) < privsock.MAX_REQUEST
    conn = db.connect(tmp_path)
    rows = [(e["actor"], e["action"], e["detail"]) for e in events(brain_ctx(conn))["events"]]
    # the forged user name counts against the real source only; the accepted login counts nothing
    assert rows == [("sshd", "login.fail", f"{ATTACKER} ×16")]
    assert db.get_setting(conn, mcp.SSH_CURSOR_KEY) == CURSOR
    assert not [line for line in refused if "refused" in line]
    assert json.loads(db.get_setting(conn, mcp.SSH_STATUS_KEY)).keys() == {"ok_at"}
    events(brain_ctx(conn))                                                   # the next read starts after it
    assert journal.calls[-1][-1] == f"--after-cursor={CURSOR}"
    assert conn.execute("SELECT COUNT(*) FROM audit WHERE action = 'login.fail'").fetchone()[0] == 1
    assert told == []
    conn.close()


def test_refusal_is_visible_status_one_audit_row_an_hour_one_warning_a_day(tmp_path, told):
    """The socket refuses every read: `events` still answers, and the failure shows in the stored status, one audit
    row an hour and one warning a day."""
    conn = db.connect(tmp_path)

    def refusing(verb, *args, input=None):
        return 2, {"error": "refused (uid 103): argument must be a short printable name"}
    for _ in range(85):
        out = events(brain_ctx(conn, refusing))                  # the brain's answer is unchanged
        assert "events" in out
    st = json.loads(db.get_setting(conn, mcp.SSH_STATUS_KEY))
    assert st["failed"] == 85 and st["ok_at"] is None and "short printable name" in st["error"]
    unread = conn.execute("SELECT actor, detail FROM audit WHERE action = ?", (mcp.SSH_UNREAD,)).fetchall()
    assert [(r["actor"], r["detail"]) for r in unread] == [("swirlgate", st["error"])]
    assert len(told) == 1
    (event, severity, title, text), _ = told[0]
    assert (event, severity, title) == ("system", "warn", mcp.SSH_UNREAD_TITLE) and "doctor" in text
    # an hour on: one more row, no second warning that day
    conn.execute("UPDATE audit SET at = at - 3700 WHERE action = ?", (mcp.SSH_UNREAD,))
    events(brain_ctx(conn, refusing))
    assert conn.execute("SELECT COUNT(*) FROM audit WHERE action = ?", (mcp.SSH_UNREAD,)).fetchone()[0] == 2
    assert len(told) == 1
    conn.close()


def test_an_exception_in_the_read_is_counted_too_and_a_good_read_clears_it(tmp_path, told):
    conn = db.connect(tmp_path)

    def broken(verb, *args, input=None):
        raise OSError("no socket")
    events(brain_ctx(conn, broken))
    assert "OSError" in json.loads(db.get_setting(conn, mcp.SSH_STATUS_KEY))["error"]

    def good(verb, *args, input=None):
        return 0, {"sources": [], "cursor": "s=ab;i=1"}
    events(brain_ctx(conn, good))
    assert json.loads(db.get_setting(conn, mcp.SSH_STATUS_KEY)).keys() == {"ok_at"}
    conn.close()


def _box(tmp_path, status: dict | None, brain: bool = True):
    root = tmp_path / "box"
    (root / "etc/swirlgate").mkdir(parents=True)
    text = EXAMPLE.read_text() + ('\n[brain]\nlink = "lan"\nnetwork = "home"\naddress = "192.168.40.9"\n'
                                   if brain else "")
    (root / "etc/swirlgate/swirlgate.toml").write_text(text)
    d = root / "var/lib/swirlgate/console"
    d.mkdir(parents=True)
    conn = db.connect(d)
    if status is not None:
        db.set_setting(conn, mcp.SSH_STATUS_KEY, json.dumps(status))
        conn.commit()
    conn.close()
    return root


def test_doctor_warns_while_the_read_fails_and_is_ok_after_a_good_one(tmp_path):
    now = 1_800_000_000
    bad = doctor.check_ssh_failures(_box(tmp_path / "a", {"ok_at": None, "error_at": now - 120, "failed": 85,
                                                          "error": "refused (uid 103)"}), now=now)
    assert bad.level == "warn" and "never read" in bad.detail and "85 failure(s)" in bad.detail
    ok = doctor.check_ssh_failures(_box(tmp_path / "b", {"ok_at": now - 60}), now=now)
    assert ok.level == "ok" and "1 min ago" in ok.detail
    again = doctor.check_ssh_failures(_box(tmp_path / "c", {"ok_at": now - 60, "error_at": now - 600}), now=now)
    assert again.level == "ok"
    assert doctor.check_ssh_failures(_box(tmp_path / "d", None), now=now).level == "skip"
    assert doctor.check_ssh_failures(_box(tmp_path / "e", {"ok_at": None, "error_at": now}, brain=False),
                                     now=now).level == "skip"
