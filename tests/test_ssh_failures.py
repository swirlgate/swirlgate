"""Failed SSH logins from inside addresses → `login.fail` rows the brain's login.failures counts."""
import ipaddress
import subprocess
from pathlib import Path

import pytest

from swirlgate import config, db, mcp, ssh_failures
from swirlgate.mcp_tokens import Client
from tests.conftest import EXAMPLE

INSIDE = [ipaddress.ip_network("192.168.40.0/24"), ipaddress.ip_network("fd00:40::/64")]
DEV = "192.168.40.177"                      # an invented inside device


def brute(n, addr=DEV, start=40000):
    """What sshd (OpenSSH 10, sshd-session) writes for n tries with unknown user names and no password auth."""
    out = []
    for i in range(n):
        out += [f"Invalid user guess-{i} from {addr} port {start + i}",
                f"Connection closed by invalid user guess-{i} {addr} port {start + i} [preauth]"]
    return out


def test_one_try_is_one_connection_and_outside_sources_are_left_out():
    lines = brute(15) + brute(40, "203.0.113.9") + [
        f"Failed password for root from {DEV} port 51000 ssh2",
        f"Connection closed by authenticating user root {DEV} port 51001 [preauth]",
        "Accepted publickey for admin from 192.168.40.2 port 52000 ssh2: ED25519 SHA256:x",
        f"Connection closed by {DEV} port 52001",             # a plain disconnect is no failure
        "Invalid user <script>alert(1)</script> from 192.168.40.66 port 2222"]
    out = ssh_failures.parse(lines, INSIDE)
    assert out == {"sources": [{"address": DEV, "attempts": 17}, {"address": "192.168.40.66", "attempts": 1}],
                   "sources_truncated": False}
    assert "script" not in str(out)                           # the typed user name never leaves


class Run:
    def __init__(self, stdout="", code=0):
        self.stdout, self.code, self.calls = stdout, code, []

    def __call__(self, argv, input=None):
        self.calls.append(argv)
        return subprocess.CompletedProcess(argv, self.code, self.stdout, "")


def test_status_reads_after_the_cursor_and_hands_the_next_one():
    run = Run("\n".join(brute(3)) + "\n-- cursor: s=ab;i=12;b=cd;m=1;t=2;x=3\n")
    out = ssh_failures.status(run, None, INSIDE)
    assert out["sources"] == [{"address": DEV, "attempts": 3}] and out["cursor"] == "s=ab;i=12;b=cd;m=1;t=2;x=3"
    assert out["truncated"] is False
    assert run.calls[0][-2:] == ["--since", f"-{ssh_failures.LOOKBACK}s"]
    assert "SYSLOG_IDENTIFIER=sshd" in run.calls[0] and "SYSLOG_IDENTIFIER=sshd-session" in run.calls[0]
    run = Run("")                                              # nothing new: the old cursor stays
    assert ssh_failures.status(run, "s=ab;i=12", INSIDE)["cursor"] == "s=ab;i=12"
    assert run.calls[0][-1] == "--after-cursor=s=ab;i=12"
    assert ssh_failures.status(Run(code=1), None, INSIDE) == {"error": "journalctl failed"}


def test_a_read_that_did_not_reach_the_cursor_says_so(monkeypatch):
    monkeypatch.setattr(ssh_failures, "MAX_LINES", 4)
    assert ssh_failures.status(Run("\n".join(brute(2))), "s=1", INSIDE)["truncated"] is True


@pytest.mark.parametrize("text, want", [("", None), ("\n", None), ("s=ab;i=1\n", "s=ab;i=1"), ("a b", False),
                                         ("x" * 401, False), ("s=1\nx\n", False), ("-", "-")])
def test_the_verbs_input(text, want):
    """The cursor on stdin; empty is none yet. (`-` is a well-formed cursor to the regex, no sentinel.)"""
    assert ssh_failures.main_input(text) == want


def test_inside_networks_are_the_non_uplink_ones():
    cfg, _ = config.loads(EXAMPLE.read_text())
    nets = ssh_failures.inside_networks(cfg)
    assert ipaddress.ip_network("192.168.40.0/24") in nets and ipaddress.ip_network("100.64.0.0/30") not in nets


class Priv:
    def __init__(self, answer):
        self.answer, self.calls = answer, []

    def __call__(self, verb, *args, input=None):
        self.calls.append((verb, *args, input))
        return self.answer


def brain_ctx(conn, priv, kind="brain"):
    text = EXAMPLE.read_text()
    return mcp.Context(running_text=lambda: text, priv=priv, sys_root=Path("/"), conn=conn,
                       client=Client(1, "test", "brain", kind=kind, mode="management",
                                     groups=frozenset({"brain", "alerts"})))


def test_the_brains_events_read_brings_inside_ssh_failures_in_as_login_fail_rows(tmp_path):
    conn = db.connect(tmp_path)
    priv = Priv((0, {"sources": [{"address": DEV, "attempts": 15}, {"address": "192.168.40.66", "attempts": 1},
                                 {"address": "not an address", "attempts": 3}, {"address": DEV, "attempts": True}],
                     "cursor": "s=ab;i=2", "truncated": False}))
    out = next(t for t in mcp.TOOLS if t.name == "events").run(brain_ctx(conn, priv), {"since_id": 0})
    rows = [(e["actor"], e["action"], e["detail"]) for e in out["events"]]
    assert rows == [("sshd", "login.fail", f"{DEV} ×15"), ("sshd", "login.fail", "192.168.40.66")]
    assert priv.calls == [("ssh-failures", "\n")] and db.get_setting(conn, mcp.SSH_CURSOR_KEY) == "s=ab;i=2"
    next(t for t in mcp.TOOLS if t.name == "events").run(brain_ctx(conn, Priv((0, {"sources": []}))), {"since_id": 0})
    # the next read starts after the cursor; a helper that fails costs nothing
    priv2 = Priv((2, {"error": "no"}))
    next(t for t in mcp.TOOLS if t.name == "events").run(brain_ctx(conn, priv2), {"since_id": 0})
    assert priv2.calls == [("ssh-failures", "s=ab;i=2\n")]
    conn.close()


def test_only_the_brains_read_imports(tmp_path):
    conn = db.connect(tmp_path)
    priv = Priv((0, {"sources": [{"address": DEV, "attempts": 1}]}))
    next(t for t in mcp.TOOLS if t.name == "events").run(brain_ctx(conn, priv, kind="mcp"), {"since_id": 0})
    assert priv.calls == []                                    # an MCP token's read writes nothing
    conn.close()


def test_a_user_name_cannot_put_another_address_in_front():
    lines = [f"Invalid user x from 192.168.40.9 port 1 from 203.0.113.7 port 22",
             f"Failed password for invalid user y from 192.168.40.9 port 2 from 203.0.113.7 port 23 ssh2",
             f"Connection closed by invalid user z 192.168.40.9 port 3 203.0.113.7 port 24 [preauth]",
             f"Disconnected from authenticating user root {DEV} port 25 [preauth]"]
    assert ssh_failures.parse(lines, INSIDE)["sources"] == [{"address": DEV, "attempts": 1}]


def test_two_reads_at_once_count_once(tmp_path):
    import threading
    conn = db.connect(tmp_path)
    gate = threading.Barrier(2)

    class Slow(Priv):
        def __call__(self, verb, *args, input=None):
            self.calls.append((verb, *args))
            cursor = input.strip()                      # the cursor is the helper's input
            return (0, {"sources": [{"address": DEV, "attempts": 5}], "cursor": "s=2"}) if not cursor \
                else (0, {"sources": [], "cursor": "s=2"})
    priv = Slow(None)
    ctx = brain_ctx(conn, priv)
    ts = [threading.Thread(target=mcp.import_ssh_failures, args=(ctx,)) for _ in range(2)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert conn.execute("SELECT COUNT(*) FROM audit WHERE action = 'login.fail'").fetchone()[0] == 1
    conn.close()
