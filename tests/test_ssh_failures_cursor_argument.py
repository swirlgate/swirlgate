"""The console imports an inside device brute-forcing the box's SSH as `login.fail` rows by asking the root helper's
socket for `ssh-failures`. `privsock.check_request` refuses every argument that starts with `-` and every argument
longer than 128 characters, and a journal cursor can be either (`-` for "no cursor yet"; a real cursor is about 124
characters and grows), so the cursor crosses as the request's input, not as an argument.

The end-to-end test goes through the real code on both sides of the socket: mcp.import_ssh_failures -> the console's
root_priv -> privsock.request -> a real Unix socket -> privsock.serve (check_request) -> swirlgate-priv's main (the
verb table's argument count, the stdin read, ssh_failures.status) -> a stand-in journalctl. The second half checks
every other verb the console calls with an argument against the same validator."""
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

from swirlgate import apply, config, db, mcp, priv, privsock, verbs
from swirlgate.mcp_tokens import Client
from swirlgate.web import staging
from tests.conftest import EXAMPLE

DEV = "192.168.40.177"                       # inside in the example config; invented
# a cursor longer than the socket's argument limit: the sequence numbers grow over a box's life
CURSOR = "s=" + "a" * 32 + ";i=" + "f" * 16 + ";b=" + "b" * 32 + ";m=" + "e" * 16 + ";t=" + "6" * 14 + ";x=" + "c" * 16


class Journal:
    """journalctl as the verb calls it: the first call (no cursor) has the last 10 minutes, the next ones nothing new."""

    def __init__(self):
        self.calls = []

    def __call__(self, argv, input=None):
        self.calls.append(argv)
        if argv[0] != "journalctl":
            return subprocess.CompletedProcess(argv, 1, "", "")
        lines = []
        if "--since" in argv:
            for i in range(12):
                lines += [f"Invalid user guess-{i} from {DEV} port {41000 + i}",
                          f"Connection closed by invalid user guess-{i} {DEV} port {41000 + i} [preauth]"]
        return subprocess.CompletedProcess(argv, 0, "\n".join(lines + [f"-- cursor: {CURSOR}"]) + "\n", "")


@pytest.fixture
def helper(tmp_path, monkeypatch):
    """A real socket served by privsock.serve, which runs swirlgate-priv's main in this process."""
    root = tmp_path / "root"
    (root / "etc/swirlgate").mkdir(parents=True)
    (root / "etc/swirlgate/swirlgate.toml").write_text(EXAMPLE.read_text())
    journal = Journal()

    def run_priv(argv, input="", **kw):
        assert argv[0] == privsock.SWIRLGATE_PRIV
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
    stop = threading.Event()
    refused = []

    def loop():
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            with conn:
                privsock.serve(conn, allowed={os.getuid()}, run=run_priv, log=refused.append,
                               read_only=True)
    t = threading.Thread(target=loop, daemon=True)
    t.start()
    monkeypatch.setattr(privsock, "SOCKET_RO", path)
    yield journal, refused
    stop.set()
    srv.close()


def brain_ctx(conn):
    return mcp.Context(running_text=EXAMPLE.read_text, priv=staging.root_priv, sys_root=Path("/"), conn=conn,
                       client=Client(1, "test", "brain", kind="brain", mode="management",
                                     groups=frozenset({"brain", "alerts"})))


def test_a_cursor_as_an_argument_is_refused_by_the_socket():
    for argv in (["ssh-failures", "-"], ["ssh-failures", CURSOR]):
        with pytest.raises(privsock.Refused):
            privsock.check_request(json.dumps({"argv": argv}).encode(), read_only=True)
    assert len(CURSOR) > privsock.MAX_ARG


def test_end_to_end_the_first_read_stores_the_cursor_writes_the_rows_and_the_next_read_starts_after_it(tmp_path,
                                                                                                         helper):
    journal, logged = helper
    conn = db.connect(tmp_path)
    events = next(t for t in mcp.TOOLS if t.name == "events")
    out = events.run(brain_ctx(conn), {"since_id": 0})
    assert [(e["actor"], e["action"], e["detail"]) for e in out["events"]] == [("sshd", "login.fail", f"{DEV} ×12")]
    assert db.get_setting(conn, mcp.SSH_CURSOR_KEY) == CURSOR
    assert not [line for line in logged if "refused" in line]
    first = journal.calls[0]
    assert "--since" in first and "--lines=+100000" in first                 # the oldest lines first
    events.run(brain_ctx(conn), {"since_id": 0})
    assert journal.calls[1][-1] == f"--after-cursor={CURSOR}"
    assert conn.execute("SELECT COUNT(*) FROM audit WHERE action = 'login.fail'").fetchone()[0] == 1
    conn.close()


def test_a_damaged_cursor_on_stdin_is_refused_by_the_verb_not_run(tmp_path, helper):
    journal, _ = helper
    code, out = staging.root_priv("ssh-failures", input="s=1 --output=x\n")
    assert code == 2 and "cursor" in out["error"] and journal.calls == []


# --- every other verb the console calls with an argument ----------------------------------------------------------

def _ok(argv: list[str]) -> bool:
    try:
        privsock.check_request(json.dumps({"argv": argv}).encode(), read_only=argv[0] in verbs.READ_ONLY_VERBS)
        return True
    except privsock.Refused:
        return False


def _worst(first: str, rest: str, longest: int) -> list[str]:
    """For a name rule "one of `first`, then up to longest-1 of `rest`": the longest such name for every first
    character the rule allows."""
    return [c + (rest[0] * (longest - 1)) for c in first]


ALNUM_LOWER = "abcdefghijklmnopqrstuvwxyz0123456789"


def test_every_console_verb_with_an_argument_is_listed_here():
    named = {n for n in verbs.CONSOLE_VERBS if verbs.VERBS[n].args}
    assert named == {"addon-install", "addon-remove", "addon-data", "addon-remove-data", "suricata-window", "crowdsec-unban", "openvpn-profile",
                     "ipsec-psk", "acme-secret", "dns-queries", "journal", "snapshots-rollback",
                     "snapshots-drop-old-root", "notify-secret", "notify-test", "action-release",
                     "neighbour-probe", "upnp-remove", "pppoe-network-password"}
    assert verbs.VERBS["ssh-failures"].args == 0                             # the cursor is input


def test_the_values_each_verb_is_handed_pass_the_sockets_argument_check():
    from swirlgate import addons, journal_log, snapshots
    from swirlgate.modules import openvpn
    from swirlgate.web import pages_logs, pages_snapshots
    cases = []
    cases += [["addon-install", n] for n in addons.REGISTRY] + [["addon-remove", n] for n in addons.REGISTRY]
    cases += [["addon-data", n] for n in addons.REGISTRY] + [["addon-remove-data", n] for n in addons.REGISTRY]
    cases += [["suricata-window", m, h] for m in ("1", "1440")
              for h in ("any", "192.0.2.255", "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff", "::1", "::ffff:192.0.2.1")]
    cases += [["crowdsec-unban", a] for a in ("192.0.2.1", "2001:db8::1", "::1", "192.0.2.0/24")]
    assert openvpn.CLIENT_RE.pattern.startswith("^[a-z0-9]")
    cases += [["openvpn-profile", n] for n in _worst(ALNUM_LOWER, "a", 31)]
    assert config.IPSEC_NAME_RE.pattern.startswith("^[a-z]")
    cases += [["ipsec-psk", n] for n in _worst("abcdefghijklmnopqrstuvwxyz", "a", 10)]
    cases += [["acme-secret", p] for p in config.ACME_PROVIDERS]
    cases += [["dns-queries", m] for m in ("1", "1440")]
    cases += [["journal", b, p, s] for b in pages_logs.BOOT_PARAM.values() for p in journal_log.PRIORITIES
              for s in journal_log.SOURCES]
    assert pages_snapshots.SNAPSHOT_NUMBER.pattern == r"^[0-9]{1,9}\Z"
    cases += [["snapshots-rollback", "999999999"], ["snapshots-drop-old-root", "@rootfs.before-999999999-20251130-235959"]]
    assert snapshots.OLD_ROOT_RE.match(cases[-1][1])
    cases += [["notify-secret", n] for n in _worst(ALNUM_LOWER, "a", 32)] + [["notify-test", "a" * 32]]
    cases += [["action-release", str(2 ** 63)]]
    # an address the console normalised (ipaddress), never one that starts with '-'
    cases += [["neighbour-probe", a] for a in ("192.0.2.255", "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff", "::ffff:192.0.2.1")]
    cases += [["pppoe-network-password", n] for n in _worst("abcdefghijklmnopqrstuvwxyz", "a", 10)]
    cases += [["upnp-remove", f"{proto}:{port}"] for proto in ("tcp", "udp") for port in ("1", "65535")]
    assert [c for c in cases if not _ok(c)] == []
    # FEED_NAME_RE (a [[notify]] name) matches a leading '-', which the socket refuses; the next test shows a new
    # config refuses such a name
    assert config.FEED_NAME_RE.match("-x") and not _ok(["notify-test", "-x"])


def test_a_new_notify_name_with_a_leading_dash_is_refused_and_a_running_one_still_boots():
    text = EXAMPLE.read_text() + '\n[[notify]]\nname = "-ops"\nkind = "webhook"\nurl = "https://192.0.2.9/hook"\n'
    cfg, errors = config.loads(text)
    assert not [e for e in errors if "notify" in str(e)]                     # validate (boot) lets it through
    from swirlgate.addons import ai
    [err] = config.argument_name_errors(cfg)
    assert str(err).startswith("notify[") and "refuses an argument that starts with '-'" in str(err)
    assert config.argument_name_errors(cfg, running=cfg) == []               # already running: let through
    assert any("notify" in str(e) for e in ai.config_errors(cfg, Path("/nonexistent"), None))
