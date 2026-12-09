"""The `events` answer marks a `login.fail` row whose address is a declared
tester or a protected host now (by address, prefix, or the address its MAC holds now), as `alerts` and `scans` mark
their sources. Documentation-style addresses and MACs, no real device."""
import time
from pathlib import Path

from swirlgate import audit, db, mcp
from swirlgate.mcp_tokens import Client
from tests.conftest import EXAMPLE

TESTER, KEPT, OTHER, BY_MAC = "192.168.40.177", "192.168.40.178", "192.168.40.179", "192.168.40.180"
MAC = "02:00:5e:00:53:b4"


def ctx(tmp_path, conn, testers, protected):
    root = tmp_path / "root"
    (root / "var/lib/swirlgate").mkdir(parents=True)
    (root / "var/lib/swirlgate/dnsmasq.leases").write_text(f"{int(time.time()) + 86400} {MAC} {BY_MAC} h *\n")
    text = EXAMPLE.read_text() + "\n[actions]\nprotected = %r\ntesters = %r\n" % (protected, testers)
    text = text.replace("'", '"')
    return mcp.Context(running_text=lambda: text, priv=lambda *a, **k: (1, {}), sys_root=root, conn=conn,
                       client=Client(1, "test", "brain", kind="mcp", mode="management",
                                     groups=frozenset({"brain", "alerts"})))


def events(c):
    return next(t for t in mcp.TOOLS if t.name == "events").run(c, {"since_id": 0})["events"]


def test_login_fail_rows_of_testers_and_protected_hosts_are_marked(tmp_path):
    conn = db.connect(tmp_path)
    for detail in (f"{TESTER} ×12", KEPT, OTHER, f"{BY_MAC} ×3"):
        audit.record(conn, "sshd", "login.fail", detail)
    audit.record(conn, "admin", "mode.set", f"{TESTER} is not a login row")
    rows = events(ctx(tmp_path, conn, [TESTER, MAC], [KEPT]))
    marks = {e["detail"]: {k for k in ("tester", "protected") if e.get(k) is True} for e in rows}
    assert marks == {f"{TESTER} ×12": {"tester"}, KEPT: {"protected"}, OTHER: set(),
                     f"{BY_MAC} ×3": {"tester"}, f"{TESTER} is not a login row": set()}
    conn.close()


def test_no_lists_no_marks_and_the_rows_are_as_before(tmp_path):
    conn = db.connect(tmp_path)
    audit.record(conn, "sshd", "login.fail", TESTER)
    rows = events(ctx(tmp_path, conn, [], []))
    assert set(rows[0]) == {"id", "time", "local_time", "actor", "action", "detail"}
    conn.close()
