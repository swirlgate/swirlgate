"""Retention: audit rows, MCP last-use writes and call audits, confirmed-config history."""
import time

from swirlgate import audit, db


def conn_for(tmp_path):
    return db.connect(tmp_path)


def rows(conn):
    return conn.execute("SELECT COUNT(*) FROM audit").fetchone()[0]


def test_prune_by_age(tmp_path):
    conn = conn_for(tmp_path)
    now = int(time.time())
    for days in (200, 181, 10):
        conn.execute("INSERT INTO audit (at, actor, action, detail) VALUES (?, 'a', 'x', '')",
                     (now - days * 86400,))
    assert audit.prune(conn, now) == 2
    assert rows(conn) == 1


def test_prune_by_row_cap(tmp_path, monkeypatch):
    conn = conn_for(tmp_path)
    monkeypatch.setattr(audit, "MAX_ROWS", 5)
    now = int(time.time())
    for i in range(12):
        conn.execute("INSERT INTO audit (at, actor, action, detail) VALUES (?, 'a', ?, '')", (now, f"n{i}"))
    assert audit.prune(conn, now) == 7
    assert [r["action"] for r in audit.recent(conn)] == ["n11", "n10", "n9", "n8", "n7"]


def test_record_prunes_once_a_day_and_keeps_new_row(tmp_path, monkeypatch):
    conn = conn_for(tmp_path)
    clock = [1_000_000_000]
    monkeypatch.setattr(time, "time", lambda: clock[0])
    monkeypatch.setattr(audit, "MAX_ROWS", 3)
    audit.record(conn, "u", "first")          # first call prunes and stamps the time
    for i in range(6):
        audit.record(conn, "u", f"a{i}")      # within the day: no prune, rows pile up
    assert rows(conn) == 7
    clock[0] += audit.PRUNE_EVERY
    audit.record(conn, "u", "last")
    assert rows(conn) == 3
    assert audit.recent(conn)[0]["action"] == "last"


def test_old_rows_go_on_next_due_record(tmp_path, monkeypatch):
    conn = conn_for(tmp_path)
    now = 2_000_000_000
    monkeypatch.setattr(time, "time", lambda: now)
    conn.execute("INSERT INTO audit (at, actor, action, detail) VALUES (?, 'a', 'old', '')",
                 (now - 300 * 86400,))
    audit.record(conn, "u", "new")
    assert [r["action"] for r in audit.recent(conn)] == ["new"]


# --- MCP token last use --------------------------------------------------------------------------

from swirlgate import mcp_tokens


def test_token_touch_is_throttled(tmp_path, monkeypatch):
    conn = conn_for(tmp_path)
    clock = [1_000_000_000]
    monkeypatch.setattr(time, "time", lambda: clock[0])
    token = mcp_tokens.create(conn, "agent", "status", actor="admin")
    header = f"Bearer {token}"
    last = lambda: conn.execute("SELECT last_used_at FROM mcp_tokens").fetchone()[0]
    assert mcp_tokens.client_for(conn, header) is not None
    first = last()
    assert first == clock[0]
    clock[0] += mcp_tokens.TOUCH            # not yet "older than" TOUCH
    mcp_tokens.client_for(conn, header)
    assert last() == first
    clock[0] += 1
    mcp_tokens.client_for(conn, header)
    assert last() == clock[0]


# --- MCP call audit ------------------------------------------------------------------------------

import re

from swirlgate import mcp
from tests.web_util import env, viewer  # noqa: F401


def _token(client, csrf, scope="traffic"):
    r = client.post("/mcp-tokens/add", data={"csrf": csrf, "name": "poller", "scope": scope})
    return re.search(r"<code>(swirlgate_mcp_[A-Za-z0-9_-]+)</code>", r.text).group(1)


def _call(client, token, name):
    r = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name}},
                    headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200


def _count(client, action):
    return client.get("/audit").text.count(action)


def test_read_calls_audited_once_per_hour(env, monkeypatch):
    client, csrf, *_ = env
    clock = [5000.0]
    monkeypatch.setattr(time, "monotonic", lambda: clock[0])
    t = _token(client, csrf)
    _call(client, t, "status")
    _call(client, t, "status")
    _call(client, t, "doctor")                 # another tool: its own row
    assert _count(client, "mcp.call.status") == 1 and _count(client, "mcp.call.doctor") == 1
    assert "first call this hour" in client.get("/audit").text
    clock[0] += 3600
    _call(client, t, "status")
    assert _count(client, "mcp.call.status") == 2


def test_write_scope_calls_always_audited(env, monkeypatch):
    client, csrf, *_ = env
    t = _token(client, csrf)
    # A write tool the token may use: stand one in, in a group the token has (a tool outside the token's
    # groups is a refusal, `mcp.refused.<tool>`, not a call).
    fake = mcp.Tool("poke", "health", "test", lambda ctx, args: {}, writes=True)
    monkeypatch.setattr(mcp, "TOOLS", mcp.TOOLS + (fake,))
    monkeypatch.setattr(mcp, "handle", lambda msg, c, ctx: ({"jsonrpc": "2.0", "id": 1, "result": {}}, "poke"))
    for _ in range(3):
        _call(client, t, "poke")
    assert _count(client, "mcp.call.poke") == 3


# --- confirmed-config history --------------------------------------------------------------------

from swirlgate import apply
from tests.test_apply import OTHER, FakeModule, Runner, paths  # noqa: F401


def _history_files(paths_):
    """60 files in 2020: 5 each in January and February, then 50 in March..June (the newest 50)."""
    paths_.history.mkdir(parents=True, exist_ok=True)
    days = [(1, d) for d in range(1, 6)] + [(2, d) for d in range(1, 6)]
    days += [(3 + i // 13 % 4, i % 13 + 1) for i in range(50)]
    names = sorted({f"2020{m:02d}{d:02d}-120000.toml" for m, d in days})
    assert len(names) == 60
    for name in names:
        (paths_.history / name).write_text("x")
    return names


def test_prune_history_keeps_newest_and_first_of_each_month(paths):
    names = _history_files(paths)
    (paths.history / "notes.txt").write_text("mine")
    (paths.history / "20200101-1200.toml").write_text("odd shape")
    deleted = apply.prune_history(paths)
    left = {p.name for p in paths.history.iterdir()}
    assert set(names[-50:]) <= left
    assert {"20200101-120000.toml", "20200201-120000.toml"} <= left        # first of each older month
    assert not left & {f"2020{m}0{d}-120000.toml" for m in ("01", "02") for d in range(2, 6)}
    assert len(deleted) == 8
    assert {"notes.txt", "20200101-1200.toml"} <= left                    # other names untouched


def test_prune_history_swallows_delete_errors(paths, monkeypatch):
    _history_files(paths)
    real = type(paths.history).unlink

    def flaky(self, *a, **k):
        if self.name == "20200102-120000.toml":
            raise PermissionError("nope")
        return real(self, *a, **k)

    monkeypatch.setattr(type(paths.history), "unlink", flaky)
    deleted = apply.prune_history(paths)
    assert len(deleted) == 7 and (paths.history / "20200102-120000.toml").exists()


def test_confirm_with_full_history_prunes(paths):
    _history_files(paths)
    apply.apply(OTHER, paths, Runner(), modules=[FakeModule()])
    assert apply.confirm(paths, Runner())["state"] == "idle"
    files = {p.name for p in paths.history.iterdir() if p.suffix == ".toml"}
    assert len(files) == 53            # newest 50 (new file + 49) + the first of Jan, Feb and Mar
    assert "20200102-120000.toml" not in files and "20200101-120000.toml" in files



def test_a_scope_not_listed_as_read_is_audited_on_every_call(env, monkeypatch):
    """READ_SCOPES is its own list: a scope added to SCOPES (a write scope, the brain's actions) must
    not inherit the hourly read throttle — here every scope is taken off the read list."""
    from swirlgate import mcp_tokens
    assert set(mcp_tokens.READ_SCOPES) <= set(mcp_tokens.SCOPES)
    client, csrf, *_ = env
    monkeypatch.setattr(mcp_tokens, "READ_SCOPES", ())
    t = _token(client, csrf)
    _call(client, t, "status")
    _call(client, t, "status")
    assert _count(client, "mcp.call.status") == 2
