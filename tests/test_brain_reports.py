"""The `report` tool — the table, the hourly cap, the limits, the audit row."""
import calendar
import time
from pathlib import Path

import pytest

from swirlgate import brain_reports, db, mcp
from swirlgate.mcp_tokens import Client
from tests.conftest import EXAMPLE


@pytest.fixture
def conn(tmp_path):
    c = db.connect(tmp_path)
    yield c
    c.close()


def brain_ctx(conn):
    text = EXAMPLE.read_text()
    client = Client(1, "test", "brain", kind="brain", mode="management", groups=frozenset({"brain"}))
    return mcp.Context(running_text=lambda: text, priv=lambda *a, **k: (2, {}), sys_root=Path("/"),
                        conn=conn, client=client)


def report(ctx, **over):
    args = {"kind": "checkup", "severity": "info", "title": "First checkup", "body": "all quiet"} | over
    return next(t for t in mcp.TOOLS if t.name == "report").run(ctx, args)


def test_the_migration_makes_the_table(conn):
    cols = {r["name"] for r in conn.execute("PRAGMA table_info(brain_reports)")}
    assert cols == {"id", "at", "actor", "kind", "severity", "title", "body", "incident"}


def test_a_report_is_stored_and_audited_with_kind_severity_and_title(conn):
    out = report(brain_ctx(conn), kind="incident", severity="urgent", title="Scan from 198.51.100.7",
                 body="line one\nline two\ttabbed\x07", incident="INC-2025-11-26")
    assert out == {"stored": True, "id": 1}
    row = brain_reports.newest(conn)[0]
    assert (row["actor"], row["kind"], row["severity"], row["incident"]) == ("brain:test", "incident", "urgent", "INC-2025-11-26")
    assert row["body"] == "line one\nline two\ttabbed"                        # control characters are gone, newline and tab stay
    audit = conn.execute("SELECT actor, detail FROM audit WHERE action = 'brain.report'").fetchall()
    assert [(a["actor"], a["detail"]) for a in audit] == [("brain:test", "incident urgent: Scan from 198.51.100.7")]
    assert "line one" not in audit[0]["detail"]                              # the body is not in the audit row


@pytest.mark.parametrize("over", [{"kind": "alarm"}, {"severity": "high"}, {"title": ""}, {"title": "t" * 121},
                                  {"body": ""}, {"body": "b" * 8001}, {"incident": "has space"},
                                  {"incident": "i" * 33}, {"title": 5}, {"kind": None}])
def test_arguments_are_checked(conn, over):
    with pytest.raises(mcp.ToolError):
        report(brain_ctx(conn), **over)
    assert brain_reports.newest(conn) == []


def test_the_limits_are_inclusive(conn):
    report(brain_ctx(conn), title="t" * 120, body="b" * 8000, incident="i" * 32)
    assert len(brain_reports.newest(conn)) == 1


def test_a_title_is_one_line(conn):
    report(brain_ctx(conn), title="two\nlines")
    assert brain_reports.newest(conn)[0]["title"] == "two lines"


def test_thirty_an_hour_and_the_31st_is_refused_with_a_message(conn):
    ctx = brain_ctx(conn)
    for i in range(30):
        report(ctx, title=f"r{i}")
    with pytest.raises(mcp.ToolError, match="at most 30 reports an hour"):
        report(ctx, title="r30")
    assert len(brain_reports.newest(conn, 100)) == 30
    assert conn.execute("SELECT COUNT(*) FROM audit WHERE action = 'brain.report'").fetchone()[0] == 30
    # an hour later the cap has room again
    brain_reports.add(conn, kind="note", severity="info", title="later", body="x", actor="brain:test",
                      now=time.time() + 3700)


def test_the_newest_200_are_kept(conn):
    base = time.time() - 100 * 3600
    for i in range(205):
        brain_reports.add(conn, kind="note", severity="info", title=f"r{i}", body="x", actor="brain:test",
                          now=base + i * 130)             # under 30 in any hour
    assert conn.execute("SELECT COUNT(*) FROM brain_reports").fetchone()[0] == 200
    assert brain_reports.newest(conn)[0]["title"] == "r204" and brain_reports.newest(conn, 500)[-1]["title"] == "r5"


def test_only_the_paired_brain_can_report(conn):
    ctx = brain_ctx(conn)
    plain = mcp.Context(running_text=ctx.running_text, priv=ctx.priv, sys_root=Path("/"), conn=conn,
                        client=Client(2, "tok", "traffic"))
    with pytest.raises(mcp.ToolError, match="no brain"):
        report(plain)
    assert not {"report"} & {t.name for t in mcp.tools_for(Client(2, "tok", "traffic"))}
    assert "report" in {t.name for t in mcp.tools_for(ctx.client)}


def test_report_is_a_write_with_its_required_arguments_in_the_schema():
    tool = next(t for t in mcp.TOOLS if t.name == "report")
    assert tool.writes is True and tool.group == "brain"
    assert tool.required == ("kind", "severity", "title", "body")
    assert set(tool.properties) == {"kind", "severity", "title", "body", "incident"}


def test_incident_seq_is_the_highest_counter_of_today_and_yesterday(conn):
    """A brain whose incident book is new continues from the firewall's reports."""
    now = calendar.timegm(time.strptime("2025-11-28 20:00", "%Y-%m-%d %H:%M"))
    ctx = brain_ctx(conn)
    for inc in ("20251128-001", "20251128-012", "20251128-003", "20251127-040", "20251120-099", "INC-1", ""):
        report(ctx, kind="incident", incident=inc)
    assert brain_reports.incident_seq(conn, now) == {"20251128": 12, "20251127": 40}
    assert brain_reports.incident_seq(conn, now + 3 * 86400) == {}


def test_shorten_cuts_at_a_word():
    """The firewall's cuts (a notification title, an audit detail) end at a word, in "…"."""
    from swirlgate import notify
    assert notify.shorten("isolate host 192.0.2.131 now", 20) == "isolate host…"
    assert notify.shorten("fits", 20) == "fits"
    assert notify.shorten("y" * 30, 10) == "y" * 9 + "…"


# --- a reserve for the incident whose action ran or was refused ---------------------------

# today's UTC date: the firewall takes an incident id only from today or yesterday (brain_reports._plausible)
TODAY = time.strftime("%Y%m%d", time.gmtime())

def _fill(conn, n=30):
    for i in range(n):
        brain_reports.add(conn, kind="incident", severity="warn", title=f"decoy {i}", body="signals only",
                          incident=f"{TODAY}-{i + 1:03d}", actor="brain:test")


def test_past_the_30_an_incident_the_brain_acted_for_still_gets_its_report(tmp_path):
    from swirlgate import db
    conn = db.connect(tmp_path)
    _fill(conn)
    with pytest.raises(brain_reports.ReportLimit):
        brain_reports.add(conn, kind="incident", severity="urgent", title="t", body="b", incident=f"{TODAY}-047",
                          actor="brain:test")
    conn.execute("INSERT INTO actions (kind, target, created_at, expires_at, actor, reason) VALUES (?, ?, ?, ?, ?, ?)",
                 ("isolate_device", "02:00:00:00:00:47", int(time.time()), int(time.time()) + 1800, "brain:test",
                  f"{TODAY}-047: rule: severe IDS alerts at a protected host"))
    assert brain_reports.add(conn, kind="incident", severity="urgent", title="t", body="b", incident=f"{TODAY}-047",
                             actor="brain:test")
    brain_reports.note_act(conn, f"{TODAY}-048")                     # asked and refused: the firewall noted it
    assert brain_reports.add(conn, kind="incident", severity="urgent", title="t", body="b", incident=f"{TODAY}-048",
                             actor="brain:test")
    with pytest.raises(brain_reports.ReportLimit):                    # another brain's action is not this one's
        brain_reports.add(conn, kind="incident", severity="urgent", title="t", body="b", incident=f"{TODAY}-047",
                          actor="brain:other")


def test_the_reserve_has_a_ceiling_and_one_incident_cannot_take_it_all(tmp_path):
    from swirlgate import db
    conn = db.connect(tmp_path)
    _fill(conn)
    brain_reports.note_act(conn, f"{TODAY}-100")
    for _ in range(brain_reports.RESERVE_PER_INCIDENT):
        brain_reports.add(conn, kind="incident", severity="warn", title="t", body="b", incident=f"{TODAY}-100",
                          actor="brain:test")
    with pytest.raises(brain_reports.ReportLimit):
        brain_reports.add(conn, kind="incident", severity="warn", title="t", body="b", incident=f"{TODAY}-100",
                          actor="brain:test")
    for i in range(brain_reports.RESERVE - brain_reports.RESERVE_PER_INCIDENT):
        iid = f"{TODAY}-2{i:02d}"
        brain_reports.note_act(conn, iid)
        brain_reports.add(conn, kind="incident", severity="warn", title="t", body="b", incident=iid, actor="brain:test")
    brain_reports.note_act(conn, f"{TODAY}-300")
    with pytest.raises(brain_reports.ReportLimit):                    # 40 in the hour: the reserve is spent
        brain_reports.add(conn, kind="incident", severity="warn", title="t", body="b", incident=f"{TODAY}-300",
                          actor="brain:test")


def test_incident_ids_whose_reports_were_refused_still_move_the_sequence(tmp_path):
    """Ids whose reports were refused still advance the day's sequence, so a new incident book does not reuse them."""
    from swirlgate import db
    conn = db.connect(tmp_path)
    now = time.time()
    day = time.strftime("%Y%m%d", time.gmtime(now))
    brain_reports.add(conn, kind="incident", severity="warn", title="t", body="b", incident=f"{day}-033",
                      actor="brain:test")
    brain_reports.note_seq(conn, f"{day}-047: rule: severe IDS alerts at a protected host")
    brain_reports.note_seq(conn, f"{day}-040")                       # lower: no change
    brain_reports.note_seq(conn, "20200101-999")                     # another day: ignored
    brain_reports.note_seq(conn, "not an id")
    assert brain_reports.incident_seq(conn, now)[day] == 47


def test_a_refused_report_call_notes_its_incident(tmp_path):
    from swirlgate import db
    conn = db.connect(tmp_path)
    day = time.strftime("%Y%m%d", time.gmtime())
    _fill(conn)
    c = mcp.Context(running_text=lambda: EXAMPLE.read_text(), priv=lambda *a, **k: (2, {}), sys_root=Path("/"),
                    conn=conn, client=Client(1, "test", "brain", kind="brain", mode="defense", groups=frozenset({"brain"})))
    with pytest.raises(mcp.CapFull):
        next(t for t in mcp.TOOLS if t.name == "report").run(c, {"kind": "incident", "severity": "warn", "title": "t",
                                                                 "body": "b", "incident": f"{day}-090"})
    assert brain_reports.incident_seq(conn)[day] == 90


def test_a_made_up_id_far_above_the_stored_ones_moves_nothing(tmp_path):
    """A brain cannot push the day's sequence to 999999 or write a row per made-up id."""
    from swirlgate import db
    conn = db.connect(tmp_path)
    day = time.strftime("%Y%m%d", time.gmtime())
    brain_reports.note_seq(conn, f"{day}-999999")
    brain_reports.note_act(conn, f"{day}-999999")
    assert brain_reports.incident_seq(conn).get(day, 0) == 0 and db.get_setting(conn, brain_reports.ACT_INCIDENTS_KEY) is None
    brain_reports.note_seq(conn, f"{day}-100")
    assert brain_reports.incident_seq(conn)[day] == 100
