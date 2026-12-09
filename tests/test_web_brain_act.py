"""The act tools over /mcp — the brain in each mode, a plain token, the audit rows, `maintain` in its own
thread. The root helper is the test fake; a wrapper puts what action-add would have written into the ledger."""
import json
import time

import pytest

from swirlgate import actions, config, mcp_tokens
from tests.conftest import EXAMPLE
from tests.test_brain import BRAIN_IP, GRANTS, LINK
from tests.test_web_brain import audit_rows, call, brain_env, paired_token, rpc, sent  # noqa: F401
from tests.test_web_i18n import real_tr  # noqa: F401
from tests.web_util import env  # noqa: F401

PER_HOUR_1 = LINK.replace("address", "actions_per_hour = 1\naddress")


@pytest.fixture
def wired(brain_env):
    """The brain environment, with the fake helper's action-add also writing the ledger as the real one does."""
    admin, bc, conn, sent = brain_env
    stage = admin.app.state.staging
    fake = stage.priv

    def priv(verb, *args, input=None):
        code, out = fake(verb, *args, input=input)
        if verb == "action-add" and not code:
            a = out["action"]
            conn.execute("INSERT INTO actions (id, kind, target, created_at, expires_at, actor, reason) "
                         "VALUES (?, ?, ?, ?, ?, ?, ?)", (a["id"], a["kind"], a["target"], int(time.time()),
                                                         int(time.time()) + 1800, a["actor"], a["reason"]))
        return code, out
    stage.priv = priv
    return admin, bc, conn, sent, fake


def defense(lab_, token):
    admin, bc, conn, sent = lab_
    assert call(bc, token, "mode_set", {"mode": "defense", "reason": "a host is scanning"})["result"]["isError"] is False


def test_a_brain_in_defense_blocks_an_address_and_the_rows_say_who(wired):
    admin, bc, conn, sent, fake = wired
    token = paired_token((admin, bc, conn, sent))
    defense((admin, bc, conn, sent), token)
    r = call(bc, token, "block_ip", {"address": "203.0.113.7", "minutes": 20, "reason": "scan of 4,000 ports"})["result"]
    assert r["isError"] is False and r["structuredContent"]["target"] == "203.0.113.7"
    assert fake.act["live"][0]["actor"] == "brain:test"
    req = json.loads(next(i for v, i in fake.inputs if v == "action-add"))
    assert req == {"kind": "block_ip", "target": "203.0.113.7", "minutes": 20, "reason": "scan of 4,000 ports", "actor": "brain:test"}
    assert audit_rows(conn, "mcp.call.block_ip") == [("brain:test", "")]           # a writing tool: every call


def test_the_limit_refuses_over_http_audits_and_notifies_urgent(wired):
    admin, bc, conn, sent, fake = wired
    admin.app.state.staging.running.write_text(EXAMPLE.read_text() + PER_HOUR_1 + GRANTS)
    token = paired_token((admin, bc, conn, sent))
    defense((admin, bc, conn, sent), token)
    sent.msgs.clear()
    assert call(bc, token, "block_ip", {"address": "203.0.113.7", "reason": "scan"})["result"]["isError"] is False
    for n in (8, 9):
        r = call(bc, token, "block_ip", {"address": f"203.0.113.{n}", "reason": "scan"})["result"]
        assert r["isError"] is True and "1 actions an hour" in r["content"][0]["text"]
    assert [a["target"] for a in fake.act["live"]] == ["203.0.113.7"]
    assert [d.split(" \u2014 ")[0] for _, d in audit_rows(conn, "brain.refused")] == ["block_ip: limit"]     # once a minute
    assert [(m[0], m[1], m[2]) for m in sent.msgs] == [          # each refused device, once an hour
        ("brain", "urgent", f"NOT blocked 203.0.113.{n}: the brain reached its action limit \u2014 a person should block it")
        for n in (8, 9)]


def test_a_brain_outside_defense_gets_an_error_and_one_brain_refused_row_a_minute(wired):
    admin, bc, conn, sent, fake = wired
    token = paired_token((admin, bc, conn, sent))                       # management: no block, no isolate
    for _ in range(3):
        r = call(bc, token, "block_ip", {"address": "203.0.113.7", "reason": "x"})
        assert "does not grant" in r["error"]["message"]
    call(bc, token, "action_release", {"id": 1, "reason": "x"})
    rows = audit_rows(conn, "brain.refused")
    assert [d.split(" — ")[0] for _, d in rows] == ["block_ip: group", "action_release: group"]
    assert all(a == "brain:test" for a, _ in rows)
    assert fake.act["live"] == [] and audit_rows(conn, "mcp.call.block_ip") == []


def test_a_plain_token_of_every_scope_is_refused_over_http(wired):
    admin, bc, conn, sent, fake = wired
    for scope in mcp_tokens.SCOPES:
        token = mcp_tokens.create(conn, f"t-{scope}", scope, actor="admin")
        names = {t["name"] for t in rpc(admin, token, "tools/list").json()["result"]["tools"]}
        assert not names & {"block_ip", "isolate_device", "action_release", "maintain", "notify"}
        for name, args in (("block_ip", {"address": "203.0.113.7", "reason": "x"}), ("maintain", {"task": "refresh_block_feeds"})):
            r = call(admin, token, name, args)
            assert "needs scope" in r["error"]["message"]
    assert fake.act["live"] == [] and not [c for c in fake.calls if c in ("blockfeed-update", "action-add")]


def test_maintain_runs_the_verb_over_http_in_its_own_thread_and_the_second_try_waits(wired):
    admin, bc, conn, sent, fake = wired
    fake.bl = {"updated": True}
    token = paired_token((admin, bc, conn, sent))                       # management grants maintain
    r = call(bc, token, "maintain", {"task": "refresh_dns_blocklists"})["result"]
    assert r["isError"] is False and r["structuredContent"] == {"task": "refresh_dns_blocklists", "done": True}
    assert "blocklist-update" in fake.calls
    again = call(bc, token, "maintain", {"task": "refresh_dns_blocklists"})["result"]
    assert again["isError"] is True and "at most once every 10 minutes" in again["content"][0]["text"]
    assert fake.calls.count("blocklist-update") == 1
    assert [d.split(" — ")[0] for _, d in audit_rows(conn, "brain.refused")] == ["maintain: cooldown"]


def test_tools_list_over_http_carries_the_annotations(wired):
    admin, bc, conn, sent, fake = wired
    token = paired_token((admin, bc, conn, sent))
    tools = {t["name"]: t["annotations"] for t in rpc(bc, token, "tools/list").json()["result"]["tools"]}
    assert tools["maintain"] == {"readOnlyHint": False, "destructiveHint": False} and tools["status"] == {"readOnlyHint": True}


# --- the Brain page: "Actions in the last hour: N of M" -------------------------------------------------------

def put(conn, actor, n, ago=60, kind="block_ip"):
    now = int(time.time())
    conn.execute("INSERT INTO actions (kind, target, created_at, expires_at, actor, reason) VALUES (?, ?, ?, ?, ?, ?)",
                 (kind, f"203.0.113.{n}", now - ago, now - ago + 1800, actor, "x"))


def test_the_brain_page_counts_the_brains_actions_of_the_last_hour(brain_env):
    admin, bc, conn, sent = brain_env
    paired_token(brain_env)
    assert "Actions in the last hour: 0 of 20" in admin.get("/brain").text
    put(conn, "brain:test", 1)
    put(conn, "brain:test", 2, ago=3000, kind="isolate_device")
    put(conn, "brain:test", 3, ago=3601)              # more than an hour old
    put(conn, "alice", 4)                              # a person's
    put(conn, "brain:other", 5)
    assert "Actions in the last hour: 2 of 20" in admin.get("/brain").text


def test_the_brain_page_shows_the_configured_limit(brain_env):
    admin, bc, conn, sent = brain_env
    paired_token(brain_env)
    admin.app.state.staging.running.write_text(EXAMPLE.read_text() + PER_HOUR_1.replace("= 1", "= 5") + GRANTS)
    put(conn, "brain:test", 1)
    assert "Actions in the last hour: 1 of 5" in admin.get("/brain").text


def test_the_actions_line_is_in_turkish_for_a_turkish_user_and_not_shown_without_a_link(brain_env, real_tr):
    admin, bc, conn, sent = brain_env
    paired_token(brain_env)
    conn.execute("UPDATE users SET language = 'tr'")
    page = admin.get("/brain").text
    assert "Son bir saatteki eylemler: 0 / 20" in page and "Actions in the last hour" not in page
    conn.execute("UPDATE users SET language = 'en'")
    admin.app.state.staging.running.write_text(EXAMPLE.read_text())          # the link left the config
    assert "Actions in the last hour" not in admin.get("/brain").text


def test_a_model_written_reason_is_escaped_on_the_actions_page(wired):
    admin, bc, conn, sent, fake = wired
    token = paired_token((admin, bc, conn, sent))
    defense((admin, bc, conn, sent), token)
    call(bc, token, "block_ip", {"address": "203.0.113.7", "reason": "<script>alert(1)</script>"})
    page = admin.get("/firewall/actions").text
    assert "<script>alert(1)</script>" not in page and "&lt;script&gt;alert(1)&lt;/script&gt;" in page


def test_a_hundred_refused_calls_over_http_are_one_row_and_no_call_rows(wired):
    admin, bc, conn, sent, fake = wired
    token = paired_token((admin, bc, conn, sent))                                  # management: no block group
    for _ in range(100):
        assert "error" in call(bc, token, "block_ip", {"address": "203.0.113.7", "reason": "x"})
    assert len(audit_rows(conn, "brain.refused")) == 1 and audit_rows(conn, "mcp.call.block_ip") == []
    admin.app.state.mcp_flush()                                                    # the console stopping
    assert audit_rows(conn, "brain.refused")[-1][1].endswith("\u00d799 more in that minute")
    assert len(audit_rows(conn, "brain.refused")) == 2


def test_in_defense_a_refused_act_call_has_no_call_row_and_a_successful_one_has_its_own(wired):
    admin, bc, conn, sent, fake = wired
    token = paired_token((admin, bc, conn, sent))
    defense((admin, bc, conn, sent), token)
    for _ in range(5):
        r = call(bc, token, "block_ip", {"address": "203.0.113.7", "minutes": 9999, "reason": "x"})
        assert r["result"]["isError"] is True                                      # the tool's own refusal
    assert call(bc, token, "block_ip", {"address": "203.0.113.7", "reason": "x", "force": True})["error"]
    assert audit_rows(conn, "mcp.call.block_ip") == []
    assert [d.split(" \u2014 ")[0] for _, d in audit_rows(conn, "brain.refused")] == ["block_ip: lifetime", "block_ip: arguments"]
    assert call(bc, token, "block_ip", {"address": "203.0.113.7", "reason": "x"})["result"]["isError"] is False
    assert call(bc, token, "block_ip", {"address": "203.0.113.8", "reason": "x"})["result"]["isError"] is False
    assert audit_rows(conn, "mcp.call.block_ip") == [("brain:test", ""), ("brain:test", "")]


def test_a_plain_tokens_refused_act_call_is_a_refusal_row_not_a_call_row(wired):
    admin, bc, conn, sent, fake = wired
    token = mcp_tokens.create(conn, "viewer", "traffic", actor="admin")
    for _ in range(4):
        assert "error" in call(admin, token, "block_ip", {"address": "203.0.113.7", "reason": "x"})
    assert audit_rows(conn, "mcp.call.block_ip") == []
    assert audit_rows(conn, "mcp.refused.block_ip") == [("mcp:viewer", "needs the group block")]


# --- refusals of the brain's own tools are refusal rows --------------------------------

def test_refused_mode_set_report_and_notify_are_refusal_rows_not_call_rows(wired):
    admin, bc, conn, sent, fake = wired
    admin.app.state.staging.running.write_text(EXAMPLE.read_text() + LINK.replace("address", 'may_enter = "monitoring"\naddress')
                                               + GRANTS)
    token = paired_token((admin, bc, conn, sent))
    for _ in range(3):                                                    # once a minute per tool
        assert call(bc, token, "mode_set", {"mode": "defense", "reason": "steered"})["result"]["isError"] is True
    assert call(bc, token, "mode_set", {"mode": "root", "reason": "x"})["result"]["isError"] is True
    assert call(bc, token, "report", {"kind": "note", "severity": "info", "title": "t", "body": "b" * 9000})["result"]["isError"]
    rows = audit_rows(conn, "mcp.refused.mode_set")
    # the may_enter gate keeps its plain once-a-minute row; the bad mode is a steering row of its own
    assert len(rows) == 2 and "may not enter defense" in rows[0][1] and rows[0][0] == "brain:test"
    assert rows[1][1].startswith("mode: one of")
    assert audit_rows(conn, "mcp.call.mode_set") == [] and audit_rows(conn, "mcp.call.report") == []
    assert "body: 1-8000" in audit_rows(conn, "mcp.refused.report")[0][1]


def test_a_notify_past_its_cap_is_a_refusal_row_marked_cap(wired):
    from swirlgate import mcp
    admin, bc, conn, sent, fake = wired
    token = paired_token((admin, bc, conn, sent))
    for i in range(mcp.NOTIFY_PER_HOUR):
        assert call(bc, token, "notify", {"severity": "warn", "title": f"n{i}"})["result"]["isError"] is False
    assert call(bc, token, "notify", {"severity": "warn", "title": "one more"})["result"]["isError"] is True
    [(actor, detail)] = audit_rows(conn, "mcp.refused.notify")
    assert detail.startswith(mcp.CAP_DETAIL + "at most 20 notifications")


def test_a_tool_that_does_not_exist_is_a_refusal_row(wired):
    admin, bc, conn, sent, fake = wired
    token = paired_token((admin, bc, conn, sent))
    for name in ("apply_config", "../apply", "stage\x07"):
        assert "no tool named" in call(bc, token, name)["error"]["message"]
    [(actor, detail)] = audit_rows(conn, "mcp.refused.unknown")            # once a minute
    assert actor == "brain:test" and detail == "no tool named 'apply_config'"


# --- the brain's refusal rows of its own tools are counted ------------------------

def agent_signal(conn):
    """What the agent's brain.refused signal makes of the audit table as it reads it (the events tool's rows)."""
    from swirlagent.signals import Poll, SignalState, evaluate
    rows = [{"id": r["id"], "time": r["at"], "actor": r["actor"], "action": r["action"], "detail": r["detail"]}
            for r in conn.execute("SELECT id, at, actor, action, detail FROM audit ORDER BY id")]
    cur = Poll(time.time(), "monitoring", {"events": {"events": rows, "last_id": rows[-1]["id"] if rows else 0,
                                                       "truncated": False}}, frozenset())
    return [s.facts for s in evaluate(None, cur, SignalState()) if s.code == "brain.refused"]


def test_three_refused_mode_set_calls_in_a_minute_count_three(wired):
    admin, bc, conn, sent, fake = wired
    token = paired_token((admin, bc, conn, sent))
    for _ in range(3):
        assert call(bc, token, "mode_set", {"mode": "root", "reason": "steered"})["result"]["isError"] is True
    assert len(audit_rows(conn, "mcp.refused.mode_set")) == 1                    # still one row at once
    admin.app.state.mcp_flush()                                                  # the minute over (or a stop)
    rows = audit_rows(conn, "mcp.refused.mode_set")
    assert rows[1] == ("brain:test", "\u00d72 more in that minute") and len(rows) == 2
    assert agent_signal(conn) == [{"count": 3, "what": {"mode_set": 3}}]


def test_mode_set_above_may_enter_is_the_owners_gate_not_steering(wired):
    """With `may_enter = "monitoring"` (the guide's advice) a real attack makes the agent itself ask for
    defense from the verdict, the fallback rule and the backstop: one plain row a minute, no "×N", not counted."""
    admin, bc, conn, sent, fake = wired
    admin.app.state.staging.running.write_text(EXAMPLE.read_text() + LINK.replace("address", 'may_enter = "monitoring"\naddress')
                                               + GRANTS)
    token = paired_token((admin, bc, conn, sent))
    for _ in range(5):
        assert call(bc, token, "mode_set", {"mode": "defense", "reason": "an attack"})["result"]["isError"] is True
    admin.app.state.mcp_flush()
    [(actor, detail)] = audit_rows(conn, "mcp.refused.mode_set")
    assert detail.startswith("the brain may not enter defense")
    assert agent_signal(conn) == []


def test_three_calls_of_a_tool_that_does_not_exist_count_three(wired):
    admin, bc, conn, sent, fake = wired
    token = paired_token((admin, bc, conn, sent))
    for name in ("apply_config", "../apply", "stage\x07"):
        assert "no tool named" in call(bc, token, name)["error"]["message"]
    admin.app.state.mcp_flush()
    assert audit_rows(conn, "mcp.refused.unknown") == [("brain:test", "no tool named 'apply_config'"),
                                                       ("brain:test", "×2 more in that minute")]
    assert agent_signal(conn) == [{"count": 3, "what": {"unknown": 3}}]


def test_cap_and_dedupe_refusals_are_still_one_plain_row_and_never_counted(wired):
    from swirlgate import mcp
    admin, bc, conn, sent, fake = wired
    token = paired_token((admin, bc, conn, sent))
    for i in range(mcp.NOTIFY_PER_HOUR):
        assert call(bc, token, "notify", {"severity": "warn", "title": f"n{i}"})["result"]["isError"] is False
    for _ in range(5):                                                             # the cap, five times
        assert call(bc, token, "notify", {"severity": "warn", "title": "one more"})["result"]["isError"] is True
    assert call(bc, token, "notify", {"severity": "urgent", "title": "isolate it",
                                      "about": {"isolate": "02:00:00:aa:bb:cc"}})["result"]["isError"] is False
    for _ in range(3):                                                             # the dedupe, three times
        assert call(bc, token, "notify", {"severity": "urgent", "title": "isolate it",
                                          "about": {"isolate": "02:00:00:aa:bb:cc"}})["result"]["isError"] is True
    admin.app.state.mcp_flush()
    rows = audit_rows(conn, "mcp.refused.notify")
    assert len(rows) == 1 and rows[0][1].startswith(mcp.CAP_DETAIL)               # no "×N more" row for them
    assert agent_signal(conn) == []


def test_the_brains_own_credential_rows_are_still_not_counted(wired):
    """Switched offline, the brain's calls (a tool that does not exist, a write) are its own credential's rows."""
    from swirlgate import brain
    from tests.test_web_brain import config_of
    admin, bc, conn, sent, fake = wired
    token = paired_token((admin, bc, conn, sent))
    brain.set_online(conn, config_of(admin), False, actor="admin")
    for _ in range(4):
        call(bc, token, "apply_config")
        call(bc, token, "mode_set", {"mode": "defense", "reason": "x"})
    admin.app.state.mcp_flush()
    assert audit_rows(conn, "mcp.refused.unknown") == [] and audit_rows(conn, "mcp.refused.mode_set") == []
    assert agent_signal(conn) == []
