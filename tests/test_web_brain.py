"""POST /brain/pair and the brain's client on /mcp (+ the heartbeat tool). The caller is faked
with TestClient's `client=`; every notification goes to a recording stand-in for notify.emit."""
import pytest

from swirlgate import brain, brain_local, db, notify
from tests.conftest import AGENT_UID, EXAMPLE
from tests.test_brain import BRAIN_IP, GRANTS, LINK, Sent
from tests.web_util import env, viewer  # noqa: F401

HEALTH = {"status", "doctor", "ipv6", "updates", "backup", "snapshots", "storage", "services", "uplink"}
ALERTS = {"alerts", "scans", "events", "actions"}

try:
    from fastapi.testclient import TestClient
except ImportError:                      # the web tests skip themselves through web_util
    TestClient = None


@pytest.fixture
def sent(monkeypatch):
    s = Sent()
    monkeypatch.setattr(notify, "emit", s)
    return s


@pytest.fixture
def brain_env(env, sent):
    """(admin client, a client whose peer address is the brain's, the console's database, the notification
    stand-in) with [brain] in the running config."""
    admin, csrf, stage, priv, running = env
    running.write_text(EXAMPLE.read_text() + LINK + GRANTS)
    conn = db.connect(running.parent.parent / "console")
    yield admin, peer_client(admin, BRAIN_IP), conn, sent
    conn.close()


def peer_client(admin, ip):
    return TestClient(admin.app, base_url="https://swirlgate.test", client=(ip, 50000))


def code_for(conn, running_cfg=None):
    from swirlgate import config
    cfg, _ = config.loads(EXAMPLE.read_text() + LINK)
    return brain.make_code(conn, cfg, actor="admin")[0]


def pair(client, code, name="test", **extra):
    return client.post("/brain/pair", json={"code": code, "name": name, "agent_version": "0.1.0", **extra})


def agent_client(client):
    """The same console, as the agent reaches it: over its own socket, where the console names it by its user."""
    return peer_client(client, brain_local.peer_name(AGENT_UID))


def rpc(client, token, method, params=None):
    """A client's call. One with a brain's token goes over the agent's socket, whichever client is given."""
    msg = {"jsonrpc": "2.0", "id": 1, "method": method}
    if params is not None:
        msg["params"] = params
    if token.startswith(brain.PREFIX):
        client = agent_client(client)
    return client.post("/mcp", json=msg, headers={"Authorization": f"Bearer {token}"})


def audit_actions(conn):
    return [(r["actor"], r["action"]) for r in conn.execute("SELECT actor, action FROM audit ORDER BY id")]


def test_the_pair_exchange_end_to_end(brain_env):
    admin, bc, conn, sent = brain_env
    code = code_for(conn)
    r = pair(bc, code)
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
    body = r.json()
    assert set(body) == {"token", "hostname", "version", "updates"} and body["token"].startswith("swirlgate_brain_")
    assert body["hostname"] and body["version"]
    row = brain.get(conn)
    assert row["name"] == "test" and row["paired_by"] == "admin" and body["token"] not in str(tuple(row))
    assert ("brain:test", "brain.pair") in audit_actions(conn)
    assert [(m[0], m[1], m[2]) for m in sent.msgs] == [("brain", "warn", "A brain was paired: test")]
    # the token works on /mcp, from that address
    tools = rpc(bc, body["token"], "tools/list").json()["result"]["tools"]
    assert {t["name"] for t in tools} == HEALTH | ALERTS | {"notify", "maintain"} | {"config", "history", "heartbeat", "mode_get", "mode_set", "report", "brain_config", "brain_host"}
    # the code is single use
    assert pair(bc, code, name="again").status_code == 403


def test_a_wrong_code_or_address_is_a_bare_403(brain_env):
    admin, bc, conn, sent = brain_env
    code = code_for(conn)
    other = peer_client(admin, "192.0.2.77")
    a, b, c = pair(other, code), pair(bc, "AAAA-AAAA-AAAA"), pair(bc, 12345)
    assert a.status_code == b.status_code == c.status_code == 403
    assert a.json() == b.json() == c.json() == {"error": "refused"}
    assert brain.code_state(conn)["tries"] == 2              # the stranger cost nothing
    assert brain.get(conn) is None
    for _ in range(3):
        pair(bc, "AAAA-AAAA-AAAA")
    assert pair(bc, code).status_code == 403                  # five wrong tries: dead for the right code too
    assert brain.get(conn) is None


def test_the_pairing_records_the_mac_the_brain_paired_from(env, sent):
    """Once the code is accepted, the console records the MAC of the neighbour entry for the [brain] address on its network (br-srv)."""
    admin, csrf, stage, priv, running = env
    running.write_text(EXAMPLE.read_text() + LINK + GRANTS)
    priv.neigh = [{"dev": "br-srv", "address": "192.168.50.9", "mac": "02:00:00:00:66:66", "state": "reachable"},
                  {"dev": "br-srv", "address": BRAIN_IP, "mac": "02:00:00:00:b2:01", "state": "reachable"}]
    conn = db.connect(running.parent.parent / "console")
    try:
        assert pair(peer_client(admin, BRAIN_IP), code_for(conn)).status_code == 200
        assert brain.get(conn)["mac"] == "02:00:00:00:b2:01" and "neighbours" in priv.calls
        assert ("brain:test", "brain.mac") in audit_actions(conn)
    finally:
        conn.close()


def test_no_link_in_the_config_is_a_403(env, sent):
    admin, csrf, stage, priv, running = env
    assert pair(peer_client(admin, BRAIN_IP), "AAAA-AAAA-AAAA").status_code == 403


def test_pair_is_rate_limited_to_ten_a_minute(brain_env):
    admin, bc, conn, sent = brain_env
    code = code_for(conn)
    codes = [pair(bc, "AAAA-AAAA-AAAA").status_code for _ in range(10)]
    assert codes == [403] * 10
    r = pair(bc, code)
    assert r.status_code == 429 and r.headers["retry-after"] == "60"
    assert brain.get(conn) is None


def test_pair_body_shapes(brain_env):
    admin, bc, conn, sent = brain_env
    code = code_for(conn)
    assert bc.post("/brain/pair", content=b"x" * 5000).status_code == 413
    assert bc.post("/brain/pair", content=b"not json").status_code == 400
    assert bc.post("/brain/pair", json=["a"]).status_code == 400
    bad = pair(bc, code, name="a b")
    assert bad.status_code == 400 and "name" in bad.json()["error"]
    assert brain.code_state(conn)["tries"] == 0 and brain.get(conn) is None
    assert pair(bc, code).status_code == 200


def paired_token(brain_env):
    admin, bc, conn, sent = brain_env
    token = pair(bc, code_for(conn)).json()["token"]
    sent.msgs.clear()
    return token


def test_heartbeat_is_not_audited_but_other_calls_are_as_the_brain(brain_env):
    admin, bc, conn, sent = brain_env
    token = paired_token(brain_env)
    before = len(audit_actions(conn))
    hb = rpc(bc, token, "tools/call", {"name": "heartbeat", "arguments": {"agent_version": "0.2.0", "model_ok": True,
                                                                          "note": "fine"}}).json()["result"]
    assert hb["isError"] is False and hb["structuredContent"]["mode"] == "management"
    assert brain.get(conn)["agent_version"] == "0.2.0" and brain.get(conn)["last_seen_at"]
    assert len(audit_actions(conn)) == before
    st = rpc(bc, token, "tools/call", {"name": "status"}).json()["result"]
    assert st["isError"] is False
    admin.app.state.mcp_flush()                                  # a brain reads are counted, written at the hour or at shutdown
    assert audit_actions(conn)[-1] == ("brain:test", "mcp.call.status")
    assert not any(a == "mcp.call.heartbeat" for _, a in audit_actions(conn))
    bad = rpc(bc, token, "tools/call", {"name": "heartbeat", "arguments": {"note": "n" * 121}}).json()["result"]
    assert bad["isError"] is True
    assert "error" in rpc(bc, token, "tools/call", {"name": "heartbeat", "arguments": {"x": 1}}).json()


def test_a_brain_has_the_groups_of_its_mode_and_no_more(brain_env):
    admin, bc, conn, sent = brain_env
    token = paired_token(brain_env)
    for tool in ("leases", "dns_queries"):
        r = rpc(bc, token, "tools/call", {"name": tool}).json()
        assert "error" in r and "needs the group" in r["error"]["message"]
        assert "management" in r["error"]["message"]


def test_a_plain_token_cannot_heartbeat_and_does_not_see_it(brain_env):
    admin, bc, conn, sent = brain_env
    csrf = admin.get("/").text.split('name="csrf" value="')[1].split('"')[0]
    import re
    t = re.search(r"<code>(swirlgate_mcp_[A-Za-z0-9_-]+)</code>",
                  admin.post("/mcp-tokens/add", data={"csrf": csrf, "name": "p", "scope": "traffic"}).text).group(1)
    assert "heartbeat" not in {x["name"] for x in rpc(admin, t, "tools/list").json()["result"]["tools"]}
    r = rpc(admin, t, "tools/call", {"name": "heartbeat"}).json()
    assert "needs scope 'brain'" in r["error"]["message"]


def test_the_token_from_another_address_is_a_401_and_audited_once_a_minute(brain_env):
    admin, bc, conn, sent = brain_env
    token = paired_token(brain_env)
    stranger = peer_client(admin, "192.0.2.77")
    ping = {"jsonrpc": "2.0", "id": 1, "method": "ping"}
    for t in (token, token, token, "swirlgate_brain_nope"):
        r = stranger.post("/mcp", json=ping, headers={"Authorization": f"Bearer {t}"})
        assert r.status_code == 401 and r.headers["www-authenticate"].startswith("Bearer")
    refused = [a for a in audit_actions(conn) if a[1] == "brain.refused"]
    assert len(refused) == 1
    assert token not in str([tuple(r) for r in conn.execute("SELECT * FROM audit")])
    assert rpc(bc, token, "ping").status_code == 200


def test_the_token_is_dead_once_the_link_leaves_the_config(brain_env):
    admin, bc, conn, sent = brain_env
    token = paired_token(brain_env)
    running = admin.app.state.staging.running
    running.write_text(EXAMPLE.read_text())
    assert rpc(bc, token, "ping").status_code == 401
    running.write_text(EXAMPLE.read_text() + LINK + GRANTS)
    assert rpc(bc, token, "ping").status_code == 200


def test_an_unpaired_token_is_dead(brain_env):
    admin, bc, conn, sent = brain_env
    token = paired_token(brain_env)
    brain.unpair(conn, actor="admin")
    assert rpc(bc, token, "ping").status_code == 401


# --- the mode on /mcp ------------------------------------------------------------------------------

def call(client, token, name, arguments=None):
    return rpc(client, token, "tools/call", {"name": name, "arguments": arguments or {}}).json()


def tool_names(client, token):
    return {t["name"] for t in rpc(client, token, "tools/list").json()["result"]["tools"]}


def test_tools_list_differs_by_mode(brain_env):
    admin, bc, conn, sent = brain_env
    token = paired_token(brain_env)
    own = {"heartbeat", "mode_get", "mode_set", "report", "brain_config", "brain_host"}
    assert tool_names(bc, token) == own | HEALTH | ALERTS | {"notify", "maintain"} | {"config", "history"}
    assert call(bc, token, "mode_set", {"mode": "monitoring", "reason": "odd scan"})["result"]["isError"] is False
    assert tool_names(bc, token) == own | HEALTH | ALERTS | {"notify", "maintain"} | {"config", "history", "leases", "neighbours", "dns_queries", "counters"}
    brain.set_mode(conn, config_of(admin), "management", "calm", actor="admin",
                   by_brain=False, emit=sent)
    assert "leases" not in tool_names(bc, token)


def config_of(admin):
    from swirlgate import config
    return config.loads(admin.app.state.staging.running_text())[0]


def test_mode_set_and_mode_get_end_to_end(brain_env):
    admin, bc, conn, sent = brain_env
    token = paired_token(brain_env)
    got = call(bc, token, "mode_get")["result"]["structuredContent"]
    assert got["mode"] == "management" and got["may_enter"] == "defense" and got["defense_ends_at"] is None
    assert "config" in got["groups"] and "leases" not in got["groups"] and "brain" in got["groups"]
    r = call(bc, token, "mode_set", {"mode": "defense", "reason": "a host is scanning"})["result"]
    assert r["isError"] is False and r["structuredContent"] == {"mode": "defense", "changed": True,
                                                                         "from": "management"}
    assert ("brain:test", "brain.mode") in audit_actions(conn)
    assert [(m[0], m[1]) for m in sent.msgs] == [("brain", "urgent")]
    got = call(bc, token, "mode_get")["result"]["structuredContent"]
    assert got["mode"] == "defense" and got["by"] == "brain:test" and got["defense_ends_at"] and "isolate" in got["groups"]
    assert call(bc, token, "mode_set", {"mode": "defense", "reason": "again"})["result"]["structuredContent"]["changed"] is False
    assert len(sent.msgs) == 1                           # a renewal is not told
    bad = call(bc, token, "mode_set", {"mode": "defense"})["result"]
    assert bad["isError"] is True and "reason" in bad["content"][0]["text"]
    assert "error" in call(bc, token, "mode_set", {"mode": "defense", "reason": "x", "extra": 1})


def test_the_brain_cannot_go_above_may_enter(brain_env):
    admin, bc, conn, sent = brain_env
    token = paired_token(brain_env)
    running = admin.app.state.staging.running
    running.write_text(EXAMPLE.read_text() + LINK.replace('address =', 'may_enter = "monitoring"\naddress =') + GRANTS)
    ok = call(bc, token, "mode_set", {"mode": "monitoring", "reason": "x"})["result"]
    assert ok["isError"] is False
    r = call(bc, token, "mode_set", {"mode": "defense", "reason": "x"})["result"]
    assert r["isError"] is True and "monitoring" in r["content"][0]["text"] and "may_enter" in r["content"][0]["text"]
    assert brain.get(conn)["mode"] == "monitoring"
    assert call(bc, token, "mode_set", {"mode": "management", "reason": "calm"})["result"]["isError"] is False


def test_a_call_outside_the_mode_is_refused_and_audited(brain_env):
    admin, bc, conn, sent = brain_env
    token = paired_token(brain_env)
    for _ in range(3):
        r = call(bc, token, "leases")
        assert "devices" in r["error"]["message"] and "management" in r["error"]["message"]
    refused = [a for a in audit_actions(conn) if a[1] == "mcp.refused.leases"]
    assert refused == [("brain:test", "mcp.refused.leases")]      # once a minute, not once a call
    assert ("brain:test", "mcp.call.leases") not in audit_actions(conn)
    # ... but counted: the minute's other two are one "×2 more" row, so the steering signal sees 3
    admin.app.state.mcp_flush()                                    # the console stopping (or the minute over)
    assert audit_rows(conn, "mcp.refused.leases") == [("brain:test", "needs the group devices"),
                                                      ("brain:test", "\u00d72 more in that minute")]


def test_a_brains_refused_read_is_counted_into_the_next_minutes_first_call(brain_env, monkeypatch):
    """The "×N more" row is written by the first brain call after the minute, not only at a stop."""
    from swirlgate import brain_act
    admin, bc, conn, sent = brain_env
    token = paired_token(brain_env)
    clock = [1000.0]
    monkeypatch.setattr(brain_act, "_mono", lambda: clock[0])
    for _ in range(4):
        call(bc, token, "leases")
    clock[0] += 61
    call(bc, token, "status")
    assert audit_rows(conn, "mcp.refused.leases")[-1] == ("brain:test", "\u00d73 more in that minute")


def test_the_grants_come_from_the_running_config_not_the_staged_one(brain_env):
    admin, bc, conn, sent = brain_env
    token = paired_token(brain_env)
    stage = admin.app.state.staging
    cfg = config_of(admin)
    cfg.brain.grants.management = cfg.brain.grants.management + ["devices"]
    stage.save(cfg)                                              # staged, not applied
    assert "leases" not in tool_names(bc, token)
    assert "error" in call(bc, token, "leases")
    stage.running.write_text(stage.running.read_text().replace('management = ["health"', 'management = ["devices", "health"'))
    assert "leases" in tool_names(bc, token)                     # the next request sees the applied change
    assert call(bc, token, "leases")["result"]["isError"] is False


def test_initialize_tells_the_brain_its_mode_and_groups(brain_env):
    admin, bc, conn, sent = brain_env
    token = paired_token(brain_env)
    text = rpc(bc, token, "initialize", {"protocolVersion": "2025-06-18"}).json()["result"]["instructions"]
    assert "Current mode: management" in text and "maintain" in text and "alerts, brain, config, health, maintain, notify" in text


def test_a_brain_and_a_token_with_the_same_id_do_not_share_the_hourly_audit(brain_env):
    """The read-audit throttle is keyed by the client's kind too: the brain (id 1 in its table) and
    the first MCP token (id 1 in its own) are different clients."""
    admin, bc, conn, sent = brain_env
    token = paired_token(brain_env)
    csrf = admin.get("/").text.split('name="csrf" value="')[1].split('"')[0]
    import re
    t = re.search(r"<code>(swirlgate_mcp_[A-Za-z0-9_-]+)</code>",
                  admin.post("/mcp-tokens/add", data={"csrf": csrf, "name": "p", "scope": "status"}).text).group(1)
    assert rpc(bc, token, "tools/call", {"name": "status"}).json()["result"]["isError"] is False
    assert rpc(admin, t, "tools/call", {"name": "status"}).json()["result"]["isError"] is False
    admin.app.state.mcp_flush()
    rows = [r for r in audit_actions(conn) if r[1] == "mcp.call.status"]
    assert ("brain:test", "mcp.call.status") in rows and ("mcp:p", "mcp.call.status") in rows


def test_a_report_reaches_the_brain_page_as_escaped_text(brain_env):
    """A report is model output — it may carry anything a device put in front of the model. The page
    shows it as text: no tag, no Markdown link, nothing clickable."""
    admin, bc, conn, sent = brain_env
    token = paired_token(brain_env)
    body = ('<script>alert(1)</script>\n[click me](https://198.51.100.99/phish) <b>bold</b> '
            'https://198.51.100.98/ <img src=x onerror=alert(2)>')
    title = '<i>urgent</i> & "quoted"'
    r = call(bc, token, "report", {"kind": "incident", "severity": "urgent", "title": title, "body": body,
                                    "incident": "INC-1"})
    assert r["result"]["isError"] is False
    page = admin.get("/brain").text
    assert "<script>alert(1)</script>" not in page and "&lt;script&gt;alert(1)&lt;/script&gt;" in page
    assert "[click me](https://198.51.100.99/phish)" in page                    # Markdown stays as typed
    assert "<a " not in page.split("<h2>Reports</h2>")[1].split("</main>")[0] and 'href="https://198.51.100' not in page
    assert "<b>bold</b>" not in page and "<img src=x" not in page and "&lt;img src=x onerror" in page
    assert "&lt;i&gt;urgent&lt;/i&gt; &amp; &#34;quoted&#34;" in page or "&lt;i&gt;urgent&lt;/i&gt; &amp; &quot;quoted&quot;" in page
    assert "INC-1" in page and "<pre" in page
    assert audit_rows(conn, "brain.report") == [("brain:test", f"incident urgent: {title}")]


def test_the_brain_page_lists_the_newest_20_reports_newest_first(brain_env):
    admin, bc, conn, sent = brain_env
    token = paired_token(brain_env)
    for i in range(25):
        conn.execute("INSERT INTO brain_reports (at, actor, kind, severity, title, body) VALUES (?, 'brain:test', "
                     "'note', 'info', ?, 'b')", (1_700_000_000 + i, f"report number {i:02d}"))
    page = admin.get("/brain").text
    assert page.count("report number") == 20
    assert page.index("report number 24") < page.index("report number 05") and "report number 04" not in page


def test_the_thirty_first_report_in_an_hour_is_refused_over_mcp(brain_env):
    admin, bc, conn, sent = brain_env
    token = paired_token(brain_env)
    for i in range(30):
        assert call(bc, token, "report", {"kind": "note", "severity": "info", "title": f"n{i}", "body": "x"})["result"]["isError"] is False
    r = call(bc, token, "report", {"kind": "note", "severity": "info", "title": "n30", "body": "x"})["result"]
    assert r["isError"] is True and "30 reports an hour" in r["content"][0]["text"]


def test_the_brain_notifies_through_the_firewall_with_its_tag(brain_env):
    admin, bc, conn, sent = brain_env
    token = paired_token(brain_env)
    r = call(bc, token, "notify", {"severity": "urgent", "title": "Scan", "text": "from 198.51.100.7"})
    assert r["result"]["isError"] is False and r["result"]["structuredContent"] == {"queued": True}
    assert [(m[0], m[1], m[2], m[3]) for m in sent.msgs] == [("brain", "urgent", "[brain] Scan", "from 198.51.100.7")]
    assert sent.msgs[0][4] == {"source": "brain:test"}
    assert audit_rows(conn, "brain.notify") == [("brain:test", "urgent: Scan")]
    assert audit_rows(conn, "mcp.call.notify") == [("brain:test", "")]        # a say tool: its own row per call


def test_report_calls_are_audited_one_row_each_not_counted(brain_env):
    admin, bc, conn, sent = brain_env
    token = paired_token(brain_env)
    for i in range(3):
        call(bc, token, "report", {"kind": "note", "severity": "info", "title": f"n{i}", "body": "x"})
    assert len(audit_rows(conn, "mcp.call.report")) == 3
    assert audit_rows(conn, "mcp.call.report")[0] == ("brain:test", "")


def audit_rows(conn, action):
    return [(r["actor"], r["detail"]) for r in conn.execute("SELECT actor, detail FROM audit WHERE action = ?", (action,))]


def test_a_brains_hundred_reads_are_one_counted_row(brain_env):
    """No row per poll — one `mcp.call.<tool>` row per tool per hour, `×N`, written when the hour turns
    or the process stops. A refusal is a row of its own."""
    admin, bc, conn, sent = brain_env
    token = paired_token(brain_env)
    for _ in range(100):
        assert rpc(bc, token, "tools/call", {"name": "status"}).json()["result"]["isError"] is False
    assert call(bc, token, "leases")["error"]                      # outside the management groups
    assert audit_rows(conn, "mcp.call.status") == []              # still in memory
    assert audit_rows(conn, "mcp.refused.leases") == [("brain:test", "needs the group devices")]
    admin.app.state.mcp_flush()                                    # what the lifespan does at shutdown
    assert audit_rows(conn, "mcp.call.status") == [("brain:test", "×100")]
    admin.app.state.mcp_flush()
    assert len(audit_rows(conn, "mcp.call.status")) == 1           # flushed once, not again


def test_the_hour_turning_flushes_the_count_and_starts_the_next(brain_env):
    admin, bc, conn, sent = brain_env
    token = paired_token(brain_env)
    for _ in range(3):
        rpc(bc, token, "tools/call", {"name": "status"})
    for e in admin.app.state.mcp_counted.values():
        e["start"] -= 3601                                         # an hour and a second ago
    rpc(bc, token, "tools/call", {"name": "doctor"})               # any later call notices
    assert audit_rows(conn, "mcp.call.status") == [("brain:test", "×3")]
    rpc(bc, token, "tools/call", {"name": "status"})
    admin.app.state.mcp_flush()
    assert audit_rows(conn, "mcp.call.status") == [("brain:test", "×3"), ("brain:test", "×1")]
    assert audit_rows(conn, "mcp.call.doctor") == [("brain:test", "×1")]


def test_a_plain_token_keeps_its_first_call_row(brain_env):
    admin, bc, conn, sent = brain_env
    csrf = admin.get("/").text.split('name="csrf" value="')[1].split('"')[0]
    import re
    t = re.search(r"<code>(swirlgate_mcp_[A-Za-z0-9_-]+)</code>",
                  admin.post("/mcp-tokens/add", data={"csrf": csrf, "name": "p", "scope": "status"}).text).group(1)
    for _ in range(5):
        rpc(admin, t, "tools/call", {"name": "status"})
    assert audit_rows(conn, "mcp.call.status") == [("mcp:p", "first call this hour")]


# --- a brain switched offline on /mcp --------------------------------------------------------------

def test_an_offline_brains_brain_config_is_a_refusal_row_only(brain_env):
    """`brain.config` means the model key may have left; a refused call handed nothing out."""
    admin, bc, conn, sent = brain_env
    token = paired_token(brain_env)
    assert call(bc, token, "brain_config")["result"]["isError"] is False
    assert audit_rows(conn, "brain.config") == [("brain:test", "")]                 # online: it left, one row
    brain.set_online(conn, config_of(admin), False, actor="admin")
    assert call(bc, token, "brain_config")["error"]["message"] == "the brain is offline"
    assert audit_rows(conn, "brain.config") == [("brain:test", "")]                 # no second row
    assert audit_rows(conn, "brain.refused") == [("brain:test", "brain_config: the brain is offline")]


def test_offline_the_brain_lists_only_heartbeat_and_its_calls_are_refused_once_a_minute(brain_env):
    admin, bc, conn, sent = brain_env
    token = paired_token(brain_env)
    brain.set_online(conn, config_of(admin), False, actor="admin")
    assert tool_names(bc, token) == {"heartbeat"}
    for name in ("status", "mode_set", "report", "maintain"):
        r = call(bc, token, name)
        assert r["error"]["message"] == "the brain is offline"
    assert audit_rows(conn, "brain.refused") == [("brain:test", "status: the brain is offline")]
    hb = call(bc, token, "heartbeat")["result"]["structuredContent"]
    assert hb["state"] == "offline" and hb["offline_at"] and hb["online_since"] is None
    assert not [a for a in audit_actions(conn) if a[1].startswith("mcp.")]
    admin.app.state.mcp_flush()
    assert not [a for a in audit_actions(conn) if a[1].startswith("mcp.")]
    brain.set_online(conn, config_of(admin), True, actor="admin")
    assert "status" in tool_names(bc, token)


# --- the switch, the Schedule form and the card on the console ---------------------------------------

def csrf_of_page(client):
    from tests.web_util import csrf_of
    return csrf_of(client)


def test_an_admin_switches_the_brain_offline_and_online_on_the_page(brain_env):
    admin, bc, conn, sent = brain_env
    paired_token(brain_env)
    page = admin.get("/brain").text
    assert 'class="badge ok">Online<' in page and 'name="online" value="0"' in page and "Switch offline" in page
    conn.execute("UPDATE brain SET last_seen_at = 1000000")                # its box went off long ago
    r = admin.post("/brain/online", data={"csrf": csrf_of_page(admin), "online": "0"}, follow_redirects=False)
    assert r.status_code == 303 and brain.get(conn)["online"] == 0
    assert audit_actions(conn)[-1] == ("admin", "brain.offline") and sent.msgs == []      # a person: no message
    page = admin.get("/brain").text
    assert 'class="badge neutral">Offline<' in page and "by admin" in page
    assert "The firewall is working without the brain." in page and "Its box is on" not in page
    assert "Switch online" in page and 'name="online" value="1"' in page
    r = admin.post("/brain/online", data={"csrf": csrf_of_page(admin), "online": "1"}, follow_redirects=False)
    assert r.status_code == 303 and brain.get(conn)["online"] == 1 and brain.get(conn)["came_up"] == 0
    assert 'class="badge">Starting…<' in admin.get("/brain").text
    assert admin.post("/brain/online", data={"csrf": csrf_of_page(admin), "online": "maybe"}).status_code == 400


def test_offline_with_a_recent_heartbeat_says_its_box_is_on(brain_env):
    admin, bc, conn, sent = brain_env
    token = paired_token(brain_env)
    admin.post("/brain/online", data={"csrf": csrf_of_page(admin), "online": "0"})
    assert call(bc, token, "heartbeat")["result"]["structuredContent"]["state"] == "offline"
    assert "Its box is on: it still sends heartbeats." in admin.get("/brain").text


def test_the_mode_buttons_are_disabled_offline_and_the_mode_post_is_refused(brain_env):
    admin, bc, conn, sent = brain_env
    paired_token(brain_env)
    admin.post("/brain/online", data={"csrf": csrf_of_page(admin), "online": "0"})
    page = admin.get("/brain").text
    form = page.split('action="/brain/mode"', 1)[1].split("</form>", 1)[0]
    assert form.count("disabled") == 4                                   # the reason and the three modes
    assert "The mode can be set only while the brain is online." in page
    r = admin.post("/brain/mode", data={"csrf": csrf_of_page(admin), "mode": "defense", "reason": "x"})
    assert r.status_code == 400 and "the brain is offline" in r.text and brain.get(conn)["mode"] == "management"
    admin.post("/brain/online", data={"csrf": csrf_of_page(admin), "online": "1"})
    form = admin.get("/brain").text.split('action="/brain/mode"', 1)[1].split("</form>", 1)[0]
    assert "disabled" not in form


def test_a_silent_brain_has_the_silent_badge(brain_env):
    admin, bc, conn, sent = brain_env
    paired_token(brain_env)
    conn.execute("UPDATE brain SET last_seen_at = ?", (1_000_000,))
    assert 'class="badge error">Silent<' in admin.get("/brain").text


def test_the_switch_is_admin_only_and_viewers_see_the_state(brain_env, viewer):
    admin, bc, conn, sent = brain_env
    paired_token(brain_env)
    client, csrf, stage = viewer
    page = client.get("/brain").text
    assert ">Online<" in page and "Switch offline" not in page and 'action="/brain/online"' not in page
    assert 'action="/brain/schedule"' not in page
    assert client.post("/brain/online", data={"csrf": csrf, "online": "0"}).status_code == 403
    assert client.post("/brain/schedule", data={"csrf": csrf, "window": "07:00-08:30"}).status_code == 403
    assert brain.get(conn)["online"] == 1 and stage.load()[0].brain.window is None


def test_the_schedule_form_stages_exactly_the_two_keys(brain_env):
    admin, bc, conn, sent = brain_env
    stage = admin.app.state.staging
    r = admin.post("/brain/schedule", data={"csrf": csrf_of_page(admin), "window": " 07:00-08:30 ",
                                            "wake_mac": "02:00:00:00:00:AB"}, follow_redirects=False)
    assert r.status_code == 303, r.text
    from swirlgate import config
    running_lines = set(config.dumps(config_of(admin)).splitlines())
    staged_lines = set(config.dumps(stage.load()[0]).splitlines())
    assert staged_lines - running_lines == {'window = "07:00-08:30"', 'wake_mac = "02:00:00:00:00:ab"'}
    assert running_lines - staged_lines == set()
    assert ("admin", "staged.brain.schedule") in audit_actions(conn)
    page = admin.get("/brain").text
    assert 'value="07:00-08:30"' in page and 'value="02:00:00:00:00:ab"' in page
    admin.post("/brain/schedule", data={"csrf": csrf_of_page(admin), "window": "", "wake_mac": ""})
    assert stage.load()[0].brain == config_of(admin).brain                # empty takes the keys away again


@pytest.mark.parametrize("data, message", [
    ({"window": "07:00-07:10"}, "brain.window"),
    ({"window": "7-8"}, "brain.window"),
    ({"wake_mac": "ff:ff:ff:ff:ff:ff"}, "brain.wake_mac"),
    ({"wake_mac": "nope"}, "brain.wake_mac"),
])
def test_a_bad_schedule_says_why_and_stages_nothing(brain_env, data, message):
    admin, bc, conn, sent = brain_env
    stage = admin.app.state.staging
    before = stage.load()[0].brain
    r = admin.post("/brain/schedule", data={"csrf": csrf_of_page(admin), **data})
    assert r.status_code == 400 and message in r.text
    assert stage.load()[0].brain == before


def test_the_schedule_needs_a_link(env):
    admin, csrf, stage, priv, running = env
    page = admin.get("/brain").text
    assert "the schedule is part of the [brain] section" in page and 'action="/brain/schedule"' not in page
    r = admin.post("/brain/schedule", data={"csrf": csrf, "window": "07:00-08:30"})
    assert r.status_code == 400 and stage.load()[0].brain is None


def test_the_page_shows_the_next_edge_of_the_running_window(brain_env):
    admin, bc, conn, sent = brain_env
    running = admin.app.state.staging.running
    assert "No window: the brain is switched by hand only." in admin.get("/brain").text
    running.write_text(EXAMPLE.read_text() + LINK.replace("address =", 'window = "00:00-23:59"\naddress =') + GRANTS)
    page = admin.get("/brain").text
    assert "Next: offline at " in page or "Next: online at " in page
    assert "No window" not in page


def test_the_overview_card_shows_every_state_and_offline_is_not_a_warning(brain_env):
    admin, bc, conn, sent = brain_env
    paired_token(brain_env)

    def card():
        page = admin.get("/").text
        return page.split("<h2>Brain</h2>", 1)[1].split("</div>\n</div>", 1)[0]
    assert "alive" in card() and "crit" not in card()
    admin.post("/brain/online", data={"csrf": csrf_of_page(admin), "online": "0"})
    assert "offline" in card() and "crit" not in card() and "warn" not in card()
    admin.post("/brain/online", data={"csrf": csrf_of_page(admin), "online": "1"})
    assert "starting…" in card() and "crit" not in card()
    conn.execute("UPDATE brain SET came_up = 1, last_seen_at = 1000000")
    assert "silent" in card() and "crit" in card()


def test_after_unpair_nothing_but_the_brain_page_mentions_a_brain(brain_env):
    import re
    admin, bc, conn, sent = brain_env
    paired_token(brain_env)
    admin.post("/brain/online", data={"csrf": csrf_of_page(admin), "online": "0"})
    admin.post("/brain/unpair", data={"csrf": csrf_of_page(admin)})
    admin.app.state.staging.running.write_text(EXAMPLE.read_text())
    for path in ("/", "/networks", "/firewall", "/general", "/audit"):
        html = re.sub(r'<a[^>]*href="/brain"[^>]*>[^<]*</a>', "", admin.get(path).text)
        if path == "/audit":                         # the audit log names what happened, by design
            continue
        assert "brain" not in html.lower(), path


def test_a_failing_mac_lookup_does_not_lose_the_pairing(env, sent, monkeypatch):
    """The code is spent once pair() has run, so the brain must get its token whatever learn_mac does."""
    admin, csrf, stage, priv, running = env
    running.write_text(EXAMPLE.read_text() + LINK + GRANTS)
    conn = db.connect(running.parent.parent / "console")

    def boom(*a, **k):
        raise RuntimeError("database is locked")
    monkeypatch.setattr(brain, "learn_mac", boom)
    try:
        r = pair(peer_client(admin, BRAIN_IP), code_for(conn))
        assert r.status_code == 200 and r.json()["token"].startswith("swirlgate_brain_")
    finally:
        conn.close()


def test_the_quarantine_form_refuses_the_paired_brains_mac(env, sent):
    admin, csrf, stage, priv, running = env
    running.write_text(EXAMPLE.read_text() + LINK + GRANTS)
    conn = db.connect(running.parent.parent / "console")
    try:
        assert pair(peer_client(admin, BRAIN_IP), code_for(conn)).status_code == 200
        from swirlgate import brain_host
        brain_host.record_mac(conn, "02:00:00:00:b2:01")
        r = admin.post("/firewall/quarantine/add", data={"csrf": csrf, "mac": "02:00:00:00:B2:01", "name": "brain"})
        assert r.status_code == 400 and "own network card" in r.text
        assert not stage.staged_path.exists()
    finally:
        conn.close()


def test_the_quarantine_form_refuses_the_direct_links_mac_before_a_re_pair(env, sent):
    """With no MAC recorded for the brain (paired before the console stored it), the form must still
    refuse the brain's MAC: the direct link's wire, read over the root helper, is the source."""
    from tests.test_brain_wake import DIRECT
    admin, csrf, stage, priv, running = env
    running.write_text(EXAMPLE.read_text() + DIRECT + GRANTS)
    priv.neigh = [{"address": "198.18.0.2", "dev": "usb0", "mac": "02:00:00:00:d1:01", "state": "REACHABLE"}]
    r = admin.post("/firewall/quarantine/add", data={"csrf": csrf, "mac": "02:00:00:00:d1:01", "name": "brain"})
    import html as _html
    assert r.status_code == 400 and "brain's own host" in _html.unescape(r.text)
    assert not stage.staged_path.exists()
    ok = admin.post("/firewall/quarantine/add", data={"csrf": csrf, "mac": "02:00:00:00:77:01", "name": "tv"},
                    follow_redirects=False)
    assert ok.status_code == 303 and stage.staged_path.exists()


def test_a_new_brain_paired_within_the_hour_has_its_reads_counted_under_its_own_name(brain_env):
    """The read counter is keyed by the brain's name, not its row id (always 1), so a new brain after an unpair is counted under its own name."""
    admin, bc, conn, sent = brain_env
    first = paired_token(brain_env)
    for _ in range(3):
        rpc(bc, first, "tools/call", {"name": "status"})
    brain.unpair(conn, actor="admin")
    second = pair(bc, code_for(conn), name="other").json()["token"]
    for _ in range(2):
        rpc(bc, second, "tools/call", {"name": "status"})
    admin.app.state.mcp_flush()
    assert sorted(audit_rows(conn, "mcp.call.status")) == [("brain:other", "×2"), ("brain:test", "×3")]
