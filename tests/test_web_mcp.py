"""The MCP endpoint (POST /mcp) and its tokens page."""
import re

from swirlgate import mcp_tokens
from tests.web_util import env, viewer  # noqa: F401

HEALTH = {"status", "doctor", "ipv6", "updates", "backup", "snapshots", "storage", "services", "uplink"}
ALERTS = {"alerts", "scans", "events", "actions"}


def make(client, csrf, name="agent", scope="status"):
    r = client.post("/mcp-tokens/add", data={"csrf": csrf, "name": name, "scope": scope})
    assert r.status_code == 200, r.text
    return re.search(r"<code>(swirlgate_mcp_[A-Za-z0-9_-]+)</code>", r.text).group(1)


def rpc(client, token, method, params=None, id_=1, **headers):
    msg = {"jsonrpc": "2.0", "id": id_, "method": method}
    if params is not None:
        msg["params"] = params
    return client.post("/mcp", json=msg, headers={"Authorization": f"Bearer {token}", **headers})


def test_token_shown_once_and_stored_hashed(env):
    client, csrf, stage, priv, running = env
    token = make(client, csrf)
    page = client.get("/mcp-tokens").text
    assert "agent" in page and token not in page
    stored = [p.read_bytes() for p in (running.parent.parent / "console").glob("swirlgate.db*")]
    assert stored and not any(token.encode() in b for b in stored)


def test_initialize_and_list_by_scope(env):
    client, csrf, *_ = env
    status_t, traffic_t = make(client, csrf, "a", "status"), make(client, csrf, "b", "traffic")
    r = rpc(client, status_t, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                              "clientInfo": {"name": "t", "version": "1"}})
    res = r.json()["result"]
    assert res["protocolVersion"] == "2025-06-18" and res["serverInfo"]["name"] == "swirlgate"
    assert client.post("/mcp", json={"jsonrpc": "2.0", "method": "notifications/initialized"},
                       headers={"Authorization": f"Bearer {status_t}"}).status_code == 202
    names = lambda t: {x["name"] for x in rpc(client, t, "tools/list").json()["result"]["tools"]}
    assert names(status_t) == HEALTH
    assert names(traffic_t) == HEALTH | ALERTS | {"config", "history", "leases", "neighbours", "dns_queries", "counters"}
    assert all(x["annotations"]["readOnlyHint"] for x in rpc(client, traffic_t, "tools/list").json()["result"]["tools"])


def test_calls(env):
    client, csrf, stage, priv, running = env
    t = make(client, csrf, "c", "traffic")
    st = rpc(client, t, "tools/call", {"name": "status", "arguments": {}}).json()["result"]
    assert st["isError"] is False and {n["network"] for n in st["structuredContent"]["networks"]} >= {"wan", "home"}
    cfg = rpc(client, t, "tools/call", {"name": "config"}).json()["result"]["structuredContent"]
    assert cfg["toml"] == running.read_text() and cfg["errors"] == []
    doc = rpc(client, t, "tools/call", {"name": "doctor"}).json()["result"]["structuredContent"]
    assert doc["checks"][0]["name"] == "sysctl"
    v6 = rpc(client, t, "tools/call", {"name": "ipv6"}).json()["result"]["structuredContent"]
    assert v6["default"]["via"] == "fe80::1"
    le = rpc(client, t, "tools/call", {"name": "leases"}).json()["result"]["structuredContent"]
    assert le["untrusted"] == ["leases[].hostname", "leases[].client_id"]
    hist = rpc(client, t, "tools/call", {"name": "history"}).json()["result"]["structuredContent"]
    assert hist["versions"] == []
    bad = rpc(client, t, "tools/call", {"name": "history", "arguments": {"version": "../../etc/shadow"}}).json()
    assert bad["result"]["isError"] is True
    assert "error" in rpc(client, t, "tools/call", {"name": "config", "arguments": {"x": 1}}).json()
    audit = client.get("/audit").text
    assert "mcp:c" in audit and "mcp.call.leases" in audit


def test_a_plain_token_of_any_scope_cannot_use_notify_or_report(env, monkeypatch):
    """The say tools are the brain's. A scope never holds the notify group, whatever it is."""
    from swirlgate import notify
    sent = []
    monkeypatch.setattr(notify, "emit", lambda *a, **k: sent.append(a) or True)
    client, csrf, *_ = env
    for scope in mcp_tokens.SCOPES:
        t = make(client, csrf, f"say-{scope}", scope)
        for tool, args in (("notify", {"severity": "urgent", "title": "x"}),
                           ("report", {"kind": "note", "severity": "info", "title": "x", "body": "y"})):
            r = rpc(client, t, "tools/call", {"name": tool, "arguments": args}).json()
            assert "error" in r and "result" not in r, (scope, tool)
            assert "needs scope" in r["error"]["message"] or "needs the group" in r["error"]["message"]
    assert sent == []
    audit = client.get("/audit").text
    assert "brain.notify" not in audit and "brain.report" not in audit


def test_scope_enforced_on_call(env):
    client, csrf, *_ = env
    t = make(client, csrf, "s", "status")
    r = rpc(client, t, "tools/call", {"name": "config"}).json()
    assert "needs scope 'config'" in r["error"]["message"]
    assert "error" in rpc(client, t, "tools/call", {"name": "apply"}).json()


def test_auth_and_origin(env):
    client, csrf, *_ = env
    t = make(client, csrf)
    assert rpc(client, "swirlgate_mcp_nope", "ping").status_code == 401
    assert client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "ping"}).status_code == 401
    assert rpc(client, t, "ping").json()["result"] == {}
    assert rpc(client, t, "ping", Origin="https://evil.example").status_code == 403
    assert rpc(client, t, "ping", Origin="https://swirlgate.test").status_code == 200
    assert client.get("/mcp").status_code == 405
    r = client.post("/mcp", content=b"[{}]", headers={"Authorization": f"Bearer {t}", "Content-Type": "application/json"})
    assert r.status_code == 400
    r = client.post("/mcp", content=b"{nope", headers={"Authorization": f"Bearer {t}"})
    assert r.json()["error"]["code"] == -32700
    assert rpc(client, t, "resources/list").json()["error"]["code"] == -32601


def test_revoke(env):
    client, csrf, *_ = env
    t = make(client, csrf, "gone")
    page = client.get("/mcp-tokens").text
    tid = re.search(r'action="/mcp-tokens/(\d+)/revoke"', page).group(1)
    assert client.post(f"/mcp-tokens/{tid}/revoke", data={"csrf": csrf}, follow_redirects=False).status_code == 303
    assert rpc(client, t, "ping").status_code == 401


def test_refused_inputs(env):
    client, csrf, *_ = env
    make(client, csrf, "dup")
    for data in ({"name": "dup", "scope": "status"}, {"name": "bad name", "scope": "status"},
                 {"name": "x", "scope": "root"}):
        assert client.post("/mcp-tokens/add", data={"csrf": csrf} | data).status_code == 400


def test_viewer_cannot_see_or_make_tokens(viewer):
    client, csrf, stage = viewer
    assert client.get("/mcp-tokens").status_code == 403
    assert client.post("/mcp-tokens/add", data={"csrf": csrf, "name": "v", "scope": "traffic"}).status_code == 403


def test_a_scope_is_a_fixed_set_of_groups():
    groups = {s: mcp_tokens.Client(1, "x", s).groups for s in mcp_tokens.SCOPES}
    assert groups["status"] == {"health"}
    assert groups["config"] == {"health", "config"}
    assert groups["traffic"] == {"health", "config", "alerts", "devices", "dns", "traffic"}
    c = mcp_tokens.Client(1, "x", "config")
    assert c.allows("health") and c.allows("config") and not c.allows("devices")


def test_no_scope_holds_the_brain_group_or_a_say_draft_or_act_group():
    banned = set(mcp_tokens.GROUPS_SAY) | set(mcp_tokens.GROUPS_DRAFT) | set(mcp_tokens.GROUPS_ACT) | {mcp_tokens.BRAIN_GROUP}
    for s in mcp_tokens.SCOPES:
        assert not mcp_tokens.SCOPE_GROUPS[s] & banned
        assert not mcp_tokens.Client(1, "x", s).allows("brain")
    assert mcp_tokens.read_groups() == set(mcp_tokens.GROUPS_READ)


def test_the_error_for_a_refused_call_names_scope_and_group(env):
    client, csrf, *_ = env
    t = make(client, csrf, "g", "status")
    msg = rpc(client, t, "tools/call", {"name": "leases"}).json()["error"]["message"]
    assert "needs scope 'traffic'" in msg and "group 'devices'" in msg


def test_dns_queries_tool(env):
    client, csrf, stage, priv, running = env
    t = make(client, csrf, "d", "traffic")
    off = rpc(client, t, "tools/call", {"name": "dns_queries"}).json()["result"]
    assert off["isError"] and "query logging is off" in off["content"][0]["text"]
    running.write_text(running.read_text().replace("[dns]\n", "[dns]\nlog_queries = true\n", 1))
    assert "log_queries = true" in running.read_text()
    out = rpc(client, t, "tools/call", {"name": "dns_queries", "arguments": {"minutes": 15}}).json()["result"]
    assert out["isError"] is False and out["structuredContent"]["minutes"] == 15
    assert ("dns-queries", "15") in priv.calls
    one = rpc(client, t, "tools/call", {"name": "dns_queries", "arguments": {"client": "192.168.40.100"}}).json()
    assert [c["client"] for c in one["result"]["structuredContent"]["clients"]] == ["192.168.40.100"]
    bad = rpc(client, t, "tools/call", {"name": "dns_queries", "arguments": {"minutes": 0}}).json()["result"]
    assert bad["isError"]
    s = make(client, csrf, "e", "config")
    assert "error" in rpc(client, s, "tools/call", {"name": "dns_queries"}).json()


def test_dns_page_log_switch(env):
    client, csrf, stage, *_ = env
    r = client.post("/dns/settings", data={"csrf": csrf, "upstream": "192.0.2.53", "log_queries": "on"},
                    follow_redirects=False)
    assert r.status_code == 303 and stage.load()[0].dns.log_queries is True
    client.post("/dns/settings", data={"csrf": csrf, "upstream": "192.0.2.53"})
    assert stage.load()[0].dns.log_queries is False


def test_history_lists_versions_in_the_order_they_were_written(env, tmp_path):
    """The tool and the console's History page share one order: a name written by a clock that was behind is newest."""
    import json
    client, csrf, *_ = env
    t = make(client, csrf, "h", "traffic")
    d = tmp_path / "var/lib/swirlgate/history"
    d.mkdir(parents=True)
    for n in ("20251119-120000", "20251119-130000", "20240101-000000"):
        (d / f"{n}.toml").write_text("x = 1\n")
    (d / "index.json").write_text(json.dumps({"next": 4, "seq": {
        "20251119-120000.toml": 1, "20251119-130000.toml": 2, "20240101-000000.toml": 3}}))
    out = rpc(client, t, "tools/call", {"name": "history"}).json()["result"]["structuredContent"]
    assert out["versions"] == ["20240101-000000", "20251119-130000", "20251119-120000"]


def test_the_config_and_its_history_give_no_client_the_rest_of_an_address(env, tmp_path):
    """A feed's or a webhook's address may carry a token; the client may be a hosted model."""
    client, csrf, stage, priv, running = env
    secret = "FAKE-token"
    plain = running.read_text()
    urls = (f'\n[[block_feed]]\nname = "drop"\nurl = "https://lists.example:8443/{secret}?token={secret}"\n'
            f'# was https://old.example/{secret}\n'
            f'\n[[notify]]\nname = "hook"\nkind = "webhook"\nurl = "https://hooks.example/T000/{secret}"\n')
    d = tmp_path / "var/lib/swirlgate/history"
    d.mkdir(parents=True, exist_ok=True)
    (d / "20260101-000000.toml").write_text(plain + urls.replace("T000", "T111"))
    running.write_text(plain + urls)
    token = make(client, csrf, "a", "config")
    call = lambda tool, **a: rpc(client, token, "tools/call", {"name": tool, "arguments": a}).json()["result"]["structuredContent"]      # noqa: E731
    cfg = call("config")
    assert secret not in str(cfg) and cfg["errors"] == [] and "may carry a token" in cfg["note"]
    assert 'url = "https://lists.example:8443"' in cfg["toml"] and "# was https://old.example\n" in cfg["toml"]
    assert cfg["toml"].startswith(plain.split("url =")[0])                      # the rest is the file as it is written
    out = call("history", version="20260101-000000")
    assert out["diff_from_running"] == [] and "part of a URL that is not shown" in out["note"]
    running.write_text(plain)
    out = call("history", version="20260101-000000")
    assert secret not in str(out) and any("hooks.example" in line for line in out["diff_from_running"])
