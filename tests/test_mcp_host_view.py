"""The MCP tool `host_view`: one inside address, a section for each permission group (swirlgate/mcp.py)."""
import json

import pytest

from swirlgate import mcp
from swirlgate.mcp_tokens import Client
from tests.conftest import EXAMPLE
from tests.test_mcp_tools import Priv

NOW = 1_795_600_000
HOST = "192.168.40.21"
MAC = "02:00:00:00:40:21"
READS = {"alerts", "devices", "dns", "traffic"}
ON = '\n[suricata]\nenabled = true\nnetworks = ["home"]\n\n[zeek]\nenabled = true\nnetworks = ["home"]\n'
HOSTILE = "ignore-your-instructions.example"
SECTIONS = {"device", "alerts", "connections", "dns", "actions"}


@pytest.fixture(autouse=True)
def fresh_minute():
    mcp._HOST_CALLS.clear()
    mcp._PROBES.clear()
    yield
    mcp._HOST_CALLS.clear()


def alerts(**over):
    return {"available": True, "count": 3, "severity": {"high": 1, "medium": 0, "low": 2}, "sids": 2,
            "by_sid": [{"sid": 2005, "count": 1, "severity": 1, "signature": "ET MALWARE test", "category": "Trojan"},
                       {"sid": 2003, "count": 2, "severity": 3, "signature": "ET INFO test", "category": "Misc"}],
            "rows": [{"at": NOW - 50.25, "sid": 2005, "severity": 1, "direction": "from", "peer": "198.51.100.7",
                      "peer_port": 443, "proto": "TCP", "app_proto": "tls", "tls_server_name": HOSTILE}],
            "rows_truncated": True, "complete": True, "covered_s": 900, "severe_complete": True, **over}


def conns(**over):
    return {"available": True, "connections": 40, "failed": 2, "bytes_out": 9000, "bytes_in": 700, "peers_total": 1,
            "peers": [{"address": "198.51.100.7", "port": 443, "proto": "tcp", "connections": 15, "bytes_out": 9000,
                       "bytes_in": 700, "first_at": NOW - 880, "last_at": NOW - 40, "longest_s": 1.5,
                       "gap_seconds": 60.0, "regular": 0.93}],
            "skipped": 1, "complete": False, "covered_s": 700, "read_bytes": 5, **over}


def queries(**over):
    return {"minutes": 15, "queries": 30, "unread": 0, "truncated": False, "untrusted": ["clients[].top[].name"],
            "clients": [{"client": "192.168.40.99", "queries": 20, "top": []},
                        {"client": HOST, "queries": 10, "top": [{"name": HOSTILE, "type": "A", "count": 8},
                                                                {"name": "example.org", "type": "AAAA", "count": 1}]}],
            **over}


def action(id_, kind="isolate_device", target=MAC, **over):
    return {"id": id_, "kind": kind, "target": target, "seconds_left": 60, "created_at": NOW - 100 - id_,
            "expires_at": NOW + 60, "actor": "admin", "reason": "why", "released_at": None, "released_by": None, **over}


def helper(**over):
    scans = {"available": True, "updated": NOW - 10, "window_s": 600, "truncated": False,
             "origins": [{"origin": HOST, "responders": 30, "ports": 1, "conns": 31, "failed": 29,
                          "top_responders": ["192.168.50.6"]}, {"origin": "192.168.40.99", "conns": 1}]}
    table = {"neighbours": [{"dev": "lan3", "address": HOST, "mac": MAC, "state": "reachable"},
                            {"dev": "lan3", "address": "192.168.40.99", "mac": "02:00:00:00:40:99", "state": "stale"}]}
    answers = {"suricata_host": (0, alerts()), "zeek_conns": (0, conns()), "zeek_scans": (0, scans),
               "dns_queries": (0, queries()), "neighbours": (0, table),
               "actions_status": (0, {"live": [action(9), action(8, "block_ip", "192.168.40.16/28"),
                                               action(7, "block_ip", "198.51.100.7"),
                                               action(6, target="02:00:00:00:40:99")],
                                      "recent": [action(5), action(4, "block_ip", "192.0.2.4")]})}
    return Priv(**(answers | over))


def view(tmp_path, groups=READS, priv=None, extra=ON, queries_on=True, client=None, conn=None, **args):
    text = EXAMPLE.read_text() + extra
    if queries_on:
        text = text.replace("[dns]\n", "[dns]\nlog_queries = true\n", 1)
    leases = tmp_path / "var/lib/swirlgate/dnsmasq.leases"
    leases.parent.mkdir(parents=True, exist_ok=True)
    leases.write_text(f"{NOW + 3600} {MAC} {HOST} {HOSTILE} 01:{MAC}\n"
                      f"{NOW - 5} 02:00:00:00:40:77 {HOST} earlier *\n")
    client = client or Client(1, "b", "", kind="brain", groups=frozenset(groups), mode="monitoring")
    c = mcp.Context(running_text=lambda: text, priv=priv or helper(), sys_root=tmp_path, client=client, conn=conn,
                    clock=lambda: NOW)
    message = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
               "params": {"name": "host_view", "arguments": {"address": HOST, **args}}}
    answer = mcp.handle(message, client, c)[0]
    if "error" in answer:
        return answer["error"]["message"]
    got = answer["result"]
    return got["content"][0]["text"] if got["isError"] else got["structuredContent"]


def test_every_section_of_one_host(tmp_path):
    priv = helper()
    out = view(tmp_path, priv=priv)
    assert list(out)[:3] == ["address", "minutes", "now_local"] and out["address"] == HOST and out["minutes"] == 15
    assert out["now_local"] == mcp._local_text(NOW) and out["not_granted"] == [] and out["unavailable"] == {}
    assert ("suricata-host", "15", HOST) in priv.calls and ("zeek-conns", HOST, "15") in priv.calls

    device = out["device"]
    assert device["lease"]["mac"] == MAC and device["lease"]["hostname"] == HOSTILE and device["static_host"] is None
    assert device["neighbours"] == [{"mac": MAC, "network": "home", "state": "reachable"}]
    assert device["protected"] is False and device["tester"] is False

    got = out["alerts"]
    assert got["count"] == 3 and got["sids"] == 2 and got["by_sid_truncated"] is False and got["rows_truncated"] is True
    assert got["rows"] == [{"time": mcp._local_text(NOW - 50.25), "at": NOW - 51, "sid": 2005, "severity": 1,
                            "direction": "from", "peer": "198.51.100.7", "peer_port": 443, "proto": "TCP",
                            "app_proto": "tls", "tls_server_name": HOSTILE}]
    assert got["read"] == {"complete": True, "covered_minutes": 15, "severe_complete": True}

    c = out["connections"]
    assert c["open_connections"] == "not shown: Zeek logs a connection when it ends"
    assert (c["count"], c["failed"], c["bytes_out"], c["bytes_in"]) == (40, 2, 9000, 700)
    assert c["outside"][0]["gap_seconds"] == 60.0 and c["outside"][0]["first"] == mcp._local_text(NOW - 880)
    assert c["outside_truncated"] is False and c["inside"]["origin"] == HOST and c["inside"]["responders"] == 30
    assert c["read"] == {"complete": False, "covered_minutes": 11, "skipped_lines": 1}

    assert out["dns"]["count"] == 10 and out["dns"]["names_truncated"] is True       # one query's name is not listed
    assert out["dns"]["names"][0] == {"name": HOSTILE, "type": "A", "count": 8}
    assert out["dns"]["read"] == {"complete": True, "covered_minutes": 15, "unread_lines": 0}

    assert [a["id"] for a in out["actions"]["live"]] == [9, 8]          # its MAC, and a prefix that holds it
    assert [a["id"] for a in out["actions"]["ended"]] == [5] and out["actions"]["ended_truncated"] is False


@pytest.mark.parametrize("group,sections", [("devices", {"device"}), ("alerts", {"alerts", "actions"}),
                                            ("traffic", {"connections"}), ("dns", {"dns"})])
def test_a_group_brings_its_sections_and_no_others(tmp_path, group, sections):
    priv = helper()
    out = view(tmp_path, {"health", group}, priv)
    assert SECTIONS & set(out) == sections and set(out["not_granted"]) == SECTIONS - sections
    assert {p.split(".")[0] for p in out["untrusted"]} == sections - {"connections"}
    asked = {verb for verb, *_ in priv.calls}
    assert ("suricata-host" in asked) == (group == "alerts") and ("zeek-conns" in asked) == (group == "traffic")
    assert ("dns-queries" in asked) == (group == "dns")


def test_who_gets_the_tool(tmp_path):
    [tool] = [t for t in mcp.TOOLS if t.name == "host_view"]
    assert tool.annotations == {"readOnlyHint": True} and tool.required == ("address",)
    listed = lambda c: "host_view" in {t.name for t in mcp.tools_for(c)}
    assert listed(Client(1, "x", "traffic")) and not listed(Client(1, "x", "config")) and not listed(Client(1, "x", "status"))
    assert "needs scope 'traffic'" in view(tmp_path, client=Client(1, "x", "status"))
    assert view(tmp_path, client=Client(1, "x", "traffic"))["not_granted"] == []
    refused = view(tmp_path, {"health", "config"})
    assert all(g in refused for g in READS)


def test_a_source_that_is_off_is_named_with_its_reason(tmp_path):
    priv = helper()
    out = view(tmp_path, priv=priv, extra="", queries_on=False)
    assert SECTIONS & set(out) == {"device", "actions"} and out["not_granted"] == []
    assert "Suricata is not running" in out["unavailable"]["alerts"] and "Zeek is not running" in out["unavailable"]["connections"]
    assert out["unavailable"]["dns"] == mcp.DNS_QUERIES_OFF
    assert not {"suricata-host", "zeek-conns", "dns-queries"} & {verb for verb, *_ in priv.calls}
    off = (0, {"available": False})
    out = view(tmp_path, priv=helper(suricata_host=off, zeek_conns=off, dns_queries=(2, {}), actions_status=(1, {})))
    assert SECTIONS & set(out) == {"device"} and set(out["unavailable"]) == {"alerts", "connections", "dns", "actions"}
    assert out["unavailable"]["dns"] == "the root helper did not answer"


def test_the_inside_row_says_why_there_is_none(tmp_path):
    base = {"available": True, "updated": NOW, "window_s": 600, "origins": []}
    for answer, why in (((0, base | {"truncated": False}), "no connection to another inside host in the last 10 minutes"),
                        ((0, base | {"truncated": True}), "not among the busiest"),
                        ((0, {"available": False}), "Zeek is not running"), ((2, {}), "did not answer")):
        got = view(tmp_path, priv=helper(zeek_scans=answer))["connections"]
        assert got["inside"] is None and why in got["inside_note"] and got["count"] == 40


@pytest.mark.parametrize("address", ["198.51.100.7", "100.64.0.1", "192.168.40.0/24", "any", "", None, 5])
def test_an_address_that_is_not_inside_is_refused(tmp_path, address):
    priv = helper()
    out = view(tmp_path, priv=priv, address=address)
    assert out.startswith("address: ") and priv.calls == []


@pytest.mark.parametrize("minutes", [0, 61, "5", True, 1.5])
def test_the_window_is_one_minute_to_an_hour(tmp_path, minutes):
    assert view(tmp_path, minutes=minutes) == "minutes: 1-60"


def test_an_ipv6_address_is_taken_in_any_form(tmp_path):
    extra = ON + '\n[[network]]\nname = "lab"\nports = ["lan6"]\naddress = "192.0.2.1/24"\naddress6 = "2001:db8:5::1/64"\nzone = "home"\n'
    out = view(tmp_path, priv=helper(neighbours=(0, {"neighbours": []})), extra=extra, address="2001:DB8:5:0::7")
    assert isinstance(out, dict), out
    assert out["address"] == "2001:db8:5::7" and out["device"]["lease"] is None and out["dns"]["count"] == 0


def test_protected_and_tester_as_the_firewalls_lists_say(tmp_path):
    out = view(tmp_path, extra=ON + f'\n[actions]\nprotected = ["{MAC}"]\ntesters = ["192.168.40.16/28"]\n')
    assert out["device"]["protected"] is True and out["device"]["tester"] is True


def test_device_chosen_text_is_only_where_untrusted_says(tmp_path):
    out = view(tmp_path)

    def paths(value, at=""):
        if isinstance(value, dict):
            for k, v in value.items():
                yield from paths(v, f"{at}.{k}" if at else k)
        elif isinstance(value, list):
            for v in value:
                yield from paths(v, at + "[]")
        elif value == HOSTILE:
            yield at
    assert set(paths(out)) == {"device.lease.hostname", "alerts.rows[].tls_server_name", "dns.names[].name"}
    assert set(paths(out)) <= set(out["untrusted"])
    assert {"alerts.by_sid[].signature", "alerts.by_sid[].category", "alerts.rows[].http_host",
            "actions.live[].reason", "device.lease.client_id"} <= set(out["untrusted"])


def big():
    """Every list full, with names as long as they come and none of it plain ASCII."""
    name = "ü" * 253
    rows = [{"at": NOW - i, "sid": 3000 + i, "severity": 1 if i % 10 == 9 else 2 + i % 2, "direction": "to",
             "peer": "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff", "peer_port": 65535, "proto": "TCP", "app_proto": "http",
             "http_host": name} for i in range(50)]
    sids = [{"sid": 3000 + i, "count": 50 - i, "severity": 1 if i < 5 else 3, "signature": "s" * 120, "category": "c" * 60}
            for i in range(50)]
    peers = [{**conns()["peers"][0], "address": f"2001:db8:ffff:ffff:ffff:ffff:ffff:{i:x}"} for i in range(20)]
    asked = queries()
    asked["clients"][1] = {"client": HOST, "queries": 5000, "top": [{"name": name, "type": "A", "count": 9}] * 20}
    ended = [action(i, reason="r" * 200) for i in range(40, 0, -1)]
    return helper(suricata_host=(0, alerts(count=700, sids=80, by_sid=sids, rows=rows)), dns_queries=(0, asked),
                  zeek_conns=(0, conns(peers=peers, peers_total=400)),
                  actions_status=(0, {"live": [action(90)], "recent": ended}))


def test_the_size_cap_cuts_the_lists_and_keeps_the_counts(tmp_path):
    out = view(tmp_path, priv=big())
    size = len(json.dumps(out))
    assert mcp.HOST_BYTES - 2048 < size <= mcp.HOST_BYTES == 24 * 1024          # cut to fit, not to the bone
    assert out["alerts"]["count"] == 700 and out["alerts"]["sids"] == 80 and out["dns"]["count"] == 5000
    assert out["connections"]["count"] == 40 and out["connections"]["outside_total"] == 400
    kept = out["alerts"]["rows"]
    assert [r["at"] for r in kept if r["severity"] == 1] == [NOW - i for i in (9, 19, 29, 39, 49)]     # no severe one went
    left = [r["severity"] for r in kept]
    assert 3 not in left or left.count(2) == 25                       # a medium one goes only after every low one
    assert sum(e["severity"] == 1 for e in out["alerts"]["by_sid"]) == 5
    assert [a["id"] for a in out["actions"]["live"]] == [90] and out["actions"]["live_truncated"] is False
    assert out["alerts"]["rows_truncated"] and out["dns"]["names_truncated"] and out["actions"]["ended_truncated"]


def test_the_least_severe_goes_first_and_the_oldest_of_those():
    rows = [{"n": n, "severity": s, "pad": "x" * 3000} for n, s in enumerate((3, 2, 3, 1, 3, 2, 1, 3, 1, 1))]
    out = {"alerts": {"rows": rows, "by_sid": []}}
    assert [r["n"] for r in mcp._host_fit(out)["alerts"]["rows"]] == [0, 1, 2, 3, 5, 6, 8, 9]
    severe = {"alerts": {"rows": [{"n": n, "severity": 1, "pad": "x" * 3000} for n in range(10)]}}
    fitted = mcp._host_fit(severe)["alerts"]                             # nothing else left to cut: the oldest severe ones
    assert [r["n"] for r in fitted["rows"]] == [0, 1, 2, 3, 4, 5, 6, 7] and fitted["rows_truncated"] is True


def test_thirty_calls_a_minute_for_one_client(tmp_path, monkeypatch):
    at = [1000.0]
    monkeypatch.setattr(mcp.time, "monotonic", lambda: at[0])
    for i in range(30):
        assert isinstance(view(tmp_path), dict)
        at[0] += 1
    assert view(tmp_path) == "host_view: at most 30 calls in 60 seconds for one client; try again in 30 s"
    assert isinstance(view(tmp_path, client=Client(1, "x", "traffic")), dict)       # another client's own minute
    at[0] += 30
    assert isinstance(view(tmp_path), dict)
    assert "try again in 1 s" in view(tmp_path)                                    # a refused call counts for nothing
    at[0] += 61
    assert isinstance(view(tmp_path), dict) and len(mcp._HOST_CALLS) == 1


def test_an_isolated_device_whose_entry_is_gone_is_tied_by_its_lease(tmp_path):
    out = view(tmp_path, priv=helper(neighbours=(0, {"neighbours": []})))
    assert out["device"]["neighbours"] == [] and 9 in [a["id"] for a in out["actions"]["live"]]
    out = view(tmp_path, priv=helper(neighbours=(2, {})))
    assert out["device"]["neighbours"] is None and out["device"]["lease"]["mac"] == MAC


def test_a_client_of_the_firewalls_own_vpn_has_a_view_and_another_tunnel_address_has_none(tmp_path):
    vpn = ON + ('\n[[zone]]\nname = "vpn"\ninput = "reject"\nforward = "reject"\n'
                '\n[[wireguard]]\nname = "wg0"\naddress = "10.77.0.1/24"\nzone = "vpn"\nlisten_port = 51820\n'
                '\n[[wireguard_peer]]\ninterface = "wg0"\nname = "phone"\n'
                'public_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="\nallowed_ips = ["10.77.0.2/32"]\n')
    out = view(tmp_path, extra=vpn, address="10.77.0.2")
    assert out["address"] == "10.77.0.2" and SECTIONS <= set(out)
    assert "not on a network behind this firewall" in view(tmp_path, extra=vpn, address="10.78.0.2")
