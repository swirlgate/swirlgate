"""Under a flood the answering servers are no incidents. Each answers with ET's server-banner rule (severity 3)
plus five or more stream anomalies, and "anomalies count only with another rule of the same host" would let the
banner be that other rule. Suricata 7 says which way an alert's packet went in its flow (`direction`, or the alert's
`flow.src_ip`): a severity-3 alert or an anomaly on a server's answer counts for the flow's client, so the flooder
carries it and the servers carry nothing; severity 1 and 2 stay with the packet's source, so a compromised server
is not hidden.
eve.json -> helper -> `alerts` -> signals -> book, with invented addresses in the example's `home` network."""
import json
import time
from datetime import datetime, timezone
from pathlib import Path

from swirlgate import mcp
from swirlgate.addons import suricata_alerts
from swirlagent import incidents, signals
from tests.conftest import EXAMPLE

FLOODER, PROTECTED = "192.168.40.119", "192.168.40.131"
SERVERS = [f"192.168.40.{201 + k}" for k in range(12)]
OUTSIDE = "203.0.113.50"
BANNER, SEVERE, ATTACK_RESPONSE = 2034635, 2019232, 2100498
STREAM = [2210010, 2210023, 2210029, 2210030, 2210044]


def line(at, src, dst, sid, sev=3, way=None, flow_client=None):
    ev = {"timestamp": datetime.fromtimestamp(at, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f%z"),
          "event_type": "alert", "src_ip": src, "src_port": 18090 if way == "to_client" else 40000,
          "dest_ip": dst, "dest_port": 40000 if way == "to_client" else 18090, "proto": "TCP",
          "alert": {"signature": "x", "signature_id": sid, "severity": sev, "category": "c", "action": "allowed"}}
    if way is not None:
        ev["direction"] = way
    if flow_client is not None:
        ev["flow"] = {"src_ip": flow_client, "dest_ip": dst if flow_client == src else src}
    return json.dumps(ev, separators=(",", ":"))


def run(tmp_path, lines, now):
    eve = tmp_path / "eve.json"
    eve.write_text("\n".join(lines) + "\n")

    def priv(verb, *args, input=None):
        if verb != "suricata-window":
            return 2, {}
        m, h = suricata_alerts.window_args(list(args))
        return 0, suricata_alerts.window(m, h, eve=eve, now=now, index=None)
    text = EXAMPLE.read_text()
    ctx = mcp.Context(running_text=lambda: text, priv=priv, sys_root=Path("/"))
    res = next(t for t in mcp.TOOLS if t.name == "alerts").run(ctx, {"minutes": 1})
    found = signals.evaluate(None, signals.Poll(now, "defense", {"alerts": res}), signals.SignalState())
    return {i.host for i in incidents.Book().add(found, now)}, found, res


def flood(now, *, by_flow=False):
    """The shape of a flood: one Shellshock at the protected host, then GETs at the twelve servers; every server answers
    with the banner and stream anomalies (the packet goes server -> flooder, the flow is the flooder's)."""
    out = [line(now - 50, FLOODER, PROTECTED, SEVERE, sev=1, way="to_server")]
    out += [line(now - 49, FLOODER, s, 2210008 + k, way="to_server") for k, s in enumerate(SERVERS[:3])]
    for k, server in enumerate(SERVERS):
        kw = {"flow_client": FLOODER} if by_flow else {"way": "to_client"}
        out += [line(now - 40 + k + j * 0.01, server, FLOODER, BANNER, **kw) for j in range(50)]
        out += [line(now - 40 + k + 0.5 + j * 0.1, server, FLOODER, sid, **kw) for j, sid in enumerate(STREAM)]
    return out


def test_the_answering_servers_are_no_incident_and_the_flooder_carries_their_rules(tmp_path):
    now = time.time()
    due, found, res = run(tmp_path, flood(now), now)
    assert due == {FLOODER}
    assert not any(s.host in SERVERS for s in found)
    rows = {r["src"]: r for r in res["suricata"]["sources"]}
    assert not set(SERVERS) & set(rows)                              # nothing counts for a server
    assert {BANNER, *STREAM} <= set(rows[FLOODER]["sids"])           # the client's doing
    assert rows[FLOODER]["inside_dsts"] == 13                        # the protected host and the twelve servers
    many = next(s for s in found if s.code == "ids.many")
    assert many.host == FLOODER
    severe = next(s for s in found if s.code == "ids.severe")
    assert severe.host == FLOODER and severe.facts["targets"] == [PROTECTED]


def test_the_flow_client_tells_the_direction_when_eve_has_no_direction_field(tmp_path):
    now = time.time()
    due, found, _ = run(tmp_path, flood(now, by_flow=True), now)
    assert due == {FLOODER}
    assert not any(s.host in SERVERS for s in found)


def test_the_by_sid_rows_still_show_the_packet_addresses(tmp_path):
    """The model reads what Suricata saw: the banner came from the servers."""
    now = time.time()
    _, _, res = run(tmp_path, flood(now), now)
    row = next(r for r in res["suricata"]["by_sid"] if r["sid"] == BANNER)
    assert {a["address"] for a in row["top_src"]} <= set(SERVERS)
    assert [a["address"] for a in row["top_dst"]] == [FLOODER]


def test_a_compromised_server_is_not_hidden(tmp_path):
    """Its own severe alert outbound, attack responses on its answers (severity 2) and five rules it sent as a client
    all still count for it, in the middle of the same flood."""
    now = time.time()
    outbound, responder, client = SERVERS[0], SERVERS[1], SERVERS[2]
    extra = [line(now - 5, outbound, OUTSIDE, SEVERE, sev=1, way="to_server")]
    extra += [line(now - 4 + k * 0.1, responder, OUTSIDE if k % 2 else FLOODER, ATTACK_RESPONSE + k, sev=2,
                   way="to_client") for k in range(5)]
    extra += [line(now - 2 + k * 0.1, client, OUTSIDE, 2027000 + k, way="to_server") for k in range(5)]
    due, found, _ = run(tmp_path, flood(now) + extra, now)
    assert due == {FLOODER, outbound, responder, client}
    assert any(s.code == "ids.severe" and s.host == outbound for s in found)
    assert any(s.code == "ids.many" and s.host == client for s in found)
    # the severity-2 responses on its answers stay with the server (an anomaly on them is still the client's)
    many = next(s for s in found if s.code == "ids.many" and s.host == responder)
    assert ATTACK_RESPONSE in many.facts["sids"]


def test_a_severe_alert_on_an_answer_stays_with_the_server(tmp_path):
    """`ids.severe` is unchanged: any severity-1 rule, from the packet's source, whichever way it went."""
    now = time.time()
    extra = [line(now - 5, SERVERS[4], FLOODER, SEVERE + 7, sev=1, way="to_client")]
    due, found, _ = run(tmp_path, flood(now) + extra, now)
    assert SERVERS[4] in due
    assert any(s.code == "ids.severe" and s.host == SERVERS[4] for s in found)


def test_an_outside_scanner_does_not_frame_an_inside_server_by_its_answers(tmp_path):
    """The same from outside: an inside server's banner and anomalies towards an outside client are that client's."""
    now = time.time()
    lines = [line(now - 30 + j * 0.1, SERVERS[5], OUTSIDE, sid, way="to_client") for j, sid in
             enumerate([BANNER] + STREAM)]
    due, found, res = run(tmp_path, lines, now)
    assert due == set()
    assert not any(s.host == SERVERS[5] for s in found)


def test_without_a_direction_an_answer_counts_for_the_packets_source(tmp_path):
    """A Suricata that writes neither field: the alert counts for the packet's source (the server's banner and its
    anomalies are five rules)."""
    now = time.time()
    lines = [line(now - 30 + j * 0.1, SERVERS[6], FLOODER, sid) for j, sid in enumerate([BANNER] + STREAM)]
    due, _, _ = run(tmp_path, lines, now)
    assert SERVERS[6] in due


def test_direction_reads_the_field_then_the_flow():
    d = suricata_alerts.direction
    assert d({"direction": "to_client"}, "192.0.2.1", "192.0.2.2") == "to_client"
    assert d({"flow": {"src_ip": "192.0.2.2"}}, "192.0.2.1", "192.0.2.2") == "to_client"
    assert d({"flow": {"src_ip": "192.0.2.1"}}, "192.0.2.1", "192.0.2.2") == "to_server"
    assert d({"flow": {"src_ip": "192.0.2.9"}}, "192.0.2.1", "192.0.2.2") is None
    assert d({"direction": "sideways"}, "192.0.2.1", "192.0.2.2") is None
    assert d({}, "192.0.2.1", "192.0.2.2") is None
