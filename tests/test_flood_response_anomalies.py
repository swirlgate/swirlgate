"""A flood's response-side STREAM anomalies (SIDs 2210xxx, source = the answering server) make no server a suspect:
Suricata's own protocol-anomaly rules (2200000-2299999) never open an incident on their own, so innocent servers
do not use up the hour's triages. A server that itself sends another rule (or a severe one) still opens its incident.
eve.json -> helper -> `alerts` -> signals -> book."""
import json
import time
from datetime import datetime, timezone
from pathlib import Path

from swirlgate import mcp
from swirlgate.addons import suricata_alerts
from swirlagent import incidents, signals
from tests.conftest import EXAMPLE

FLOODER, VICTIM = "192.168.40.155", "192.168.40.131"      # test values in the example's `home` network
SERVERS = [f"192.168.40.{201 + k}" for k in range(9)]
STREAM = [2210010, 2210020, 2210029, 2210045, 2210054]    # "SURICATA STREAM …" (response direction)
CHEAP, SEVERE, OTHER_ET = 2034635, 2019232, 2100498


def line(at, src, dst, sid, sev=3):
    return json.dumps({"timestamp": datetime.fromtimestamp(at, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f%z"),
                       "event_type": "alert", "src_ip": src, "dest_ip": dst, "proto": "TCP",
                       "alert": {"signature": "x", "signature_id": sid, "severity": sev, "category": "c",
                                 "action": "allowed"}}, separators=(",", ":"))


def due_after(tmp_path, lines, now):
    eve = tmp_path / "eve.json"
    eve.write_text("\n".join(lines) + "\n")

    def priv(verb, *args, input=None):
        if verb != "suricata-window":
            return 2, {}
        m, h = suricata_alerts.window_args(list(args))
        return 0, suricata_alerts.window(m, h, eve=eve, now=now)
    text = EXAMPLE.read_text()
    ctx = mcp.Context(running_text=lambda: text, priv=priv, sys_root=Path("/"))
    res = next(t for t in mcp.TOOLS if t.name == "alerts").run(ctx, {"minutes": 1})
    found = signals.evaluate(None, signals.Poll(now, "defense", {"alerts": res}), signals.SignalState())
    return {i.host for i in incidents.Book().add(found, now)}, found, res


def flood_lines(now, extra=()):
    out = [line(now - 50 + i * 0.01, FLOODER, VICTIM, CHEAP) for i in range(300)]
    out += [line(now - 40 + k, FLOODER, f"192.168.40.{60 + k}", OTHER_ET + k) for k in range(5)]   # its own spread
    for k, server in enumerate(SERVERS):
        out += [line(now - 30 + k + j * 0.1, server, FLOODER, sid) for j, sid in enumerate(STREAM)]
    return out + list(extra)


def test_one_flood_source_is_one_incident_and_the_answering_servers_none(tmp_path):
    now = time.time()
    due, found, res = due_after(tmp_path, flood_lines(now), now)
    assert due == {FLOODER}
    assert not any(s.host in SERVERS for s in found)
    rows = {r["src"]: r for r in res["suricata"]["sources"]}
    assert all(rows[s]["inside_dsts"] == 0 for s in SERVERS)       # an anomaly names no destination of its own


def test_a_server_that_sends_a_rule_of_its_own_still_opens_its_incident(tmp_path):
    """Conservative: a compromised server is not hidden. An attack response rule (GPL ATTACK_RESPONSE) of its own,
    with the anomalies, is ids.many; a severe rule of its own is ids.severe."""
    now = time.time()
    bad, worse = SERVERS[0], SERVERS[1]
    extra = [line(now - 5, bad, FLOODER, 2100498)]
    extra += [line(now - 4, worse, VICTIM, SEVERE, sev=1)]
    due, found, _ = due_after(tmp_path, flood_lines(now, extra), now)
    assert due == {FLOODER, bad, worse}
    assert any(s.code == "ids.many" and s.host == bad for s in found)
    assert any(s.code == "ids.severe" and s.host == worse for s in found)


def test_anomalies_alone_never_make_ids_many():
    assert signals.engine_sid(2210045) and signals.engine_sid(2200000) and not signals.engine_sid(2100498)
    rows = [{"sid": sid, "count": 9, "severity": 3, "top_src": [{"address": SERVERS[0], "count": 9}],
             "top_dst": [{"address": FLOODER, "count": 9}]} for sid in STREAM + [2260000, 2221001]]
    poll = {"suricata": {"available": True, "by_sid": rows}, "minutes": 1}
    found = signals.evaluate(None, signals.Poll(0.0, "defense", {"alerts": poll}), signals.SignalState())
    assert not any(s.code == "ids.many" for s in found)
