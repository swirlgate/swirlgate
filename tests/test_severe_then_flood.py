"""One severe Suricata alert, then ~300 cheap ones, must still open an incident.

A read of only the newest 200 alerts would let the flood push the severe one out (`sample_full` true, no incident);
the root helper counts the whole window. This test runs the exact order through every stage the agent uses: eve.json → `suricata-window` (swirlgate/addons/suricata_alerts.py) → the MCP `alerts`
tool → the agent's poll window → its signal rules → its incident book."""
import json
import time
from datetime import datetime, timezone
from pathlib import Path

from swirlgate import mcp
from swirlgate.addons import suricata_alerts
from swirlagent import incidents, monitor, signals
from tests.conftest import EXAMPLE

SENDER = "192.168.40.125"                       # test values in the example's `home` network, no real device
VICTIM = "192.168.40.131"
SERVERS = [f"192.168.40.{20 + i}" for i in range(12)]
SEVERE, CHEAP = 2019232, 2034635              # the SIDs: Shellshock (severity 1), Python BaseHTTP banner (3)


def line(at, src, dst, sid, sev):
    return json.dumps({"timestamp": datetime.fromtimestamp(at, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f%z"),
                       "event_type": "alert", "src_ip": src, "dest_ip": dst, "proto": "TCP",
                       "alert": {"signature": "x", "signature_id": sid, "severity": sev, "category": "c",
                                 "action": "allowed"}}, separators=(",", ":"))


def alerts_tool(eve: Path, now: float):
    def priv(verb, *args, input=None):
        if verb == "suricata-window":
            minutes, host = suricata_alerts.window_args(list(args))
            return 0, suricata_alerts.window(minutes, host, eve=eve, now=now)
        return 2, {}
    text = EXAMPLE.read_text()
    ctx = mcp.Context(running_text=lambda: text, priv=priv, sys_root=Path("/"))
    return lambda minutes: next(t for t in mcp.TOOLS if t.name == "alerts").run(ctx, {"minutes": minutes})


def test_a_severe_alert_followed_by_300_cheap_ones_opens_an_incident(tmp_path):
    now = time.time()
    severe_at = now - 290                      # just after the previous management poll (300 s apart)
    eve_lines = [line(severe_at, SENDER, VICTIM, SEVERE, 1)]
    eve_lines += [line(severe_at + 1 + i * 0.008, SERVERS[i % 12], SENDER, CHEAP, 3) for i in range(300)]
    eve = tmp_path / "eve.json"
    eve.write_text("\n".join(eve_lines) + "\n")
    read = alerts_tool(eve, now)
    minutes = monitor.window_minutes(300)      # what the management poll asks for
    cur_alerts = read(minutes)
    suri = cur_alerts["suricata"]
    assert suri["alerts"] == 301 and suri["by_sid"][0]["sid"] == SEVERE and suri["read"]["complete"] is True
    assert suri["truncated"] is False and suri["sample_full"] is False
    state = signals.SignalState()
    # the previous round saw nothing yet: build it from an empty eve so the severe alert is new in this round
    empty = tmp_path / "empty.json"
    empty.write_text("")
    prev = signals.Poll(now - 300, "management", {"alerts": alerts_tool(empty, now - 300)(minutes)})
    signals.evaluate(None, prev, state)
    got = signals.evaluate(prev, signals.Poll(now, "management", {"alerts": cur_alerts}), state)
    severe = [s for s in got if s.code == "ids.severe"]
    assert [(s.host, s.facts["sids"]) for s in severe] == [(SENDER, [SEVERE])]
    assert severe[0].facts.get("targets") == [VICTIM]
    book = incidents.Book()
    due = book.add(got, now)
    assert [(i.host, i.score >= incidents.TRIAGE_SCORE) for i in due] == [(SENDER, True)]


def test_a_cut_read_still_acts_on_the_severe_rows_it_saw_and_says_the_picture_is_cut(tmp_path, monkeypatch):
    """Past the helper's decode cap only severity-1 alerts are read, so the answer is `truncated`; the
    severe one still raises ids.severe, the signal carries `read_cut`, and what the owner gets says so."""
    from swirlagent import defense, verdicts
    monkeypatch.setattr(suricata_alerts, "PARSE_MAX", 100)
    now = time.time()
    eve_lines = [line(now - 290, SENDER, VICTIM, SEVERE, 1)]
    eve_lines += [line(now - 289 + i * 0.008, SERVERS[i % 12], SENDER, CHEAP, 3) for i in range(300)]
    eve = tmp_path / "eve.json"
    eve.write_text("\n".join(eve_lines) + "\n")
    cur = alerts_tool(eve, now)(5)
    assert cur["suricata"]["truncated"] is True and cur["suricata"]["by_sid"][0]["sid"] == SEVERE
    state = signals.SignalState()
    empty = tmp_path / "empty.json"
    empty.write_text("")
    prev = signals.Poll(now - 300, "management", {"alerts": alerts_tool(empty, now - 300)(5)})
    signals.evaluate(None, prev, state)
    got = signals.evaluate(prev, signals.Poll(now, "management", {"alerts": cur}), state)
    [severe] = [s for s in got if s.code == "ids.severe"]
    assert severe.host == SENDER and severe.facts["read_cut"] is True
    [inc] = incidents.Book().add(got, now)
    assert defense.cut_note(inc).strip() == defense.CUT_NOTE

    class Chan:
        def __init__(self):
            self.sent = []

        def call(self, tool, args=None):
            self.sent.append((tool, args))
            return {"ok": True}

        def tools(self):
            return []
    ch = Chan()
    verdicts.without_model(ch, inc, "management", cause="the model is down")
    told = [a for t, a in ch.sent if t == "notify"]
    assert told and defense.CUT_NOTE in told[0]["text"]
