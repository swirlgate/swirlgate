"""A packet with a full answer of the firewall's `host_view` fits a small model. The answer is made by the firewall's own
tool (swirlgate/mcp.py) from the largest lists its helpers give. Addresses, MACs and names are invented."""
import json

import pytest
from pipeline_fakes import Chan, Scripted, incident
from test_evidence_packet import WITH_VIEW

from swirlagent import loop, triage
from swirlagent.model import Reply, ToolCall
from swirlagent.signals import Signal
from swirlgate import mcp
from tests.test_mcp_host_view import HOST, NOW, alerts, conns, fresh_minute, helper, queries, view  # noqa: F401 — a fixture

EDGE = 16384                        # the context of a small model, in tokens


@pytest.fixture(autouse=True)
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path / "state"))
    (tmp_path / "state").mkdir()
    return tmp_path / "state"


def name(n, length=60):
    return f"{n:03d}." + "x" * (length - 12) + ".example"


@pytest.fixture
def full(tmp_path):
    """The largest lists: 50 alert rows, 20 rules, 20 peers, 20 names."""
    rows = [{"at": NOW - n, "sid": 2000 + n % 20, "severity": 1 + n % 3, "direction": "from", "peer": f"198.51.100.{n}",
             "peer_port": 443, "proto": "TCP", "app_proto": "tls", "tls_server_name": name(n)} for n in range(50)]
    sids = [{"sid": 2000 + n, "count": 3, "severity": 2, "signature": "ET TEST " + "s" * 60, "category": "Misc activity"}
            for n in range(20)]
    peers = [{"address": f"203.0.113.{n}", "port": 443, "proto": "tcp", "connections": 9, "bytes_out": 9000 - n,
              "bytes_in": 700, "first_at": NOW - 880, "last_at": NOW - 40, "longest_s": 1.5, "gap_seconds": 60.0,
              "regular": 0.9} for n in range(20)]
    top = [{"name": name(n), "type": "A", "count": 40 - n} for n in range(20)]
    out = view(tmp_path, priv=helper(
        suricata_host=(0, alerts(count=60, sids=20, by_sid=sids, rows=rows)), zeek_conns=(0, conns(peers=peers, peers_total=20)),
        dns_queries=(0, queries(clients=[{"client": HOST, "queries": 700, "top": top}]))))
    assert mcp.HOST_BYTES * 0.95 < mcp._json_size(out) <= mcp.HOST_BYTES
    return out


class Small(Scripted):
    def __init__(self, context, script=()):
        super().__init__()
        self.context_tokens, self.script, self.results = context, list(script), []

    def chat(self, messages, tools, **kw):
        self.packet = messages[1]["text"].split("(JSON):\n", 1)[1]
        self.results = [len(m["text"]) for m in messages if m["role"] == "tool"]
        return self.script.pop(0) if self.script else super().chat(messages, tools, **kw)


def asked(out, context, script=(), **results):
    """The packet the model got, as text, and the triage's outcome."""
    _, inc = incident(Signal("ids.spread", HOST, 5, {"inside_targets": 10}), host=HOST)
    ch = Chan({"leases": {"leases": []}, "actions": {"live": []}, "host_view": out, **results})
    ch.listed = WITH_VIEW
    m = Small(context, script)
    return m, triage.run(inc, ch, m, "monitoring")


def test_a_full_evidence_is_whole_json_for_a_small_model(full):
    m, out = asked(full, EDGE)
    assert out.ok and "[cut " not in m.packet and len(m.packet) <= loop.packet_room(m, "triage")
    assert json.loads(m.packet)["evidence"]["alerts"]["count"] == 60


def test_the_oldest_alert_rows_go_first_then_peers_and_names_past_ten(full):
    sizes = {}
    for context in (32768, EDGE, 13000, 8500, 7500, 6640):
        m, _ = asked(full, context)
        assert "[cut " not in m.packet and len(m.packet) <= loop.packet_room(m, "triage")
        ev = json.loads(m.packet)["evidence"]
        rows, peers, names = ev["alerts"]["rows"], ev["connections"]["outside"], ev["dns"]["names"]
        sizes[context] = (len(rows), len(peers), len(names))
        assert rows == loop.wrap_untrusted(full)["alerts"]["rows"][:len(rows)]                    # the newest stay
        assert peers == full["connections"]["outside"][:len(peers)]
        went = {"alerts.rows": len(full["alerts"]["rows"]) - len(rows), "connections.outside": 20 - len(peers),
                "dns.names": 20 - len(names)}
        assert ev.get("dropped", {}) == {k: n for k, n in went.items() if n}
        assert len(names) == 20 or len(peers) == 10
        assert len(peers) == 20 or len(rows) == 0
        assert (ev["alerts"]["count"], len(ev["alerts"]["by_sid"])) == (60, len(full["alerts"]["by_sid"]))
    assert sizes[32768] == (len(full["alerts"]["rows"]), 20, 20)
    assert sizes[EDGE] == sizes[32768] and 0 < sizes[13000][0] < sizes[EDGE][0], sizes
    assert sizes[7500][0] == 0 and 10 < sizes[7500][1] < 20 and 10 < sizes[6640][2] < 20, sizes


def test_the_smallest_context_the_owner_may_set_still_gets_an_answer(full):
    """4096 tokens: the prompt takes more than half of it, and the packet gets what is left."""
    assert len(loop.system_prompt("triage")) > 4096 * 4 * 0.9 / 2
    assert asked(full, 4096)[1].ok


def test_cut_acts_when_there_is_nothing_more_to_drop(full):
    m, out = asked(full, 4096)
    assert out.ok and m.packet.endswith("characters]")
    assert m.packet.index('"running_actions"') < m.packet.index('"evidence"')
    assert '"names":[' not in m.packet or m.packet.count('"type":"A"') <= 10


def test_tools_can_still_be_read_after_a_full_packet(full):
    """Every step's result has its share of what the packet left: the conversation does not run out of its context."""
    calls = [Reply("", [ToolCall(f"c{n}", "alerts", {})], {}) for n in range(5)]
    m, out = asked(full, EDGE, calls, alerts={"blob": "z" * 50000})
    assert out.ok and out.steps == 6 and len(m.results) == 5


def line(state):
    return json.loads((state / "runs.jsonl").read_text().splitlines()[-1])


def test_the_runs_line_says_how_big_the_evidence_was_and_how_long_it_took(full, state, monkeypatch):
    now = [5.0]
    monkeypatch.setattr(triage.time, "monotonic", lambda: now.__setitem__(0, now[0] + 0.04) or now[0])
    m, _ = asked(full, EDGE)
    got = line(state)
    monkeypatch.undo()
    assert got["evidence_bytes"] == len(loop.compact(json.loads(m.packet)["evidence"])) and got["evidence_ms"] >= 40
    assert type(got["evidence_bytes"]) is type(got["evidence_ms"]) is int


def test_the_runs_line_of_a_refused_and_of_an_unasked_evidence(state):
    from swirlagent.channel import ToolRefused
    asked(ToolRefused("no"), EDGE)
    assert line(state)["evidence_bytes"] == 0 and line(state)["evidence_ms"] >= 0
    _, inc = incident()
    triage.run(inc, Chan(), Scripted(), "monitoring")
    assert not {"evidence_bytes", "evidence_ms"} & set(line(state))
