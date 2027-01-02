"""The agent reads why it was refused, and the mode of a "not granted" refusal, from the firewall's `error.data` and
`structuredContent`, never from its words. `dns_queries` refused because query logging is off is not asked in every
round: it is kept like a not-granted refusal, until the configuration changes."""
import json
from pathlib import Path

from swirlagent import channel as chan
from swirlagent import monitor
from swirlagent.channel import ToolRefused

WORDS = json.loads((Path(__file__).parent.parent / "fixtures/refusal_wording.json").read_text())


def test_reason_and_mode_come_from_data():
    w = WORDS["not_granted"]
    err = {"code": -32602, "message": "something else entirely", "data": {"reason": "not_granted", "mode": "defense"}}
    assert chan.refusal_reason(err) == "not_granted" and chan.refusal_mode(err) == "defense"
    assert chan.refusal_mode({"message": w["message"], "data": {"reason": "not_granted", "mode": "panic"}}) is None
    bare = {"code": -32602, "message": w["message"]}
    assert chan.refusal_reason(bare) is None and chan.refusal_mode(bare) is None


def test_feature_off_from_the_result():
    assert chan.tool_refusal_reason({"isError": True, "structuredContent": {"reason": "feature_off"}}) == "feature_off"
    assert chan.tool_refusal_reason({"isError": True}) is None


class Fw:
    def __init__(self):
        self.calls, self.mode = [], "monitoring"

    def tools(self):
        return [{"name": n} for n in ("alerts", "events", "uplink", "doctor", "counters", "dns_queries")]

    def call(self, tool, args=None):
        self.calls.append(tool)
        if tool == "dns_queries":
            raise ToolRefused(WORDS["feature_off"]["message"], "feature_off")
        if tool == "counters" and self.mode == "management":
            w = WORDS["not_granted"]
            raise ToolRefused(w["message"], "not_granted", w["mode"])
        return {"events": [], "last_id": 1} if tool == "events" else {}


def test_dns_queries_with_logging_off_is_asked_once_until_the_configuration_changes():
    fw, p = Fw(), monitor.Poller()
    for i in range(6):
        p.poll_once(fw, "monitoring", 1000.0 + 30 * i, stamp=("on", "c1"))
    assert fw.calls.count("dns_queries") == 1
    p.poll_once(fw, "monitoring", 1200.0, stamp=("on", "c2"))           # an apply: asked again
    assert fw.calls.count("dns_queries") == 2


def test_a_not_granted_refusal_naming_another_mode_is_not_kept():
    """The counters case: the round believes monitoring, the firewall is already in management."""
    fw, p = Fw(), monitor.Poller()
    fw.mode = "management"
    p.poll_once(fw, "monitoring", 1000.0, stamp=("on", "c1"))
    p.poll_once(fw, "monitoring", 1030.0, stamp=("on", "c1"))
    assert fw.calls.count("counters") == 2                              # not kept under "monitoring"


def test_the_journal_says_what_a_round_read_once_per_change(monkeypatch):
    """The audit counts reads by the hour, so the journal says what a round read (`counters` included): one line
    when what the rounds read changes, none for rounds that read the same."""
    said = []
    monkeypatch.setattr(monitor.log, "event", lambda name, **kw: said.append((name, kw)))
    fw, p = Fw(), monitor.Poller()
    for i in range(3):
        p.poll_once(fw, "monitoring", 1000.0 + 30 * i, stamp=("on", "c1"))
    fw.mode = "management"
    p.poll_once(fw, "management", 1100.0, stamp=("on", "c1"))
    reads = [kw for name, kw in said if name == "poll_reads"]
    assert reads == [{"mode": "monitoring", "read": "alerts,counters,events,uplink", "refused": "dns_queries"},
                     {"mode": "management", "read": "alerts,events,uplink", "refused": "-"}]
