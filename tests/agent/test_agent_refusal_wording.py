"""The agent reads the mode of a "not granted" refusal from the firewall's `error.data.mode` and, from an older
firewall, out of its fixed words; the words are pinned in tests/fixtures/refusal_wording.json, which
tests/test_refusal_wording.py checks against the firewall, so the two sides cannot drift apart silently.
`dns_queries` refused because query logging is off is not asked in every round: it is kept like a not-granted
refusal, until the configuration changes."""
import json
from pathlib import Path

import pytest

from swirlagent import channel as chan
from swirlagent import monitor
from swirlagent.channel import ToolRefused

WORDS = json.loads((Path(__file__).parent.parent / "fixtures/refusal_wording.json").read_text())


def test_the_pinned_not_granted_words_give_reason_and_mode_without_data():
    w = WORDS["not_granted"]
    err = {"code": -32602, "message": w["message"]}                  # an older firewall: no `data`
    assert chan.refusal_reason(err) == "not_granted" and chan.refusal_mode(err) == w["mode"]


def test_data_mode_is_used_first():
    w = WORDS["not_granted"]
    err = {"code": -32602, "message": "something else entirely", "data": {"reason": "not_granted", "mode": "defense"}}
    assert chan.refusal_reason(err) == "not_granted" and chan.refusal_mode(err) == "defense"
    assert chan.refusal_mode({"message": w["message"], "data": {"reason": "not_granted", "mode": "panic"}}) == w["mode"]


def test_the_pinned_offline_words():
    assert chan.refusal_reason({"message": WORDS["offline"]["message"]}) == "offline"


@pytest.mark.parametrize("result", [{"isError": True},                                        # an older firewall
                                    {"isError": True, "structuredContent": {"reason": "feature_off"}}])
def test_feature_off_from_the_words_or_the_result(result):
    w = WORDS["feature_off"]
    assert chan.tool_refusal_reason(result, w["message"]) == "feature_off"
    assert chan.tool_refusal_reason({"isError": True}, "the root helper did not answer") is None


class Fw:
    def __init__(self, mode_in_data=True):
        self.calls, self.mode_in_data, self.mode = [], mode_in_data, "monitoring"

    def tools(self):
        return [{"name": n} for n in ("alerts", "events", "uplink", "doctor", "counters", "dns_queries")]

    def call(self, tool, args=None):
        self.calls.append(tool)
        if tool == "dns_queries":
            raise ToolRefused(WORDS["feature_off"]["message"], "feature_off")
        if tool == "counters" and self.mode == "management":
            w = WORDS["not_granted"]
            raise ToolRefused(w["message"], "not_granted", w["mode"] if self.mode_in_data else None)
        return {"events": [], "last_id": 1} if tool == "events" else {}


def test_dns_queries_with_logging_off_is_asked_once_until_the_configuration_changes():
    fw, p = Fw(), monitor.Poller()
    for i in range(6):
        p.poll_once(fw, "monitoring", 1000.0 + 30 * i, stamp=("on", "c1"))
    assert fw.calls.count("dns_queries") == 1
    p.poll_once(fw, "monitoring", 1200.0, stamp=("on", "c2"))           # an apply: asked again
    assert fw.calls.count("dns_queries") == 2


@pytest.mark.parametrize("in_data", [True, False], ids=["data.mode", "words"])
def test_a_not_granted_refusal_naming_another_mode_is_not_kept(in_data):
    """The counters case: the round believes monitoring, the firewall is already in management."""
    fw, p = Fw(in_data), monitor.Poller()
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
