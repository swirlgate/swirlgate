"""A read of the firewall that failed because the link is down says nothing: no "not granted", "not held", "nothing
running" or "no device on the address" is concluded from it. The read goes to the round (ChannelDown), so that the
retry, the owed record or the hold check it belongs to stays for the next round. A refusal is an answer and is read as
one. Addresses and MACs are invented."""
from __future__ import annotations

import pytest
from test_decision_and_clock_cases import owner_ms, severe
from test_decision_table import DST, MAC, NOW, SRC, Fw

from swirlagent import defense, device, incidents, log, reports, triage
from swirlagent.channel import ChannelDown, ToolRefused
from swirlagent.pipeline import Pipeline


@pytest.fixture(autouse=True)
def journal(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))
    events: list = []
    monkeypatch.setattr(log, "event", lambda name, **k: events.append((name, k)))
    reports.reset()
    yield events
    reports.reset()


class Cut(Fw):
    """The firewall, its tool list unreadable while `tools_down`."""
    tools_down = False

    def tools(self):
        if self.tools_down:
            raise ChannelDown("no route")
        return super().tools()


def retry_record(iid):
    return {"kind": "isolate_device", "target": MAC, "minutes": 30, "reason": "rule", "by": "calibration",
            "at": NOW - 1, "tries": 1, "refused_at": NOW - 1}


def test_a_due_retry_stays_when_the_tool_list_cannot_be_read(journal):
    book, ch = incidents.Book(), Cut("defense", "brain:test", NOW - 5000)
    [inc] = book.add([severe(SRC, NOW - 30, targets=(DST,))], NOW - 20)
    d = defense.Defense()
    d.retries[inc.id] = retry_record(inc.id)
    ch.tools_down = True
    with pytest.raises(ChannelDown):
        d.retry_rules(ch, book, NOW)
    assert inc.id in d.retries and ch.told("isolate_device") == []
    assert not [e for e, _ in journal if e == "rule_retry_dropped"]
    ch.tools_down = False
    d.retry_rules(ch, book, NOW)
    assert [a["mac"] for a in ch.told("isolate_device")] == [MAC]


def test_a_refused_tool_list_is_still_an_answer(journal):
    """An empty list from a firewall that answered means "not granted"; only a dead link is no answer."""
    book, ch = incidents.Book(), Cut("defense", "brain:test", NOW - 5000)
    [inc] = book.add([severe(SRC, NOW - 30, targets=(DST,))], NOW - 20)
    d = defense.Defense()
    d.retries[inc.id] = retry_record(inc.id)
    ch.tools = lambda: []
    d.retry_rules(ch, book, NOW)
    assert inc.id not in d.retries and ("rule_retry_dropped", {"incident": inc.id, "why": "not_listed"}) in journal


READS = {
    "listed": lambda ch: device.listed_to_act(ch),
    "held_isolate": lambda ch: defense.held_isolate(ch, _Inc()),
    "lease_mac_usable": lambda ch: defense.lease_mac_usable(ch, MAC),
    "running_targets": lambda ch: defense.running_targets(ch, device.listed_to_act(ch)),
    "neighbours": lambda ch: device.neighbour_macs(ch, SRC),
    "sees_now": lambda ch: device.sees_now(ch),
    "host_tie": lambda ch: device.host_tie(ch, SRC),
    "framer_mac": lambda ch: device.framer_mac(ch, _Owner(), SRC),
    "lease": lambda ch: triage._lease_row(ch, SRC),
    "raw_lease": lambda ch: triage.raw_lease(ch, SRC),
    "running_actions": lambda ch: triage._running_actions(ch),
}


class _Inc:
    host = SRC
    id = "x"


class _Owner:
    def is_brain(self, host=None, mac=None):
        return host is not None


@pytest.mark.parametrize("name", sorted(READS))
def test_a_dead_link_is_raised_by_every_read_that_would_conclude_from_it(name):
    ch = Cut("defense", "brain:test", NOW - 5000)
    ch.tools_down = True
    with pytest.raises(ChannelDown):
        READS[name](ch)


def test_a_dead_link_in_the_call_itself_is_raised_too():
    class Dead(Fw):
        def call(self, tool, args=None):
            raise ChannelDown("no route")
    ch = Dead("defense", "brain:test", NOW - 5000)
    for name in ("neighbours", "running_targets", "held_isolate", "lease"):
        with pytest.raises(ChannelDown):
            READS[name](ch)


def test_a_refused_neighbour_table_is_an_answer_and_is_journalled(journal):
    class Refuses(Fw):
        def call(self, tool, args=None):
            if tool == "neighbours":
                raise ToolRefused("the root helper did not answer")
            return super().call(tool, args)
    assert device.neighbour_macs(Refuses("defense", "brain:test", NOW - 5000), SRC) == set()
    assert [k["why"] for e, k in journal if e == "neighbour_lookup_failed"] == ["refused"]


def test_a_held_look_with_the_link_down_keeps_the_device_unjudged():
    """The held look reads the tool list first: with the link down it raises, tells nothing and remembers nothing, so
    a device that is held is never judged as not held (and told "NOT isolated") from it."""
    book, ch = incidents.Book(), Cut("defense", "brain:test", NOW - 5000)
    p = Pipeline(owner_ms(None), book=book, save=False)
    [inc] = book.add([severe(SRC, NOW - 30, targets=("192.168.10.20",))], NOW - 20)
    ch.tools_down = True
    with pytest.raises(ChannelDown):
        p._held_look(ch, inc, NOW)
    assert ch.told("notify") == [] and p._held_seen == {}
