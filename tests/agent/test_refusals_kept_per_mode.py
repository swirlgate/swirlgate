"""A brain that was offline for a while keeps watching in the mode it was in.

The rounds between the firewall switching the brain offline and the agent's next heartbeat are refused "the brain
is offline" for `alerts`, `events` and `uplink`; later rounds of that mode and the triage watch must still ask those
tools (otherwise an attack after the online goes unseen). So `monitor.Poller._read` keeps only a refusal whose
machine-readable reason says the mode or the grants do not allow the tool, only while the mode, the online period
and the configuration stamp stay the same, and at most REFUSED_KEEP_S. The reason is the JSON-RPC error's
`data.reason` or, from an older firewall, its fixed message."""
import ipaddress
import json
import sqlite3

import pytest
from pipeline_fakes import MS, alerts

from swirlagent import channel as chan
from swirlagent import incidents, monitor, reports
from swirlagent.channel import Channel, ToolRefused
from swirlgate import mcp
from swirlgate.mcp_tokens import Client

ATTACKER, VICTIM = "192.168.10.140", "192.168.10.131"      # invented
READS = ("alerts", "events", "uplink", "doctor", "counters", "dns_queries")


@pytest.fixture(autouse=True)
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))
    reports.reset()
    yield
    reports.reset()


def refused_by(message: str, reason: str | None) -> ToolRefused:
    """What Channel raises for a JSON-RPC error with this message and (when not None) `data.reason`."""
    err = {"code": -32602, "message": message, **({"data": {"reason": reason}} if reason else {})}
    return ToolRefused(message, chan.refusal_reason(err))


OFFLINE_NEW = refused_by("the brain is offline", "offline")
OFFLINE_OLD = refused_by("the brain is offline", None)          # an older firewall: no `data`


class Fw:
    """A firewall: online or offline, the tools its mode lists, and the alerts it would answer."""

    def __init__(self, offline_error=OFFLINE_NEW):
        self.offline, self.offline_error, self.calls = False, offline_error, []
        self.alerts = alerts()
        self.ungranted: set[str] = set()
        self.said: list[str] = []
        self.mode = "monitoring"                   # the mode the firewall is in (what its refusal names)

    def tools(self):
        return [{"name": n} for n in READS if not self.offline and n not in self.ungranted]

    def call(self, tool, args=None):
        self.calls.append(tool)
        if tool in ("notify", "report"):
            self.said.append(json.dumps(args))
        if self.offline and tool != "heartbeat":
            raise self.offline_error
        if tool in self.ungranted:
            raise refused_by(f"tool '{tool}' needs the group 'devices', which the {self.mode} mode does not grant",
                             "not_granted")
        return {"alerts": self.alerts, "events": {"events": [], "last_id": 7}, "uplink": {"uplinks": []},
                "doctor": {"checks": []}, "counters": {"devices": []}, "dns_queries": {"clients": []},
                "mode_get": {"mode": "management"}}.get(tool, {"ok": True})


@pytest.mark.parametrize("offline", [OFFLINE_NEW, OFFLINE_OLD], ids=["reason-in-data", "reason-in-message"])
def test_a_round_while_offline_no_longer_blinds_the_later_rounds_of_that_mode(offline):
    p, fw = monitor.Poller({"poll_management": 10}), Fw(offline)
    fw.offline = True
    first = p.poll_once(fw, "management", 1000.0)
    assert {"alerts", "events", "uplink"} <= first.refused
    fw.offline, fw.calls = False, []
    for t in (1010.0, 1020.0, 1030.0):
        cur = p.poll_once(fw, "management", t)
        assert cur.refused == frozenset() and {"alerts", "events", "uplink"} <= set(cur.results)
    assert [fw.calls.count(t) for t in ("alerts", "events", "uplink")] == [3, 3, 3]


def test_a_failure_of_the_tool_itself_is_never_kept():
    p, fw = monitor.Poller(), Fw()
    fw.call = lambda tool, args=None, _c=fw.call: (_ for _ in ()).throw(ToolRefused("the root helper did not answer")) \
        if tool == "alerts" else _c(tool, args)
    assert "alerts" in p.poll_once(fw, "management", 0.0).refused
    p.poll_once(fw, "management", 300.0)
    assert fw.calls.count("events") == 2                        # and alerts was asked twice: no kept refusal
    assert p._refused == {}


def test_a_not_granted_refusal_is_kept_in_its_mode_and_stamp_and_for_a_bounded_time():
    p, fw = monitor.Poller(), Fw()
    fw.ungranted = {"counters"}
    stamp = (True, "2026-11-30T08:00:00Z", "c1")
    p.poll_once(fw, "monitoring", 0.0, stamp)
    p.poll_once(fw, "monitoring", 30.0, stamp)
    assert fw.calls.count("counters") == 1                      # kept: one audit row, not one per round
    fw.ungranted = set()                                        # an apply granted it: the stamp changes
    p.poll_once(fw, "monitoring", 60.0, (True, "2026-11-30T08:00:00Z", "c2"))
    assert fw.calls.count("counters") == 2
    fw.ungranted = {"counters"}
    p.poll_once(fw, "monitoring", 90.0, stamp)                  # refused again, kept again
    p.poll_once(fw, "monitoring", 90.0 + monitor.REFUSED_KEEP_S - 1, stamp)
    assert fw.calls.count("counters") == 3
    p.poll_once(fw, "monitoring", 90.0 + monitor.REFUSED_KEEP_S, stamp)       # bounded in time
    assert fw.calls.count("counters") == 4
    p.poll_once(fw, "defense", 2000.0, stamp)                   # another mode
    p.poll_once(fw, "monitoring", 2010.0, stamp)                # and back: asked again, not the old memory
    assert fw.calls.count("counters") == 6


def test_a_new_online_period_and_an_offline_refusal_both_forget_what_was_kept():
    p, fw = monitor.Poller(), Fw()
    fw.ungranted = {"counters"}
    p.poll_once(fw, "monitoring", 0.0, (True, "A", "c"))
    fw.ungranted = set()
    p.poll_once(fw, "monitoring", 30.0, (True, "B", "c"))      # online again: a new online_since
    assert fw.calls.count("counters") == 2
    fw.ungranted = {"counters"}
    p.poll_once(fw, "monitoring", 60.0, (True, "B", "c"))
    fw.ungranted, fw.offline = set(), True
    p.poll_once(fw, "monitoring", 90.0, (True, "B", "c"))      # the heartbeat has not seen the offline yet
    fw.offline = False
    p.poll_once(fw, "monitoring", 120.0, (True, "B", "c"))     # no stamp change at all (a short break): still asked
    assert fw.calls.count("counters") == 5


def test_old_and_new_firewall_refusals_read_alike_and_a_tools_own_text_is_never_taken_for_a_reason():
    assert chan.refusal_reason({"message": "the brain is offline"}) == "offline"
    assert chan.refusal_reason({"message": "x", "data": {"reason": "offline"}}) == "offline"
    assert chan.refusal_reason({"message": "tool 'leases' needs the group 'devices', which the management mode "
                                           "does not grant"}) == "not_granted"
    assert chan.refusal_reason({"message": "no tool named 'scans'"}) == "unknown_tool"
    assert chan.refusal_reason({"message": "the brain is offline, says the device"}) is None      # whole only
    assert chan.refusal_reason({"message": "x", "data": {"reason": "something else"}}) is None
    assert chan.refusal_reason({"message": "x", "data": "offline"}) is None


def _client(online=True, mode="management", groups=frozenset({"brain", "alerts"})):
    return Client(1, "b", "brain", kind="brain", mode=mode, groups=groups if online else frozenset(), online=online)


def _ctx():
    conn = sqlite3.connect(":memory:")
    return mcp.Context(running_text=lambda: "", priv=lambda *a, **k: (1, {}), sys_root=None, conn=conn)


@pytest.mark.parametrize("client,tool,reason", [
    (_client(online=False), "alerts", "offline"),
    (_client(), "leases", "not_granted"),
    (_client(), "no_such_tool", "unknown_tool"),
])
def test_the_firewall_sends_the_reason_and_the_agent_reads_it_through_its_own_channel(monkeypatch, client, tool,
                                                                                      reason):
    out, _ = mcp.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool}}, client, _ctx())
    # a "not granted" refusal also names the mode in `data`
    assert out["error"]["data"] == {"reason": reason, **({"mode": "management"} if reason == "not_granted" else {})}
    assert set(out["error"]) == {"code", "message", "data"}     # `message` stays: an older agent reads it
    monkeypatch.setattr(chan, "_post", lambda *a, **k: (200, json.dumps(out).encode()))
    ch = Channel("https://192.0.2.1:8443", "ab" * 32, "t")
    with pytest.raises(ToolRefused) as e:
        ch.call(tool)
    assert e.value.reason == reason and str(e.value) == out["error"]["message"]
    assert e.value.mode == ("management" if reason == "not_granted" else None)


def test_unknown_arguments_say_so():
    out, _ = mcp.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                         "params": {"name": "heartbeat", "arguments": {"nope": 1}}}, _client(), _ctx())
    assert out["error"]["data"] == {"reason": "arguments"}


# --- the whole watch: monitor_job with the real pipeline -----------------------------------------------------------

def severe_alerts():
    return alerts([(2019232, 1, ATTACKER, VICTIM)], minutes=1)


def _job(fw, mode, period):
    ms = MS(None)
    job = monitor.monitor_job(ms, lambda: mode[0], wall=lambda: clock[0], seq=lambda: None,
                              stamp=lambda: tuple(period.get(k) for k in ("online", "online_since", "config")))
    return job


clock = [1_795_000_000.0]


@pytest.fixture
def inside(monkeypatch):
    from swirlagent import signals
    nets = [ipaddress.ip_network("192.168.10.0/24")]
    monkeypatch.setattr(signals, "_inside", lambda a: any(ipaddress.ip_address(a) in n for n in nets))
    monkeypatch.setattr(incidents.Book, "load", classmethod(lambda cls, path=None: cls()))


def _cycles(fw, job, mode, period, n):
    """n times: two online rounds, a round the firewall already refuses as offline, a new online period."""
    for i in range(n):
        for _ in range(2):
            clock[0] += 10
            job.run(fw)
        fw.offline = True
        clock[0] += 10
        job.run(fw)                                             # the heartbeat has not seen the offline yet
        period.update(online=False, online_since=None)
        clock[0] += 70
        fw.offline = False
        period.update(online=True, online_since=f"2026-11-30T08:{i:02d}:00Z")


@pytest.mark.parametrize("offline", [OFFLINE_NEW, OFFLINE_OLD], ids=["reason-in-data", "reason-in-message"])
def test_offline_then_online_then_an_ids_signal_in_the_same_mode_opens_an_incident(inside, offline):
    """Management, offline -> online, then a severe alert from an inside host: it opens an incident."""
    fw, mode = Fw(offline), ["management"]
    period = {"online": True, "online_since": "2026-11-30T07:00:00Z", "config": "c"}
    job = _job(fw, mode, period)
    _cycles(fw, job, mode, period, 1)
    fw.alerts = severe_alerts()
    before = fw.calls.count("alerts")
    clock[0] += 10
    job.run(fw)
    assert fw.calls.count("alerts") == before + 1               # never asked again in management
    assert any(ATTACKER in t for t in fw.said)                 # its incident was told (no model: the record's words)


@pytest.mark.parametrize("offline", [OFFLINE_NEW, OFFLINE_OLD], ids=["reason-in-data", "reason-in-message"])
def test_four_offline_online_cycles_and_every_online_round_still_reads_alerts_events_and_uplink(inside, offline):
    """After four offline-online cycles every online round still reads alerts, events and uplink (a kept refusal would leave an attack unseen)."""
    fw, mode = Fw(offline), ["management"]
    period = {"online": True, "online_since": "2026-11-30T07:00:00Z", "config": "c"}
    job = _job(fw, mode, period)
    _cycles(fw, job, mode, period, 4)
    for t in ("alerts", "events", "uplink"):
        assert fw.calls.count(t) == 4 * 3                       # 2 online rounds + the refused one, per cycle
    fw.calls = []
    for _ in range(3):
        clock[0] += 10
        job.run(fw)
    assert [fw.calls.count(t) for t in ("alerts", "events", "uplink")] == [3, 3, 3]


def test_a_doctor_refused_as_offline_is_asked_at_the_first_round_back():
    p, fw = monitor.Poller(), Fw()
    fw.offline = True
    p.poll_once(fw, "management", 0.0, (True, "A", "c"))
    fw.offline = False
    p.poll_once(fw, "management", 30.0, (True, "A", "c"))       # no stamp change: still asked
    assert fw.calls.count("doctor") == 2


def test_kept_refusals_expire_one_at_a_time():
    """Each re-ask is an audit row and brain.refused fires at 3 in 10 minutes: never three at once by expiry."""
    p, fw = monitor.Poller(), Fw()
    fw.ungranted = {"counters", "uplink", "doctor"}
    count = lambda: sum(fw.calls.count(x) for x in fw.ungranted)        # noqa: E731
    p.poll_once(fw, "monitoring", 0.0)
    assert count() == 3
    times, t = [], monitor.REFUSED_KEEP_S
    for dt in range(0, 1300, 10):
        before = count()
        p.poll_once(fw, "monitoring", t + dt)
        times += [t + dt] * (count() - before)
    assert len(times) >= 3 and all(b - a >= monitor.EXPIRE_EVERY_S for a, b in zip(times, times[1:]))
