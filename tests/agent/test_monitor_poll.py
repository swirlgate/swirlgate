"""The poll round per mode, the doctor's pace, the events mark, refused and
ungranted tools, the interval per mode, and the daemon job that follows the mode."""
import pytest
from agent_fakes import FakeTools

from swirlagent import daemon, modelcfg, monitor
from swirlagent.channel import ChannelDown, ToolRefused
from swirlagent.signals import Poll

# Result shapes as swirlgate/mcp.py returns them (documentation-range addresses only).
RESULTS = {
    "alerts": {"minutes": 1, "host": None, "suricata": {"available": True, "by_sid": []},
               "crowdsec": {"available": True}, "zeek": {"available": False}, "untrusted": []},
    "events": {"events": [{"id": 41, "time": "2026-11-27T10:00:00Z", "actor": "admin", "action": "config.apply",
                           "detail": ""}], "last_id": 41, "truncated": False, "untrusted": ["events[].detail"]},
    "uplink": {"uplinks": [{"network": "wan", "address": "203.0.113.5", "default_route": True}]},
    "doctor": {"checks": [{"id": "ssh", "status": "ok"}]},
    "counters": {"sampled_at": 1, "networks": [], "devices": [], "devices_total": 0, "truncated": False},
    "dns_queries": {"clients": [{"client": "192.0.2.10", "count": 3}]},
}


class Chan(FakeTools):
    def __init__(self, results=None, listed=("alerts", "events", "uplink", "doctor", "counters", "dns_queries"), **kw):
        super().__init__({**RESULTS, **(results or {})}, **kw)
        self.listed = listed

    def tools(self):
        return [{"name": n, "description": n, "schema": {}} for n in self.listed]

    def names(self):
        return [t for t, _ in self.calls]


def test_management_reads_alerts_events_uplink_and_doctor_only():
    ch = Chan()
    p = monitor.Poller().poll_once(ch, "management", 1000.0)
    assert ch.names() == ["alerts", "events", "uplink", "doctor"]
    assert isinstance(p, Poll) and p.mode == "management" and p.at == 1000.0 and p.refused == frozenset()
    assert set(p.results) == {"alerts", "events", "uplink", "doctor"}


@pytest.mark.parametrize("mode", ["monitoring", "defense"])
def test_monitoring_and_defense_also_read_counters_and_dns_queries(mode):
    ch = Chan()
    p = monitor.Poller().poll_once(ch, mode, 1000.0)
    assert ch.names() == ["alerts", "events", "uplink", "doctor", "counters", "dns_queries"]
    assert set(p.results) == set(RESULTS)


def test_dns_queries_only_when_the_firewall_lists_it():
    ch = Chan(listed=("alerts", "events", "uplink", "doctor", "counters"))
    p = monitor.Poller().poll_once(ch, "monitoring", 1000.0)
    assert "dns_queries" not in ch.names() and "dns_queries" not in p.results and p.refused == frozenset()


def test_the_alerts_window_is_the_modes_interval_in_whole_minutes_at_least_one():
    for mode, cfg, minutes in (("management", {}, 1), ("management", {"poll_management": 300}, 5),
                               ("monitoring", {}, 1), ("defense", {}, 1),
                               ("monitoring", {"poll_monitoring": 61}, 2), ("management", {"poll_management": 3600}, 60)):
        ch = Chan()
        monitor.Poller(cfg).poll_once(ch, mode, 0.0)
        assert ch.told("alerts") == [{"minutes": minutes}]
        if mode != "management" and not cfg.get("poll_monitoring"):
            assert ch.told("dns_queries") == [{"minutes": minutes}]


def test_doctor_is_read_at_most_once_every_five_minutes_and_carried_over_between():
    ch, poller = Chan(), monitor.Poller()
    first = poller.poll_once(ch, "monitoring", 1000.0)
    second = poller.poll_once(ch, "monitoring", 1030.0)
    third = poller.poll_once(ch, "monitoring", 1299.0)
    assert ch.names().count("doctor") == 1
    assert first.results["doctor"] == second.results["doctor"] == third.results["doctor"]
    poller.poll_once(ch, "monitoring", 1300.0)
    assert ch.names().count("doctor") == 2


def test_the_first_round_sets_the_events_mark_and_the_next_asks_from_it():
    ch, poller = Chan(), monitor.Poller()
    first = poller.poll_once(ch, "monitoring", 0.0)
    assert ch.told("events") == [None] and first.results["events"]["events"] == [] and poller.since_id == 41
    ch.results["events"] = {"events": [{"id": 42, "time": "t", "actor": "a", "action": "x", "detail": ""}],
                            "last_id": 42, "truncated": False, "untrusted": []}
    second = poller.poll_once(ch, "monitoring", 30.0)
    assert ch.told("events")[-1] == {"since_id": 41} and [e["id"] for e in second.results["events"]["events"]] == [42]
    poller.poll_once(ch, "monitoring", 60.0)
    assert ch.told("events")[-1] == {"since_id": 42}


def test_the_poll_pair_is_kept_previous_then_current():
    poller, ch = monitor.Poller(), Chan()
    a = poller.poll_once(ch, "management", 0.0)
    assert poller.prev is None
    b = poller.poll_once(ch, "management", 300.0)
    assert poller.prev is a and poller.last is b


def test_a_refused_tool_is_in_refused_not_in_results_and_not_asked_again_in_that_mode():
    # only a "not granted" refusal is kept in mind (tests/agent/test_refusals_kept_per_mode.py for the rest)
    ch = Chan(results={"counters": ToolRefused("not allowed", "not_granted"), "doctor": ToolRefused("no", "not_granted")})
    poller = monitor.Poller()
    p = poller.poll_once(ch, "monitoring", 0.0)
    assert p.refused == {"counters", "doctor"} and "counters" not in p.results and "doctor" not in p.results
    assert set(p.results) == {"alerts", "events", "uplink", "dns_queries"}
    q = poller.poll_once(ch, "monitoring", 30.0)
    assert q.refused == {"counters", "doctor"} and ch.names().count("counters") == 1 and ch.names().count("doctor") == 1
    ch.results["counters"] = RESULTS["counters"]
    r = poller.poll_once(ch, "defense", 60.0)            # another mode, another grant: asked again
    assert "counters" in r.results and ch.names().count("counters") == 2


def test_channel_down_propagates_and_the_round_keeps_nothing():
    poller = monitor.Poller()
    poller.poll_once(Chan(), "monitoring", 0.0)
    before, since = poller.last, poller.since_id
    bad = Chan(results={"uplink": ChannelDown("gone")})
    bad.results["events"] = {"events": [], "last_id": 99, "truncated": False}
    with pytest.raises(ChannelDown):
        poller.poll_once(bad, "monitoring", 30.0)
    assert poller.last is before and poller.since_id == since


def test_interval_per_mode_and_its_defaults():
    # management 30 s by default; a configuration that sets it keeps its value
    assert [monitor.interval(m, {}) for m in ("management", "monitoring", "defense")] == [30, 30, 10]
    assert monitor.interval("management", {"poll_management": 300}) == 300
    assert monitor.interval("monitoring", None) == 30
    cfg = {"poll_management": 600, "poll_monitoring": 5, "poll_defense": 3600}
    assert [monitor.interval(m, cfg) for m in ("management", "monitoring", "defense")] == [600, 5, 3600]
    for bad in (4, 3601, True, "30", None, 1.5):
        assert monitor.interval("monitoring", {"poll_monitoring": bad}) == 30
    assert monitor.interval("panic", cfg) == 600 and monitor.interval(None, {}) == 30


def test_model_state_keeps_brain_configs_poll():
    st = modelcfg.ModelState()
    st.fetch(Chan({"brain_config": {"model": None, "fallback": "act", "poll": {"digest_hour": 7, "poll_defense": 20}}}))
    assert monitor.interval("defense", st.poll_cfg) == 20 and st.digest_hour == 7


def test_the_job_follows_the_mode_and_hands_prev_and_cur_to_the_hook(monkeypatch):
    seen = []
    monkeypatch.setattr(monitor, "on_poll", lambda ch, prev, cur: seen.append((prev, cur)))
    st, mode = modelcfg.ModelState(), ["management"]
    st.poll_cfg = {"poll_monitoring": 45}
    job = monitor.monitor_job(st, lambda: mode[0], wall=lambda: 500.0)
    assert (job.name, job.after_beat, job.background) == ("monitor", True, True)
    assert daemon.every(job) == 30
    mode[0] = "monitoring"
    assert daemon.every(job) == 45
    mode[0] = None                                       # no heartbeat answered yet: management
    assert daemon.every(job) == 30
    ch = Chan()
    job = monitor.monitor_job(st, lambda: mode[0], wall=lambda: 500.0, hook=monitor.on_poll)
    job.run(ch)
    job.run(ch)
    assert seen[0][0] is None and seen[1][0] is seen[0][1] and seen[1][1].mode == "management"


def test_default_jobs_with_a_model_include_the_monitor():
    jobs = daemon.default_jobs(modelcfg.ModelState(), mode=lambda: "defense")
    assert [j.name for j in jobs] == ["model", "checkup", "digest", "monitor", "silence", "score"]
    assert daemon.every(jobs[3]) == 10
    assert [j.name for j in daemon.default_jobs()] == ["checkup"]


def test_after_a_mode_change_the_window_covers_the_time_since_the_last_round():
    # a management round, the mode goes to monitoring, the next round comes 300 s later (it was scheduled in
    # management); a 1-minute window then misses a scan of the first four minutes
    p, ch = monitor.Poller({"poll_management": 300}), Chan()          # management at 300 s
    p.poll_once(ch, "management", 0.0)
    p.poll_once(ch, "monitoring", 300.0)
    p.poll_once(ch, "monitoring", 330.0)
    p.poll_once(ch, "monitoring", 4000.0)                # an hour away: 10 minutes at most (the ids window)
    p.poll_once(ch, "management", 4300.0)                # never shorter than the mode's own window
    assert ch.told("alerts") == [{"minutes": 5}, {"minutes": 5}, {"minutes": 1}, {"minutes": 10}, {"minutes": 5}]
    assert ch.told("dns_queries") == [{"minutes": 5}, {"minutes": 1}, {"minutes": 10}]


# A live alert as Suricata writes it in eve.json (invented 10.0.x addresses).
LIVE_EVE = ('{"timestamp":"%(ts)s","flow_id":2056238720482016,"in_iface":"lan2","event_type":"alert",'
            '"src_ip":"10.0.30.157","src_port":%(sp)d,"dest_ip":"10.0.50.%(d)d","dest_port":80,"proto":"TCP",'
            '"pkt_src":"wire/pcap","community_id":"1:XEjzJYWf5IerPBSUTcekJE7m0d0=","alert":{"action":"allowed",'
            '"gid":1,"signature_id":9000201,"rev":1,"signature":"swirlgate test scan","category":"",'
            '"severity":1},"direction":"to_server","flow":{"pkts_toserver":1,"pkts_toclient":0,"bytes_toserver":74,'
            '"bytes_toclient":0,"start":"%(ts)s","src_ip":"10.0.30.157","dest_ip":"10.0.50.%(d)d","src_port":%(sp)d,'
            '"dest_port":80}}')


def test_a_live_scan_between_a_management_and_a_monitoring_round_becomes_severe_and_spread(tmp_path, monkeypatch):
    """The firewall's own `alerts` answer over a real eve.json (the root helper's reader and mcp's per-source view),
    read by the poller and the signal rules: a management round with nothing, the mode goes up, twelve SYNs 50 s
    after that round, the next round 300 s after the first."""
    import ipaddress
    import time as _time

    from swirlagent import signals
    from swirlgate import mcp
    from swirlgate.addons import suricata_alerts

    eve = tmp_path / "eve.json"
    eve.write_text("")

    class Ctx:
        def priv(self, verb, minutes, host):
            assert verb == "suricata-window"
            return 0, suricata_alerts.window(int(minutes), None if host == "any" else host, eve)

        def running(self):
            return None

    monkeypatch.setattr(mcp, "inside_prefixes", lambda ctx, cfg: [(ipaddress.ip_network("10.0.30.0/24"), "iot"),
                                                                 (ipaddress.ip_network("10.0.50.0/24"), "srv")])

    class Fw(Chan):
        def call(self, tool, args=None):
            if tool == "alerts":
                self.calls.append((tool, args))
                return {"minutes": args["minutes"], "host": None, "suricata": mcp._suricata(Ctx(), args["minutes"], None),
                        "crowdsec": {"available": False}, "zeek": {"available": False}, "untrusted": []}
            return super().call(tool, args)

    p, ch, state = monitor.Poller(), Fw(), signals.SignalState()
    t0 = 1000.0
    assert signals.evaluate(None, p.poll_once(ch, "management", t0), state) == []
    # the scan, 250 s before the next round (the firewall's clock is the real one)
    ts = _time.strftime("%Y-%m-%dT%H:%M:%S", _time.gmtime(_time.time() - 250)) + ".937507+0000"
    eve.write_text("".join(LIVE_EVE % {"ts": ts, "sp": 56000 + i, "d": 101 + i} + "\n" for i in range(12)))
    cur = p.poll_once(ch, "monitoring", t0 + 300)
    found = {(s.code, s.host) for s in signals.evaluate(p.prev, cur, state)}
    assert {("ids.severe", "10.0.30.157"), ("ids.spread", "10.0.30.157")} <= found
