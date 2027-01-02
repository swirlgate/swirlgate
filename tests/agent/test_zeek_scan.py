"""A scan from inside, seen through Zeek (the firewall's `scans` tool): the `zeek.scan` signal, its
place in the rule for attacks on protected hosts, the poll that reads it and the triage packet."""
import pytest
from agent_fakes import FakeTools
from pipeline_fakes import MS, Chan, Scripted

from swirlagent import calibration, incidents, loop, monitor, signals, triage
from swirlagent.calibration import Owner
from swirlagent.pipeline import Pipeline
from swirlagent.signals import Poll, evaluate

NOW = 1_795_000_000.0
SCANNER, MAC = "192.0.2.140", "02:00:5e:00:53:40"
NAS = "192.0.2.3"
ADMIN = "192.0.2.131"                       # the owner's protected box
LEASES = {"leases": [{"mac": MAC, "ip": SCANNER, "hostname": "printer"}], "untrusted": ["leases[].hostname"]}


@pytest.fixture(autouse=True)
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))


def origin(addr, responders, max_ports, conns, failed, top=()):
    return {"origin": addr, "responders": responders, "ports": max_ports, "max_responder_ports": max_ports,
            "conns": conns, "failed": failed, "top_responders": list(top), "capped": False, "window_s": 600,
            "updated": int(NOW), "last_at": int(NOW)}


def scans(*rows, available=True):
    return {"available": available, "window_s": 600, "updated": int(NOW), "age_s": 20, "origins": list(rows),
            "truncated": False, "untrusted": []}


# A `nmap -sS` over the /24: 253 responders, nearly all S0/REJ; one host with 100 ports.
SWEEP_ORIGIN = origin(SCANNER, 253, 101, 354, 350, [f"192.0.2.{i}" for i in (10, 1, 2, 3, 4, 5, 6, 7, 8, 131)])
# A NAS backup: one local responder, many connections, all answered.
NAS_BACKUP = origin("192.0.2.5", 1, 2, 400, 0, [NAS])


def sigs(result):
    return [s for s in evaluate(None, Poll(NOW, "monitoring", {"scans": result})) if s.code == "zeek.scan"]


# --- the signal ------------------------------------------------------------------------------------------

def test_a_sweep_of_the_24_fires_keyed_on_the_origin_with_its_top_responders():
    [s] = sigs(scans(SWEEP_ORIGIN, NAS_BACKUP))
    assert (s.host, s.weight) == (SCANNER, 5) and s.weight == signals.IDS_SEVERE_WEIGHT
    assert s.facts == {"responders": 253, "ports": 101, "max_responder_ports": 101, "conns": 354, "failed": 350,
                       "failed_pct": 99, "window_s": 600, "targets": SWEEP_ORIGIN["top_responders"]}


def test_a_nas_backup_to_one_host_does_not_fire():
    assert sigs(scans(NAS_BACKUP)) == []


def test_the_thresholds_responders_or_ports_and_mostly_failed():
    assert sigs(scans(origin(SCANNER, 9, 49, 100, 100))) == []              # just under both
    assert len(sigs(scans(origin(SCANNER, 10, 1, 100, 70)))) == 1             # a sweep of ten, 70 % failed
    assert len(sigs(scans(origin(SCANNER, 1, 50, 100, 70, [NAS])))) == 1      # fifty ports on one host
    assert sigs(scans(origin(SCANNER, 40, 1, 100, 69))) == []                 # answered too often: discovery
    assert sigs(scans(origin("not an address", 40, 1, 100, 100))) == []


def test_no_zeek_or_a_refused_tool_fires_nothing():
    assert sigs(scans(SWEEP_ORIGIN, available=False)) == []
    assert [s for s in evaluate(None, Poll(NOW, "monitoring", {}, frozenset({"scans"}))) if s.code == "zeek.scan"] == []


def test_a_windowed_signal_fires_on_every_poll_while_it_holds():
    st = signals.SignalState()
    for at in (NOW, NOW + 30, NOW + 60):
        assert [s.code for s in evaluate(None, Poll(at, "monitoring", {"scans": scans(SWEEP_ORIGIN)}), st)
                if s.code == "zeek.scan"] == ["zeek.scan"]


# --- the rule for attacks on protected hosts ----------------------------------------------------------

def scan_incident(host=SCANNER, top=SWEEP_ORIGIN["top_responders"]):
    book = incidents.Book()
    [s] = sigs(scans({**SWEEP_ORIGIN, "origin": host, "top_responders": list(top)}))
    [i] = book.add([s], NOW)
    return book, i


def verdict(v="real"):
    return {"verdict": v, "severity": "warn", "summary": "An inside host swept the network.",
            "reasons": ["many responders, mostly failed"], "mode": "stay", "actions": []}


def run(answer, protected=(ADMIN,), testers=(), mode="monitoring", top=SWEEP_ORIGIN["top_responders"]):
    book, i = scan_incident(top=top)
    ms = MS(Scripted(answer))
    ms.owner = Owner.from_config({"protected": list(protected), "testers": list(testers)})
    ch = Chan({"leases": LEASES, "actions": {"live": []}, "isolate_device": {"id": 31}})
    after = Pipeline(ms, book=book, save=False)._one(ch, i, mode, NOW)
    return ch, i, after


def test_a_scan_of_a_protected_host_triggers_the_backstop():
    ch, i, after = run(verdict("real"))
    assert after == "defense"
    reason = f"{i.id}: rule: an inside scan of a protected host"
    assert [a["reason"] for a in ch.told("mode_set")] == [reason]
    assert ch.told("isolate_device") == [{"mac": MAC, "minutes": 30, "reason": reason}]
    assert i.acted[0]["by"] == "calibration"
    body = ch.told("report")[0]["body"]
    assert f"The rule for attacks on protected hosts acted: {SCANNER} scanned protected {ADMIN}" in body


def test_a_static_address_scanner_is_isolated_by_the_mac_the_neighbour_table_gives():
    """The host_tie: no lease for the scanner, one MAC for it in the firewall's neighbour table."""
    book, i = scan_incident()
    ms = MS(Scripted(verdict("real")))
    ms.owner = Owner.from_config({"protected": [ADMIN]})
    table = {"neighbours": [{"address": SCANNER, "mac": MAC, "network": "home", "state": "reachable"}], "truncated": False}
    ch = Chan({"leases": {"leases": [], "untrusted": ["leases[].hostname"]}, "neighbours": table,
               "actions": {"live": []}, "isolate_device": {"id": 32}})
    ch.listed = ch.listed + [{"name": "neighbours", "description": "neighbours", "schema": {"type": "object"}}]
    after = Pipeline(ms, book=book, save=False)._one(ch, i, "monitoring", NOW)
    assert after == "defense" and {"address": SCANNER} in ch.told("neighbours")
    assert ch.told("isolate_device") == [{"mac": MAC, "minutes": 30,
                                          "reason": f"{i.id}: rule: an inside scan of a protected host"}]


def test_a_tester_scanning_a_protected_host_is_never_acted_on():
    ch, i, _ = run(verdict("real"), testers=[MAC])
    assert ch.told("isolate_device") == [] and ch.told("mode_set") == [] and not i.acted


def test_a_scan_that_does_not_reach_a_protected_host_is_the_fallback_rules():
    ch, i, _ = run(verdict("real"), top=["192.0.2.10", "192.0.2.11"])
    assert ch.told("isolate_device") == [{"mac": MAC, "minutes": 30,
                                          "reason": f"{i.id}: rule zeek.scan; the verdict took no action"}]
    assert i.fallback and not i.protected_rule
    for top in (["192.0.2.10", "192.0.2.11"], None):                # a false alarm is the model's call
        ch, i, _ = run(verdict("false_alarm"), **({"top": top} if top else {}))
        assert ch.told("isolate_device") == [] and not i.acted


def test_protected_targets_count_a_scan_like_a_severe_alert():
    _, i = scan_incident()
    owner = Owner.from_config({"protected": [ADMIN]})
    assert calibration.protected_targets(i, owner) == [ADMIN]


# --- the poll and the packet -------------------------------------------------------------------------------

class PollChan(FakeTools):
    def __init__(self, listed):
        super().__init__({"alerts": {"minutes": 1, "suricata": {"available": True, "by_sid": []}},
                          "events": {"events": [], "last_id": 0}, "uplink": {"uplinks": []},
                          "doctor": {"checks": []}, "scans": scans(SWEEP_ORIGIN)})
        self.listed = listed

    def tools(self):
        return [{"name": n, "description": n, "schema": {}} for n in self.listed]


def test_the_poll_reads_scans_in_every_mode_when_the_firewall_lists_it():
    for mode in ("management", "monitoring", "defense"):
        ch = PollChan(("alerts", "events", "uplink", "doctor", "scans"))
        p = monitor.Poller().poll_once(ch, mode, NOW)
        assert p.results["scans"]["origins"][0]["origin"] == SCANNER
    ch = PollChan(("alerts", "events", "uplink", "doctor"))           # not listed: not asked, not refused
    p = monitor.Poller().poll_once(ch, "management", NOW)
    assert "scans" not in [t for t, _ in ch.calls] and "scans" not in p.results and p.refused == frozenset()


def test_the_packet_shows_the_scans_counts_and_the_prompt_its_line():
    _, i = scan_incident()
    p = triage.packet(i, Chan({"leases": LEASES}), "monitoring", Owner.from_config({"protected": [ADMIN]}))
    [s] = p["incident"]["signals"]
    assert s["code"] == "zeek.scan" and s["facts"]["responders"] == 253 and len(s["facts"]["targets"]) <= 10
    assert p["incident"]["protected_targets"] == [ADMIN]
    text = loop.system_prompt("triage")
    assert "A scan from inside (`zeek.scan`" in text and "is behaviour, not noise" in text


# --- a scan that stopped is not a new signal for the rest of its window ---------------

def scan_poll(at, last_at=None, conns=354):
    row = {**SWEEP_ORIGIN, "conns": conns, **({"last_at": last_at} if last_at is not None else {})}
    return Poll(at, "defense", {"scans": scans(row)})


def test_a_scan_is_fresh_only_while_its_newest_minute_moves_on():
    st = signals.SignalState()
    first = [s for s in evaluate(None, scan_poll(NOW, last_at=int(NOW)), st) if s.code == "zeek.scan"]
    assert [s.fresh for s in first] == [True]                                  # no baseline: new
    same = [s for s in evaluate(None, scan_poll(NOW + 10, last_at=int(NOW)), st) if s.code == "zeek.scan"]
    assert [s.fresh for s in same] == [False]                                  # the same minute, the same counts
    on = [s for s in evaluate(None, scan_poll(NOW + 70, last_at=int(NOW) + 60), st) if s.code == "zeek.scan"]
    assert [s.fresh for s in on] == [True]                                     # it goes on
    left = [s for s in evaluate(None, scan_poll(NOW + 300, last_at=int(NOW) + 60, conns=300), st)
            if s.code == "zeek.scan"]
    assert [s.fresh for s in left] == [False]                                  # it stopped; the window still holds it


def untimed_poll(at, conns=354, **extra):
    """A `scans` answer whose row has no `last_at` key."""
    row = {k: v for k, v in SWEEP_ORIGIN.items() if k != "last_at"}
    return Poll(at, "defense", {"scans": scans({**row, "conns": conns, **extra})})


def fresh_of(p, st):
    return [s.fresh for s in evaluate(None, p, st) if s.code == "zeek.scan"]


def test_a_scan_row_without_last_at_is_new_at_first_and_then_counts_growth():
    st = signals.SignalState()
    assert fresh_of(untimed_poll(NOW), st) == [True]
    assert fresh_of(untimed_poll(NOW + 10, conns=360), st) == [True]
    assert fresh_of(untimed_poll(NOW + 20, conns=360), st) == [False]
    assert fresh_of(untimed_poll(NOW + 30, conns=340), st) == [False]


def test_a_scan_row_whose_last_at_is_none_is_not_new():
    assert fresh_of(untimed_poll(NOW, last_at=None), signals.SignalState()) == [False]


def test_scan_minutes_of_two_or_three_numbers_are_filled_up():
    rows = [[60, 5], [120, 6, 121], [180, 7, None], [240, 8, 241, 2], [300], ["x", 1]]
    [s] = [s for s in evaluate(None, untimed_poll(NOW, failed_minutes=rows)) if s.code == "zeek.scan"]
    assert s.facts["failed_minutes"] == [[60, 5, None, 0], [120, 6, 121, 0], [180, 7, None, 0], [240, 8, 241, 2]]


def test_a_stale_signal_keeps_the_incidents_last_time_and_opens_none():
    book = incidents.Book()
    fresh = signals.Signal("zeek.scan", SCANNER, 5, {})
    stale = signals.Signal("zeek.scan", SCANNER, 5, {}, fresh=False)
    book.add([fresh], NOW)
    [inc] = book.incidents.values()
    book.add([stale], NOW + 300)
    assert inc.last_at == NOW                                                  # quiet counts from the last new evidence
    book.add([stale], NOW + incidents.WINDOW_S + 60)                           # closed by then: nothing reopens it
    assert len(book.incidents) == 1 and inc.last_at == NOW
    book.add([signals.Signal("zeek.scan", "192.0.2.77", 5, {}, fresh=False)], NOW + 10)
    assert len(book.incidents) == 1                                            # a stale one opens no incident


def test_ids_spread_is_fresh_only_with_alerts_from_the_host_in_the_newest_poll():
    from pipeline_fakes import alerts, poll, spread
    st = signals.SignalState()
    got = [s for s in evaluate(None, poll(NOW, "monitoring", alerts(spread("192.168.10.9"))), st) if s.code == "ids.spread"]
    assert [s.fresh for s in got] == [True]
    got = [s for s in evaluate(None, poll(NOW + 30, "monitoring", alerts()), st) if s.code == "ids.spread"]
    assert [s.fresh for s in got] == [False]                                   # the union still holds it, no new alert
