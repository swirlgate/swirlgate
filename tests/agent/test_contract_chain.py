"""Contract tests over the REAL chain (firewall_chain.py): Zeek and Suricata log lines
-> the firewall's summary code and MCP tools -> the agent's poller, signals, incidents and pipeline, with no hand-built
Signal. Each case states what the guide promises. Addresses and MACs are invented."""
from __future__ import annotations

import pytest
from firewall_chain import BOX, DST, MAC, OTHER, SRC, T0, Agent, Control, Firewall
from pipeline_fakes import Scripted

from swirlagent import reports
from swirlagent.calibration import Owner

ISOLATE = {"verdict": "real", "severity": "urgent", "summary": "It scans.", "reasons": ["a sweep"], "mode": "defense",
           "actions": [{"kind": "isolate_device", "target": MAC, "minutes": 30, "reason": "x"}]}


@pytest.fixture(autouse=True)
def quiet(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path / "agent"))
    (tmp_path / "agent").mkdir()
    from swirlagent import log
    monkeypatch.setattr(log, "event", lambda *a, **k: None)
    reports.reset()
    yield
    reports.reset()


def sweep(fw, t, n, first=100, net="192.168.40", state="S0", resp_bytes=0, port=445, every=0.5):
    """`n` inside hosts, one connection each, from t on."""
    for i in range(n):
        fw.conn(t + i * every, f"{net}.{first + i}", port, state, resp_bytes)


def isolated_after_release(scenario, tmp_path, skew=0.0, jitter=(0.0,)):
    """The common start: a sweep that includes the protected host (the rule isolates, no model), then a person's
    release of that action at the firewall's time R. Returns (fw, agent, R) after the round that learnt the release."""
    fw = Firewall(tmp_path)
    a = Agent(fw, skew=skew, jitter=jitter)
    sweep(fw, T0 + 5 + skew, 40)
    fw.conn(T0 + 30 + skew, DST)
    a.round(T0 + 60)
    assert a.ch.isolated() == [MAC], scenario
    R = T0 + 100 + skew                                   # the release, on the firewall's clock
    a.ch.release(501, R)
    a.round(T0 + 120)
    assert a.incident().acted[0]["released"] and a.incident().acted[0]["person"], scenario
    return fw, a, R


# --- the scan ------------------------------------------------------------------------------------------------------

def test_a_first_sweep_that_reaches_a_protected_host_is_isolated(tmp_path):
    fw = Firewall(tmp_path)
    a = Agent(fw)
    sweep(fw, T0 + 5, 40)
    fw.conn(T0 + 30, DST)
    a.round(T0 + 60)
    assert a.ch.isolated() == [MAC] and a.incident().scan_minutes


def test_after_a_release_ordinary_traffic_never_brings_the_device_back(tmp_path):
    """Lookups at the box (dropped), a DHCP message, an answered request, one refused
    connection: not the scan going on."""
    fw, a, R = isolated_after_release("ordinary", tmp_path)
    mark = len(a.ch.calls)
    for k in range(10):
        fw.conn(R + 20 + k, BOX, 53, "S0")
    fw.conn(R + 31, BOX, 67, "S0")
    fw.conn(R + 32, "192.168.40.20", 80, "SF", 900)
    fw.conn(R + 33, "192.168.40.77", 9100, "REJ")
    for k in range(1, 8):
        a.round(R + 60 * k)
    assert a.ch.isolated(mark) == []


def test_after_a_release_a_continued_unanswered_sweep_is_isolated_again(tmp_path):
    fw, a, R = isolated_after_release("fast", tmp_path)
    mark = len(a.ch.calls)
    sweep(fw, R + 20, 20, first=1, net="192.168.40", every=0.5)
    fw.conn(R + 35, DST)
    a.round(R + 60)
    assert a.ch.isolated(mark) == [MAC]


def test_after_a_release_one_probe_every_ten_seconds_is_caught_once_it_made_ten(tmp_path):
    """The guide: 10 more unanswered connections after the decision, over every read while the incident is open."""
    fw, a, R = isolated_after_release("slow", tmp_path)
    mark = len(a.ch.calls)
    caught = None
    for k in range(90):                                   # 15 minutes
        fw.conn(R + 5 + 10 * k, f"192.168.40.{2 + k}")
        if k % 3 == 2:
            a.round(R + 10 + 10 * k)
            if a.ch.isolated(mark) and caught is None:
                caught = k + 1
    assert caught is not None and 10 <= caught <= 12, caught


def test_after_a_release_a_sweep_of_hosts_that_answer_is_isolated_again(tmp_path):
    """Hosts it had not reached in the hour before, answered or not; the scan's signal goes on below
    its thresholds for an incident that is open."""
    fw, a, R = isolated_after_release("answered", tmp_path)
    mark = len(a.ch.calls)
    for m in range(3):
        sweep(fw, R + 10 + 60 * m, 20, first=1 + 20 * m, net="192.168.41", state="SF", resp_bytes=300)
        a.round(R + 60 * (m + 1))
    assert a.ch.isolated(mark) == [MAC]


def test_after_a_release_ordinary_answered_traffic_to_the_same_hosts_is_not_growth(tmp_path):
    """Five hosts a minute, the same five, answered, for 25 minutes."""
    fw, a, R = isolated_after_release("same five", tmp_path)
    mark = len(a.ch.calls)
    for k in range(1, 26):
        for j in range(5):
            fw.conn(R + 60 * k - 30 + j, f"192.168.40.{20 + j}", 445, "SF", 5000)
        a.round(R + 60 * k)
    assert a.ch.isolated(mark) == []


def test_a_box_only_scan_after_a_persons_lowering_is_new(tmp_path):
    """A scan of the box's unserved ports, after a person set management by hand."""
    fw = Firewall(tmp_path)
    a = Agent(fw, model=Scripted(ISOLATE), mode="management")
    a.round(T0 + 30)
    a.ch.set_by("management", "admin", T0 + 40)
    a.round(T0 + 60)
    for i, p in enumerate((21, 23, 25, 110, 139, 3389, 5900, 8080, 9100, 1)):
        for j in range(6):
            fw.conn(T0 + 70 + i + j * 0.1, BOX, p + 1000 * j, "REJ")
    a.round(T0 + 120)
    inc = a.incident()
    assert inc is not None and "zeek.scan" in inc.codes and not inc.person_hold
    assert a.ch.isolated() == [MAC]


def test_a_protected_host_beyond_a_thousand_responders_and_outside_the_top_ten(tmp_path):
    fw = Firewall(tmp_path)
    a = Agent(fw)
    for i in range(1100):                                 # (at most 1024 responders a minute: two minutes)
        fw.conn(T0 + 1 + i * 0.1, f"192.168.{44 + i // 250}.{1 + i % 250}")
    fw.conn(T0 + 115, DST)
    a.round(T0 + 120)
    assert a.ch.isolated() == [MAC]


def test_a_tester_by_mac_is_never_acted_on_and_never_told(tmp_path):
    fw = Firewall(tmp_path, testers=(MAC,), leases=((SRC, MAC),))
    a = Agent(fw, owner=Owner.from_config({"protected": [DST], "testers": [MAC]}), mode="management")
    sweep(fw, T0 + 5, 40)
    fw.conn(T0 + 30, DST)
    a.round(T0 + 60)
    a.round(T0 + 90)
    assert a.ch.isolated() == [] and a.ch.told("notify") == [] and a.incident().tester
    assert [x for x in a.ch.told("mode_set") if x["mode"] != "management"] == []


@pytest.mark.parametrize("more,acted", [(9, False), (10, True)])
def test_a_persons_lowering_then_nine_or_ten_new_unanswered_connections(tmp_path, more, acted):
    fw = Firewall(tmp_path)
    a = Agent(fw, mode="monitoring")
    a.ms.owner = Owner.from_config({"protected": [DST, MAC], "testers": []})   # (MAC: the rule may not act first)
    a.ms.owner = Owner.from_config({"protected": [DST], "testers": []})
    a.ch.set_by("monitoring", "admin", T0 + 2)
    a.round(T0 + 3)                                       # the person's change is seen before the scan is
    sweep(fw, T0 + 5, 40)
    fw.conn(T0 + 30, DST)
    a.round(T0 + 60)                                      # (new evidence after the change: the rule isolates)
    a.ch.release(501, T0 + 70)
    a.ch.set_by("monitoring", "admin", T0 + 90)           # and lowers the mode again by hand
    a.round(T0 + 100)
    mark = len(a.ch.calls)
    sweep(fw, T0 + 125, more, first=1, net="192.168.42")
    a.round(T0 + 180)
    a.round(T0 + 240)
    assert bool(a.ch.isolated(mark)) is acted


# --- alerts ------------------------------------------------------------------------------------------------------

def test_alerts_a_released_attacker_that_attacks_again_is_isolated_again(tmp_path):
    fw = Firewall(tmp_path)
    a = Agent(fw)
    for k in range(3):
        fw.alert(T0 + 10 + k)
    a.round(T0 + 30)
    assert a.ch.isolated() == [MAC]
    a.ch.release(501, T0 + 40)
    a.round(T0 + 60)
    mark = len(a.ch.calls)
    a.round(T0 + 90)                                      # the same alerts read again: nothing
    assert a.ch.isolated(mark) == []
    fw.alert(T0 + 100)
    a.round(T0 + 120)
    assert a.ch.isolated(mark) == [MAC]


@pytest.mark.parametrize("skew", [0.0, 60.0, -60.0])
def test_clocks_apart_and_a_jittery_measure_change_nothing(tmp_path, skew):
    """The firewall's clock a minute ahead or behind the agent's, the heartbeat's measure jittering
    by up to a second: ordinary traffic after a release stays ordinary, a real sweep is caught."""
    fw, a, R = isolated_after_release(f"skew {skew}", tmp_path, skew=skew, jitter=(-0.45, 0.4, -0.3, 0.45, 0.0))
    mark = len(a.ch.calls)
    for k in range(10):
        fw.conn(R + 20 + k, BOX, 53, "S0")
    fw.conn(R + 33, "192.168.40.77", 9100, "REJ")
    for k in range(1, 5):
        a.round(R - skew + 60 * k)
    assert a.ch.isolated(mark) == [] and len(a.incident().scan_minutes) == len(set(a.incident().scan_minutes))
    sweep(fw, R + 300, 20, first=1, net="192.168.43")
    a.round(R - skew + 330)
    assert a.ch.isolated(mark) == [MAC]


# --- a person's change by hand: only a lowering holds ---------------------------------------------

def _held_sweep(fw, a, t):
    sweep(fw, t, 40)
    fw.conn(t + 25, DST)


def test_a_persons_lowering_holds_the_scan_before_it(tmp_path):
    fw = Firewall(tmp_path)
    a = Agent(fw, mode="defense")
    a.ch.set_by("defense", "brain:test", T0 - 100)
    _held_sweep(fw, a, T0 + 5)
    a.ch.set_by("monitoring", "admin", T0 + 50)           # lowered by hand after the scan, before the agent read it
    a.round(T0 + 60)
    a.round(T0 + 90)
    assert a.ch.isolated() == [] and a.incident().person_hold


def test_a_persons_raise_to_monitoring_holds_nothing(tmp_path):
    fw = Firewall(tmp_path)
    a = Agent(fw, mode="management")
    a.round(T0)
    _held_sweep(fw, a, T0 + 5)
    a.ch.set_by("monitoring", "admin", T0 + 50)           # raised by hand: a request for a closer look
    a.round(T0 + 60)
    assert a.ch.isolated() == [MAC]


def test_a_raise_by_hand_ends_an_earlier_lowerings_hold(tmp_path):
    fw = Firewall(tmp_path)
    a = Agent(fw, mode="monitoring")
    a.round(T0)
    _held_sweep(fw, a, T0 + 5)
    a.ch.set_by("management", "admin", T0 + 50)           # lowered by hand: the scan before it is held
    a.round(T0 + 60)
    assert a.ch.isolated() == [] and a.incident().person_hold
    a.ch.set_by("monitoring", "admin", T0 + 100)          # then raised by hand: the hold ends, the rule acts
    a.round(T0 + 120)
    a.round(T0 + 150)
    assert a.ch.isolated() == [MAC]


# --- a slice of the decision table through the real chain ---------------------------------------------------------

SLICE_KINDS = ("scan", "alert")
SLICE_DECISIONS = ("none", "release", "lowered_by_hand", "raised_to_monitoring", "tester_removed")
SLICE_TIMINGS = ("before", "after")
SLICE_PATHS = ("rule_no_model", "model_verdict")
SLICE_STATUS = ("ordinary", "tester_addr")
SLICE = [c for c in __import__("itertools").product(SLICE_KINDS, SLICE_DECISIONS, SLICE_TIMINGS, SLICE_PATHS,
                                                       SLICE_STATUS)
         if (c[4] == "ordinary") != (c[1] == "tester_removed") or c[1] == "none"]


def slice_expect(kind, decision, timing, path, status):
    """The guide's rules, as test_decision_table.expect says them: a tester never; a release, a person's lowering and
    a removal hold the evidence before them; a raise by hand holds nothing."""
    if status == "tester_addr" and not (decision == "tester_removed" and timing == "after"):
        return False
    if decision in ("release", "lowered_by_hand") and timing == "before":
        return False
    return True


def evidence(fw, kind, t, first, net):
    """The host's attack as the firewall's logs hold it: a sweep reaching the protected host, or severe alerts at it."""
    if kind == "scan":
        sweep(fw, t, 20, first=first, net=net)
        fw.conn(t + 12, DST)
    else:
        for k in range(3):
            fw.alert(t + k)


@pytest.mark.parametrize("cell", SLICE, ids=["-".join(c) for c in SLICE])
def test_decision_table_slice_through_the_real_chain(cell, tmp_path):
    kind, decision, timing, path, status = cell
    fw = Firewall(tmp_path, testers=(SRC,) if status == "tester_addr" else ())
    model = Scripted(ISOLATE) if path == "model_verdict" else None
    mode = "management" if decision == "raised_to_monitoring" else "defense" if decision == "lowered_by_hand" \
        else "monitoring"
    owner = Owner.from_config({"protected": [DST], "testers": [SRC] if status == "tester_addr" else []})
    a = Agent(fw, model=model, mode=mode, owner=owner)
    a.ch.set_by(mode, "brain:test", T0 - 30)
    a.round(T0)
    if decision == "release":
        evidence(fw, kind, T0 + 5, 100, "192.168.40")      # the first attack: isolated, then released
        a.round(T0 + 30)
        assert a.ch.isolated() == [MAC], cell
        a.ch.release(a.ch.next_id, T0 + 40)
        a.round(T0 + 60)
    elif timing == "before":
        evidence(fw, kind, T0 + 5, 100, "192.168.40")      # the evidence, before the decision the agent sees next
    mark = len(a.ch.calls)
    if decision == "lowered_by_hand":
        a.ch.set_by("monitoring", "admin", T0 + 50)
    elif decision == "raised_to_monitoring":
        a.ch.set_by("monitoring", "admin", T0 + 50)
    elif decision == "tester_removed":
        a.ms.owner = Owner.from_config({"protected": [DST], "testers": []})
        fw.text = fw.text.replace(f'testers = ["{SRC}"]', "testers = []")
    a.round(T0 + 70)
    if timing == "after":
        evidence(fw, kind, T0 + 100, 1, "192.168.42")
    a.round(T0 + 130)
    a.round(T0 + 160)
    acted = bool(a.ch.isolated(mark))
    assert acted is slice_expect(*cell), cell
    if status == "tester_addr" and not acted:
        assert [n for t, n in a.ch.calls[mark:] if t == "notify" and SRC in n.get("title", "") + n.get("text", "")] == []


# --- an older firewall's own answers (recorded with tools/contract_fixtures.py from older firewalls) --

FIXTURES = __import__("pathlib").Path(__file__).parent / "fixtures/contract"


class Replayed(Control):
    """The answers an older firewall gave for the same logs (its own minute timer and MCP code, at its tag)."""

    def __init__(self, fw, steps):
        super().__init__(fw, "monitoring")
        self.steps, self.step = steps, None

    def call(self, tool, args=None):
        if tool in ("alerts", "scans"):
            self.calls.append((tool, args))
            return self.steps[self.step][tool]
        return super().call(tool, args)


@pytest.mark.parametrize("version", ["no-scan-times", "three-number-minutes", "four-number-minutes"])
def test_an_older_firewalls_answers(tmp_path, version):
    """What the guide promises with an older firewall: the first sweep and the first alerts are acted on; a release
    holds what was seen (a re-read changes nothing); new evidence after it is acted on again. Known and documented:
    a firewall with three-number scan minutes still counts lookups at the box (upgrade the firewall first), so
    ten dropped lookups after a release bring the device back; a firewall whose scans carry no time and no minutes
    cannot show that a scan goes on after a release (its alerts are recognised, by growth)."""
    import json as _json
    data = _json.loads((FIXTURES / f"firewall-{version}.json").read_text())
    steps = data["steps"]
    fw = Firewall(tmp_path)
    a = Agent(fw)
    a.ch = Replayed(fw, steps)

    def at(step):
        a.ch.step = step
        t = steps[step]["t"]
        fw.now = a.ch.clock = t
        cur = a.poller.poll_once(a.ch, a.ch.mode, t)
        a.p.on_poll(a.ch, a.poller.prev or cur, cur)
    at("scan_1")
    assert a.ch.isolated() == [MAC]
    a.ch.release(501, T0 + 100)
    at("scan_2_reread")
    mark = len(a.ch.calls)
    at("scan_3_ordinary")
    assert bool(a.ch.isolated(mark)) is (version == "three-number-minutes"), version
    mark = len(a.ch.calls)
    at("scan_4_goes_on")
    if version == "four-number-minutes":
        assert a.ch.isolated(mark) == [MAC], version
    if version == "no-scan-times":               # a scan that goes on after a release is not recognised, documented
        assert a.ch.isolated(mark) == [], version
    b = Agent(fw)                              # the alerts, on their own
    b.ch = Replayed(fw, steps)
    a = b
    at("alert_1")
    assert a.ch.isolated() == [MAC], version
    a.ch.release(a.ch.next_id, T0 + 640)
    at("alert_2_reread")
    mark = len(a.ch.calls)
    at("alert_2_reread")
    assert a.ch.isolated(mark) == [], version
    at("alert_3_again")
    assert a.ch.isolated(mark) == [MAC], version


# --- ordinary traffic after a release and a quiet gap ------------------------------------------------------------------------------------

def usual(fw, t, hosts=10):
    """A device's ordinary day: answered connections to the same inside hosts."""
    for j in range(hosts):
        fw.conn(t + j, f"192.168.40.{20 + j}", 445, "SF", 5000)


@pytest.mark.parametrize("gap", [3, 11, 30, 70])
def test_after_a_release_and_a_quiet_gap_the_usual_traffic_does_not_bring_the_device_back(tmp_path, gap):
    """An hour of ordinary traffic to ten usual hosts, a scan (the rule isolates),
    the release, `gap` quiet minutes, then the usual traffic again for ten minutes: never isolated again. (After the
    hour the memory is gone, but so is the incident: nothing reaches it.)"""
    fw = Firewall(tmp_path)
    a = Agent(fw)
    for k in range(12):
        usual(fw, T0 - 3600 + 300 * k)
        a.round(T0 - 3600 + 300 * k + 30)
    sweep(fw, T0 + 5, 40)
    fw.conn(T0 + 30, DST)
    a.round(T0 + 60)
    assert a.ch.isolated() == [MAC]
    a.ch.release(501, T0 + 100)
    a.round(T0 + 120)
    mark = len(a.ch.calls)
    t = T0 + 120 + 60 * gap
    for k in range(10):
        usual(fw, t + 60 * k)
        a.round(t + 60 * k + 30)
    assert a.ch.isolated(mark) == []


def test_after_a_release_and_a_quiet_gap_an_answered_sweep_of_new_hosts_is_caught(tmp_path):
    fw, a, R = isolated_after_release("gap then new hosts", tmp_path)
    mark = len(a.ch.calls)
    a.round(R + 200)                                       # quiet
    for m in range(2):
        sweep(fw, R + 240 + 60 * m, 10, first=1 + 10 * m, net="192.168.41", state="SF", resp_bytes=300)
        a.round(R + 290 + 60 * m)
    assert a.ch.isolated(mark) == [MAC]


def test_a_cut_responder_list_keeps_the_protected_host_and_says_it_was_cut(tmp_path, monkeypatch):
    from swirlgate import addon_summary
    monkeypatch.setattr(addon_summary, "SCAN_LIST_TOTAL", 30)
    fw = Firewall(tmp_path)
    a = Agent(fw)
    sweep(fw, T0 + 1, 45, first=1, net="192.168.40")
    fw.conn(T0 + 40, DST)
    cur = a.round(T0 + 60)
    [o] = cur.results["scans"]["origins"]
    assert o["protected_responders"] == [DST] and o["protected_responders_incomplete"] is True
    assert a.ch.isolated() == [MAC] and a.incident().signals[-1].facts["protected_unknown"] is True


def test_a_served_port_from_the_configuration_is_not_scan_evidence_an_unserved_one_is(tmp_path):
    """The served ports (from the running configuration): a WireGuard port the box
    serves is ordinary traffic after a release; the same probes at a port it does not serve are a scan going on."""
    fw, a, R = isolated_after_release("served", tmp_path)
    extra = '\n[[wireguard]]\nname = "wg0"\naddress = "10.8.0.1/24"\nzone = "lan"\nlisten_port = 51999\n'
    (fw.root / "etc/swirlgate/swirlgate.toml").write_text(fw.text + extra)
    mark = len(a.ch.calls)
    for k in range(12):
        fw.conn(R + 20 + k, BOX, 51999, "S0")
    a.round(R + 60)
    a.round(R + 120)
    assert a.ch.isolated(mark) == []
    for k in range(12):
        fw.conn(R + 125 + k, BOX, 51998, "S0")
    a.round(R + 180)
    assert a.ch.isolated(mark) == [MAC]


def test_the_carried_signal_neither_renews_defense_nor_keeps_it(tmp_path):
    """In defense, after the scan only answered connections that grow (a sweep of hosts that answer):
    the carried signal brings their minutes, but defense is not renewed for them and is left after its quiet time."""
    fw = Firewall(tmp_path)
    a = Agent(fw, mode="monitoring")
    sweep(fw, T0 + 5, 40)
    fw.conn(T0 + 30, DST)
    a.round(T0 + 60)
    assert a.ch.mode == "defense"
    for k in range(1, 26):
        for j in range(3):
            fw.conn(T0 + 60 * k + 10 + j, f"192.168.43.{3 * k + j}", 80, "SF", 900)
        a.round(T0 + 60 * k + 40)
    # the scan's own evidence (T0+60) renews defense once within its 20 minutes; the answered traffic after it never
    # moves the incident's last signal, so defense is left 20 minutes after the scan
    assert a.incident().last_at == T0 + 60
    assert [x["mode"] for x in a.ch.told("mode_set")][-1] == "monitoring" and a.ch.mode == "monitoring"
    assert "quiet for 20 minutes" in [x["reason"] for x in a.ch.told("mode_set")]


def test_a_harmless_verdict_does_not_lower_through_the_real_chain(tmp_path):
    """The lowering check, from the firewall's own answers: the attacker's scan raised
    defense; another host's few alerts get 'real, warn, go to management': defense stays."""
    calm = {"verdict": "real", "severity": "warn", "summary": "Minor.", "reasons": ["few"], "mode": "management",
            "actions": []}

    class ByHost(Scripted):
        def chat(self, messages, tools, **kw):
            self.answer = calm if f'"{OTHER}"' in messages[1]["text"] else ISOLATE
            return super().chat(messages, tools, **kw)
    fw = Firewall(tmp_path)
    a = Agent(fw, model=ByHost(ISOLATE))
    sweep(fw, T0 + 5, 40)
    fw.conn(T0 + 30, DST)
    a.round(T0 + 60)
    assert a.ch.mode == "defense"
    for k in range(2):
        fw.alert(T0 + 70 + k, src=OTHER, dst="192.168.40.20")
    sweep(fw, T0 + 75, 15, first=1, net="192.168.44")
    a.round(T0 + 120)
    assert a.ch.mode == "defense" and [x for x in a.ch.told("mode_set") if x["mode"] == "management"] == []


def test_an_older_firewall_without_from_after_the_brains_own_raise(tmp_path):
    """`mode_get` without `from`; the brain raised defense itself, then a person
    lowers it: the agent reads its own last read (defense) and holds the evidence before the lowering."""
    fw = Firewall(tmp_path)
    a = Agent(fw)
    sweep(fw, T0 + 5, 40)
    fw.conn(T0 + 30, DST)
    a.round(T0 + 60)                                       # the rule raised defense
    a.ch.release(501, T0 + 70)
    a.round(T0 + 80)
    orig = a.ch.call

    def no_from(tool, args=None):
        out = orig(tool, args)
        return {k: v for k, v in out.items() if k != "from"} if tool == "mode_get" else out
    a.ch.call = no_from
    a.ch.set_by("monitoring", "admin", T0 + 90)
    a.round(T0 + 100)
    assert a.book.person_mode_at == T0 + 90


def test_after_the_scans_window_has_passed_only_the_carried_signal_brings_an_answered_sweep(tmp_path):
    """The carried signal: the scan has left Zeek's 10-minute window (no signal above the
    thresholds any more), its incident is still open; an answered sweep of new hosts reaches it only by the carry."""
    fw, a, R = isolated_after_release("carry", tmp_path)
    mark = len(a.ch.calls)
    for k in range(3, 11):
        a.round(T0 + 60 * k)                            # quiet: the window empties of the scan
    for m in range(2):
        sweep(fw, T0 + 670 + 60 * m, 12, first=1 + 12 * m, net="192.168.45", state="SF", resp_bytes=300)
        fw.conn(T0 + 685 + 60 * m, DST, 445, "SF", 300)    # (the protected host again: the rule's own kind)
        a.round(T0 + 700 + 60 * m)
    assert a.ch.isolated(mark) == [MAC]



def test_after_a_release_and_a_gap_ordinary_traffic_keeps_nothing_alive(tmp_path):
    """After the release and 10 quiet minutes (the scan's own minutes have left
    the window, so its answer has no scan time), one answered connection a minute to the usual NAS: never fresh, the
    incident's last signal stays the scan's, defense is not renewed for it."""
    fw, a, R = isolated_after_release("gap", tmp_path)
    last = a.incident().last_at
    for k in range(1, 11):
        a.round(R + 60 * k)                                 # quiet
    for k in range(11, 21):
        fw.conn(R + 60 * k - 20, "192.168.40.20", 445, "SF", 5000)
        a.round(R + 60 * k)
    assert a.incident().last_at == last                     # (defense's renewal and the quiet clocks count from it)


# --- a step of the firewall's clock, the band rule, through the real chain ---------------------------
# The firewall's clock (its logs' stamps, its minute timer, its tools' answers, the heartbeat's measure) is really
# stepped: `a.skew` changes, and every stamp the firewall wrote before keeps its value.

CHAIN_STEPS = [0, 120, -120, -200, 600, -600, -1800, -3600, -10800, 3600]


def _held_alert(tmp_path, step):
    """The firewall's clock 10 minutes ahead; SRC's alert at a protected host; a person lowers to monitoring after it
    (held); then the clock steps by `step` (an NTP correction)."""
    fw = Firewall(tmp_path)
    a = Agent(fw, mode="defense", skew=600.0)
    a.ch.set_by("defense", "brain:test", T0 - 100 + 600)
    a.round(T0 - 30)
    for k in range(3):
        fw.alert(T0 + 10 + k + 600)
    a.ch.set_by("monitoring", "admin", T0 + 40 + 600)
    a.round(T0 + 60)
    assert a.ch.isolated() == [] and a.incident().person_hold
    a.skew = 600.0 + step
    return fw, a


@pytest.mark.parametrize("step", CHAIN_STEPS)
def test_a_step_does_not_lift_a_persons_hold_on_evidence_read_again(tmp_path, step):
    fw, a = _held_alert(tmp_path, step)
    mark = len(a.ch.calls)
    for k in range(1, 10):                                # the alerts stay in the window, read every round
        a.round(T0 + 60 + 30 * k)
    assert a.ch.isolated(mark) == [] and not [x for t, x in a.ch.calls[mark:] if t == "mode_set"]


@pytest.mark.parametrize("step", CHAIN_STEPS)
def test_a_new_attack_after_a_step_is_acted_on_within_about_the_step(tmp_path, step):
    fw, a = _held_alert(tmp_path, step)
    for k in range(1, 4):                                 # the step is followed
        a.round(T0 + 60 + 30 * k)
    mark, start = len(a.ch.calls), T0 + 200
    for k in range(abs(step) // 30 + 10):
        t = start + 30 * k
        fw.alert(t + a.skew)                              # the attack goes on, stamped by the new clock
        a.round(t + 5)
        if a.ch.isolated(mark):
            break
    assert a.ch.isolated(mark) == [MAC]
    assert t + 5 - start <= (65 if step >= 0 or abs(step) > 900 else abs(step) + 90), (step, t + 5 - start)


@pytest.mark.parametrize("step", CHAIN_STEPS)
def test_a_release_learnt_before_the_step_is_followed_stands_until_new_evidence(tmp_path, step):
    fw = Firewall(tmp_path)
    a = Agent(fw, skew=600.0)
    for k in range(3):
        fw.alert(T0 + 10 + k + 600)
    a.round(T0 + 30)
    assert a.ch.isolated() == [MAC]
    a.skew = 600.0 + step                                 # NTP steps the clock; right after, a person releases
    a.ch.release(501, T0 + 50 + a.skew)
    mark = len(a.ch.calls)
    for k in range(1, 8):                                 # the old alerts read again, the step followed meanwhile
        a.round(T0 + 30 + 30 * k)
    assert a.ch.isolated(mark) == []
    start = T0 + 300
    for k in range(abs(step) // 30 + 10):
        t = start + 30 * k
        fw.alert(t + a.skew)
        a.round(t + 5)
        if a.ch.isolated(mark):
            break
    assert a.ch.isolated(mark) == [MAC]
    assert t + 5 - start <= (65 if step >= 0 or abs(step) > 900 else abs(step) + 90), (step, t + 5 - start)


@pytest.mark.parametrize("step", CHAIN_STEPS)
def test_an_ongoing_scan_stays_fresh_and_open_across_a_step(tmp_path, step):
    """A sweep that never stops (20 new unanswered hosts a minute, no protected host): every round after the step is
    new evidence (its incident's last signal is the round's own time) and it stays one open incident."""
    fw = Firewall(tmp_path)
    a = Agent(fw, skew=600.0)
    n = 0
    for k in range(30):
        t = T0 + 60 * k
        if k == 10:
            a.skew = 600.0 + step
        for i in range(20):
            n += 1
            fw.conn(t + i + a.skew, f"192.168.{41 + n // 250}.{1 + n % 250}")
        a.round(t + 45)
        inc = a.incident()
        assert inc is not None and inc.is_open(t + 45), (step, k)
        if not 10 <= k < 12:                              # fresh again once the step is followed
            assert inc.last_at == t + 45, (step, k)
    assert len([i for i in a.book.incidents.values() if i.host == SRC]) == 1


# --- a severe alert is new by the source's newest SEVERE alert, never by its ordinary ones --------

def _released_after_severe(tmp_path):
    """The rule isolates on severe alerts at a protected host; one more severe alert at T0+45; a person releases the
    action at T0+50 (the firewall's clock); the round at T0+60 learns it."""
    fw = Firewall(tmp_path)
    a = Agent(fw)
    for k in range(3):
        fw.alert(T0 + 10 + k)
    a.round(T0 + 30)
    assert a.ch.isolated() == [MAC]
    fw.alert(T0 + 45)
    a.ch.release(501, T0 + 50)
    a.round(T0 + 60)
    assert a.incident().acted[0]["released"]
    return fw, a


@pytest.mark.parametrize("gap", [0, 120])
def test_a_released_devices_ordinary_low_alert_does_not_rearm_its_release(tmp_path, gap):
    """Its ordinary severity-3 alert at another host while the severe ones are still in the read
    window: nothing re-armed, nothing isolated (`gap`: the agent's next round 120 s late, a wider read window)."""
    fw, a = _released_after_severe(tmp_path)
    mark = len(a.ch.calls)
    fw.alert(T0 + 70, dst="192.168.40.20", sid=2013028, severity=3)
    for k in range(4):
        a.round(T0 + 90 + gap + 30 * k)
    assert a.ch.isolated(mark) == [] and not a.incident().acted[0].get("rearmed")


def test_low_alerts_only_for_half_an_hour_after_a_release(tmp_path):
    """Nothing re-armed, its last signal (the quiet clock) does not move, and the mode changes exactly as without the
    low alerts (defense renewed and ended at the same rounds: the low alerts renew nothing)."""
    def run(sub, low):
        (tmp_path / sub).mkdir()
        fw, a = _released_after_severe(tmp_path / sub)
        inc, mark = a.incident(), len(a.ch.calls)
        last, modes = inc.last_at, []
        for k in range(60):
            t = T0 + 90 + 30 * k
            if low:
                fw.alert(t - 10, dst="192.168.40.20", sid=2013028, severity=3)
            n = len(a.ch.calls)
            a.round(t)
            modes += [(t, x["mode"], x.get("reason")) for c, x in a.ch.calls[n:] if c == "mode_set"]
        assert a.ch.isolated(mark) == [] and not inc.acted[0].get("rearmed") and inc.last_at == last
        return modes
    assert run("low", True) == run("none", False)


def test_a_real_new_severe_alert_after_the_release_is_acted_on(tmp_path):
    fw, a = _released_after_severe(tmp_path)
    mark = len(a.ch.calls)
    fw.alert(T0 + 70, dst="192.168.40.20", sid=2013028, severity=3)
    a.round(T0 + 90)
    assert a.ch.isolated(mark) == []
    fw.alert(T0 + 100)
    a.round(T0 + 120)
    assert a.ch.isolated(mark) == [MAC]


def test_a_steady_severe_attack_stays_fresh_and_its_incident_open(tmp_path):
    """One severe alert every 30 s for half an hour (the window's count stays the same): every round is new
    evidence, one incident, open throughout."""
    fw = Firewall(tmp_path)
    a = Agent(fw, owner=Owner.from_config({"protected": [], "testers": []}))
    for k in range(60):
        t = T0 + 30 * k
        fw.alert(t, dst="192.168.40.20")
        a.round(t + 5)
        inc = a.incident()
        assert inc is not None and inc.is_open(t + 5) and inc.last_at == t + 5, k
    assert len(a.book.incidents) == 1


def test_an_older_firewall_without_severe_times_counts_growth_only(tmp_path, monkeypatch):
    """A firewall that gives no `severe_last_at` (an older firewall): count growth decides; the source's
    newest alert of any severity is not used."""
    from swirlgate import mcp as m
    orig = m.TOOLS
    fw, a = _released_after_severe(tmp_path)
    real = fw.tool

    def no_severe_time(name, args):
        out = real(name, args)
        for row in ((out.get("suricata") or {}).get("sources") or []) if isinstance(out, dict) else []:
            row.pop("severe_last_at", None)
        return out
    monkeypatch.setattr(fw, "tool", no_severe_time)
    mark = len(a.ch.calls)
    fw.alert(T0 + 70, dst="192.168.40.20", sid=2013028, severity=3)
    for k in range(4):
        a.round(T0 + 90 + 30 * k)
    assert a.ch.isolated(mark) == [] and orig is m.TOOLS


# --- a host taken off a list that attacks ~35 s after the apply ------------------------------------------

def _apply(fw, protected, testers):
    """The firewall's apply: its running configuration's `[actions]` lists now."""
    import json as _json
    from tests.conftest import EXAMPLE
    fw.text = (EXAMPLE.read_text() + '\n[zeek]\nenabled = true\nnetworks = ["home"]\n'
               + "\n[actions]\nprotected = %s\ntesters = %s\n" % (_json.dumps(list(protected)), _json.dumps(list(testers))))
    (fw.root / "etc/swirlgate/swirlgate.toml").write_text(fw.text)


@pytest.mark.parametrize("status", ["protected_addr", "protected_mac", "tester_mac"])
@pytest.mark.parametrize("path", ["rule", "model_verdict"])
def test_an_attack_35_s_after_the_removal_is_acted_on_through_the_chain(tmp_path, status, path):
    before = {"protected_addr": ((DST, SRC), ()), "protected_mac": ((DST, MAC), ()), "tester_mac": ((DST,), (MAC,))}
    prot, test = before[status]
    fw = Firewall(tmp_path, protected=prot, testers=test, leases=[(SRC, MAC)])
    a = Agent(fw, model=Scripted(ISOLATE) if path == "model_verdict" else None,
              owner=Owner.from_config({"protected": list(prot), "testers": list(test)}))
    T = T0 + 100
    a.round(T - 15)
    a.round(T + 15)
    _apply(fw, (DST,), ())                                  # the apply at T
    a.ms.owner, a.ms.owner_since = Owner.from_config({"protected": [DST], "testers": []}), T + 20
    target = DST if path == "rule" else "192.168.40.31"
    for k in range(3):
        fw.alert(T + 35 + k, dst=target)
    a.round(T + 45)
    a.round(T + 75)
    assert a.ch.isolated() == [MAC], (status, path)


@pytest.mark.parametrize("gap", [35, 120])
def test_a_scan_after_the_removal_is_acted_on_through_the_chain(tmp_path, gap):
    """A sweep that reaches a protected host, started `gap` s after the host was taken off the protected list, is
    isolated (the evidence is dated by the firewall's stamps, not by the time it was fetched)."""
    fw = Firewall(tmp_path, protected=(DST, SRC), leases=[(SRC, MAC)])
    a = Agent(fw, owner=Owner.from_config({"protected": [DST, SRC], "testers": []}))
    T = T0 + 100
    a.round(T - 15)
    a.round(T + 15)
    _apply(fw, (DST,), ())
    a.ms.owner, a.ms.owner_since = Owner.from_config({"protected": [DST], "testers": []}), T + 20
    if gap > 35:
        a.round(T + 45)
        a.round(T + 75)
        a.round(T + 105)
    sweep(fw, T + gap, 40)
    fw.conn(T + gap + 25, DST)
    for k in range(4):
        a.round(T + gap + 40 + 30 * k)
    assert a.ch.isolated() == [MAC]


# --- multicast and broadcast destinations are no scan evidence -------------------------------------

def test_a_released_devices_mdns_and_broadcasts_keep_nothing_fresh(tmp_path):
    """After a release the device's ordinary multicast and broadcast traffic (mDNS to 224.0.0.251 and ff02::fb, SSDP,
    a DHCP broadcast, the network's broadcast address), unanswered as such traffic always is, for 20 minutes: its
    incident's last signal does not move (its quiet clock runs), nothing is re-armed."""
    fw, a, R = isolated_after_release("multicast", tmp_path)
    inc = a.incident()
    last, mark = inc.last_at, len(a.ch.calls)
    for k in range(40):
        t = R + 30 + 30 * k
        for dst, port in (("224.0.0.251", 5353), ("ff02::fb", 5353), ("239.255.255.250", 1900),
                          ("255.255.255.255", 67), ("192.168.40.255", 137)):
            fw.conn(t, dst, port)
        a.round(t + 10)
    assert inc.last_at == last and a.ch.isolated(mark) == []
    assert not inc.acted[0].get("rearmed")


def test_the_firewall_counts_no_multicast_or_broadcast_responder(tmp_path):
    from swirlgate import addon_summary as A
    fw = Firewall(tmp_path)
    for i, dst in enumerate(("224.0.0.251", "ff02::fb", "255.255.255.255", "192.168.40.255")):
        fw.conn(T0 + 5 + i, dst, 5353)
    assert A.broadcast_addresses(fw.root) >= {"192.168.40.255"}
    state = {"scan": {}}
    for dst in ("224.0.0.251", "ff02::fb", "255.255.255.255", "192.168.40.255"):
        A._scan_add(state["scan"], {"local_orig": True, "local_resp": True, "id.orig_h": SRC, "id.resp_h": dst,
                                    "id.resp_p": 5353, "ts": T0 + 1, "conn_state": "S0", "resp_bytes": 0},
                    T0 + 2, frozenset({BOX}), bcast=A.broadcast_addresses(fw.root))
    assert state["scan"] == {}



def test_a_released_device_attacking_from_a_second_address(tmp_path):
    """The rule isolates MAC M for incident 1 (address 1); a person releases it; the same device attacks from address
    2 (incident 2, its lease M). Alerts dated before the release: nothing. New alerts: `isolate_device M` once and
    one urgent."""
    fw = Firewall(tmp_path)
    a = Agent(fw)
    a.ch.results["leases"] = {"leases": [{"mac": MAC, "ip": SRC, "hostname": "a"},
                                         {"mac": MAC, "ip": OTHER, "hostname": "a"}],
                              "untrusted": ["leases[].hostname"]}
    for k in range(3):
        fw.alert(T0 + 10 + k)
    a.round(T0 + 30)
    assert a.ch.isolated() == [MAC]
    a.ch.release(501, T0 + 40)
    for k in range(3):
        fw.alert(T0 + 35 + k, src=OTHER)                  # address 2, dated before the release
    a.round(T0 + 60)
    mark = len(a.ch.calls)
    a.round(T0 + 90)
    assert a.ch.isolated() == [MAC]                       # nothing for evidence from before the release
    assert a.incident(OTHER) is not None
    fw.alert(T0 + 100, src=OTHER)                         # new alerts from address 2
    fw.alert(T0 + 101, src=OTHER)
    a.round(T0 + 120)
    a.round(T0 + 150)
    assert a.ch.isolated(mark) == [MAC]
    urgent = [x for t, x in a.ch.calls[mark:] if t == "notify" and x.get("severity") == "urgent"]
    assert len(urgent) == 1


# --- a protected target that joins an incident already looked at ----------------------------------------

def test_a_sweep_that_reaches_the_protected_host_only_in_a_later_round(tmp_path):
    """The sweep's first minute reached no protected host (its incident was
    opened and looked at then: a scan, no rule); the protected host was reached last, in a later round. The rule for
    attacks on protected hosts acts at the round that first sees it."""
    fw = Firewall(tmp_path)
    a = Agent(fw, mode="management")
    sweep(fw, T0 + 5, 40, first=10)                       # .10-.49: no protected host
    a.round(T0 + 60)
    assert a.ch.isolated() == [] and a.incident() is not None and a.incident().triaged_score is not None
    sweep(fw, T0 + 70, 10, first=150)
    fw.conn(T0 + 85, DST)                                 # the protected host, reached last
    a.round(T0 + 120)
    a.round(T0 + 150)
    assert a.ch.isolated() == [MAC]
    urgent = [x for t, x in a.ch.calls if t == "notify" and x.get("severity") == "urgent"]
    assert len(urgent) == 1


def test_severe_alerts_at_a_protected_host_join_an_incident_looked_at_without_one(tmp_path):
    fw = Firewall(tmp_path)
    a = Agent(fw, mode="management")
    for k in range(3):
        fw.alert(T0 + 10 + k, dst="192.168.40.20")        # not a protected host
    a.round(T0 + 30)
    assert a.ch.isolated() == [] and a.incident().triaged_score is not None
    fw.alert(T0 + 40)                                     # the same device, now at the protected host
    a.round(T0 + 60)
    a.round(T0 + 90)
    assert a.ch.isolated() == [MAC]


def _looked_at_without_a_protected_target(fw, a, t=T0):
    for k in range(3):
        fw.alert(t + 10 + k, dst="192.168.40.20")         # not a protected host
    a.round(t + 30)
    assert a.ch.isolated() == [] and a.incident().triaged_score is not None


def test_a_late_protected_target_older_than_a_persons_lowering_is_held(tmp_path):
    fw = Firewall(tmp_path)
    a = Agent(fw, mode="monitoring")
    _looked_at_without_a_protected_target(fw, a)
    fw.alert(T0 + 40)                                     # at the protected host, before the lowering
    a.ch.set_by("management", "admin", T0 + 50)
    a.round(T0 + 60)
    a.round(T0 + 90)
    assert a.ch.isolated() == []
    assert [x for x in a.ch.told("notify") if x.get("severity") == "urgent"] == []
    fw.alert(T0 + 100)                                    # newer than the lowering: acted on
    a.round(T0 + 120)
    a.round(T0 + 150)
    assert a.ch.isolated() == [MAC]


def test_a_late_protected_target_older_than_a_release_is_held(tmp_path):
    dst2 = "192.168.40.132"
    fw = Firewall(tmp_path, protected=(DST, dst2))
    a = Agent(fw, mode="management", owner=Owner.from_config({"protected": [DST, dst2], "testers": []}))
    for k in range(3):
        fw.alert(T0 + 10 + k)
    a.round(T0 + 30)
    assert a.ch.isolated() == [MAC]
    a.ch.release(501, T0 + 40)
    fw.alert(T0 + 35, dst=dst2)                           # a second protected host, dated before the release
    a.round(T0 + 60)
    mark = len(a.ch.calls)
    a.round(T0 + 90)
    assert a.ch.isolated(mark) == []
    fw.alert(T0 + 100, dst=dst2)                          # newer than the release
    a.round(T0 + 120)
    a.round(T0 + 150)
    assert a.ch.isolated(mark) == [MAC]


def test_a_testers_late_protected_target_is_never_acted_on_or_told(tmp_path):
    fw = Firewall(tmp_path, testers=(SRC,))
    a = Agent(fw, mode="management", owner=Owner.from_config({"protected": [DST], "testers": [SRC]}))
    _looked_at_without_a_protected_target(fw, a)
    fw.alert(T0 + 40)
    a.round(T0 + 60)
    a.round(T0 + 90)
    assert a.ch.isolated() == [] and a.ch.told("notify") == []


def test_no_protected_target_ever_nothing_changes(tmp_path):
    fw = Firewall(tmp_path)
    a = Agent(fw, mode="management")
    _looked_at_without_a_protected_target(fw, a)
    n = len(a.ch.calls)
    fw.alert(T0 + 40, dst="192.168.40.21")
    a.round(T0 + 60)
    a.round(T0 + 90)
    assert a.ch.isolated() == [] and [t for t, _ in a.ch.calls[n:] if t in ("mode_set", "notify")] == []


def test_the_fallbacks_second_code_joining_later_makes_the_incident_due(tmp_path):
    """The fallback rule's shape: ids.severe first (one target), ids.spread joins later. A code joining adds its
    weight (5) to the score, so the incident is due by score growth (RETRIAGE_GROWTH 3) and the fallback runs."""
    fw = Firewall(tmp_path, protected=())
    a = Agent(fw, mode="monitoring", owner=Owner.from_config({"protected": [], "testers": []}))
    _looked_at_without_a_protected_target(fw, a)
    assert "ids.spread" not in a.incident().codes
    for k in range(10):
        fw.alert(T0 + 40 + k, dst=f"192.168.40.{60 + k}")
    a.round(T0 + 60)
    a.round(T0 + 90)
    assert "ids.spread" in a.incident().codes and a.incident().fallback
    assert a.ch.isolated() == [MAC]


def test_a_host_added_to_protected_with_old_traffic_open_is_not_acted_on(tmp_path):
    """An apply adds X to `[actions] protected` while an incident whose OLD traffic
    went to X is open: nothing (the list change makes no old evidence actionable). New traffic to X afterwards: the
    rule acts."""
    x = "192.168.40.20"
    fw = Firewall(tmp_path)
    a = Agent(fw, mode="management")
    for k in range(3):
        fw.alert(T0 + 10 + k, dst=x)
    a.round(T0 + 30)
    assert a.ch.isolated() == [] and a.incident().triaged_score is not None
    a.ms.owner = Owner.from_config({"protected": [DST, x], "testers": []})   # the owner protects X now
    for k in range(4):
        a.round(T0 + 60 + 30 * k)                         # no new traffic
    assert a.ch.isolated() == []
    assert [n for t, n in a.ch.calls if t == "notify" and n.get("severity") == "urgent"] == []
    fw.alert(T0 + 200, dst=x)                             # new traffic to X
    a.round(T0 + 210)
    a.round(T0 + 240)
    assert a.ch.isolated() == [MAC]


# --- a person's lowering, a real clock step, and a phantom one ---------------------------

def _lowering_with_step_chain(new_attack, phantom=True, small_step=0.0):
    """A real -59 s offset change, followed; about nine minutes later a
    sweep of 40 unprotected hosts and the person's lowering 2 s after its last connection; the agent learns the
    lowering at once and the sweep's log comes one round later; a phantom +2 s step and its return (six samples 2.2 s
    off); a model answering real / urgent / isolate. `small_step`: a REAL step of the firewall's clock (seconds)
    between the sweep and the lowering instead. Returns (agent, mark, the lowering's agent time, the first agent
    time a raise or an isolate happened or None, the first new sweep's agent time)."""
    import tempfile as _t
    from pathlib import Path as _P
    fw = Firewall(_P(_t.mkdtemp(dir=str(_P.home() / ".cache"))))
    a = Agent(fw, model=Scripted(ISOLATE), mode="monitoring")
    extra = {"v": 0.0, "n": 0}
    add = a.p.fwclock.add

    def skewed(v, at=None, _add=add):
        if extra["n"] > 0 and isinstance(v, (int, float)):
            extra["n"] -= 1
            v = v + extra["v"]
        _add(v, at=at)
    a.p.fwclock.add = skewed
    t = T0
    for _ in range(4):
        a.round(t)
        t += 30
    a.skew = -59.0                                        # the brain's clock set 59 s ahead: a real step, followed
    for _ in range(17):
        a.round(t)
        t += 30

    def F(x):
        return x + a.skew
    s0 = t + (61 - (F(t) % 60))                           # a firewall minute has just begun
    a.round(s0 - 1)
    if small_step:
        a.skew += small_step                              # the firewall's clock steps between the sweep and the lowering
    a.ch.set_by("management", "admin", F(s0 + 22))        # the person lowers 2 s after the sweep's last connection
    for k in range(3):
        fw.alert(F(s0 + 23 + k), src=OTHER, dst="192.168.40.77")      # another host's incident: mode_get this round
    a.round(s0 + 27)                                      # learns the lowering ...
    sweep(fw, F(s0) - small_step, 40, first=10)           # ... then the sweep's log comes (stamped on the old clock)
    t = s0 + 57
    if phantom:
        extra["v"], extra["n"] = 2.2, 6
    mark = len(a.ch.calls)
    first = new_at = None
    for k in range(12):                                   # six minutes
        if new_attack and k >= 1:
            sweep(fw, F(t - 25), 20, first=150 + 20 * (k % 5))
            new_at = new_at if new_at is not None else t - 25
        a.round(t)
        if first is None and (a.ch.isolated(mark) or [x for tl, x in a.ch.calls[mark:] if tl == "mode_set"]):
            first = t
        t += 30
    return a, mark, s0 + 22, first, new_at


def test_a_persons_lowering_is_not_overridden_by_a_real_step_and_a_phantom_pair():
    a, mark, _, first, _ = _lowering_with_step_chain(False)
    assert first is None and a.ch.isolated(mark) == []
    assert [x for t, x in a.ch.calls[mark:] if t == "mode_set"] == []
    assert [x for t, x in a.ch.calls[mark:] if t == "notify" and x.get("severity") == "urgent"] == []


def test_a_new_attack_after_the_lowering_is_acted_on_within_two_rounds():
    a, mark, _, first, new_at = _lowering_with_step_chain(True)
    assert a.ch.isolated(mark) == [MAC]
    assert first is not None and first - new_at <= 2 * 30 + 5


def test_a_real_2_s_step_between_the_sweep_and_the_lowering_keeps_the_decision():
    """A REAL step of the firewall's clock back 2 s between the sweep and the person's
    lowering (the sweep's stamps can then read later than the lowering). The decision must stand for the old sweep."""
    a, mark, _, first, _ = _lowering_with_step_chain(False, phantom=False, small_step=-2.0)
    assert first is None and a.ch.isolated(mark) == []
    assert [x for t, x in a.ch.calls[mark:] if t == "notify" and x.get("severity") == "urgent"] == []


@pytest.mark.parametrize("model", [True, False])
def test_a_second_address_held_by_the_release_then_new_alerts_from_it(tmp_path, model):
    """The rule isolates M (management: at once); a person releases it; the
    device adds a second address (same MAC); alerts from it dated BEFORE the release open a second incident and are
    held (with a model: by the verdict, `verdict_held_by_release`; without: by the rule's own `_execute`). Then NEW
    alerts from the second address every 20 s: isolated at the next round, one urgent."""
    fw = Firewall(tmp_path)
    a = Agent(fw, model=Scripted(ISOLATE) if model else None, mode="management")
    a.ch.results["leases"] = {"leases": [{"mac": MAC, "ip": SRC, "hostname": "a"},
                                         {"mac": MAC, "ip": OTHER, "hostname": "a"}],
                              "untrusted": ["leases[].hostname"]}
    for k in range(3):
        fw.alert(T0 + 10 + k)
    a.round(T0 + 30)
    assert a.ch.isolated() == [MAC]
    a.ch.release(501, T0 + 40)
    a.round(T0 + 60)                                      # the release is learnt
    for k in range(3):
        fw.alert(T0 + 35 + k, src=OTHER)                  # the second address, dated before the release
    a.round(T0 + 90)
    a.round(T0 + 120)
    assert a.ch.isolated() == [MAC] and a.incident(OTHER) is not None
    mark = len(a.ch.calls)
    got = None
    for k in range(18):                                   # new alerts every 20 s for 6 minutes
        t = T0 + 140 + 20 * k
        fw.alert(t - 5, src=OTHER)
        a.round(t)
        if got is None and a.ch.isolated(mark):
            got = k
    assert a.ch.isolated(mark) == [MAC] and got is not None and got <= 1
    urgent = [x for t, x in a.ch.calls[mark:] if t == "notify" and x.get("severity") == "urgent"]
    assert len(urgent) == 1


# --- the firewall's own limit refusal, with and without a model ---------------------------

@pytest.mark.parametrize("model", [True, False])
def test_a_limit_refusal_saying_2_min_is_retried_after_it(tmp_path, model, monkeypatch):
    """A person set defense; `actions_per_hour` 1 and another device's action used the slot 58 min ago, so the
    firewall's own limit code (swirlgate.brain_act._limit, real sqlite) refuses the isolate with "the next is possible
    in 2 min". A steady attacker, default constants. With a model the verdict's isolate is the refused one (the rule
    does not run after a verdict that proposed an action, so the verdict's retry has to do it). Isolated within one round after
    the 2 minutes, and the journal says when the retry is due."""
    from swirlagent import log
    from swirlagent.channel import ToolRefused
    from swirlgate import brain_act, db
    events: list = []
    monkeypatch.setattr(log, "event", lambda name, **k: events.append((name, k)))
    conn = db.connect(tmp_path)
    conn.execute("INSERT INTO actions (kind, target, created_at, expires_at, actor) VALUES "
                 "('isolate_device', '02:00:5e:00:53:99', ?, ?, 'brain:t')", (int(T0) - 3500 + 30, int(T0) + 1800))
    conn.commit()

    class Limited(Control):
        def call(self, tool, args=None):
            if tool == "isolate_device":
                try:
                    brain_act._limit(conn, "brain:t", tool, 1, self.fw.now, tell=lambda: False)
                except brain_act.Refused as e:
                    self.calls.append((tool, args))
                    raise ToolRefused(str(e)) from None
            return super().call(tool, args)
    fw = Firewall(tmp_path)
    a = Agent(fw, model=Scripted(ISOLATE) if model else None, mode="defense")
    a.ch.__class__ = Limited
    a.ch.set_by("defense", "admin", T0 - 10)
    got = None
    for k in range(14):
        t = T0 + 20 * (k + 1)
        fw.alert(t - 15)
        a.round(t)
        if got is None and [x for c, x in a.ch.calls if c == "isolate_device"][1:]:
            got = t
    refused_at = T0 + 20
    assert got is not None and got - refused_at <= 120 + 20 + 5, got
    sets = [k for e, k in events if e == "rule_retry_set"]
    assert sets and sets[0]["due_in"] == 120


# --- the second address only in the neighbour table, through the firewall's own tool ---------------

@pytest.mark.parametrize("state", ["stale", "reachable"])
def test_a_released_devices_second_address_only_in_the_neighbour_table(tmp_path, state):
    """The firewall's own `neighbours` tool (mcp._neighbours, its inside-network filter and states) answers from the
    root helper's rows; management, model off, a released device attacks from a second address that has no lease, only
    a neighbour row: the rule isolates the device's MAC within a round of the first new alert, one urgent, no pending.
    (A failing neighbour lookup is outside this chain; see neighbour_lookup_failed.)"""
    import firewall_chain as fc

    class FW(Firewall):
        def priv(self, verb, *args, input=None):
            if verb == "neighbours":
                return 0, {"error": None, "neighbours": [{"dev": "lan3", "address": OTHER, "mac": MAC, "state": state}]}
            return super().priv(verb, *args, input=input)

    class C(Control):
        def call(self, tool, args=None):
            if tool == "neighbours" and tool in fc.GRANTS[self.mode]:
                self.calls.append((tool, args))
                return self.fw.tool("neighbours", args)
            return super().call(tool, args)
    fw = FW(tmp_path)
    a = Agent(fw, mode="management")
    a.ch.__class__ = C
    a.ch.results["leases"] = {"leases": [{"mac": MAC, "ip": SRC, "hostname": "a"}], "untrusted": ["leases[].hostname"]}
    for k in range(3):
        fw.alert(T0 + 10 + k)
    a.round(T0 + 30)
    assert a.ch.isolated() == [MAC]
    a.ch.release(501, T0 + 40)
    a.round(T0 + 60)
    a.ch.set_by("management", "admin", T0 + 70)
    mark = len(a.ch.calls)
    fw.alert(T0 + 95, src=OTHER)
    a.round(T0 + 100)
    assert a.ch.isolated(mark) == [MAC] and a.incident(OTHER).rule_pending is None
    assert len([x for t, x in a.ch.calls[mark:] if t == "notify" and x.get("severity") == "urgent"]) == 1


@pytest.mark.parametrize("state", ["stale", "reachable"])
def test_the_verdict_isolated_the_second_address_the_rule_does_not_say_not_isolated(tmp_path, state):
    """In defense with a model, a device's second address is only in
    the neighbour table; the verdict isolates its MAC, and the isolate flushes the device's neighbour entries (the
    probe gets no answer from an isolated device). The rule does not run after the verdict, so it neither keeps
    rule_pending no_mac nor sends "NOT isolated <address> … a person should isolate it": one urgent (the verdict's),
    no NOT-isolated message, nothing pending."""
    import firewall_chain as fc

    class FW(Firewall):
        flushed = False

        def priv(self, verb, *args, input=None):
            if verb == "neighbours":
                rows = [] if self.flushed else [{"dev": "lan3", "address": OTHER, "mac": MAC, "state": state}]
                return 0, {"error": None, "neighbours": rows}
            if verb == "neighbour-probe":
                return 0, {"error": None, "probed": True, "neighbours": []}
            return super().priv(verb, *args, input=input)

    class C(Control):
        def call(self, tool, args=None):
            if tool == "neighbours" and tool in fc.GRANTS[self.mode]:
                self.calls.append((tool, args))
                return self.fw.tool("neighbours", args)
            out = super().call(tool, args)
            if tool == "isolate_device":
                self.fw.flushed = True                  # the isolate flushes the device's neighbour entries
            return out
    fw = FW(tmp_path)
    a = Agent(fw, model=Scripted(ISOLATE), mode="defense")
    a.ch.__class__ = C
    a.ch.results["leases"] = {"leases": [], "untrusted": ["leases[].hostname"]}
    for k in range(3):
        fw.alert(T0 + 10 + k, src=OTHER)
    for k in range(5):
        a.round(T0 + 30 + 30 * k)
    urgents = [x["title"] for t, x in a.ch.calls if t == "notify" and x.get("severity") == "urgent"]
    assert a.ch.isolated() == [MAC] and len(urgents) == 1 and not [u for u in urgents if "NOT isolated" in u]
    assert a.incident(OTHER).rule_pending is None


# --- an isolate that expires while the attack goes on -------------------------------------

def test_a_5_minute_verdict_isolate_expires_while_the_attack_goes_on(tmp_path):
    """Through the chain: a model verdict isolates for 5 minutes; alerts every 20 s for 10 minutes:
    re-isolated within a round of the expiry, the second isolate 10 minutes, no brain urgent for the re-arm."""
    five = {**ISOLATE, "actions": [{"kind": "isolate_device", "target": MAC, "minutes": 5, "reason": "x"}]}
    fw = Firewall(tmp_path)
    a = Agent(fw, model=Scripted(five), mode="defense", owner=Owner.from_config({"protected": [], "testers": []}))
    t, nxt = T0, T0 + 5
    while t < T0 + 12 * 60:
        t += 30
        while nxt <= t and nxt <= T0 + 600:
            fw.alert(nxt, dst="192.168.40.20")
            nxt += 20
        a.round(t)
    calls = [x for c, x in a.ch.calls if c == "isolate_device"]
    assert [x["minutes"] for x in calls] == [5, 10]
    first = next(r for r in a.incident().acted if r.get("id"))
    second = [r for r in a.incident().acted if r.get("id")][1]
    assert second["at"] - (first["at"] + 300) <= 30 + 1          # within a round (the heartbeat's jitter: +1 s)
    # The verdict's urgent, and one more for the look when the alerts had gone on for half a minute (`ids.sustained` joined:
    # this firewall lists no neighbour table, so the brain cannot read that its isolation holds the device); none for
    # the re-arm
    urgent = [x["title"] for c, x in a.ch.calls if c == "notify" and x.get("severity") == "urgent"]
    assert len(urgent) == 2 and urgent[1].endswith("ids.severe, ids.sustained")


# --- a tester declared (with may_enter raised by the same apply) --------------------

def _declared_with_ceiling_raised(tmp_path, by_mac=True):
    """Management with may_enter management: SRC attacks the protected host; the rule's raise is held (ceiling) and one
    urgent goes out. Then ONE apply: SRC declared a tester (by MAC or by address) and may_enter defense. The firewall
    refuses an isolate of a declared tester itself. Returns the agent and the mark after the apply."""
    from swirlagent.channel import ToolRefused

    class Box(Control):
        ceiling = "management"
        testers = ()

        def call(self, tool, args=None):
            order = ("management", "monitoring", "defense")
            if tool == "mode_set" and order.index(args["mode"]) > order.index(self.ceiling):
                self.calls.append((tool, args))
                raise ToolRefused(f"the brain may not enter {args['mode']}: on its own it may go up to {self.ceiling}")
            if tool == "isolate_device" and (args or {}).get("mac") in self.testers:
                self.calls.append((tool, args))
                raise ToolRefused(f"{args['mac']} is a declared tester ([actions] testers): it is never isolated")
            out = super().call(tool, args)
            if tool == "mode_get":
                out = {**out, "may_enter": self.ceiling}
            return out
    fw = Firewall(tmp_path)
    a = Agent(fw, mode="management")
    a.ch.__class__ = Box
    for k in range(3):
        fw.alert(T0 + 10 + k)
    a.round(T0 + 30)
    assert a.ch.isolated() == [] and len([x for t, x in a.ch.calls if t == "notify" and x.get("severity") == "urgent"]) == 1
    # ONE apply: SRC is a declared tester (by MAC or address) and may_enter defense
    a.ch.testers = (MAC,)
    a.ms.owner = Owner.from_config({"protected": [DST], "testers": [MAC if by_mac else SRC]})
    a.ch.ceiling = "defense"
    return a, len(a.ch.calls)


@pytest.mark.parametrize("by_mac", [True, False])
def test_a_tester_declared_with_may_enter_raised_nothing_more(tmp_path, by_mac):
    a, mark = _declared_with_ceiling_raised(tmp_path, by_mac)
    for k in range(4):                                   # the attack goes on
        fw_t = T0 + 60 + 30 * k
        a.fw.alert(fw_t - 5)
        a.round(fw_t)
    calls = a.ch.calls[mark:]
    raises = [x for t, x in calls if t == "mode_set" and x["mode"] == "defense"]
    # by MAC with no lease access the first raise may happen ONCE and is put back at once (the documented residual)
    assert len(raises) <= (1 if by_mac else 0)
    assert a.ch.mode != "defense"
    assert [x for t, x in calls if t == "notify" and x.get("severity") == "urgent"] == []
    # then the late verdict real / urgent / isolate: no raise, no urgent
    a.ms.model = Scripted(ISOLATE)
    a.incident().triaged_score = None
    mark2 = len(a.ch.calls)
    a.fw.alert(T0 + 200)
    a.round(T0 + 210)
    calls = a.ch.calls[mark2:]
    assert [x for t, x in calls if t == "mode_set" and x["mode"] == "defense"] == []
    assert [x for t, x in calls if t == "notify" and x.get("severity") == "urgent"] == []


# --- only a person's release held the rule: a warn ------------------------------------------

def _release_then_attack_chain(tmp_path):
    fw = Firewall(tmp_path)
    a = Agent(fw, mode="management")
    a.ch.results["leases"] = {"leases": [{"mac": MAC, "ip": SRC, "hostname": "a"},
                                         {"mac": MAC, "ip": OTHER, "hostname": "a"}],
                              "untrusted": ["leases[].hostname"]}
    for k in range(3):
        fw.alert(T0 + 10 + k)
    a.round(T0 + 30)
    assert a.ch.isolated() == [MAC]
    a.ch.release(501, T0 + 40)
    a.round(T0 + 60)
    mark = len(a.ch.calls)
    for k in range(3):
        fw.alert(T0 + 35 + k, src=OTHER)                  # the second address, dated before the release
    a.round(T0 + 90)
    return fw, a, mark


def test_only_a_release_held_the_rule_one_warn_no_urgent(tmp_path):
    fw, a, mark = _release_then_attack_chain(tmp_path)
    notes = [x for t, x in a.ch.calls[mark:] if t == "notify"]
    assert [n["severity"] for n in notes] == ["warn"] and "did nothing for" in notes[0]["title"]
    assert a.ch.isolated(mark) == [] and not a.incident(OTHER).urgent_told


def test_new_alerts_after_the_release_isolate_the_device_again(tmp_path):
    fw, a, mark = _release_then_attack_chain(tmp_path)
    fw.alert(T0 + 100, src=OTHER)
    a.round(T0 + 120)
    a.round(T0 + 150)
    assert a.ch.isolated(mark) == [MAC]
