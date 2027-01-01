"""One inside host that sends a severe alert into another network of the firewall (`ids.crossing`) or keeps sending them at another host,
inside or outside (`ids.sustained`; swirlagent/signals.py), and the rule that holds its device before the model is asked,
as for a spread or a scan. Addresses and MACs are invented."""
import pytest
from test_rule_hold import HOST, MAC, NOW, Box, Run, Watched, verdict

from swirlagent import defense, signals
from swirlagent.incidents import Book
from swirlagent.signals import Poll, Signal, SignalState, Thresholds, evaluate

SRC, DST, OUTSIDE = "192.168.10.51", "192.168.10.70", "203.0.113.9"
ACROSS = "192.168.20.70"                  # a host in another network of the firewall than SRC
SID = 2034647


def alerts(at, count, dsts=(DST,), src=SRC, times=True, weak=False, aimed=None, far=False, crossed=True):
    """The alert tool's answer: one inside source whose severe rule hit `dsts`, its newest severe alert at `at`. `aimed`:
    when the newest of them at an inside neighbour was (None: the same; False: a firewall that does not say). `far`: the
    firewall also says which went at hosts outside. `crossed`: it says which went into another of its networks."""
    row = {"src": src, "inside": True, "dsts": len(dsts), "inside_dsts": len([d for d in dsts if d != OUTSIDE]),
           "sids": [SID], "sid_count": 1, "inside_dst_list": [d for d in dsts if d != OUTSIDE],
           "severe": [{"sid": SID, "count": count, "inside_dst_list": [d for d in dsts if d != OUTSIDE]}]}
    if times:
        row |= {"last_at": int(at), "severe_last_at": int(at)}
    if times and aimed is not False:
        inside = [d for d in dsts if d != OUTSIDE]
        row |= {"attack_last_at": int(at if aimed is None else aimed) if inside else 0, "attacked": inside}
        if crossed:
            over = [d for d in dsts if d == ACROSS]
            row |= {"crossed_last_at": int(at if aimed is None else aimed) if over else 0, "crossed": over}
        if far:
            outside = [d for d in dsts if d == OUTSIDE]
            row |= {"outside_last_at": int(at) if outside else 0, "outside": outside}
    by_sid = [{"sid": SID, "count": count, "severity": 1, "signature": "ET INFO a policy rule" if weak else "an exploit rule",
               "category": "Not Suspicious Traffic" if weak else "Web Application Attack",
               "top_src": [{"address": src, "count": count}], "top_dst": [{"address": d, "count": count} for d in dsts]}]
    return {"minutes": 1, "suricata": {"available": True, "by_sid": by_sid, "sources": [row], "protected_dsts": []}}


def reads(steps, state=None, **kw):
    """Poll after poll: (seconds after NOW, the count so far) each; the newest severe alert is a second before the read.
    Returns what each read gave of `ids.sustained`."""
    state = state or SignalState()
    out, prev = [], None
    for at, count in steps:
        cur = Poll(NOW + at, "management", {"alerts": alerts(NOW + at - 1, count, **kw)})
        out.append([s for s in evaluate(prev, cur, state) if s.code == "ids.sustained"])
        prev = cur
    return out


# --- the signal ----------------------------------------------------------------------------------------------------------

def test_one_read_of_severe_alerts_is_one_attempt():
    assert reads([(0, 6)]) == [[]]


def test_severe_alerts_that_are_still_new_half_a_minute_later_are_an_attack_that_goes_on():
    first, second, third = reads([(0, 6), (15, 12), (31, 18)])
    assert first == [] and second == []                 # 15 s: it may be a retry
    [s] = third
    assert (s.host, s.weight, s.fresh) == (SRC, 5, True)
    assert s.facts == {"seconds": 31, "reads": 3, "targets": [DST]}
    assert s.at == NOW + 30                             # the newest severe alert's own time


def test_it_fires_at_every_read_that_brings_a_newer_alert_and_not_at_one_that_does_not():
    state = SignalState()
    assert [len(x) for x in reads([(0, 6), (40, 12), (70, 18)], state)] == [0, 1, 1]
    again = Poll(NOW + 80, "management", {"alerts": alerts(NOW + 69, 18)})      # the same alerts, read again
    assert [s for s in evaluate(None, again, state) if s.code.startswith("ids.s")] == []


def test_alerts_at_outside_addresses_only_are_no_such_run():
    assert reads([(0, 6), (40, 12), (80, 18)], dsts=(OUTSIDE,)) == [[], [], []]


def test_a_rule_of_an_informational_class_is_no_such_run_whatever_its_severity():
    assert reads([(0, 6), (40, 12), (80, 18)], weak=True) == [[], [], []]


def test_a_run_ends_when_nothing_new_came_for_the_window():
    state = SignalState()
    assert [len(x) for x in reads([(0, 6), (40, 12)], state)] == [0, 1]
    quiet = signals.IDS_WINDOW + 60
    assert [len(x) for x in reads([(40 + quiet, 3), (55 + quiet, 6)], state)] == [0, 0]     # a new run begins


def test_a_firewall_that_gives_no_alert_times_is_counted_by_the_reads():
    first, second = reads([(0, 6), (30, 12)], times=False)
    assert first == [] and second[0].facts["seconds"] == 30


def test_the_seconds_are_the_owners_to_set():
    state = SignalState()
    state.th = Thresholds.from_config({"alert_repeat_seconds": 120})
    assert state.th.alert_repeat_seconds == 120
    assert [len(x) for x in reads([(0, 6), (60, 12), (119, 18), (121, 24)], state)] == [0, 0, 0, 1]
    assert Thresholds.from_config({"alert_repeat_seconds": 0}).alert_repeat_seconds == signals.IDS_SUSTAINED_S


def test_two_hosts_keep_their_own_runs():
    state, prev, got = SignalState(), None, []
    for at, src in ((0, SRC), (10, "192.168.10.52"), (40, SRC), (45, "192.168.10.52")):
        cur = Poll(NOW + at, "management", {"alerts": alerts(NOW + at - 1, at + 1, src=src)})
        got.append([s.host for s in evaluate(prev, cur, state) if s.code == "ids.sustained"])
        prev = cur
    assert got == [[], [], [SRC], ["192.168.10.52"]]


# --- one alert into another network, a run at a host outside ---------------------------------------------------------------------

def crossing(steps, dsts=(ACROSS,), **kw):
    state, prev, out = SignalState(), None, []
    for at, count, newest in steps:
        cur = Poll(NOW + at, "management", {"alerts": alerts(NOW + newest, count, dsts=dsts, **kw)})
        out.append([s for s in evaluate(prev, cur, state) if s.code == "ids.crossing"])
        prev = cur
    return out


def test_one_severe_alert_into_another_network_is_seen_at_the_first_read_and_again_only_with_a_newer_one():
    first, again, newer = crossing([(0, 1, -1), (15, 1, -1), (30, 2, 25)])
    [s] = first
    assert (s.host, s.weight, s.facts, s.at) == (SRC, 5, {"targets": [ACROSS]}, NOW - 1)
    assert again == [] and [x.at for x in newer] == [NOW + 25]


def test_a_severe_alert_at_a_host_of_the_sources_own_network_is_no_crossing():
    """Two hosts of one network meet at the firewall only by the cabling: the model judges that alert."""
    assert crossing([(0, 1, -1), (30, 2, 29)], dsts=(DST,)) == [[], []]


def test_of_two_targets_only_the_one_in_another_network_is_named():
    [[s], _] = crossing([(0, 1, -1), (15, 1, -1)], dsts=(DST, ACROSS))
    assert s.facts == {"targets": [ACROSS]}


def test_a_severe_alert_at_the_firewall_or_at_an_outside_address_is_no_crossing():
    assert crossing([(0, 1, -1), (30, 2, 29)], dsts=(OUTSIDE,), far=True) == [[], []]


def test_a_firewall_that_does_not_say_which_alerts_crossed_gives_none():
    assert crossing([(0, 1, -1), (30, 2, 29)], aimed=False) == [[], []]
    assert crossing([(0, 1, -1), (30, 2, 29)], crossed=False) == [[], []]


def test_a_rule_of_an_informational_class_into_another_network_names_none():
    assert crossing([(0, 1, -1)], weak=True) == [[]]


def test_severe_alerts_that_keep_going_at_a_host_outside_are_a_run_and_one_read_of_them_is_not():
    first, second, third = reads([(0, 6), (15, 12), (31, 18)], dsts=(OUTSIDE,), far=True)
    assert first == [] and second == []
    assert third[0].facts == {"seconds": 31, "reads": 3, "outside_targets": [OUTSIDE]}


def test_a_run_at_both_names_the_neighbours_and_the_hosts_outside_apart():
    [s] = reads([(0, 6), (31, 18)], dsts=(DST, OUTSIDE), far=True)[1]
    assert (s.facts["targets"], s.facts["outside_targets"]) == ([DST], [OUTSIDE])


# --- the rule ------------------------------------------------------------------------------------------------------------

def severe(at=NOW - 3, host=HOST):
    return Signal("ids.severe", host, 5, {"sids": [SID], "count": 6, "targets": ["192.0.2.40"]}, at=at)


def sustained(at=NOW - 3, host=HOST):
    return Signal("ids.sustained", host, 5, {"seconds": 31, "reads": 3, "targets": ["192.0.2.40"]}, at=at)


def aimed(at=NOW - 3, host=HOST):
    return Signal("ids.crossing", host, 5, {"targets": ["192.0.2.40"]}, at=at)


def test_one_severe_alert_into_another_network_is_enough_for_the_rule():
    [i] = Book().add([severe(), aimed()], NOW)
    assert defense.fallback_applies(i) and defense.rule_name(i) == "ids.severe+ids.crossing"
    assert defense.rule_signals(i) == ("A severe alert and an attack on a device in another of your networks came "
                                       "from it (ids.severe, ids.crossing)")
    [j] = Book().add([aimed()], NOW)
    assert not defense.fallback_applies(j)


def test_the_device_is_held_at_the_first_alert_into_another_network_and_a_verdict_decides_the_end():
    box, seen = Box("management"), []
    model = Watched(verdict("real", "warn", mode="monitoring"), lambda: seen.append(box.held()))
    Run(model, box, extends=True).round(0, [severe(), aimed()])
    assert seen == [[(MAC, 300)]] and box.held() == [(MAC, 30 * 60)]
    box = Box("management")
    Run(Watched(verdict("false_alarm", "info")), box, extends=True).round(0, [severe(), aimed()])
    assert box.held() == [] and box.told("action_release")


def test_a_severe_alert_and_a_run_of_them_are_enough_for_the_rule_and_a_run_names_itself():
    [i] = Book().add([severe(), sustained()], NOW)
    assert defense.fallback_applies(i) and defense.breadth_of(i) == "ids.sustained"
    assert defense.rule_name(i) == "ids.severe+ids.sustained"
    assert defense.rule_signals(i) == "A severe alert and more of them that kept coming came from it (ids.severe, ids.sustained)"
    [j] = Book().add([severe()], NOW)
    assert not defense.fallback_applies(j)


def test_the_device_is_held_before_the_model_is_asked_and_a_real_verdict_of_any_severity_lengthens_the_hold():
    """The model calls it real and only a warning, from management: the hold does not depend on that."""
    box, seen = Box("management"), []
    model = Watched(verdict("real", "warn", mode="monitoring"), lambda: seen.append(box.held()))
    r = Run(model, box, extends=True).round(0, [severe(), sustained()])
    assert seen == [[(MAC, 300)]]                       # held when the model was asked
    assert box.told("isolate_device")[0]["reason"] == (
        f"{r.inc.id}: a five-minute hold by the rule (ids.severe+ids.sustained) while the model looks; its verdict decides "
        "how the hold ends")
    assert box.mode == "defense" and box.held() == [(MAC, 30 * 60)]


def test_an_attack_that_goes_on_after_a_verdict_that_did_nothing_is_held_when_the_run_joins():
    """First one burst, which the model calls real and a warning: nothing is done. The attack goes on: the run joins the
    incident, its score grows, and the rule holds the device before the model is asked again."""
    box = Box("management")
    r = Run(Watched(verdict("real", "warn", mode="monitoring")), box, extends=True).round(0, [severe()])
    assert box.held() == [] and r.inc.triaged_score == 5
    r.round(35, [severe(NOW + 34), sustained(NOW + 34)])
    assert r.inc.score == 10 and r.inc.fallback
    assert box.held() == [(MAC, 30 * 60)]


def test_a_false_alarm_releases_the_hold_at_once():
    box = Box("management")
    Run(Watched(verdict("false_alarm", "info")), box, extends=True).round(0, [severe(), sustained()])
    assert box.held() == [] and box.told("action_release")


@pytest.mark.parametrize("kw", [{"testers": [HOST]}, {"protected": [HOST]}])
def test_a_tester_and_a_protected_host_are_never_held_for_it(kw):
    box = Box("management")
    Run(Watched(verdict("real", "urgent")), box, extends=True, **kw).round(0, [severe(), sustained()])
    assert box.told("isolate_device") == []


def test_without_a_model_the_rule_isolates_for_its_own_minutes():
    box = Box("management", extends=False)
    r = Run(None, box).round(0, [severe(), sustained()])
    assert box.told("isolate_device") == [{"mac": MAC, "minutes": 30,
                                           "reason": f"{r.inc.id}: no model verdict; rule ids.severe+ids.sustained"}]


# --- which alerts make a run --------------------------------------------------------------------------------------------

def test_one_alert_into_another_network_and_later_ones_at_outside_addresses_are_no_run():
    """The source's newest severe alert moves on, the newest one at a neighbour does not."""
    state, prev, got = SignalState(), None, []
    for at in (0, 30, 60, 90):
        cur = Poll(NOW + at, "management", {"alerts": alerts(NOW + at - 1, 6 + at, dsts=(ACROSS, OUTSIDE), aimed=NOW - 3)})
        got.append([s.code for s in evaluate(prev, cur, state)])
        prev = cur
    assert got == [["ids.severe", "ids.crossing"]] + [["ids.severe"]] * 3


def test_severe_alerts_the_firewall_says_went_at_no_neighbour_are_no_run():
    """At the firewall itself, or at outside addresses: the firewall names no neighbour for them."""
    state, prev, got = SignalState(), None, []
    for at in (0, 40, 80):
        res = alerts(NOW + at - 1, 6 + at)
        res["suricata"]["sources"][0] |= {"attack_last_at": 0, "attacked": []}
        cur = Poll(NOW + at, "management", {"alerts": res})
        got += [s.code for s in evaluate(prev, cur, state) if s.code == "ids.sustained"]
        prev = cur
    assert got == []


def test_a_firewall_that_does_not_say_it_is_counted_by_the_reads_whose_count_grew():
    assert [len(x) for x in reads([(0, 6), (40, 12), (80, 12), (120, 18)], aimed=False)] == [0, 1, 0, 1]


def test_reads_further_apart_than_the_window_still_make_a_run():
    assert [len(x) for x in reads([(0, 6), (660, 12), (1320, 18)])] == [0, 1, 1]


def test_alert_times_that_come_and_go_do_not_begin_the_run_again():
    state, prev, got = SignalState(), None, []
    for at, timed in ((0, True), (30, False), (60, True)):
        cur = Poll(NOW + at, "management", {"alerts": alerts(NOW + at - 1, 6 + at, times=timed)})
        got.append(len([s for s in evaluate(prev, cur, state) if s.code == "ids.sustained"]))
        prev = cur
    assert got == [0, 1, 1]


def test_the_firewall_names_the_neighbours_and_the_hosts_outside_a_source_attacked_and_never_itself(tmp_path):
    from firewall_chain import BOX, OTHER, T0, Firewall
    from firewall_chain import SRC as INSIDE
    fw = Firewall(tmp_path)
    fw.alert(T0 + 5, src=INSIDE, dst=BOX)
    fw.alert(T0 + 9, src=INSIDE, dst=OUTSIDE)
    fw.now = T0 + 30
    row = next(r for r in fw.tool("alerts", {"minutes": 10})["suricata"]["sources"] if r["src"] == INSIDE)
    assert (row["severe_last_at"], row["attack_last_at"], row["attacked"]) == (int(T0 + 9), 0, [])
    fw.alert(T0 + 12, src=INSIDE, dst=OTHER)
    fw.alert(T0 + 20, src=INSIDE, dst=OUTSIDE)
    row = next(r for r in fw.tool("alerts", {"minutes": 10})["suricata"]["sources"] if r["src"] == INSIDE)
    assert (row["severe_last_at"], row["attack_last_at"], row["attacked"]) == (int(T0 + 20), int(T0 + 12), [OTHER])
    assert (row["outside_last_at"], row["outside"]) == (int(T0 + 20), [OUTSIDE])
    assert (row["crossed_last_at"], row["crossed"]) == (0, [])         # OTHER is in the source's own network


def test_the_firewall_names_the_neighbours_in_another_of_its_networks_than_the_source(tmp_path):
    from firewall_chain import OTHER, T0, Firewall
    from firewall_chain import SRC as INSIDE
    fw, served = Firewall(tmp_path), "192.168.50.20"        # the reference configuration's `srv` network
    fw.alert(T0 + 5, src=INSIDE, dst=OTHER)
    fw.alert(T0 + 8, src=INSIDE, dst=served)
    fw.alert(T0 + 12, src=INSIDE, dst=OTHER)
    fw.now = T0 + 30
    row = next(r for r in fw.tool("alerts", {"minutes": 10})["suricata"]["sources"] if r["src"] == INSIDE)
    assert (row["attack_last_at"], row["attacked"]) == (int(T0 + 12), sorted([OTHER, served]))
    assert (row["crossed_last_at"], row["crossed"]) == (int(T0 + 8), [served])


def test_an_address_that_is_everyones_is_nobody_attacked(tmp_path):
    from firewall_chain import T0, Firewall
    from firewall_chain import SRC as INSIDE
    fw = Firewall(tmp_path)
    for n, dst in enumerate(("192.168.40.255", "255.255.255.255", "224.0.0.251", "ff02::fb")):
        fw.alert(T0 + 5 + n, src=INSIDE, dst=dst)
    fw.now = T0 + 30
    row = next(r for r in fw.tool("alerts", {"minutes": 10})["suricata"]["sources"] if r["src"] == INSIDE)
    assert (row["attack_last_at"], row["attacked"], row["outside_last_at"], row["outside"]) == (0, [], 0, [])


# --- what is inside is the firewall's to say ------------------------------------------------------------------------------

def test_an_address_is_inside_when_it_is_in_a_network_the_firewall_names_and_not_by_its_range():
    told = Poll(NOW, "management", {"alerts": {"minutes": 1, "inside_networks": ["192.168.10.0/24", "2001:db8:5::/64"]}})
    signals.inside_told(told)
    assert signals._inside("192.168.10.51") and signals._inside("2001:db8:5::20")       # a global address of its own
    assert not signals._inside("192.168.1.1")               # a private address on the uplink side: the provider's router
    assert not signals._inside("fd00::1") and not signals._inside("203.0.113.9")


def test_a_firewall_that_names_no_networks_leaves_the_private_ranges_and_an_empty_list_means_none():
    signals.inside_told(Poll(NOW, "management", {"alerts": {"minutes": 1, "inside_networks": ["192.168.10.0/24"]}}))
    signals.inside_told(Poll(NOW + 30, "management", {"alerts": {"minutes": 1}}))            # an older firewall
    assert signals._inside("192.168.1.1") and signals._inside("fd00::1") and not signals._inside("2001:db8:5::20")
    signals.inside_told(Poll(NOW + 60, "management", {"alerts": {"minutes": 1, "inside_networks": []}}))
    assert not signals._inside("192.168.10.51")


def test_a_read_without_the_alerts_keeps_what_the_firewall_said_last():
    signals.inside_told(Poll(NOW, "management", {"alerts": {"minutes": 1, "inside_networks": ["192.168.10.0/24"]}}))
    signals.inside_told(Poll(NOW + 30, "management", {"events": {}}))
    signals.inside_told(Poll(NOW + 60, "management", {"alerts": {"error": "refused"}}, refused=frozenset({"alerts"})))
    assert signals._inside("192.168.10.51") and not signals._inside("192.168.1.1")


def test_a_private_address_outside_the_firewalls_networks_is_no_host_of_its_own():
    """The provider's router sends a severe alert at an inside device: the device is what the alert is about."""
    modem = "192.168.1.1"
    res = alerts(NOW - 1, 1, dsts=(DST,), src=modem)
    res["suricata"]["sources"][0]["inside"] = False
    res["inside_networks"] = ["192.168.10.0/24", "192.168.20.0/24"]
    hosts = {s.host for s in evaluate(None, Poll(NOW, "management", {"alerts": res}), SignalState())}
    assert modem not in hosts


def test_the_firewall_names_its_networks_the_routed_ones_behind_them_and_the_prefixes_they_hold_now(tmp_path):
    from firewall_chain import T0, Firewall
    fw = Firewall(tmp_path)
    fw.now = T0 + 30
    named = fw.tool("alerts", {"minutes": 10})["inside_networks"]
    assert {"192.168.30.0/24", "192.168.40.0/24", "192.168.50.0/24"} <= set(named)
    assert not any(n.startswith("100.64.") for n in named)             # the uplink's own network is not inside
