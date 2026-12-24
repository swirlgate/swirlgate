"""The lease names a device that is itself isolated (and the firewall says that isolation flushed the address) while the
neighbour table names exactly one other device: that other device is the one on the address, so the tie is its MAC and
not "two devices claim this address". Without the firewall's note, the general rule stands: lease and table disagree,
nobody is isolated and a person is told. Invented addresses and MACs."""
from test_core_ties import HOST, MAC, MAC2, NOW, _clean_globals, chan, tie  # noqa: F401

from swirlagent import calibration, defense, device

NOTE = {"action": 7, "mac": MAC, "since": NOW - 120, "until": NOW + 1800}


def read(ch):
    """What every caller does first: the neighbour read that records the firewall's note."""
    return device.neighbour_macs(ch, HOST)


def test_the_neighbour_mac_is_the_tie_when_the_leases_mac_is_the_isolated_one():
    ch = chan(lease=MAC, neigh=(MAC2,), noted=NOTE)
    neigh = read(ch)
    assert defense.address_mac({"ip": HOST, "mac": MAC}, neigh, HOST) == (MAC2, None)
    assert device._CONFLICT == {}


def test_without_the_firewalls_note_the_general_rule_stands():
    ch = chan(lease=MAC, neigh=(MAC2,))
    neigh = read(ch)
    assert defense.address_mac({"ip": HOST, "mac": MAC}, neigh, HOST) == (None, (MAC, MAC2))
    assert device._CONFLICT == {HOST: (MAC, MAC2)}


def test_a_note_about_another_devices_isolation_does_not_make_the_neighbour_the_tie():
    ch = chan(lease=MAC, neigh=(MAC2,), noted={**NOTE, "mac": "02:00:5e:00:53:98"})
    neigh = read(ch)
    assert defense.address_mac({"ip": HOST, "mac": MAC}, neigh, HOST)[0] is None


def test_two_devices_in_the_table_are_still_no_tie():
    ch = chan(lease=MAC, neigh=(MAC2, "02:00:5e:00:53:98"), noted=NOTE)
    neigh = read(ch)
    assert defense.address_mac({"ip": HOST, "mac": MAC}, neigh, HOST) == (None, (MAC, "02:00:5e:00:53:98, " + MAC2))


def test_an_old_note_is_not_trusted(monkeypatch):
    ch = chan(lease=MAC, neigh=(MAC2,), noted=NOTE)
    neigh = read(ch)
    device._READ_AT[HOST] -= device.LEASE_ISOLATED_FRESH_S + 1
    assert defense.address_mac({"ip": HOST, "mac": MAC}, neigh, HOST) == (None, (MAC, MAC2))


def test_the_rules_tie_row_carries_both_macs():
    assert tie(chan(lease=MAC, neigh=(MAC2,), noted=NOTE)) == {"ip": HOST, "mac": MAC2, "lease_mac": MAC}


def test_a_tester_or_protected_lease_mac_still_spares_the_address():
    row = {"ip": HOST, "mac": MAC2, "lease_mac": MAC}
    assert calibration.Owner(testers=calibration.Entries.parse([MAC])).spared(HOST, row) == calibration.TESTER_WHY
    assert calibration.Owner(protected=calibration.Entries.parse([MAC])).spared(HOST, row) == calibration.PROTECTED_WHY
    assert calibration.Owner(testers=calibration.Entries.parse([MAC2])).spared(MAC2, row) == calibration.TESTER_WHY
    assert calibration.Owner().spared(HOST, row) is None


# --- through the verdict ----------------------------------------------------------------------------------------

from test_defense_act import HOST as DHOST, answer, chan as act_chan, inc as act_inc  # noqa: E402


def verdict_chan(note, live=True):
    ch = act_chan(actions={"live": [{"id": 7, "kind": "isolate_device", "target": MAC, "actor": "admin",
                                     "created_at": NOW - 600, "expires_at": NOW + 3600, "seconds_left": 3600}]
                           if live else [], "recent": []},
                  neighbours={"neighbours": [{"address": DHOST, "mac": MAC2, "network": "home", "state": "reachable"}],
                              "truncated": False, **({"isolated": note} if note else {})})
    ch.listed = ch.listed + [{"name": "neighbours", "description": "neighbours", "schema": {"type": "object"}}]
    return ch


def test_a_verdict_for_the_address_isolates_the_device_on_it_when_the_leases_device_is_isolated():
    i = act_inc()
    i.evidence_at = NOW - 30                            # newer than the isolation the lease's device is under
    i.code_at = {c: NOW - 30 for c in i.codes}
    ch = verdict_chan({"action": 7, "mac": MAC, "since": NOW - 600, "until": NOW + 3600})
    defense.Defense().act_on_verdict(ch, i, answer(("isolate_device", DHOST, 30)), "defense", NOW)
    assert [c["mac"] for c in ch.told("isolate_device")] == [MAC2]


def test_the_same_verdict_without_the_firewalls_note_isolates_nobody():
    i = act_inc()
    ch = verdict_chan(None)
    lines = defense.Defense().act_on_verdict(ch, i, answer(("isolate_device", DHOST, 30)), "defense", NOW)
    assert ch.told("isolate_device") == []
    assert "two devices claim this address" in " ".join(lines)
