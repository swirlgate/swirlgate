"""Which device is on an address, and is it held: the readers of the tie, pinned as they are.

`address_mac`, `host_tie`, `held_isolate` and `lease_mac_usable` answer the same question ("which device is on this
address") from the same two tables (the lease, the firewall's neighbour table) and are consistent in intent and
different in code. This file pins each answer and the number of reads each makes, so a change that moves the
readers, or shares one read, shows exactly what it changed. `_CONFLICT` and `_NOTED` are module
globals the readers write: the rows that set them check the dict the module holds, not a copy.

Addresses and MACs are invented (documentation ranges, locally administered MACs).
"""
import pytest
from pipeline_fakes import Chan, incident

from swirlagent import defense, device
from swirlagent.signals import Signal

HOST = "192.0.2.10"
MAC = "02:00:5e:00:53:10"
MAC2 = "02:00:5e:00:53:99"
MAC3 = "02:00:5e:00:53:98"
NOW = 1_795_000_000.0


@pytest.fixture(autouse=True)
def _clean_globals(monkeypatch):
    monkeypatch.setattr(device, "_CONFLICT", {})
    monkeypatch.setattr(device, "_NOTED", {})
    monkeypatch.setattr(device, "_READ_AT", {})
    monkeypatch.setattr(device, "_UNANSWERED", {})


def chan(lease=None, neigh=None, live=None, noted=None, listed=("leases", "neighbours", "actions", "isolate_device")):
    """A firewall: its lease for HOST, its neighbour table rows for HOST (None: the tool is not listed), the ledger."""
    rows = [{"address": HOST, "mac": m} for m in neigh or ()]
    results = {"leases": {"leases": [{"mac": lease, "ip": HOST, "hostname": "a"}] if lease else []},
               "neighbours": {"neighbours": rows, **({"isolated": noted} if noted else {})},
               "actions": {"live": live or []}}
    ch = Chan(results)
    ch.listed = [{"name": n} for n in listed if not (n == "neighbours" and neigh is None and noted is None)]
    return ch


# --- address_mac: the one tie of an address to a MAC ---------------------------------------------------------------

@pytest.mark.parametrize("lease, neigh, mac, conflict", [
    (MAC, (), MAC, None),
    (None, (MAC2,), MAC2, None),
    (None, (MAC2, MAC3), None, None),
    (None, (), None, None),
    (MAC, (MAC,), MAC, None),
    (MAC, (MAC2,), None, (MAC, MAC2)),
    (MAC, (MAC, MAC2), None, (MAC, f"{MAC}, {MAC2}")),
    (MAC, (MAC2, MAC3), None, (MAC, f"{MAC3}, {MAC2}")),
])
def test_address_mac_for_every_pair_of_tables(lease, neigh, mac, conflict):
    row = {"ip": HOST, "mac": lease} if lease else None
    assert defense.address_mac(row, neigh, HOST) == (mac, conflict)


def test_two_devices_that_both_disagree_with_the_lease_are_a_conflict_too():
    """The lease's device is on the address in no neighbour row, so its MAC is not acted on, as when one other device
    answers for the address; the conflict names every MAC the table gives."""
    assert defense.address_mac({"ip": HOST, "mac": MAC}, (MAC2, MAC3), HOST) == (None, (MAC, f"{MAC3}, {MAC2}"))
    assert device._CONFLICT == {HOST: (MAC, f"{MAC3}, {MAC2}")}


def test_address_mac_remembers_a_conflict_until_the_tables_agree_again_for_that_address():
    row = {"ip": HOST, "mac": MAC}
    defense.address_mac(row, (MAC2,), HOST)
    assert device._CONFLICT == {HOST: (MAC, MAC2)}
    defense.address_mac(row, (), HOST)                      # the neighbour table says nothing: the record stays
    assert device._CONFLICT == {HOST: (MAC, MAC2)}
    defense.address_mac(None, (MAC2,), HOST)                # no lease: nothing to compare, the record stays
    assert device._CONFLICT == {HOST: (MAC, MAC2)}
    defense.address_mac(row, (MAC,), HOST)                  # they agree: gone
    assert device._CONFLICT == {}


def test_address_mac_without_a_host_returns_the_conflict_but_remembers_nothing():
    assert defense.address_mac({"ip": HOST, "mac": MAC}, (MAC2,)) == (None, (MAC, MAC2))
    assert device._CONFLICT == {}


# --- host_tie: the row the rules and the tester check read ----------------------------------------------------------

def tie(ch):
    row = defense.host_tie(ch, HOST)
    return None if row is None else {k: v for k, v in row.items() if k != "hostname"}


@pytest.mark.parametrize("what, args, row, calls", [
    ("a lease, no neighbour table", dict(lease=MAC), {"mac": MAC, "ip": HOST}, ["leases"]),
    ("a lease the table confirms", dict(lease=MAC, neigh=(MAC,)), {"mac": MAC, "ip": HOST}, ["leases", "neighbours"]),
    ("a lease and an empty table", dict(lease=MAC, neigh=()), {"mac": MAC, "ip": HOST}, ["leases", "neighbours"]),
    ("a lease another device contradicts", dict(lease=MAC, neigh=(MAC2,)),
     {"ip": HOST, "mac": None, "lease_mac": MAC, "conflict": (MAC, MAC2)}, ["leases", "neighbours"]),
    ("a lease two other devices contradict", dict(lease=MAC, neigh=(MAC2, MAC3)),
     {"ip": HOST, "mac": None, "lease_mac": MAC, "conflict": (MAC, f"{MAC3}, {MAC2}")}, ["leases", "neighbours"]),
    ("a lease the table confirms with another device beside it", dict(lease=MAC, neigh=(MAC, MAC2)),
     {"ip": HOST, "mac": None, "lease_mac": MAC, "conflict": (MAC, f"{MAC}, {MAC2}")}, ["leases", "neighbours"]),
    ("no lease, one device on the address", dict(neigh=(MAC2,)), {"ip": HOST, "mac": MAC2}, ["leases", "neighbours"]),
    ("no lease, two devices on the address", dict(neigh=(MAC2, MAC3)), None, ["leases", "neighbours"]),
    ("nothing at all", dict(neigh=()), None, ["leases", "neighbours"]),
    ("no lease, no neighbour table", dict(), None, ["leases"]),
])
def test_host_tie_for_every_pair_of_tables(what, args, row, calls):
    ch = chan(**args)
    assert tie(ch) == row
    assert ch.names() == calls


# --- held_isolate: is the device behind the incident's address held by a running isolation -------------------------

def held(host, **args):
    _, i = incident(Signal("ids.severe", host, 5, {"targets": ["198.51.100.7"]}), host=host)
    ch = chan(**args)
    row = defense.held_isolate(ch, i)
    return (None if row is None else row["id"]), ch.names()


def live(*targets, kind="isolate_device"):
    return [{"id": 10 + n, "kind": kind, "target": t} for n, t in enumerate(targets)]


@pytest.mark.parametrize("what, host, args, answer", [
    ("a MAC host that is isolated", MAC, dict(live=live(MAC)), 10),
    ("a MAC host that is not", MAC, dict(live=live(MAC2)), None),
    ("a MAC host whose only running action is a block", MAC, dict(live=live(MAC, kind="block_ip")), None),
    ("`actions` not listed", MAC, dict(live=live(MAC), listed=("leases",)), None),
    ("an address, lease and table agree, isolated", HOST, dict(lease=MAC, neigh=(MAC,), live=live(MAC)), 10),
    ("an address, lease and table agree, another isolated", HOST, dict(lease=MAC, neigh=(MAC,), live=live(MAC2)), None),
    ("an address, the lease's device and another in the table", HOST,
     dict(lease=MAC, neigh=(MAC, MAC2), live=live(MAC)), None),
    ("an address, only the table names it", HOST, dict(neigh=(MAC,), live=live(MAC)), 10),
    ("an address, the lease and the table disagree", HOST, dict(lease=MAC, neigh=(MAC2,), live=live(MAC, MAC2)), None),
    ("an address, two devices in the table", HOST, dict(neigh=(MAC, MAC2), live=live(MAC)), None),
    ("an address, a lease and no neighbour table", HOST, dict(lease=MAC, live=live(MAC)), None),
    ("an address, nobody on it and nothing noted", HOST, dict(neigh=(), live=live(MAC)), None),
    ("an address with nothing isolated anywhere", HOST, dict(lease=MAC, neigh=(MAC,), live=[]), None),
])
def test_held_isolate_for_every_pair_of_tables(what, host, args, answer):
    assert held(host, **args)[0] == answer


def test_an_address_nobody_answers_for_is_held_by_the_isolation_the_firewall_says_flushed_it():
    note = {"action": 11, "mac": MAC2, "since": NOW - 30, "until": NOW + 600}
    assert held(HOST, neigh=(), noted=note, live=live(MAC, MAC2))[0] == 11
    assert held(HOST, neigh=(), noted=note, live=live(MAC))[0] is None          # the noted action is not running now


def test_the_reads_held_isolate_makes():
    assert held(MAC, live=live(MAC))[1] == ["actions"]
    assert held(HOST, lease=MAC, neigh=(MAC,), live=live(MAC))[1] == ["actions", "leases", "neighbours"]
    assert held(HOST, lease=MAC, neigh=(MAC,), live=[])[1] == ["actions"]               # nothing isolated: no tie read


# --- lease_mac_usable --------------------------------------------------------------------------------------------

def test_a_lease_mac_is_usable_unless_it_is_isolated_and_the_neighbour_table_cannot_confirm_it():
    assert defense.lease_mac_usable(chan(neigh=(), live=live(MAC)), MAC) is True              # the table can be read
    assert defense.lease_mac_usable(chan(live=live(MAC2)), MAC) is True                       # not isolated now
    assert defense.lease_mac_usable(chan(live=live(MAC)), MAC) is False                      # isolated, no table
    assert defense.lease_mac_usable(chan(live=live(MAC)), None) is True
    assert defense.lease_mac_usable(chan(live=live(MAC), listed=("leases",)), MAC) is True   # `actions` not listed: unknown


# --- the reads of one verdict ------------------------------------------------------------------------------------

def test_the_reads_one_isolating_verdict_makes_where_the_neighbour_table_is_listed():
    """The ledger is read three times (`running_targets`, `held_isolate`, then `claim_of` for the ruling), the lease
    once, the neighbour table once (the second look finds the read of this look still fresh, `NOTED_FRESH_S`). Every
    `channel.call` is an audit row on the firewall, so a shared read may shorten this list and must not grow it."""
    _, i = incident(Signal("ids.severe", HOST, 5, {"mac": MAC, "targets": ["198.51.100.7"]}), host=HOST)
    ch = chan(lease=MAC, neigh=(MAC,))
    answer = {"verdict": "real", "severity": "urgent", "summary": "s", "reasons": [], "mode": "defense",
              "actions": [{"kind": "isolate_device", "target": MAC, "minutes": 30, "reason": "r"}]}
    lines = defense.Defense().act_on_verdict(ch, i, answer, "defense", NOW)
    assert lines == ["Done: isolate_device 02:00:5e:00:53:10 for 30 min"]
    assert ch.names() == ["actions", "actions", "leases", "neighbours", "actions", "isolate_device"]
