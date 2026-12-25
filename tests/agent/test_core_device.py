"""The tie readers live in `swirlagent.device`; `defense` still answers to every name it had.

The per-process dicts of the readers (`_CONFLICT`, `_NOTED`, `_READ_AT`, `_UNANSWERED`) belong to `device` and are set
there. A reader that wrote a copy of a dict another module reads would still pass the tests that set the name on the
wrong module, so these rows pin that the readers write the dict `device` holds now.

Addresses and MACs are invented (documentation ranges, locally administered MACs).
"""
import pytest
from pipeline_fakes import Chan

from swirlagent import defense, device

HOST = "192.0.2.10"
MAC = "02:00:5e:00:53:10"
MAC2 = "02:00:5e:00:53:99"

MOVED = ("norm_mac", "norm_addr", "norm_target", "listed_to_act", "neighbour_macs", "sees_now", "host_tie", "address_mac",
         "NO_MAC_WHY", "NO_MAC_THEN", "NOTED_FRESH_S", "UNANSWERED_S")


@pytest.mark.parametrize("name", MOVED)
def test_a_moved_name_is_the_same_object_in_defense(name):
    assert getattr(defense, name) is getattr(device, name)


def test_the_readers_are_defined_in_device():
    for name in ("neighbour_macs", "host_tie", "address_mac", "sees_now", "listed_to_act"):
        assert getattr(defense, name).__module__ == "swirlagent.device"


def test_a_conflict_is_written_to_the_dict_device_holds_now(monkeypatch):
    fresh = {}
    monkeypatch.setattr(device, "_CONFLICT", fresh)
    defense.address_mac({"ip": HOST, "mac": MAC}, (MAC2,), HOST)
    assert fresh == {HOST: (MAC, MAC2)}


def test_the_note_reader_set_on_device_is_the_one_neighbour_macs_calls(monkeypatch):
    note = {"action": 3, "mac": MAC2, "since": 1.0, "until": 2.0}
    ch = Chan({"neighbours": {"neighbours": [], "isolated": note}})
    ch.listed = [{"name": "neighbours"}]
    monkeypatch.setattr(device, "_NOTED", {})
    defense.neighbour_macs(ch, HOST)
    assert device._NOTED == {HOST: note}
    monkeypatch.setattr(device, "_noted_of", lambda v: None)
    defense.neighbour_macs(ch, HOST)
    assert device._NOTED == {}
