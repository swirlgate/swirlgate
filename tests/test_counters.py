"""Parsing the nft `-j` answers into the Traffic page's data (swirlgate/counters.py).

The JSON fixtures under tests/fixtures/ are written by hand from nft's documented `-j` shape
(libnftables-json(5)) and match nftables' own dump tests (sets/dumps/0048set_counters_0.json-nft:
an element with per-element state is {"elem": {"val": …, "counter": {…}}})."""
import subprocess
from pathlib import Path

from swirlgate import counters

FIX = Path(__file__).resolve().parent / "fixtures"


def fixture(name: str) -> str:
    return (FIX / name).read_text()


def test_network_counters_both_directions():
    got = counters.parse(fixture("nft_counters.json"), "")
    assert got["networks"]["home"] == {"in": 1542213376, "out": 51214902}
    assert got["networks"]["wan"] == {"in": 2048576000, "out": 128849018}
    assert got["networks"]["srv"] == {"in": 0, "out": 0}
    assert set(got["networks"]) == {"home", "iot", "wan", "srv"}


def test_device_elements_with_counters():
    got = counters.parse("", fixture("nft_device_set.json"))
    assert {"mac": "02:00:00:00:10:06", "bytes": 902334411, "packets": 771122} in got["devices"]
    assert [d["mac"] for d in got["devices"]] == ["02:00:00:00:10:06", "02:00:00:00:00:2a",
                                                  "02:00:00:00:00:0b"]


def test_a_network_name_with_undersides_survives():
    text = ('{ "nftables": [ { "counter": { "family": "inet", "table": "swirlgate", '
            '"name": "net_my_net_in", "handle": 3, "packets": 1, "bytes": 9 }}]}')
    assert counters.parse(text, "")["networks"] == {"my_net": {"in": 9, "out": 0}}


def test_garbage_and_emptiness_parse_as_nothing():
    for bad in ("", "not json", "[]", '{"nftables": {}}', '{"nftables": "x"}'):
        assert counters.parse(bad, bad) == {"networks": {}, "devices": []}


def test_other_peoples_objects_are_ignored():
    """Another table's counters or a set not named device_bytes are none of our business."""
    counters_text = ('{ "nftables": [ { "counter": { "family": "inet", "table": "docker", '
                     '"name": "net_docker_in", "handle": 1, "packets": 5, "bytes": 500 }}, '
                     '{ "counter": { "family": "inet", "table": "swirlgate", "name": "weird", '
                     '"handle": 2, "packets": 5, "bytes": 500 }}]}')
    set_text = ('{ "nftables": [ { "set": { "family": "inet", "table": "swirlgate", "name": "quarantine", '
                '"type": "ether_addr", "elem": ["02:00:00:00:00:01"] }}]}')
    got = counters.parse(counters_text, set_text)
    assert got == {"networks": {}, "devices": []}


def test_an_element_without_a_counter_is_skipped():
    """A hand-added element (no counter) says nothing about traffic."""
    set_text = ('{ "nftables": [ { "set": { "family": "inet", "table": "swirlgate", "name": "device_bytes", '
                '"type": "ether_addr", "elem": ["02:00:00:00:00:01", '
                '{ "elem": { "val": "02:00:00:00:00:02", '
                '"counter": { "packets": 2, "bytes": 64 } } } ] } } ] }')
    got = counters.parse("", set_text)
    assert got["devices"] == [{"mac": "02:00:00:00:00:02", "bytes": 64, "packets": 2}]


class NftRunner:
    """Stands in for subprocess.run: answers the two nft commands with the fixtures."""
    def __init__(self, counters_text=None, set_text=None, fail=False):
        self.answers = {"counters": counters_text if counters_text is not None else fixture("nft_counters.json"),
                        "set": set_text if set_text is not None else fixture("nft_device_set.json")}
        self.fail = fail
        self.calls: list[list[str]] = []

    def __call__(self, argv):
        self.calls.append(argv)
        if self.fail:
            raise OSError("nft is not installed")
        key = "counters" if "counters" in argv else "set"
        return subprocess.CompletedProcess(argv, 0, self.answers[key], "")


def test_status_runs_exactly_the_two_read_only_commands():
    run = NftRunner()
    got = counters.status(run)
    assert run.calls == [["nft", "-j", "list", "counters", "table", "inet", "swirlgate"],
                         ["nft", "-j", "list", "set", "inet", "swirlgate", "device_bytes"]]
    assert got["networks"]["home"]["in"] == 1542213376
    assert got["devices"][0]["bytes"] == 902334411


def test_a_failing_or_absent_nft_is_no_traffic_not_a_crash():
    """No table (nothing applied yet) or no nft at all: the page must still render, with zeros."""
    assert counters.status(NftRunner(counters_text="", set_text="")) == {"networks": {}, "devices": []}
    assert counters.status(NftRunner(fail=True)) == {"networks": {}, "devices": []}

    class BadRun(NftRunner):
        def __call__(self, argv):
            self.calls.append(argv)
            return subprocess.CompletedProcess(argv, 1, "", "Operation not permitted")
    assert counters.status(BadRun()) == {"networks": {}, "devices": []}
