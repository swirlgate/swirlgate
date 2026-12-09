"""The neighbour table from `ip -j neigh show` (swirlgate/neighbours.py). Fixtures only; nothing runs `ip`."""
import json
import subprocess

from swirlgate import neighbours

MAC = "02:00:5e:00:53:10"
NEIGH = json.dumps([
    {"dst": "192.0.2.10", "dev": "lan2", "lladdr": "02:00:5E:00:53:10", "state": ["REACHABLE"]},
    {"dst": "2001:db8::10", "dev": "lan2", "lladdr": MAC, "router": None, "state": ["STALE"]},
    {"dst": "fe80::10", "dev": "br-srv", "lladdr": "02:00:5e:00:53:11", "state": ["DELAY"]},
    {"dst": "192.0.2.11", "dev": "lan2", "state": ["FAILED"]},                                 # no MAC: nothing known
    {"dst": "192.0.2.12", "dev": "lan2", "lladdr": "02:00:5e:00:53", "state": ["REACHABLE"]},   # short MAC
    {"dst": "192.0.2.13", "dev": "lan2", "lladdr": "00:00:00:00:00:00", "state": ["NOARP"]},    # all zeros
    {"dst": "192.0.2.14", "dev": "lan2", "lladdr": "01:00:5e:00:00:fb", "state": ["NOARP"]},    # a group address
    {"dst": "192.0.2.15", "dev": "lan2", "lladdr": "02:00:5e:00:53:15; rm", "state": ["STALE"]},
    {"dst": "2001:db8::1%x y", "dev": "lan2", "lladdr": MAC, "state": ["STALE"]},              # a scope id
    {"dst": "192.0.2.16", "dev": "lan 2", "lladdr": MAC, "state": ["STALE"]},                  # not an interface name
    {"dst": "192.0.2.17", "dev": "lan2", "lladdr": MAC, "state": ["INCOMPLETE"]},
    {"dst": "192.0.2.18", "dev": "lan2", "lladdr": MAC},                                       # no state
    {"dst": "192.0.2.0/24", "dev": "lan2", "lladdr": MAC, "state": ["PERMANENT"]},             # a prefix
    "junk", {"dev": "lan2"}])


def test_parse_keeps_the_valid_entries_with_fixed_fields():
    assert neighbours.parse(NEIGH) == [
        {"dev": "lan2", "address": "192.0.2.10", "mac": MAC, "state": "reachable"},
        {"dev": "lan2", "address": "2001:db8::10", "mac": MAC, "state": "stale"},
        {"dev": "br-srv", "address": "fe80::10", "mac": "02:00:5e:00:53:11", "state": "delay"}]


def test_parse_survives_what_is_not_a_list_of_entries():
    assert neighbours.parse("not json") == [] and neighbours.parse("{}") == [] and neighbours.parse("") == []


def test_the_list_is_capped():
    many = json.dumps([{"dst": f"2001:db8::{i:x}", "dev": "lan2", "lladdr": MAC, "state": ["STALE"]}
                       for i in range(neighbours.MAX_ENTRIES + 5)])
    assert len(neighbours.parse(many)) == neighbours.MAX_ENTRIES


def test_status_runs_ip_neigh_and_says_when_it_did_not_answer():
    calls = []

    def run(cmd):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, NEIGH, "")
    out = neighbours.status(run)
    assert calls == [["ip", "-j", "neigh", "show"]] and out["error"] is None and len(out["neighbours"]) == 3

    def hangs(cmd):
        raise subprocess.TimeoutExpired(cmd, 5)
    assert neighbours.status(hangs) == {"error": "ip neigh did not answer", "neighbours": []}
    assert neighbours.status(lambda cmd: subprocess.CompletedProcess(cmd, 1, "", "x"))["error"]
