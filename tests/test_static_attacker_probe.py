"""A static-address attacker that talks only to other inside hosts never makes the box resolve its address, and an
earlier isolate may have flushed its neighbour entry, so without a probe neither the rule nor a verdict has a MAC
("The MAC of <address> is not known (no lease, not in the neighbour table), so nothing was isolated"). The
firewall's `neighbours` tool, asked for one inside address it does not hold, probes it once (one ARP/NDP request by
the read-only helper) and answers its entry. Addresses and MACs are invented."""
import json
import subprocess

import pytest

from swirlgate import mcp, neighbours, privsock, verbs
from tests.test_mcp_tools import Priv, call, ctx

MAC = "02:00:5e:00:53:77"
ADDR = "192.168.40.77"


class Box:
    """`ip` as the probe runs it: the route, then the table, which holds the entry once the datagram went out."""

    def __init__(self, route, answers=True):
        self.route, self.answers, self.sent, self.calls = route, answers, [], []

    def run(self, argv):
        self.calls.append(argv)
        if argv[:3] == ["ip", "-j", "route"]:
            return subprocess.CompletedProcess(argv, 0, json.dumps(self.route), "")
        rows = [{"dst": ADDR, "dev": "lan3", "lladdr": MAC, "state": ["REACHABLE"]}] if self.sent and self.answers \
            else [{"dst": ADDR, "dev": "lan3", "state": ["INCOMPLETE"]}] if self.sent else []
        return subprocess.CompletedProcess(argv, 0, json.dumps(rows), "")

    def send(self, addr):
        self.sent.append(addr)


DIRECT = [{"dst": ADDR, "dev": "lan3", "prefsrc": "192.168.40.1", "flags": [], "uid": 0, "cache": []}]
NETS = [__import__("ipaddress").ip_network("192.168.40.0/24")]


def test_the_probe_sends_one_datagram_and_reads_the_entry_that_answered():
    box = Box(DIRECT)
    out = neighbours.probe(ADDR, box.run, nets=NETS, devices={"lan3"}, send=box.send, sleep=lambda s: None)
    assert out == {"error": None, "probed": True, "dev": "lan3",
                   "neighbours": [{"dev": "lan3", "address": ADDR, "mac": MAC, "state": "reachable"}]}
    assert box.sent == [ADDR]
    assert box.calls[0] == ["ip", "-j", "route", "get", ADDR]


def test_no_answer_is_bounded_and_says_it_probed():
    box = Box(DIRECT, answers=False)
    naps = []
    out = neighbours.probe(ADDR, box.run, nets=NETS, devices={"lan3"}, send=box.send, sleep=naps.append)
    assert out["probed"] is True and out["neighbours"] == [] and box.sent == [ADDR]
    assert sum(naps) <= neighbours.PROBE_WAIT_S + 1e-9


@pytest.mark.parametrize("route, why", [
    ([{"dst": ADDR, "gateway": "192.168.40.254", "dev": "lan3"}], "via a router: not a neighbour"),
    ([{"type": "local", "dst": ADDR, "dev": "lo"}], "the box's own"),
    ([{"dst": ADDR, "dev": "lan1"}], "not an inside network's device"),
])
def test_only_a_direct_neighbour_on_an_inside_device_is_probed(route, why):
    box = Box(route)
    out = neighbours.probe(ADDR, box.run, nets=NETS, devices={"lan3"}, send=box.send, sleep=lambda s: None)
    assert out["probed"] is False and box.sent == [], why


@pytest.mark.parametrize("addr", ["100.64.0.1", "224.0.0.1", "fe80::1", "127.0.0.1", "not-an-address"])
def test_an_address_outside_the_inside_networks_is_never_probed(addr):
    box = Box(DIRECT)
    out = neighbours.probe(addr, box.run, nets=NETS, devices={"lan3"}, send=box.send, sleep=lambda s: None)
    assert out["probed"] is False and box.sent == [] and box.calls == []


def test_an_entry_already_there_needs_no_probe():
    box = Box(DIRECT)
    box.sent = ["earlier"]
    out = neighbours.probe(ADDR, box.run, nets=NETS, devices={"lan3"}, send=box.send, sleep=lambda s: None)
    assert out["probed"] is False and out["neighbours"][0]["mac"] == MAC and box.sent == ["earlier"]


def test_the_verb_is_a_read_only_console_verb_with_one_address_argument():
    v = verbs.VERBS["neighbour-probe"]
    assert v.console and v.read_only and v.args == 1
    privsock.check_request(json.dumps({"argv": ["neighbour-probe", ADDR]}).encode(), read_only=True)
    privsock.check_request(json.dumps({"argv": ["neighbour-probe", "2001:db8::77"]}).encode(), read_only=True)


def probing(answer):
    return Priv(neighbours=(0, {"error": None, "neighbours": []}), neighbour_probe=(0, answer))


FOUND = {"error": None, "probed": True, "dev": "lan3",
         "neighbours": [{"dev": "lan3", "address": ADDR, "mac": MAC, "state": "reachable"}]}


def test_the_tool_probes_an_inside_address_it_does_not_hold_once_a_minute(tmp_path):
    priv = probing(FOUND)
    out = call("neighbours", ctx(tmp_path, priv), address=ADDR)
    assert out["probed"] is True and [(r["address"], r["mac"], r["network"]) for r in out["neighbours"]] \
        == [(ADDR, MAC, "home")]
    assert priv.calls == [("neighbours",), ("neighbour-probe", ADDR)]
    again = call("neighbours", ctx(tmp_path, priv), address=ADDR)              # within the minute: not again
    assert again["neighbours"] == [] and "probed" in again and again["probed"] is False
    assert priv.calls.count(("neighbour-probe", ADDR)) == 1


def test_no_probe_for_the_whole_table_an_uplink_address_or_past_the_limit(tmp_path):
    priv = probing(FOUND)
    assert "probed" not in call("neighbours", ctx(tmp_path, priv))
    call("neighbours", ctx(tmp_path, priv), address="100.64.0.1")               # the uplink: never
    for i in range(mcp.PROBES_PER_MINUTE + 3):
        call("neighbours", ctx(tmp_path, priv), address=f"192.168.40.{100 + i}")
    assert [c for c in priv.calls if c[0] == "neighbour-probe"] == \
        [("neighbour-probe", f"192.168.40.{100 + i}") for i in range(mcp.PROBES_PER_MINUTE)]


def test_a_failed_probe_leaves_the_answer_empty(tmp_path):
    out = call("neighbours", ctx(tmp_path, Priv(neighbours=(0, {"error": None, "neighbours": []}))), address=ADDR)
    assert out["neighbours"] == [] and out["probed"] is False


def test_the_helper_verb_probes_only_inside_the_applied_configs_networks(tmp_path, monkeypatch, capsys):
    from swirlgate import apply, priv
    from tests.conftest import EXAMPLE
    root = tmp_path / "root"
    (root / "etc/swirlgate").mkdir(parents=True)
    (root / "etc/swirlgate/swirlgate.toml").write_text(EXAMPLE.read_text())
    box = Box(DIRECT)
    monkeypatch.setattr(neighbours, "_send", box.send)                  # never a real datagram from a test
    monkeypatch.setattr(neighbours.time if hasattr(neighbours, "time") else __import__("time"), "sleep",
                        lambda s: None)
    assert priv.main(["neighbour-probe", ADDR], paths=apply.Paths(root=root), run=box.run) == 0
    assert json.loads(capsys.readouterr().out)["neighbours"][0]["mac"] == MAC and box.sent == [ADDR]
    assert priv.main(["neighbour-probe", "100.64.0.1"], paths=apply.Paths(root=root), run=box.run) == 0
    assert json.loads(capsys.readouterr().out)["probed"] is False and box.sent == [ADDR]


def test_the_owners_device_line_says_the_probe_got_no_answer(tmp_path):
    from swirlgate import db
    conn = db.connect(tmp_path)
    found = mcp._device_of(ctx(tmp_path, probing({"error": None, "probed": True, "dev": "lan3", "neighbours": []}),
                               conn=conn), ADDR)
    _, text = mcp._with_device(found, "t", "x")
    assert "did not answer the firewall's ARP probe" in text and text.startswith(f"x\nDevice {ADDR}: ")
    found = mcp._device_of(ctx(tmp_path, probing(FOUND), conn=conn), "192.168.40.78")
    assert found[1] is None                                    # the probe's row is for another address: not taken
    mcp._PROBES.clear()
    found = mcp._device_of(ctx(tmp_path, probing(FOUND), conn=conn), ADDR)
    assert found[:2] == (ADDR, MAC)
    conn.close()
