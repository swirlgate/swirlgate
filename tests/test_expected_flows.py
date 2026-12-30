"""The flows an owner expects, end to end: eve.json -> the root helper -> the MCP tools -> the agent's signals. Policy and
informational alerts of such a flow do not count towards `ids.many`; every other alert does what it always did, in the same
flow too. Addresses are invented."""
import json
import time
from datetime import datetime, timezone

import pytest

from swirlagent import signals
from swirlgate import config, expected, mcp, priv
from swirlgate.addons import suricata_alerts
from swirlgate.apply import Paths
from tests.conftest import EXAMPLE

HOST, SERVER, OUT = "192.168.40.136", "192.168.50.20", "203.0.113.9"
MAC = "02:00:00:00:00:07"
POLICY, MISC, TROJAN = "Potential Corporate Privacy Violation", "Misc activity", "A Network Trojan was detected"


def line(at, sid, cat=POLICY, src=HOST, dst=OUT, sev=1, sport=50000, dport=443, way="to_server", sig="ET P2P rule"):
    return json.dumps({"timestamp": datetime.fromtimestamp(at, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f%z"),
                       "event_type": "alert", "src_ip": src, "src_port": sport, "dest_ip": dst, "dest_port": dport,
                       "proto": "TCP", "direction": way,
                       "alert": {"signature": sig, "signature_id": sid, "severity": sev, "category": cat,
                                 "action": "allowed"}}, separators=(",", ":"))


def five(at, **kw):
    return [line(at + i / 10, 2014000 + i, **kw) for i in range(5)]


class Box:
    """One firewall: a configuration, a log and what ties a MAC to an address."""

    def __init__(self, tmp_path, entry: str = "", leases: str = "", index=False):
        self.text = EXAMPLE.read_text() + "\n[suricata]\nenabled = true\nnetworks = [\"home\"]\n" + \
            (f"\n[[actions.expected]]\n{entry}\n" if entry else "")
        self.cfg, errors = config.loads(self.text)
        assert errors == []
        self.root, self.eve = tmp_path / "root", tmp_path / "eve.json"
        lease = self.root / "var/lib/swirlgate/dnsmasq.leases"
        lease.parent.mkdir(parents=True)
        lease.write_text(leases)
        self.eve.write_text("")
        self.index = tmp_path / "run/severe.json" if index else None

    def write(self, *lines):
        self.eve.write_text("".join(x + "\n" for x in sorted(lines)))

    def helper(self, now=None):
        def run(argv):
            raise OSError("no such program here")
        seen = lambda: priv._expected(self.cfg, Paths(self.root), run)             # noqa: E731

        def answer(verb, *args, input=None):
            if verb == "suricata-window":
                m, h = suricata_alerts.window_args(list(args))
                return 0, suricata_alerts.window(m, h, eve=self.eve, now=now, index=self.index,
                                                 rank=suricata_alerts.ranker(self.cfg), seen=seen())
            if verb == "suricata-host":
                m, h = suricata_alerts.window_args(list(args))
                return 0, suricata_alerts.host_window(m, h, eve=self.eve, now=now, index=self.index, seen=seen())
            return 2, {}
        return answer

    def ask(self, tool, args, now=None):
        ctx = mcp.Context(running_text=lambda: self.text, priv=self.helper(now), sys_root=self.root)
        return next(t for t in mcp.TOOLS if t.name == tool).run(ctx, args)

    def signals(self, now=None):
        now = now or time.time()
        poll = signals.Poll(now, "management", {"alerts": self.ask("alerts", {"minutes": 10}, now)})
        return {(s.code, s.host): s for s in signals.evaluate(None, poll, signals.SignalState())}


ENTRY = f'source = "{HOST}"\ndestination = "{OUT}"\nport = 443'


def test_the_same_flow_is_an_incident_without_the_entry_and_none_with_it(tmp_path):
    now = time.time()
    for name, entry, codes in (("a", "", {("ids.many", HOST)}), ("b", ENTRY, set())):
        (tmp_path / name).mkdir()
        box = Box(tmp_path / name, entry)
        box.write(*five(now - 60))
        assert set(box.signals(now)) == codes


@pytest.mark.parametrize("entry", [f'source = "{HOST}"', 'source = "192.168.40.0/24"', 'source = "home"', f'source = "{MAC}"',
                                   f'source = "home"\ndestination = "203.0.113.0/24"'])
def test_every_kind_of_source_matches(tmp_path, entry):
    now = time.time()
    box = Box(tmp_path, entry, leases=f"{int(now) + 3600} {MAC} {HOST} tv *\n")
    box.write(*five(now - 60))
    assert box.signals(now) == {}


@pytest.mark.parametrize("entry", [f'source = "{HOST}"\nport = 8443', f'source = "{HOST}"\ndestination = "203.0.113.10"',
                                   'source = "192.168.40.137"', 'source = "02:00:00:00:00:08"', 'source = "iot"',
                                   f'source = "{OUT}"'])
def test_another_flow_counts_as_always(tmp_path, entry):
    now = time.time()
    box = Box(tmp_path, entry, leases=f"{int(now) + 3600} {MAC} {HOST} tv *\n")
    box.write(*five(now - 60))
    assert set(box.signals(now)) == {("ids.many", HOST)}


def test_a_mac_counts_only_where_its_lease_is_now(tmp_path):
    now = time.time()
    box = Box(tmp_path, f'source = "{MAC}"', leases=f"{int(now) - 5} {MAC} {HOST} tv *\n")
    box.write(*five(now - 60))
    assert set(box.signals(now)) == {("ids.many", HOST)}


@pytest.mark.parametrize("cat, sig", [(TROJAN, "ET INFO x"), ("Attempted Administrator Privilege Gain", "ET POLICY x"),
                                      ("Detection of a Network Scan", "x"), ("a class nobody knows", "ET INFO x"),
                                      ("Potentially Bad Traffic", "ET MALWARE x")])
@pytest.mark.parametrize("sev", [1, 2])
def test_an_alert_of_any_other_class_is_never_left_out(tmp_path, cat, sig, sev):
    now = time.time()
    box = Box(tmp_path, ENTRY)
    box.write(*five(now - 60, cat=cat, sig=sig, sev=sev))
    got = set(box.signals(now))
    assert ("ids.many", HOST) in got and (("ids.severe", HOST) in got) == (sev == 1)
    assert "expected" not in box.ask("alerts", {"minutes": 10}, now)["suricata"]


def test_a_severe_alert_in_the_expected_flow_is_the_signal_it_always_was(tmp_path):
    now = time.time()
    box = Box(tmp_path, ENTRY)
    box.write(*five(now - 60), line(now - 30, 2900001, cat=TROJAN))
    got = box.signals(now)
    assert set(got) == {("ids.severe", HOST)} and got[("ids.severe", HOST)].facts["sids"] == [2900001]


def test_spreading_over_expected_flows_is_still_spreading(tmp_path):
    now = time.time()
    box = Box(tmp_path, f'source = "{HOST}"')
    box.write(*[line(now - 60, 2014000, dst=f"192.168.50.{i}") for i in range(10, 22)])
    got = box.signals(now)
    assert set(got) == {("ids.spread", HOST)} and got[("ids.spread", HOST)].facts["inside_targets"] == 12


def test_one_alert_of_a_rule_outside_the_flow_counts_the_rule(tmp_path):
    now = time.time()
    box = Box(tmp_path, ENTRY)
    box.write(*five(now - 60), *five(now - 50, dst="198.51.100.7"))
    assert set(box.signals(now)) == {("ids.many", HOST)}
    box.write(*five(now - 60), *five(now - 50, dst="198.51.100.7")[:4])
    assert box.signals(now) == {}


@pytest.mark.parametrize("sev", [1, 2, 3])
def test_the_answers_of_an_expected_flow_belong_to_it_for_both_ends(tmp_path, sev):
    """The packet goes from the server to the client: its source is the server, and the port that counts is the source's."""
    now = time.time()
    box = Box(tmp_path, f'source = "{HOST}"\ndestination = "{SERVER}"\nport = 443')
    back = dict(src=SERVER, dst=HOST, sport=443, dport=50000, way="to_client", sev=sev)
    box.write(*five(now - 60, **back))
    assert box.signals(now) == {}
    # the same packets in a connection the server opened to that port of the host's
    box.write(*five(now - 60, **back | {"way": "to_server"}))
    assert set(box.signals(now)) == {("ids.many", SERVER)}


def test_a_connection_from_outside_to_the_host_is_not_its_expected_flow(tmp_path):
    now = time.time()
    box = Box(tmp_path, f'source = "{HOST}"')
    box.write(*five(now - 60, src=OUT, dst=HOST, dport=51413))
    assert set(box.signals(now)) == {("ids.many", HOST)}


def test_the_severe_index_does_not_bring_an_expected_rule_back(tmp_path):
    """The index counts severity-1 alerts by the minute, so its rows at the window's start stand for alerts the read of the
    log leaves out."""
    end = (time.time() // 60) * 60 + 40
    box = Box(tmp_path, ENTRY, index=True)
    box.write(*five(end - 615), *five(end - 595))           # one minute, the window's start inside it
    out = box.helper(end)("suricata-window", "10", "any")[1]
    assert {r["count"] for r in out["rows"]} == {2}
    assert box.signals(end) == {}


def test_a_severe_rule_only_the_index_knows_of_counts(tmp_path):
    """The log was read to its start and yet the index holds alerts of the window that are not in it: none is vouched for."""
    end = (time.time() // 60) * 60 + 40
    box = Box(tmp_path, ENTRY, index=True)
    box.write(*five(end - 300))
    assert box.signals(end) == {}
    box.write(*five(end - 200)[:1])
    assert set(box.signals(end)) == {("ids.many", HOST)}


def test_a_cut_read_marks_no_rule_of_severity_1(tmp_path):
    now = time.time()
    box = Box(tmp_path, ENTRY)
    box.write(*five(now - 400), *five(now - 60), *[line(now - 30, 2015000 + i, cat=MISC, sev=3) for i in range(3)])
    seen = priv._expected(box.cfg, Paths(box.root), None)
    whole = suricata_alerts.window(10, None, eve=box.eve, now=now, index=None, seen=seen)
    assert len(whole["expected"][0]["sids"]) == 8
    seen = priv._expected(box.cfg, Paths(box.root), None)
    size = box.eve.stat().st_size
    cut = suricata_alerts.window(10, None, eve=box.eve, now=now, budget=size // 2, index=None, seen=seen)
    assert not cut["complete"] and cut["expected"] == [{"address": HOST, "sids": [2015000, 2015001, 2015002]}]


def test_the_signals_time_is_that_of_the_alerts_that_count(tmp_path):
    now = time.time()
    box = Box(tmp_path, ENTRY)
    other = five(now - 300, dst="198.51.100.7")
    more = [line(now - 5, 2015000, cat=MISC, sev=3)]
    box.write(*other, *more)
    s = box.signals(now)[("ids.many", HOST)]
    assert s.at == int(now - 300 + 0.4) and s.facts["distinct_sids"] == 5


def test_host_view_marks_the_alerts_and_the_rules(tmp_path):
    now = time.time()
    box = Box(tmp_path, ENTRY)
    box.write(line(now - 60, 2014000), line(now - 50, 2014001), line(now - 40, 2014001, dst="198.51.100.7"),
              line(now - 30, 2900001, cat=TROJAN))
    ctx = mcp.Context(running_text=lambda: box.text, priv=box.helper(now), sys_root=box.root)
    out = mcp._host_alerts(mcp._Host(ctx, box.cfg, HOST), 15)
    assert {r["sid"]: r.get("expected") for r in out["by_sid"]} == {2014000: True, 2014001: None, 2900001: None}
    assert [(r["sid"], r["peer"], r.get("expected")) for r in out["rows"]] == [
        (2900001, OUT, None), (2014001, "198.51.100.7", None), (2014001, OUT, True), (2014000, OUT, True)]
    assert out["count"] == 4                    # nothing is taken away


def test_a_read_about_one_address_vouches_for_no_other(tmp_path):
    now = time.time()
    box = Box(tmp_path, f'source = "{HOST}"')
    box.write(*five(now - 60, dst=SERVER), *five(now - 50, src="192.168.40.137", dst=SERVER))
    listed = lambda **kw: box.ask("alerts", {"minutes": 10, **kw}, now)["suricata"]["expected"]    # noqa: E731
    assert [e["address"] for e in listed()] == [HOST]
    assert [e["address"] for e in listed(host=HOST)] == [HOST]


@pytest.mark.parametrize("odd", ["[443]", '{"a": 1}', '"443"', "true", "null"])
def test_a_port_of_any_shape_is_no_port(tmp_path, odd):
    now = time.time()
    for name, entry, found in (("a", f'source = "{HOST}"', set()), ("b", ENTRY, {("ids.many", HOST)})):
        (tmp_path / name).mkdir()
        box = Box(tmp_path / name, entry)
        box.write(*[x.replace('"dest_port":443', f'"dest_port":{odd}') for x in five(now - 60)])
        assert set(box.signals(now)) == found


def test_without_an_entry_the_answers_have_no_new_key(tmp_path):
    now = time.time()
    box = Box(tmp_path)
    box.write(*five(now - 60))
    assert priv._expected(box.cfg, Paths(box.root), None) is None
    assert "expected" not in box.helper(now)("suricata-window", "10", "any")[1]
    assert "expected" not in json.dumps(box.ask("alerts", {"minutes": 10}, now)["suricata"])


def test_a_fault_in_the_matching_never_costs_the_alerts(tmp_path, monkeypatch):
    box = Box(tmp_path, ENTRY)
    monkeypatch.setattr(expected, "Seen", lambda *a: 1 / 0)
    assert priv._expected(box.cfg, Paths(box.root), None) is None


def test_the_helper_and_the_agent_call_the_same_classes_weak():
    """The packages share no code, so each has the lists; a class only one of them knows would leave a rule marked that counts."""
    assert (expected.INFO_CATEGORIES, expected.INFO_PREFIXES, expected.ATTACK_WORDS) == \
        (signals.INFO_CATEGORIES, signals.INFO_PREFIXES, signals.ATTACK_WORDS)
    for cat in (*signals.INFO_CATEGORIES, *signals.ATTACK_WORDS, "", None, "x", "Potentially Bad Traffic", "  MISC   activity"):
        for sig in ("ET INFO x", "ET POLICY x", "ET MALWARE x", "", None):
            assert expected.weak(cat, sig) == signals.informational({"category": cat, "signature": sig}), (cat, sig)
