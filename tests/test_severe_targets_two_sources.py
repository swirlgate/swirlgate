"""`ids.severe` takes its `targets` from the firewall's per-source view, which pairs each source with its own
severe destinations. A rule's row alone names targets only when it has a single source, so a second inside host
sending the same severe rule within the window would leave both without targets and the rule for attacks on
protected hosts silent while the model is busy. Runs eve.json -> the helper -> the MCP `alerts` tool -> the agent's
signals -> its book -> the rule."""
import json
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest

from swirlgate import mcp
from swirlgate.addons import suricata_alerts
from swirlagent import incidents, signals
from swirlagent.calibration import Owner
from swirlagent.pipeline import Pipeline
from tests.agent.pipeline_fakes import MS, Chan, Scripted
from tests.conftest import EXAMPLE

FIRST, SECOND = "192.168.40.136", "192.168.40.134"   # test values in the example's `home` network, no real device
PROTECTED, OTHER = "192.168.40.131", "192.168.40.150"
MAC_SECOND = "02:00:5e:00:53:86"
SHELLSHOCK = 2019232


def line(at, src, dst, sid=SHELLSHOCK, sev=1):
    return json.dumps({"timestamp": datetime.fromtimestamp(at, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f%z"),
                       "event_type": "alert", "src_ip": src, "dest_ip": dst, "proto": "TCP",
                       "alert": {"signature": "x", "signature_id": sid, "severity": sev, "category": "c",
                                 "action": "allowed"}}, separators=(",", ":"))


def read(eve: Path, now: float, minutes=1):
    def priv(verb, *args, input=None):
        if verb != "suricata-window":
            return 2, {}
        m, h = suricata_alerts.window_args(list(args))
        return 0, suricata_alerts.window(m, h, eve=eve, now=now)
    text = EXAMPLE.read_text()
    ctx = mcp.Context(running_text=lambda: text, priv=priv, sys_root=Path("/"))
    return next(t for t in mcp.TOOLS if t.name == "alerts").run(ctx, {"minutes": minutes})


def two_rounds(tmp_path, first_lines, second_lines, now):
    eve = tmp_path / "eve.json"
    eve.write_text("\n".join(first_lines) + "\n")
    state = signals.SignalState()
    prev = signals.Poll(now - 10, "defense", {"alerts": read(eve, now - 10)})
    first = signals.evaluate(None, prev, state)
    with open(eve, "a") as f:
        f.write("\n".join(second_lines) + "\n")
    cur = signals.Poll(now, "defense", {"alerts": read(eve, now)})
    return first, signals.evaluate(prev, cur, state), cur


def severe_of(found, host):
    return next(s for s in found if s.code == "ids.severe" and s.host == host)


def test_a_second_source_of_the_same_rule_keeps_its_own_victims(tmp_path):
    now = time.time()
    first, second, cur = two_rounds(tmp_path, [line(now - 41, FIRST, OTHER)],
                                    [line(now - 2, SECOND, PROTECTED)] + [line(now - 1, SECOND, PROTECTED)], now)
    assert severe_of(first, FIRST).facts["targets"] == [OTHER]
    s = severe_of(second, SECOND)
    assert s.facts["targets"] == [PROTECTED] and s.facts["count"] == 2           # its own count, not the row's 3
    assert not any(x.code == "ids.severe" and x.host == FIRST for x in second)    # FIRST sent nothing new
    row = next(r for r in cur.results["alerts"]["suricata"]["sources"] if r["src"] == SECOND)
    assert row["severe"] == [{"sid": SHELLSHOCK, "count": 2, "inside_dst_list": [PROTECTED]}]


def test_a_second_source_41_s_later_at_a_protected_host_makes_the_rule_act_while_the_model_is_busy(tmp_path):
    """FIRST's Shellshock 41 s before SECOND's at the protected host: the rule isolates SECOND without a model
    verdict."""
    now = time.time()
    _, found, _ = two_rounds(tmp_path, [line(now - 41, FIRST, OTHER)], [line(now - 1, SECOND, PROTECTED)], now)
    book = incidents.Book()
    due = book.add(found, now)
    inc = next(i for i in due if i.host == SECOND)
    ms = MS(Scripted(), True, "act")
    ms.owner = Owner.from_config({"protected": [PROTECTED]})
    p = Pipeline(ms, book=book, save=False)
    ch = Chan({"leases": {"leases": [{"mac": MAC_SECOND, "ip": SECOND, "hostname": "x"}],
                          "untrusted": ["leases[].hostname"]},
               "actions": {"live": []}, "isolate_device": {"id": 39}})
    p._rules(ch, inc, "defense", now, "the model was busy with another incident for 15 s")
    assert ch.told("isolate_device") == [{"mac": MAC_SECOND, "minutes": 30,
                                          "reason": f"{inc.id}: rule: severe IDS alerts at a protected host; "
                                                    "no model verdict"}]


def test_the_first_source_is_not_given_the_second_ones_victim(tmp_path):
    now = time.time()
    _, found, _ = two_rounds(tmp_path, [], [line(now - 3, FIRST, OTHER), line(now - 2, SECOND, PROTECTED)], now)
    assert severe_of(found, FIRST).facts["targets"] == [OTHER]
    assert severe_of(found, SECOND).facts["targets"] == [PROTECTED]


@pytest.mark.parametrize("n", [4, 6])
def test_more_sources_than_a_rows_top_three_each_get_ids_severe(tmp_path, n):
    """A worm on several devices: each source, not only the row's top three, opens its incident."""
    now = time.time()
    hosts = [f"192.168.40.{60 + k}" for k in range(n)]
    _, found, _ = two_rounds(tmp_path, [], [line(now - 5 + k * 0.1, h, PROTECTED) for k, h in enumerate(hosts)], now)
    assert sorted(s.host for s in found if s.code == "ids.severe") == sorted(hosts)
    assert all(severe_of(found, h).facts["targets"] == [PROTECTED] for h in hosts)


def test_an_older_firewall_without_the_pairing_keeps_the_single_source_rule():
    poll = {"suricata": {"available": True, "by_sid": [
        {"sid": SHELLSHOCK, "count": 2, "severity": 1, "top_src": [{"address": FIRST, "count": 1},
                                                                  {"address": SECOND, "count": 1}],
         "top_dst": [{"address": PROTECTED, "count": 2}]}]}, "minutes": 1}
    found = signals.evaluate(None, signals.Poll(0.0, "defense", {"alerts": poll}), signals.SignalState())
    assert {s.host for s in found if s.code == "ids.severe"} == {FIRST, SECOND}
    assert all("targets" not in s.facts for s in found if s.code == "ids.severe")    # not certain: no targets


def test_a_later_severe_alert_at_another_host_does_not_drop_the_protected_target_of_the_incident():
    from swirlagent.signals import Signal
    book = incidents.Book()
    book.add([Signal("ids.severe", SECOND, 5, {"sids": [SHELLSHOCK], "count": 1, "targets": [PROTECTED]})], 0.0)
    book.add([Signal("ids.severe", SECOND, 5, {"sids": [SHELLSHOCK, 2100498], "count": 3, "targets": [OTHER]})], 10.0)
    [inc] = book.incidents.values()
    [sig] = [s for s in inc.signals if s.code == "ids.severe"]
    assert sig.facts["targets"] == [OTHER, PROTECTED] and sig.facts["count"] == 3
