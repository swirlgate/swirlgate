"""The rule for attacks on protected hosts, in exact setups.

From a mode without `devices` (the brain guide's example grants: management = health, config, alerts,
notify, maintain) the rule raises defense, then reads the leases and isolates the attacker's MAC; it never
reports "The MAC of <host> is not known" while the attacker has a lease. Covered: an absent model, a hung
one (another incident's triage holds it: the watch's rules), a slow one (the incident's own triage past
RULE_WAIT_S).

When another inside host sends the same severe SID within the window, the `by_sid` row has two sources;
the rule then takes the attacker's targets from the firewall's `sources[].severe`. Covered: A's decoy
first and the attacker's alert at the protected host second, through eve.json -> the helper -> the MCP
`alerts` tool -> the agent's watch round.

The firewall's side is a fake that keeps the grants per mode as the firewall does (a tool not granted is neither
listed nor answered) and answers `alerts` from the real tool."""
import json
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest

from swirlgate import mcp
from swirlgate.addons import suricata_alerts
from swirlagent import incidents, signals
from swirlagent.calibration import Owner
from swirlagent.channel import ToolRefused
from swirlagent.pipeline import Pipeline
from tests.agent.pipeline_fakes import MS, Scripted
from tests.conftest import EXAMPLE

ATTACKER, ATTACKER_MAC = "192.168.30.181", "02:00:5e:00:53:b4"
DECOY, DECOY_VICTIM = "192.168.30.72", "192.168.40.150"
PROTECTED = "192.168.40.131"
SID, OTHER_SID = 2014520, 2019232

GROUPS = {"health": ["doctor"], "config": [], "alerts": ["alerts"], "notify": ["notify", "report"],
          "maintain": ["mode_set"], "devices": ["leases", "neighbours"], "isolate": ["isolate_device", "actions",
                                                                                     "action_release"],
          "block": ["block_ip"]}
GUIDE = {"management": ["health", "config", "alerts", "notify", "maintain"],
         "monitoring": ["health", "config", "alerts", "notify", "maintain", "devices", "dns", "traffic"],
         "defense": ["health", "config", "alerts", "notify", "maintain", "devices", "dns", "traffic", "block",
                     "isolate"]}
WITH_DEVICES = {**GUIDE, "management": GUIDE["management"] + ["devices"]}


class Firewall:
    """The brain's view of the firewall: tools by the mode's grants, `mode_set` moves the mode, `isolate_device`
    and `notify` recorded, `leases` answers the attacker's lease, `alerts` from `answer` (the real tool) when set."""

    def __init__(self, grants=GUIDE, mode="management", answer=None):
        self.grants, self.mode, self.answer, self.calls = grants, mode, answer, []

    def names(self):
        return {n for g in self.grants[self.mode] for n in GROUPS.get(g, [])}

    def tools(self):
        return [{"name": n, "description": n, "schema": {"type": "object"}} for n in sorted(self.names())]

    def call(self, tool, args=None):
        self.calls.append((tool, args))
        if tool not in self.names() and tool not in ("heartbeat", "brain_config"):
            raise ToolRefused(f"{tool} is not granted in {self.mode} mode")
        if tool == "mode_set":
            self.mode = args["mode"]
            return {"ok": True, "mode": self.mode}
        if tool == "leases":
            return {"leases": [{"mac": ATTACKER_MAC, "ip": ATTACKER, "hostname": "camera"}],
                    "untrusted": ["leases[].hostname"]}
        if tool == "neighbours":
            return {"neighbours": []}
        if tool == "actions":
            return {"live": [], "recent": []}
        if tool == "isolate_device":
            return {"id": 54}
        if tool == "alerts" and self.answer is not None:
            return self.answer()
        return {"ok": True}

    def told(self, tool):
        return [a for t, a in self.calls if t == tool]


def line(at, src, dst, sid=SID):
    return json.dumps({"timestamp": datetime.fromtimestamp(at, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f%z"),
                       "event_type": "alert", "src_ip": src, "dest_ip": dst, "proto": "TCP",
                       "alert": {"signature": "x", "signature_id": sid, "severity": 1, "category": "c",
                                 "action": "allowed"}}, separators=(",", ":"))


def alerts_of(eve: Path, now: float, minutes=1):
    def priv(verb, *args, input=None):
        if verb != "suricata-window":
            return 2, {}
        m, h = suricata_alerts.window_args(list(args))
        return 0, suricata_alerts.window(m, h, eve=eve, now=now)
    text = EXAMPLE.read_text()
    ctx = mcp.Context(running_text=lambda: text, priv=priv, sys_root=Path("/"))
    return next(t for t in mcp.TOOLS if t.name == "alerts").run(ctx, {"minutes": minutes})


def attack_incident(now, sid=SID):
    book = incidents.Book()
    [inc] = book.add([signals.Signal("ids.severe", ATTACKER, 5, {"sids": [sid], "count": 3, "targets": [PROTECTED]})],
                     now)
    return book, inc


def pipeline(book, model=None):
    ms = MS(model, True, "act")
    ms.owner = Owner.from_config({"protected": [PROTECTED]})
    return Pipeline(ms, book=book, save=False)


def isolated(fw):
    return [a["mac"] for a in fw.told("isolate_device")]


def no_unknown_mac(fw):
    return not any("not known" in (n.get("text") or "") for n in fw.told("notify"))



def test_absent_model_guide_grants_the_rule_raises_defense_and_isolates_the_leased_mac():
    now = time.time()
    book, inc = attack_incident(now)
    fw = Firewall()
    after = pipeline(book)._one(fw, inc, "management", now)
    assert after == "defense" and fw.told("mode_set")[0]["mode"] == "defense"
    assert isolated(fw) == [ATTACKER_MAC] and no_unknown_mac(fw)


@pytest.mark.parametrize("cause", ["the model was busy with incident 20250101-001 for 30 s",      # hung (another's)
                                   "the model had not answered after 47 s"])                     # slow (its own)
def test_hung_and_slow_model_guide_grants_the_rule_isolates_the_leased_mac(cause):
    now = time.time()
    book, inc = attack_incident(now)
    fw = Firewall()
    p = pipeline(book, Scripted())
    mode, _ = p._rules(fw, inc, "management", now, cause)
    assert mode == "defense" and isolated(fw) == [ATTACKER_MAC] and no_unknown_mac(fw)
    [urgent] = [n for n in fw.told("notify") if n["severity"] == "urgent"]
    assert cause in urgent["text"] and ATTACKER_MAC in urgent["text"]


def test_hung_model_through_the_watch_round(tmp_path):
    """Incident A holds the model; the attack on the protected host comes in the watch's poll."""
    now = time.time()
    eve = tmp_path / "eve.json"
    eve.write_text(line(now - 40, DECOY, "203.0.113.150", OTHER_SID) + "\n")
    book = incidents.Book()
    fw = Firewall(answer=lambda: alerts_of(eve, now))
    p = pipeline(book, Scripted())
    prev = signals.Poll(now - 15, "management", {"alerts": alerts_of(eve, now - 15)})
    [a] = book.add(signals.evaluate(None, prev, p.state), now - 15)
    with open(eve, "a") as f:
        f.write(line(now - 2, ATTACKER, PROTECTED) + "\n")
    cur = signals.Poll(now, "management", {"alerts": alerts_of(eve, now)})
    p.watch = lambda channel: (prev, cur)
    p._round_mode = "management"
    p._interim(fw, a, 30.0)
    assert isolated(fw) == [ATTACKER_MAC] and no_unknown_mac(fw)
    assert fw.mode == "defense"


def test_the_result_is_the_same_with_devices_granted():
    now = time.time()
    book, inc = attack_incident(now)
    fw = Firewall(WITH_DEVICES)
    pipeline(book)._one(fw, inc, "management", now)
    assert isolated(fw) == [ATTACKER_MAC]



@pytest.mark.parametrize("grants", [GUIDE, WITH_DEVICES], ids=["guide-grants", "with-devices"])
def test_a_decoy_of_the_same_sid_from_another_inside_host_does_not_blind_the_rule(tmp_path, grants):
    """A's alerts and the attack use the same SID while A's triage holds the model: the attacker's own
    severe destinations come from `sources[].severe`, so the decoy's two-source row does not hide them."""
    now = time.time()
    eve = tmp_path / "eve.json"
    eve.write_text("".join(line(now - 50 + k, DECOY, DECOY_VICTIM) + "\n" for k in range(5)))
    book = incidents.Book()
    fw = Firewall(grants, answer=lambda: alerts_of(eve, now))
    p = pipeline(book, Scripted())
    prev = signals.Poll(now - 15, "management", {"alerts": alerts_of(eve, now - 15)})
    [a] = [i for i in book.add(signals.evaluate(None, prev, p.state), now - 15) if i.host == DECOY]
    with open(eve, "a") as f:
        f.write("".join(line(now - 3 + k * 0.5, ATTACKER, PROTECTED) + "\n" for k in range(3)))
    cur = signals.Poll(now, "management", {"alerts": alerts_of(eve, now)})
    row = next(r for r in cur.results["alerts"]["suricata"]["by_sid"] if r["sid"] == SID)
    assert {x["address"] for x in row["top_src"]} == {DECOY, ATTACKER}           # the two-source row
    p.watch = lambda channel: (prev, cur)
    p._round_mode = "management"
    p._interim(fw, a, 30.0)
    assert isolated(fw) == [ATTACKER_MAC]
    assert DECOY_VICTIM not in json.dumps(fw.told("isolate_device"))
