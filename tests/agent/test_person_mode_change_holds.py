"""What the agent does after a person lowered the mode, and what its messages say was or was not done. Addresses
and MACs are invented.

- After a person lowered the mode, a re-look at an older incident (nothing new from its attacker) neither raises
  defense again nor repeats its urgent; nor does a fresh agent after a re-pair, with evidence still in the
  10-minute window.
- "NOT isolated <MAC> … a person should isolate it" is not said for a MAC the rule already isolated.
- A real/urgent verdict that proposes nothing (shadow mode) leads with what was not done.
- A late verdict's isolate that names the incident's static host by its address is carried out on the device
  behind it.
- The protected-host rule of a new incident does not wait behind the round's triage of an older one.
- A static host with no MAC on the box: the message says plainly why (and that the firewall's probe got no answer)."""
import time

import pytest
from pipeline_fakes import ANSWER, MS, TOOLS, Chan, Scripted, alerts, poll, spread

from swirlagent import incidents, reports, signals, verdicts
from swirlagent.calibration import Owner
from swirlagent.channel import ToolRefused
from swirlagent.pipeline import Pipeline
from swirlagent.signals import Poll, Signal

NOW = 1_795_000_000.0
SRC, DST = "192.168.10.140", "192.168.10.131"
MAC = "02:00:5e:00:53:8c"
LEASES = {"leases": [{"mac": MAC, "ip": SRC, "hostname": "x"}], "untrusted": ["leases[].hostname"]}
ISOLATE = [{"kind": "isolate_device", "target": MAC, "minutes": 30, "reason": "it attacked the protected host"}]
URGENT = {**ANSWER, "summary": "Real and urgent: isolate it.", "mode": "defense", "actions": ISOLATE}
GRANTS = {"management": {"alerts", "doctor", "report", "notify", "mode_set"},
          "monitoring": {"alerts", "doctor", "report", "notify", "mode_set", "leases", "actions"},
          "defense": {t["name"] for t in TOOLS} | {"neighbours"}}


def iso(t):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))


@pytest.fixture(autouse=True)
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))
    reports.reset()
    yield
    reports.reset()


class Firewall(Chan):
    """The firewall's mode with who set it and since when (as `mode_get` answers), the default grants, `mode_set` up
    to `may_enter` (a change by the brain is `by: brain:test`)."""

    def __init__(self, mode="monitoring", by="admin", since=NOW - 60, may_enter="defense", results=None):
        super().__init__({"leases": LEASES, "actions": {"live": []}, "isolate_device": {"id": 91}, **(results or {})})
        self.mode, self.by, self.since, self.may_enter = mode, by, since, may_enter

    def tools(self):
        return [{"name": n, "description": n, "schema": {"type": "object"}} for n in sorted(GRANTS[self.mode])]

    def call(self, tool, args=None):
        if tool == "mode_get":
            self.calls.append((tool, args))
            return {"mode": self.mode, "by": self.by, "since": iso(self.since)}
        if tool == "mode_set":
            self.calls.append((tool, args))
            order = ("management", "monitoring", "defense")
            if order.index(args["mode"]) > order.index(self.may_enter):
                raise ToolRefused(f"the brain may not enter {args['mode']}: on its own it may go up to {self.may_enter}")
            self.mode, self.by, self.since = args["mode"], "brain:test", NOW
            return {"mode": self.mode}
        if tool in ("isolate_device", "leases", "actions", "neighbours") and tool not in GRANTS[self.mode]:
            self.calls.append((tool, args))
            raise ToolRefused(f"tool '{tool}' needs the group 'x', which the {self.mode} mode does not grant")
        return super().call(tool, args)


def owner_ms(model, protected=(DST,)):
    ms = MS(model, True, "act")
    ms.owner = Owner.from_config({"protected": list(protected)})
    return ms


def urgent(ch):
    return [n for n in ch.told("notify") if n["severity"] == "urgent"]


def severe(host=SRC, at=None):
    return Signal("ids.severe", host, 5, {"sids": [2019232], "count": 1, "targets": [DST]}, at=at)


def quiet_poll(at, mode):
    return Poll(at, mode, {}, frozenset())


# --- after a person's lowering -------------------------------------------------------------------------------------------------------

def told_before(book, at):
    """An incident whose rule acted and told the owner, isolated by the rule and released by a person since."""
    [inc] = book.add([severe(at=at)], at)
    inc.protected_rule, inc.urgent_told, inc.defense = True, True, True
    inc.acted = [{"id": 103, "kind": "isolate_device", "target": MAC, "minutes": 30, "at": at, "by": "calibration",
                  "released": True, "person": True}]
    return inc


def test_an_old_incident_after_a_persons_lowering_raises_nothing_and_repeats_no_urgent():
    """Isolated by the rule, released, then the admin lowered defense to monitoring: the re-look 35 s later must not
    raise defense again nor send its urgent again, because the attacker sent nothing new."""
    book = incidents.Book()
    inc = told_before(book, NOW - 400)
    inc.acted[0].update(released=False, person=False)    # (the release's own hold is in the decision table; here the lowering)
    p = Pipeline(owner_ms(Scripted(URGENT)), book=book, save=False)
    ch = Firewall("monitoring", by="admin", since=NOW - 30)
    p.on_poll(ch, quiet_poll(NOW - 10, "monitoring"), quiet_poll(NOW, "monitoring"))
    assert inc.verdict and inc.verdict.get("verdict") == "real"              # it was looked at
    assert ch.told("mode_set") == [] and ch.mode == "monitoring"           # nothing raised against the person
    assert ch.told("isolate_device") == [] and urgent(ch) == []            # and no urgent again
    bodies = " ".join(r["body"] for r in ch.told("report"))
    assert "not raised: a person set the mode to monitoring after this incident's last evidence" in bodies


def test_new_evidence_after_the_lowering_still_raises_defense_the_decision_stands():
    book = incidents.Book()
    inc = told_before(book, NOW - 400)
    book.add([severe(at=NOW - 5)], NOW)                                     # the attacker again, after the lowering
    inc.triaged_score, inc.acted = None, []          # (a release with its time: test_release_then_new_attack.py)
    p = Pipeline(owner_ms(Scripted(URGENT)), book=book, save=False)
    ch = Firewall("monitoring", by="admin", since=NOW - 30)
    p.on_poll(ch, quiet_poll(NOW - 10, "monitoring"), quiet_poll(NOW, "monitoring"))
    assert [a["mode"] for a in ch.told("mode_set")][:1] == ["defense"] and ch.mode == "defense"
    assert [x["mac"] for x in ch.told("isolate_device")] == [MAC]


def test_the_brains_own_mode_change_holds_nothing():
    book = incidents.Book()
    inc = told_before(book, NOW - 400)
    inc.acted[0].update(released=False, person=False)    # (a release with nothing newer holds by itself: the decision table)
    p = Pipeline(owner_ms(Scripted(URGENT)), book=book, save=False)
    ch = Firewall("monitoring", by="brain:test", since=NOW - 30)            # the brain left defense itself
    p.on_poll(ch, quiet_poll(NOW - 10, "monitoring"), quiet_poll(NOW, "monitoring"))
    assert ch.mode == "defense" and inc.id


def test_a_fresh_agent_after_a_pairing_does_not_act_on_evidence_from_before_it():
    """Right after a re-pair, the new agent's first poll sees an attack still in the 10-minute window: it is not new,
    and the protected-host rule does not raise management -> defense. The firewall's alert time (sources[].last_at)
    is before the pairing (mode_get's `since`, `by` swirlgate)."""
    st = signals.SignalState()
    res = alerts([(2019232, 1, SRC, DST)])
    res["suricata"]["sources"] = [{"src": SRC, "inside": True, "sids": [2019232], "inside_dsts": 1,
                                   "inside_dst_list": [DST], "last_at": int(NOW - 240),
                                   "severe": [{"sid": 2019232, "count": 1, "inside_dst_list": [DST]}]}]
    cur = poll(NOW, "management", res)
    found = signals.evaluate(None, cur, st)
    sev = [s for s in found if s.code == "ids.severe"]
    assert sev and sev[0].at == NOW - 240                                   # the evidence's own time
    book = incidents.Book()
    p = Pipeline(owner_ms(Scripted({**ANSWER, "mode": "defense", "actions": []})), book=book, save=False)
    ch = Firewall("management", by="swirlgate", since=NOW - 120)            # paired two minutes ago
    p.on_poll(ch, None, cur)
    [inc] = [i for i in book.incidents.values() if i.host == SRC]
    assert inc.evidence_at == NOW - 240
    assert ch.told("mode_set") == [] and ch.mode == "management"
    heads = [n["title"] for n in urgent(ch)]
    assert len(heads) == 1 and "NOT isolated" in heads[0]
    assert "old evidence does not raise the mode again" in urgent(ch)[0]["text"]


def test_evidence_time_and_the_urgent_flag_are_kept_in_the_book(tmp_path):
    book = incidents.Book()
    [inc] = book.add([severe(at=NOW - 30)], NOW)
    inc.urgent_told = True
    path = tmp_path / "incidents.json"
    book.save(path)
    again = incidents.Book.load(path).incidents[inc.id]
    assert again.evidence_at == NOW - 30 and again.urgent_told is True
    [late] = incidents.Book().add([severe(at=NOW + 3600)], NOW)            # a clock far ahead: the poll's time
    assert late.evidence_at == NOW


def test_zeek_scans_carry_their_newest_minute():
    res = {"available": True, "window_s": 600, "origins": [{"origin": SRC, "responders": 12, "ports": 30,
                                                            "max_responder_ports": 30, "conns": 400, "failed": 380,
                                                            "top_responders": [DST], "last_at": int(NOW - 90)}]}
    out = signals.evaluate(None, Poll(NOW, "monitoring", {"scans": res}, frozenset()), signals.SignalState())
    [scan] = [s for s in out if s.code == "zeek.scan"]
    assert scan.at == NOW - 90


# --- a MAC the rule already isolated --------------------------------------------------------------------------------------------------------

def test_a_verdict_held_by_the_mode_says_the_rules_isolate_is_done_not_that_a_person_should_do_it():
    """The rule isolated the MAC (action 99); the verdict comes just after the may_enter apply lowered the mode, and
    must not say "NOT isolated <MAC> — a person should isolate it"."""
    book = incidents.Book()
    [inc] = book.add([severe(at=NOW - 20)], NOW - 20)
    inc.protected_rule = True
    inc.acted = [{"id": 99, "kind": "isolate_device", "target": MAC, "minutes": 30, "at": NOW - 15,
                  "by": "calibration", "released": False}]
    p = Pipeline(owner_ms(Scripted(URGENT)), book=book, save=False)
    ch = Firewall("monitoring", by="swirlgate", since=NOW - 1, may_enter="monitoring")   # shadow mode, just applied
    p.on_poll(ch, quiet_poll(NOW - 10, "monitoring"), quiet_poll(NOW, "monitoring"))
    assert not any("NOT isolated" in n["title"] for n in ch.told("notify"))
    texts = " ".join(n["text"] for n in ch.told("notify")) + " ".join(r["body"] for r in ch.told("report"))
    assert f"Done: isolated {MAC} for 30 min (action 99), by the rule, before this verdict" in texts
    assert not [e for e in inc.not_done if e["why"].startswith("the mode is")]   # no second look owed for it


# --- a verdict that proposes nothing -------------------------------------------------------------------------------------------------------

def test_shadow_mode_a_real_urgent_verdict_that_proposes_nothing_leads_with_what_was_not_done():
    """Management, may_enter monitoring; the model keeps to it (mode monitoring, no action)."""
    book = incidents.Book()
    book.add([Signal("ids.spread", SRC, 5, {"inside_targets": 10, "targets": []}, at=NOW - 5)], NOW)
    answer = {**ANSWER, "mode": "monitoring", "actions": []}
    p = Pipeline(owner_ms(Scripted(answer), protected=()), book=book, save=False)
    ch = Firewall("management", by="swirlgate", since=NOW - 3600, may_enter="monitoring")
    p.on_poll(ch, quiet_poll(NOW - 10, "management"), quiet_poll(NOW, "management"))
    [n] = urgent(ch)
    assert n["title"].startswith(f"Incident ") and f"NOT isolated {SRC}: the mode is monitoring, where the brain " \
        "may not act — a person should isolate it" in n["title"] + n["text"]
    assert n["device"] == SRC                                               # the firewall names its MAC


def test_a_verdict_that_proposes_nothing_says_so_first_in_defense():
    book = incidents.Book()
    [inc] = book.add([Signal("ids.spread", SRC, 5, {"inside_targets": 10, "targets": []})], NOW)
    ch = Firewall("defense", by="admin", since=NOW - 3600)
    p = Pipeline(owner_ms(Scripted({**ANSWER, "mode": "stay", "actions": []}), protected=()), book=book, save=False)
    p.defense.last_mode, p.defense.entered_at, p.defense.renewed_at = "defense", NOW - 60, NOW - 60
    p._one(ch, inc, "defense", NOW)
    [n] = urgent(ch)
    assert n["text"].startswith(f"NOT isolated {SRC}: the brain's verdict proposed no action — a person should "
                                "isolate it")


def test_a_warn_verdict_is_not_turned_into_an_urgent():
    book = incidents.Book()
    [inc] = book.add([Signal("ids.spread", SRC, 5, {"inside_targets": 10, "targets": []})], NOW)
    ch = Firewall("management", by="swirlgate", since=NOW - 3600, may_enter="monitoring")
    p = Pipeline(owner_ms(Scripted({**ANSWER, "severity": "warn", "mode": "stay", "actions": []}), protected=()),
                 book=book, save=False)
    p._one(ch, inc, "management", NOW)
    assert urgent(ch) == [] and not any("NOT isolated" in n["title"] for n in ch.told("notify"))


# --- a static host named by its address -------------------------------------------------------------------------------------------------------

def test_a_verdict_that_names_its_static_host_by_address_isolates_the_device_behind_it():
    """Opened in management (no leases), the late verdict in defense asks to isolate the attacker by its address:
    the agent does not refuse its own incident's host, the neighbour table ties the address to one MAC."""
    book = incidents.Book()
    [inc] = book.add([severe(at=NOW - 30)], NOW - 30)
    by_address = {**URGENT, "actions": [{"kind": "isolate_device", "target": SRC, "minutes": 30, "reason": "x"}]}
    ch = Firewall("defense", by="brain:test", since=NOW - 100,
                  results={"leases": {"leases": [], "untrusted": []},
                           "neighbours": {"neighbours": [{"address": SRC, "mac": MAC, "network": "home",
                                                          "state": "reachable"}]}})
    p = Pipeline(owner_ms(Scripted(by_address), protected=()), book=book, save=False)
    p.defense.last_mode, p.defense.entered_at, p.defense.renewed_at = "defense", NOW - 100, NOW - 100
    p._one(ch, inc, "defense", NOW)
    assert [x["mac"] for x in ch.told("isolate_device")] == [MAC]
    assert not any("not a device this incident saw" in n["text"] for n in ch.told("notify"))


# --- the protected-host rule comes first -------------------------------------------------------------------------------------------------------

def test_the_protected_host_rule_of_every_incident_acts_before_the_rounds_first_model_call():
    """A new incident opened at the round and the round first triages an older one: the rule for the new incident
    runs first, for all of the round's incidents, not 20 s later from the watch."""
    order = []

    class Model(Scripted):
        def chat(self, *a, **k):
            order.append("model")
            return super().chat(*a, **k)
    book = incidents.Book()
    book.add([Signal("ids.spread", "192.168.10.77", 5, {"inside_targets": 10, "targets": []})], NOW - 200)
    book.add([severe(at=NOW - 5)], NOW)
    p = Pipeline(owner_ms(Model({**ANSWER, "severity": "warn", "mode": "stay"})), book=book, save=False)
    ch = Firewall("management", by="swirlgate", since=NOW - 3600)
    real = ch.call
    ch.call = lambda tool, args=None: (order.append(tool) if tool in ("isolate_device", "mode_set") else None) \
        or real(tool, args)
    p.on_poll(ch, quiet_poll(NOW - 10, "management"), quiet_poll(NOW, "management"))
    assert "isolate_device" in order and order.index("isolate_device") < order.index("model")


# --- a host with no MAC -------------------------------------------------------------------------------------------------------

def test_a_host_with_no_mac_anywhere_is_not_isolated_and_the_message_says_why_first():
    book = incidents.Book()
    [inc] = book.add([severe(at=NOW - 5)], NOW)
    ch = Firewall("defense", by="admin", since=NOW - 600,
                  results={"leases": {"leases": [], "untrusted": []},
                           "neighbours": {"neighbours": [], "truncated": False, "probed": True}})
    p = Pipeline(owner_ms(None), book=book, save=False)
    p.defense.last_mode, p.defense.entered_at, p.defense.renewed_at = "defense", NOW - 600, NOW - 600
    p._one(ch, inc, "defense", NOW)
    [n] = urgent(ch)
    assert n["title"].startswith(f"Incident {inc.id}: NOT isolated {SRC}: the rule could not act: its MAC is not known")
    assert "and it did not answer the firewall's ARP probe" in n["text"].split("\n")[0]
    assert "acted on" not in n["title"] and ch.told("isolate_device") == []
