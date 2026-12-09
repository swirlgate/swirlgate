"""The firewall's tester / protected refusal is kept (`fw_spared`): it
survives every later judgement and a restart, and only a removal of the host from that list clears it; a protected
host added as a source: nothing against it, no raise, a warn. Addresses and MACs are invented."""
from __future__ import annotations

import pytest
from pipeline_fakes import Scripted
from test_decision_table import D, DST, ISOLATE, MAC, NOW, SRC, Fw
from test_decision_and_clock_cases import owner_ms, rnd, severe

from swirlagent import incidents, reports
from swirlagent.calibration import Owner
from swirlagent.channel import ToolRefused
from swirlagent.pipeline import Pipeline


def defense_spared(inc):
    from swirlagent import defense
    return defense.spared_why(inc)


@pytest.fixture(autouse=True)
def quiet(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))
    from swirlagent import log
    events: list = []
    monkeypatch.setattr(log, "event", lambda name, **k: events.append((name, k)))
    reports.reset()
    yield events
    reports.reset()


class Box(Fw):
    """The firewall refuses an isolate of a declared tester / a protected host (by MAC) itself; `leases_off`: the agent
    cannot read the leases (it cannot tie the address to the MAC)."""
    testers, protected, leases_off = (), (), False

    def call(self, tool, args=None):
        if tool in ("leases", "neighbours") and self.leases_off:
            self.calls.append((tool, args))
            return {"leases": [], "untrusted": []} if tool == "leases" else {"neighbours": []}
        if tool == "isolate_device" and (args or {}).get("mac") in self.testers:
            self.calls.append((tool, args))
            raise ToolRefused(f"{args['mac']} is a declared tester ([actions] testers): it is never isolated")
        if tool == "isolate_device" and (args or {}).get("mac") in self.protected:
            self.calls.append((tool, args))
            raise ToolRefused(f"{args['mac']} is protected ([actions] protected): it is never a target")
        return super().call(tool, args)


def _spared(kind):
    ch = Box("defense", "brain:test", NOW - 5000)
    setattr(ch, kind if kind == "testers" else "protected", (MAC,))
    p = Pipeline(owner_ms(None), book=incidents.Book(), save=False)
    p.book.add([severe(SRC, D - 5, targets=(DST,), count=8)], D - 3)
    rnd(p, ch, D)
    return ch, p, next(iter(p.book.incidents.values()))


def test_fw_spared_survives_judge_and_a_restart_and_a_removal_clears_it(tmp_path):
    ch, p, inc = _spared("testers")
    assert defense_spared(inc) == "tester"               # the firewall refused the rule's isolate: a tester
    ch.leases_off = True
    p._judge(ch, inc)                                    # (the agent cannot tie the address: the mark stays)
    assert defense_spared(inc) == "tester" and inc.tester
    path = tmp_path / "book.json"
    p.book.save(path)
    inc2 = next(iter(incidents.Book.load(path).incidents.values()))
    assert defense_spared(inc2) == "tester"
    # a removal (dated) clears the mark; the old evidence keeps the old status
    inc.tester_until = D + 10
    p._judge(ch, inc)
    assert inc.fw_spared is None and inc.tester          # old evidence: still a tester's


def _protected_added():
    model = Scripted(ISOLATE)
    ch = Box("monitoring", "brain:test", NOW - 5000)
    ch.protected = (MAC,)
    p = Pipeline(owner_ms(model, protected=(DST,)), book=incidents.Book(), save=False)
    p.model_state.owner = Owner.from_config({"protected": [DST, MAC], "testers": []})     # added as a source
    p.book.add([severe(SRC, D - 5, targets=("192.168.10.20",), count=8)], D - 3)
    for k in range(4):
        rnd(p, ch, D + 30 * k)
    return ch, p, [a for t, a in ch.calls if t == "notify"]


def test_a_protected_source_added_nothing_against_it_no_raise_never_a_person_should():
    """A host added to `protected` as a SOURCE (by MAC, tied by its lease): nothing is done against it, the mode is
    never raised on its account, and it is told as for any incident, never "a person should isolate"."""
    ch, p, notes = _protected_added()
    assert ch.mode == "monitoring" and not [a for t, a in ch.calls if t == "mode_set" and a["mode"] == "defense"]
    assert ch.told("isolate_device") == []
    assert notes and not [n for n in notes if "a person should isolate" in n.get("text", "")]


def test_a_protected_source_added_is_told_as_for_any_incident():
    """Told as for any incident (the verdict's own severity), never "a person should isolate"; a
    warn only where the mode is put back after a raise."""
    ch, p, notes = _protected_added()
    assert notes and all(n["severity"] in ("urgent", "warn") for n in notes)
    assert not [n for n in notes if "a person should isolate" in n.get("text", "") + n.get("title", "")]


def test_a_release_plus_not_granted_is_urgent_not_release_only():
    """A released device whose rule also could not act because isolate is not granted: an urgent."""
    class Ungranted(Fw):
        def tools(self):
            return [t for t in super().tools() if t["name"] != "isolate_device"]
    ch = Ungranted("defense", "brain:test", NOW - 5000)
    p = Pipeline(owner_ms(None), book=incidents.Book(), save=False)
    p.book.add([severe(SRC, D - 300, targets=(DST,), count=8)], D - 298)
    inc = next(iter(p.book.incidents.values()))
    inc.acted.append({"id": 77, "kind": "isolate_device", "target": MAC, "minutes": 30, "at": D - 290, "by": "calibration",
                      "released": False})
    inc.protected_rule = True
    ch.recent.append({"id": 77, "kind": "isolate_device", "target": MAC, "released_at": int(D - 200),
                      "released_by": "admin"})
    rnd(p, ch, D - 190)
    p.book.add([severe(SRC, D - 5, targets=(DST,), count=12)], D - 3)
    rnd(p, ch, D)
    urg = [a for t, a in ch.calls if t == "notify" and a.get("severity") == "urgent"]
    assert urg and inc.rule_pending is not None and inc.rule_pending["cause"] == "not_granted"


# --- the firewall's mark counts only while it is about this host now ---------------------------------

TESTER_MAC = "02:00:5e:00:53:77"                       # a declared tester's own device (the firewall's list)


class ArpBox(Fw):
    """No lease for the attacker; the neighbour table maps its address to `neigh`; the firewall refuses an isolate of
    the declared tester's MAC itself."""
    neigh = TESTER_MAC

    def call(self, tool, args=None):
        if tool == "leases":
            self.calls.append((tool, args))
            return {"leases": [], "untrusted": []}
        if tool == "neighbours":
            self.calls.append((tool, args))
            return {"neighbours": [{"address": SRC, "mac": self.neigh, "network": "lan", "state": "reachable"}]}
        if tool == "isolate_device" and (args or {}).get("mac") == TESTER_MAC:
            self.calls.append((tool, args))
            raise ToolRefused(f"{TESTER_MAC} is a declared tester ([actions] testers): it is never isolated")
        return super().call(tool, args)


def test_the_arp_trick_does_not_spare_the_attacker_once_the_tie_changes_back():
    """The attacker's address is mapped in the neighbour table to a declared tester's MAC (ARP); the verdict names that
    MAC, the firewall refuses it (tester): the incident is a tester's while that tie holds. Once the neighbour table
    maps the address to the attacker's own MAC again, the mark no longer counts and the attacker is acted on."""
    model = Scripted({**ISOLATE, "actions": [{"kind": "isolate_device", "target": TESTER_MAC, "minutes": 30,
                                              "reason": "x"}]})
    ch = ArpBox("defense", "brain:test", NOW - 5000)
    p = Pipeline(owner_ms(model, protected=()), book=incidents.Book(), save=False)
    p.book.add([severe(SRC, D - 5, targets=("192.168.10.20",), count=8)], D - 3)
    rnd(p, ch, D)
    inc = next(iter(p.book.incidents.values()))
    assert inc.fw_spared == {"why": "tester", "target": TESTER_MAC}
    p._judge(ch, inc)
    assert inc.tester                                   # the tie still names the tester's MAC
    ch.neigh = MAC                                      # the attacker's own MAC again
    model.answer = ISOLATE
    p._judge(ch, inc)
    assert not inc.tester
    inc.triaged_score = None                            # its next look (a grown score would make it)
    p.book.add([severe(SRC, D + 55, targets=("192.168.10.20",), count=9)], D + 56)
    rnd(p, ch, D + 60)
    assert [a["mac"] for t, a in ch.calls if t == "isolate_device"][-1] == MAC
    assert any(a.get("id") for a in inc.acted)


def test_a_book_with_a_bare_string_loads(tmp_path):
    import json
    b = incidents.Book()
    [inc] = b.add([severe(SRC, D - 5, targets=(DST,), count=8)], D - 3)
    data = b.as_dict()
    data["incidents"][0]["fw_spared"] = "tester"        # a bare string, as an older record has it
    path = tmp_path / "book.json"
    path.write_text(json.dumps(data))
    inc2 = next(iter(incidents.Book.load(path).incidents.values()))
    assert inc2.fw_spared == "tester"
    from swirlagent import defense
    assert defense.spared_holds(inc2, None) == "tester" and defense.spared_holds(inc2, MAC) is None
