"""With a firewall whose mode and grants are its own (the default grants: `isolate` only in defense, `devices`
from monitoring on), and a person who changes the mode meanwhile.

- The verdict of an attacker who hit the protected host raises defense from monitoring and its isolate is carried
  out (not dropped as "the mode is monitoring"), although a person ended the defense the agent still believed in
  mid-round.
- The protected-host rule, run by the watch with the round's stale "defense", raises defense after a person
  lowered the mode, so its isolate is not refused ("not granted").
- A verdict reached a minute before an agent restart is in the book afterwards.
- The rule does not wait its full 45 s behind a hung call that is not a triage of the incident.
- In management the rule does not wait 45 s for a verdict that cannot isolate there."""
import json
import threading
import time

import pytest
from pipeline_fakes import ANSWER, MS, TOOLS, Chan, Scripted, alerts, poll, spread

from swirlagent import incidents, loop, reports
from swirlagent import pipeline as pl
from swirlagent.calibration import Owner
from swirlagent.channel import ToolRefused
from swirlagent.pipeline import Pipeline
from swirlagent.signals import Signal

NOW = 1_795_000_000.0
SRC, DST = "192.168.10.140", "192.168.10.131"           # invented: the attacker and the protected host
MAC = "02:00:5e:00:53:8c"                                # locally administered, invented
OTHER, OTHER_MAC = "192.168.10.150", "02:00:5e:00:53:96"
LEASES = {"leases": [{"mac": MAC, "ip": SRC, "hostname": "x"}, {"mac": OTHER_MAC, "ip": OTHER, "hostname": "y"}],
          "untrusted": ["leases[].hostname"]}
ISOLATE = [{"kind": "isolate_device", "target": MAC, "minutes": 30, "reason": "it attacked the protected host"}]
URGENT = {**ANSWER, "summary": "Real and urgent: isolate it.", "mode": "defense", "actions": ISOLATE}

GRANTS = {"management": {"alerts", "doctor", "report", "notify", "mode_set"},
          "monitoring": {"alerts", "doctor", "report", "notify", "mode_set", "leases", "actions"},
          "defense": {t["name"] for t in TOOLS}}


@pytest.fixture(autouse=True)
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))
    reports.reset()
    yield
    reports.reset()


class Firewall(Chan):
    """The firewall's side: the mode it holds (`mode_get`), what each mode lists (the default grants), `mode_set` up
    to `may_enter`, and a person who lowers the mode at the n-th call of a tool (`lower_at`)."""

    def __init__(self, mode="monitoring", may_enter="defense"):
        super().__init__({"leases": LEASES, "actions": {"live": []}, "isolate_device": {"id": 91}})
        self.mode, self.may_enter, self.lower_at = mode, may_enter, None

    def tools(self):
        return [t for t in TOOLS if t["name"] in GRANTS[self.mode]]

    def call(self, tool, args=None):
        if tool == "mode_get":
            self.calls.append((tool, args))
            return {"mode": self.mode}
        if tool == "mode_set":
            self.calls.append((tool, args))
            order = ("management", "monitoring", "defense")
            if order.index(args["mode"]) > order.index(self.may_enter):
                raise ToolRefused(f"mode_set: may_enter is {self.may_enter}")
            self.mode = args["mode"]
            return {"mode": self.mode}
        if tool in ("isolate_device", "leases", "actions") and tool not in GRANTS[self.mode]:
            self.calls.append((tool, args))
            raise ToolRefused(f"{tool}: not granted in {self.mode}")
        return super().call(tool, args)


def owner_ms(model, fallback="act"):
    ms = MS(model, True, fallback)
    ms.owner = Owner.from_config({"protected": [DST]})
    return ms


def urgent(ch):
    return [n for n in ch.told("notify") if n["severity"] == "urgent"]


def attack(book, host=SRC, at=NOW):
    return book.add([Signal("ids.severe", host, 5, {"sids": [2019232], "count": 1, "targets": [DST]})], at)


# --- the verdict acts on the mode it raised, and a person's lowering ends the agent's defense ----------------

def test_a_verdict_raising_defense_after_a_person_lowered_it_isolates_its_attacker():
    """The agent last saw defense, an admin lowered it to monitoring, the model answers real/urgent/defense with the
    isolate: the agent raises defense and carries the isolate out (it is not dropped and left unretried)."""
    book = incidents.Book()
    p = Pipeline(owner_ms(Scripted(URGENT)), book=book, save=False)
    p.defense.last_mode, p.defense.entered_at, p.defense.renewed_at = "defense", NOW - 600, NOW - 600
    ch = Firewall("monitoring")                                    # the person's lowering
    p.on_poll(ch, poll(NOW - 10, "defense"), poll(NOW, "defense", alerts(spread(SRC, severe=True))))
    assert [a["mode"] for a in ch.told("mode_set")] == ["defense"] and ch.mode == "defense"
    assert [x["mac"] for x in ch.told("isolate_device")] == [MAC]
    [inc] = book.incidents.values()
    assert [a["by"] for a in inc.acted] == ["model"] and not [e for e in inc.not_done if e["target"] == MAC]
    text = " ".join(n["text"] for n in ch.told("notify"))
    assert "Done: isolate_device" in text and "Mode changed: monitoring -> defense." in text
    assert p.defense.last_mode == "defense" and p.defense.entered_at == NOW    # a new defense, entered now


def test_the_person_lowering_ends_the_agents_defense_and_its_reports_go_out():
    book = incidents.Book()
    [old] = book.add([Signal("ids.spread", OTHER, 5, {"inside_targets": 10})], NOW - 1200)
    old.defense, old.triaged_score = True, old.score
    p = Pipeline(owner_ms(Scripted()), book=book, save=False)
    p.defense.last_mode, p.defense.entered_at, p.defense.renewed_at = "defense", NOW - 1300, NOW - 1300
    ch = Firewall("monitoring")
    p.on_poll(ch, poll(NOW - 10, "defense"), poll(NOW, "monitoring"))     # the heartbeat after the lowering
    assert p.defense.last_mode == "monitoring" and p.defense.entered_at is None
    assert old.reported and "mode_set" not in ch.names()           # nothing raised again against the person


def test_a_stale_heartbeat_after_the_agents_own_raise_does_not_end_its_defense():
    p = Pipeline(owner_ms(Scripted()), book=incidents.Book(), save=False)
    p.defense.last_mode, p.defense.entered_at, p.defense.renewed_at = "defense", NOW - 20, NOW - 20
    ch = Firewall("defense")                                       # the firewall holds it; the beat was older
    p.on_poll(ch, poll(NOW - 10, "monitoring"), poll(NOW, "monitoring"))
    assert p.defense.last_mode == "defense" and p.defense.entered_at == NOW - 20


def test_a_verdict_that_wants_defense_without_naming_an_action_gets_its_second_look():
    """The raise happens in with_verdict; the agent's stale defense does not keep the second look away."""
    book = incidents.Book()
    first = {**URGENT, "actions": []}
    model = Scripted(answers={"triage": first})
    p = Pipeline(owner_ms(model), book=book, save=False)
    p.defense.last_mode = "defense"
    ch = Firewall("monitoring")
    p.on_poll(ch, poll(NOW - 10, "defense"), poll(NOW, "defense", alerts(spread(SRC))))
    assert ch.mode == "defense" and model.calls == 2               # the second look under defense came


def test_shadow_mode_still_says_not_isolated_and_asks_for_defense_once():
    book = incidents.Book()
    p = Pipeline(owner_ms(Scripted(URGENT)), book=book, save=False)
    ch = Firewall("monitoring", may_enter="monitoring")
    p.on_poll(ch, poll(NOW - 10, "monitoring"), poll(NOW, "monitoring", alerts(spread(SRC))))
    assert len(ch.told("mode_set")) == 1 and ch.told("isolate_device") == []      # refused once, not asked twice
    [n] = [n for n in urgent(ch) if "NOT isolated" in n["title"]]
    assert MAC in n["title"] and "the mode is monitoring, where the brain may not act" in n["text"]


def test_an_isolate_the_mode_held_back_is_looked_at_again_when_defense_comes_whatever_its_score():
    """A verdict proposed an isolate without asking for defense (score 3: below the second look's 5); the owner was
    told NOT isolated; when defense is entered later, the second look takes it up."""
    book = incidents.Book()
    model = Scripted(answers={"triage": {**URGENT, "mode": "stay"}})
    p = Pipeline(owner_ms(model), book=book, save=False)
    [inc] = book.add([Signal("ids.many", SRC, 3, {"sids": [1, 2, 3, 4, 5], "distinct_sids": 5})], NOW)
    ch = Firewall("monitoring")
    p._one(ch, inc, "monitoring", NOW)
    assert ch.told("isolate_device") == [] and any(e["why"].startswith("the mode is monitoring") for e in inc.not_done)
    assert any("NOT isolated" in n["title"] for n in urgent(ch))
    p.defense.last_mode = "monitoring"
    ch.mode = "defense"                                            # an admin, or another incident, entered defense
    p._defense_round(ch, "defense", NOW + 30)
    assert model.calls == 2 and [x["mac"] for x in ch.told("isolate_device")] == [MAC]


# --- nothing done reads as nothing done ---------------------------------------------------------------------

def test_a_real_urgent_verdict_of_which_nothing_was_done_says_not_isolated_first():
    book = incidents.Book()
    stranger = "02:00:5e:00:53:01"                                 # a MAC this incident never saw
    answer = {**URGENT, "actions": [{**ISOLATE[0], "target": stranger}]}
    p = Pipeline(owner_ms(Scripted(answer)), book=book, save=False)
    [inc] = book.add([Signal("ids.spread", OTHER, 5, {"inside_targets": 10})], NOW)
    ch = Firewall("defense")
    p._one(ch, inc, "defense", NOW)
    assert ch.told("isolate_device") == []
    [n] = urgent(ch)
    assert n["title"].startswith(f"Incident {inc.id}: NOT isolated {stranger}")
    assert n["text"].splitlines()[0].startswith(f"NOT isolated {stranger}")
    assert "only a \"Done:\" line is done" in n["text"]


def test_a_verdict_whose_isolate_is_done_says_nothing_is_not_isolated():
    book = incidents.Book()
    p = Pipeline(owner_ms(Scripted(URGENT)), book=book, save=False)
    [inc] = attack(book)
    ch = Firewall("defense")
    p._one(ch, inc, "defense", NOW)
    assert not any("NOT isolated" in n["title"] for n in ch.told("notify"))


# --- the watch's rule decides on the firewall's mode now -------------------------------------------------------

class Hung(Scripted):
    def __init__(self, answer=None):
        super().__init__(answer or {**ANSWER, "verdict": "unclear", "mode": "stay"})
        self.started, self.release = threading.Event(), threading.Event()

    def chat(self, messages, tools, **kw):
        self.started.set()
        self.release.wait(10)
        return super().chat(messages, tools, **kw)


def watched(monkeypatch, model, *, round_mode, firewall_mode, wait_s=1000.0, attack_host=SRC):
    monkeypatch.setattr(pl, "WATCH_EVERY", 0.02)
    monkeypatch.setattr(pl, "RULE_WAIT_S", wait_s)
    book = incidents.Book()
    [a] = book.add([Signal("ids.spread", OTHER, 5, {"inside_targets": 10})], NOW)
    p = Pipeline(owner_ms(model), book=book, save=False)
    p.watch = lambda channel: (None, type("P", (), {"at": NOW + 15, "mode": round_mode})())
    attack_b = [Signal("ids.severe", attack_host, 5, {"sids": [2019232], "count": 48, "targets": [DST]})]
    calls = {"n": 0}

    def evaluate(prev, cur, st):
        calls["n"] += 1
        return attack_b if calls["n"] == 1 else []
    monkeypatch.setattr(pl.signals, "evaluate", evaluate)
    return p, a, book, Firewall(firewall_mode)


def until(cond, seconds=5.0):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.02)
    return False


def test_the_rule_raises_defense_itself_after_a_person_lowered_it_mid_round(monkeypatch):
    model = Hung()
    p, a, book, ch = watched(monkeypatch, model, round_mode="defense", firewall_mode="monitoring")
    p.defense.last_mode, p.defense.entered_at, p.defense.renewed_at = "defense", NOW - 60, NOW - 60
    t = threading.Thread(target=lambda: p._one(ch, a, "defense", NOW), daemon=True)
    t.start()
    assert model.started.wait(5)
    assert until(lambda: ch.told("isolate_device"))
    assert [m["mode"] for m in ch.told("mode_set")] == ["defense"]           # none, then "not granted"
    assert [x["mac"] for x in ch.told("isolate_device")] == [MAC]
    assert not any("NOT isolated" in n["title"] for n in urgent(ch))
    model.release.set()
    t.join(5)


# --- only a triage of the incident itself is waited for ---------------------------------------------------------

def test_the_rule_does_not_wait_its_45_seconds_behind_another_tasks_hung_call(monkeypatch):
    """A hung checkup (or digest, final report) holds the model slot: the incident's own triage waits for it, and the
    watch must not count that wait as its own call."""
    monkeypatch.setattr(pl, "WATCH_EVERY", 0.02)
    monkeypatch.setattr(pl, "RULE_WAIT_S", 1000.0)
    book = incidents.Book()
    [b] = attack(book)
    p = Pipeline(owner_ms(Scripted(URGENT)), book=book, save=False)
    p.watch = lambda channel: (None, type("P", (), {"at": NOW + 15, "mode": "defense"})())
    monkeypatch.setattr(pl.signals, "evaluate", lambda prev, cur, st: [])
    ch = Firewall("defense")
    assert loop._LOCK.acquire(urgent=False, timeout=1)             # another task's call holds the slot
    try:
        t = threading.Thread(target=lambda: p._one(ch, b, "defense", NOW), daemon=True)
        t.start()
        assert until(lambda: ch.told("isolate_device"))
        assert t.is_alive()                                        # its own triage has not even started
        [n] = urgent(ch)
        assert "the model was busy with another task" in n["text"]
    finally:
        loop._LOCK.release()
    t.join(5)
    assert len(ch.told("isolate_device")) == 1                     # the verdict afterwards does not repeat it


def test_its_own_triage_still_gets_the_rule_wait(monkeypatch):
    model = Hung(URGENT)
    p, a, book, ch = watched(monkeypatch, model, round_mode="defense", firewall_mode="defense", attack_host=OTHER)
    a.signals.append(Signal("ids.severe", OTHER, 5, {"sids": [1], "count": 1, "targets": [DST]}))
    a.codes["ids.severe"] = 5
    t = threading.Thread(target=lambda: p._one(ch, a, "defense", NOW), daemon=True)
    t.start()
    assert model.started.wait(5)
    time.sleep(0.3)
    assert ch.told("isolate_device") == []                         # its own call is not RULE_WAIT_S old
    model.release.set()
    t.join(5)
    assert [x["mac"] for x in ch.told("isolate_device")] == [OTHER_MAC]     # the model's own isolate


# --- where the verdict cannot isolate, the rule does not wait for it --------------------------------------------

def test_the_protected_host_rule_acts_before_the_model_is_asked_in_management():
    order = []

    class Watching(Scripted):
        def chat(self, messages, tools, **kw):
            order.append(("model", len(ch.told("isolate_device"))))
            return super().chat(messages, tools, **kw)
    book = incidents.Book()
    [b] = attack(book)
    model = Watching({**ANSWER, "mode": "stay"})
    p = Pipeline(owner_ms(model), book=book, save=False)
    ch = Firewall("management")
    p._one(ch, b, "management", NOW)
    assert order and order[0] == ("model", 1)                      # isolated before the model's first step
    assert [m["mode"] for m in ch.told("mode_set")][:1] == ["defense"] and b.protected_rule
    assert [a["by"] for a in b.acted] == ["calibration"]
    rule = [n for n in urgent(ch) if "protected-host rule isolated" in n["title"] or "protected hosts acted" in n["title"]]
    assert rule and "where a model verdict cannot isolate" in rule[0]["text"]
    # the verdict that follows adds no action: its words go to its report, not a second urgent
    assert not [n for n in ch.told("notify") if ANSWER["summary"] in n["text"]]
    assert any(f"Done: isolated {MAC} for 30 min" in r["body"] for r in ch.told("report"))


def test_the_model_keeps_its_rule_wait_in_defense():
    book = incidents.Book()
    [b] = attack(book)
    p = Pipeline(owner_ms(Scripted(URGENT)), book=book, save=False)
    ch = Firewall("defense")
    p._one(ch, b, "defense", NOW)
    assert [a["by"] for a in b.acted] == ["model"] and not b.protected_rule


def test_a_tester_or_an_attack_on_nobody_protected_is_not_ruled_at_once():
    book = incidents.Book()
    [b] = book.add([Signal("ids.severe", SRC, 5, {"sids": [2019232], "count": 1, "targets": ["192.168.10.77"]})], NOW)
    p = Pipeline(owner_ms(Scripted({**ANSWER, "mode": "stay"})), book=book, save=False)
    ch = Firewall("management")
    p._one(ch, b, "management", NOW)
    assert not b.protected_rule and ch.told("isolate_device") == []


# --- the book is on disk after every incident ------------------------------------------------------------------

def test_a_verdict_is_on_disk_before_the_next_incident_is_triaged(tmp_path):
    """A verdict is on disk before the next incident's model call, not only at the round's end (a restart in between
    would triage and tell the incident again)."""
    seen = []

    class Reads(Scripted):
        def chat(self, messages, tools, **kw):
            path = tmp_path / "incidents.json"
            seen.append(json.loads(path.read_text()) if path.exists() else None)
            return super().chat(messages, tools, **kw)
    p = Pipeline(owner_ms(Reads({**ANSWER, "mode": "stay"})), book=incidents.Book())
    rows = spread("192.168.10.9") + spread("192.168.10.8", prefix="192.168.20.")
    p.on_poll(Firewall("defense"), poll(NOW - 10, "defense"), poll(NOW, "defense", alerts(rows)))
    assert len(seen) == 2 and seen[1] is not None
    first = [i for i in seen[1]["incidents"] if i["verdict"] and not i["verdict"].get("no_model")]
    assert len(first) == 1                                         # the first verdict, saved before the second call
