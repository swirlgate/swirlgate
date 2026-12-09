"""What the agent does after a person released a device the protected-host rule isolated: the same device's new
attack on the protected host (its incident still open) is isolated again, with a raise and a message. Evidence
stamped in the same second as a person's mode change is new, not old evidence. Addresses and MACs are invented."""
import time

import pytest
from pipeline_fakes import ANSWER, MS, TOOLS, Chan, Scripted

from swirlagent import defense, incidents, reports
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
    """`mode_get` with who and since, the default grants, `mode_set` up to defense, `actions` with the releases a
    person made (`release(id, at)`), each isolate a new action id."""

    def __init__(self, mode="monitoring", by="admin", since=NOW - 60):
        super().__init__({"leases": LEASES})
        self.mode, self.by, self.since = mode, by, since
        self.recent, self.next_id = [], 200

    def release(self, action_id, at, by="admin"):
        self.recent.append({"id": action_id, "kind": "isolate_device", "target": MAC, "released_at": int(at),
                            "released_by": by})

    def tools(self):
        return [{"name": n, "description": n, "schema": {"type": "object"}} for n in sorted(GRANTS[self.mode])]

    def call(self, tool, args=None):
        self.calls.append((tool, args))
        if tool == "mode_get":
            return {"mode": self.mode, "by": self.by, "since": iso(self.since)}
        if tool == "mode_set":
            self.mode, self.by, self.since = args["mode"], "brain:test", NOW
            return {"mode": self.mode}
        if tool in ("isolate_device", "leases", "actions", "neighbours") and tool not in GRANTS[self.mode]:
            raise ToolRefused(f"tool '{tool}' needs the group 'x', which the {self.mode} mode does not grant")
        if tool == "actions":
            return {"live": [], "recent": list(self.recent)}
        if tool == "isolate_device":
            self.next_id += 1
            return {"id": self.next_id}
        return self.results.get(tool, {"ok": True})


def owner_ms(model=None):
    ms = MS(model, True, "act")
    ms.owner = Owner.from_config({"protected": [DST]})
    return ms


def urgent(ch):
    return [n for n in ch.told("notify") if n["severity"] == "urgent"]


def severe(at):
    return Signal("ids.severe", SRC, 5, {"sids": [2019232], "count": 1, "targets": [DST]}, at=at)


def quiet(at, mode):
    return Poll(at, mode, {}, frozenset())


def isolated_by_the_rule(book, at):
    """The protected-host rule isolated SRC's MAC for this incident (action 103) and told the owner."""
    [inc] = book.add([severe(at)], at)
    inc.triaged_score, inc.protected_rule, inc.urgent_told, inc.defense = inc.score, True, True, True
    inc.acted = [{"id": 103, "kind": "isolate_device", "target": MAC, "minutes": 30, "at": at, "by": "calibration",
                  "released": False}]
    return inc



@pytest.mark.parametrize("mode", ["monitoring", "defense"])
def test_old_evidence_after_a_release_does_nothing(mode):
    """Stays: the person released it after its last evidence; nothing new came."""
    book = incidents.Book()
    inc = isolated_by_the_rule(book, NOW - 400)
    ch = Firewall(mode, by="admin", since=NOW - 300)
    ch.release(103, NOW - 200)
    p = Pipeline(owner_ms(), book=book, save=False)
    p.on_poll(ch, quiet(NOW - 30, mode), quiet(NOW, mode))
    assert inc.acted[0]["released"] and inc.acted[0]["person"] and inc.acted[0]["released_at"] == NOW - 200
    assert not inc.acted[0].get("rearmed") and inc.protected_rule
    assert ch.told("isolate_device") == [] and ch.told("mode_set") == [] and urgent(ch) == []


@pytest.mark.parametrize("mode,lowered", [("monitoring", True), ("defense", False)])
def test_new_evidence_after_a_release_acts_again_with_one_message(mode, lowered):
    """Release (with or without a lowering), then the same device attacks the protected host again:
    isolated again, the owner told once, and the message says why it was looked at again."""
    book = incidents.Book()
    inc = isolated_by_the_rule(book, NOW - 400)
    ch = Firewall(mode, by="admin", since=(NOW - 190) if lowered else (NOW - 500))
    ch.release(103, NOW - 200)
    p = Pipeline(owner_ms(), book=book, save=False)
    p.on_poll(ch, quiet(NOW - 60, mode), quiet(NOW - 50, mode))     # the release is learnt; nothing new yet
    assert ch.told("isolate_device") == [] and urgent(ch) == []
    book.add([severe(NOW - 20)], NOW)                                  # the same device, after the release
    p.on_poll(ch, quiet(NOW - 10, mode), quiet(NOW, mode))
    assert [x["mac"] for x in ch.told("isolate_device")] == [MAC]
    assert ch.mode == "defense"
    [msg] = urgent(ch)
    assert "after a person released " + MAC in msg["text"]
    assert inc.acted[0]["rearmed"] is True and inc.protected_rule is True


def test_repeated_releases_do_not_loop_on_the_same_evidence():
    book = incidents.Book()
    inc = isolated_by_the_rule(book, NOW - 400)
    ch = Firewall("defense", by="admin", since=NOW - 500)
    ch.release(103, NOW - 200)
    book.add([severe(NOW - 100)], NOW - 90)
    p = Pipeline(owner_ms(), book=book, save=False)
    p.on_poll(ch, quiet(NOW - 70, "defense"), quiet(NOW - 60, "defense"))
    assert len(ch.told("isolate_device")) == 1 and len(urgent(ch)) == 1
    again = [a for a in inc.acted if a["id"] == ch.next_id]
    assert again and again[0]["by"] == "calibration"
    ch.release(ch.next_id, NOW - 30)                                   # released a second time
    for t in (NOW - 20, NOW, NOW + 20):                                # rounds with nothing newer than the release
        p.on_poll(ch, quiet(t - 10, "defense"), quiet(t, "defense"))
    assert len(ch.told("isolate_device")) == 1 and len(urgent(ch)) == 1
    book.add([severe(NOW + 30)], NOW + 35)                             # newer than the second release: once more
    for t in (NOW + 40, NOW + 60):
        p.on_poll(ch, quiet(t - 10, "defense"), quiet(t, "defense"))
    assert len(ch.told("isolate_device")) == 2 and len(urgent(ch)) == 2


def test_a_release_of_the_models_own_isolate_also_rearms_the_incident():
    """The general case: any action a person undid, then genuinely new evidence: the model looks again."""
    book = incidents.Book()
    inc = isolated_by_the_rule(book, NOW - 400)
    inc.protected_rule = False
    inc.acted[0]["by"] = "model"
    inc.verdict = {"verdict": "real", "severity": "urgent", "mode": "defense"}
    ch = Firewall("defense", by="admin", since=NOW - 500)
    ch.release(103, NOW - 200)
    book.add([Signal("ids.many", SRC, 2, {"sids": [1, 2, 3]}, at=NOW - 20)], NOW)
    model = Scripted(URGENT)
    p = Pipeline(owner_ms(model), book=book, save=False)
    p.on_poll(ch, quiet(NOW - 10, "defense"), quiet(NOW, "defense"))
    assert model.tasks.count("triage") >= 1
    assert [x["mac"] for x in ch.told("isolate_device")] == [MAC]


def test_only_new_evidence_of_its_own_kind_lets_the_rule_act_again():
    """A non-attack signal after the release is new evidence for the model, not for the protected-host rule (the
    rule's last attack evidence is from before the release)."""
    book = incidents.Book()
    inc = isolated_by_the_rule(book, NOW - 400)
    ch = Firewall("monitoring", by="admin", since=NOW - 500)
    ch.release(103, NOW - 200)
    book.add([Signal("ids.many", SRC, 2, {"sids": [1, 2, 3]}, at=NOW - 20)], NOW)
    p = Pipeline(owner_ms(), book=book, save=False)
    p.on_poll(ch, quiet(NOW - 10, "monitoring"), quiet(NOW, "monitoring"))
    assert inc.acted[0]["rearmed"] is True and inc.protected_rule is True
    assert ch.told("isolate_device") == []


def test_the_release_time_and_code_times_are_kept_in_the_book(tmp_path):
    book = incidents.Book()
    inc = isolated_by_the_rule(book, NOW - 400)
    inc.acted[0].update(released=True, person=True, released_at=NOW - 200, rearmed=True)
    path = tmp_path / "incidents.json"
    book.save(path)
    again = incidents.Book.load(path).incidents[inc.id]
    assert again.acted[0]["released_at"] == NOW - 200 and again.acted[0]["rearmed"] is True
    assert again.code_at == {"ids.severe": NOW - 400}
    assert defense.released_by_person(again, NOW) == set()


# --- the old-evidence comparison --------------------------------------------------------

@pytest.mark.parametrize("evidence,change,new", [
    (NOW, NOW, True),                  # the same second: new
    (NOW + 0.999, NOW, True),
    (NOW - 0.001, NOW, False),         # the second before: old
    (NOW - 1, NOW, False),
    (NOW + 1, NOW, True),
    (None, NOW, True), (NOW, None, True),
])
def test_evidence_is_old_only_when_its_second_is_before_the_change(evidence, change, new):
    assert incidents.at_or_after(evidence, change) is new


def _protected_attack(mode_since, evidence_at, model=None):
    book = incidents.Book()
    book.add([severe(evidence_at)], NOW)
    ch = Firewall("monitoring", by="admin", since=mode_since)
    p = Pipeline(owner_ms(model), book=book, save=False)
    p.on_poll(ch, quiet(NOW - 10, "monitoring"), quiet(NOW, "monitoring"))
    return ch


def test_an_attack_in_the_same_second_as_a_persons_change_is_acted_on():
    """The admin set the mode at :27 and the attack came at :27."""
    ch = _protected_attack(NOW - 3, NOW - 3)
    assert ch.mode == "defense" and [x["mac"] for x in ch.told("isolate_device")] == [MAC]


def test_an_attack_the_second_before_a_persons_change_is_still_held():
    ch = _protected_attack(NOW - 3, NOW - 4)
    assert ch.mode == "monitoring" and ch.told("isolate_device") == []


def test_a_first_attack_with_a_model_gets_the_rules_urgent_and_the_verdicts():
    """With a model in monitoring a first attack gets the rule's urgent and the verdict's; a re-armed one
    only the rule's, which says it was looked at again after the release."""
    book = incidents.Book()
    isolated_by_the_rule(book, NOW - 400)
    ch = Firewall("monitoring", by="admin", since=NOW - 190)
    ch.release(103, NOW - 200)
    p = Pipeline(owner_ms(Scripted(URGENT)), book=book, save=False)
    p.on_poll(ch, quiet(NOW - 60, "monitoring"), quiet(NOW - 50, "monitoring"))
    book.add([severe(NOW - 20)], NOW)
    p.on_poll(ch, quiet(NOW - 10, "monitoring"), quiet(NOW, "monitoring"))
    p.on_poll(ch, quiet(NOW + 20, "defense"), quiet(NOW + 30, "defense"))
    assert [x["mac"] for x in ch.told("isolate_device")] == [MAC]
    msgs = urgent(ch)
    # the rule's own urgent only; the verdict's words go to its report
    assert len(msgs) == 1 and "after a person released" in msgs[0]["text"]
    assert any("after a person released" in r["body"] for r in ch.told("report"))


def _scan(at):
    return Signal("zeek.scan", SRC, 5, {"responders": 12, "ports": 30, "max_responder_ports": 30, "conns": 400,
                                        "failed": 380, "failed_pct": 95, "window_s": 600, "targets": [DST]}, at=at)


@pytest.mark.parametrize("scan_at,acts", [(NOW - 30, False), (NOW, True), (NOW + 5, True)])
def test_a_scan_compares_by_its_newest_connection_with_the_persons_change(scan_at, acts):
    """The scan's connections ended 30 s before the admin's lowering (the firewall says so, not the end of the
    minute): held. A connection in the change's second or after it: acted on (old only when its second is before
    the change's)."""
    book = incidents.Book()
    book.add([_scan(scan_at)], NOW + 10)
    ch = Firewall("monitoring", by="admin", since=NOW)
    p = Pipeline(owner_ms(), book=book, save=False)
    p.on_poll(ch, quiet(NOW + 5, "monitoring"), quiet(NOW + 10, "monitoring"))
    assert (ch.mode == "defense") is acts
    assert bool(ch.told("isolate_device")) is acts


# --- the triage packet of a static-address host -----------------------------------------------------------

STATIC = "192.168.10.201"
STATIC_MAC = "02:13:00:00:00:01"


def _neigh_chan(rows, listed=True):
    tools = TOOLS + ([{"name": "neighbours", "description": "n", "schema": {"type": "object"}}] if listed else [])
    ch = Chan({"leases": {"leases": []}, "neighbours": {"neighbours": rows}})
    ch.listed = tools
    return ch


def test_a_static_attackers_mac_from_the_neighbour_table_is_in_the_packet():
    """A static-address attacker (a permanent neighbour, no lease) in defense: the neighbour table's one MAC for the
    address is in the packet, so the model can propose isolating it."""
    from swirlagent import triage
    book = incidents.Book()
    [inc] = book.add([Signal("ids.severe", STATIC, 5, {"sids": [1], "count": 3, "targets": [DST]})], NOW)
    ch = _neigh_chan([{"address": STATIC, "mac": STATIC_MAC}])
    p = triage.packet(inc, ch, "defense")
    assert p["neighbour"] == {"ip": STATIC, "mac": STATIC_MAC} and "lease" not in p


@pytest.mark.parametrize("rows,listed", [
    ([{"address": STATIC, "mac": STATIC_MAC}, {"address": STATIC, "mac": "02:13:00:00:00:02"}], True),   # two: no tie
    ([], True),                                                                                          # none
    ([{"address": STATIC, "mac": STATIC_MAC}], False),                                                   # not granted
])
def test_no_neighbour_row_without_exactly_one_mac_or_the_grant(rows, listed):
    from swirlagent import triage
    book = incidents.Book()
    [inc] = book.add([Signal("ids.severe", STATIC, 5, {"sids": [1], "count": 3, "targets": [DST]})], NOW)
    ch = _neigh_chan(rows, listed)
    assert "neighbour" not in triage.packet(inc, ch, "defense")
    if not listed:
        assert "neighbours" not in ch.names()


# --- the rule's message names the device it isolated ------------------------------------------

def test_the_rules_message_is_about_the_mac_it_isolated_not_the_address():
    """The message's device is the MAC the action used ("Done: isolate_device <MAC> …"), not the address resolved
    after the isolate removed its neighbour entry (that would say "no … entry that ties it to one MAC")."""
    book = incidents.Book()
    book.add([Signal("ids.severe", STATIC, 5, {"sids": [1], "count": 3, "targets": [DST]}, at=NOW - 5)], NOW)
    ch = Firewall("monitoring", by="admin", since=NOW - 500)
    ch.results.update({"leases": {"leases": []},
                       "neighbours": {"neighbours": [{"address": STATIC, "mac": STATIC_MAC}]}})
    p = Pipeline(owner_ms(), book=book, save=False)
    p.on_poll(ch, quiet(NOW - 10, "monitoring"), quiet(NOW, "monitoring"))
    assert [x["mac"] for x in ch.told("isolate_device")] == [STATIC_MAC]
    [msg] = urgent(ch)
    assert msg.get("device") == STATIC_MAC, msg


def test_nothing_done_the_message_stays_about_the_address():
    book = incidents.Book()
    book.add([Signal("ids.severe", STATIC, 5, {"sids": [1], "count": 3, "targets": [DST]}, at=NOW - 5)], NOW)
    ch = Firewall("monitoring", by="admin", since=NOW - 500)
    ch.results.update({"leases": {"leases": []}, "neighbours": {"neighbours": []}})
    p = Pipeline(owner_ms(), book=book, save=False)
    p.on_poll(ch, quiet(NOW - 10, "monitoring"), quiet(NOW, "monitoring"))
    assert ch.told("isolate_device") == []
    assert [m.get("device") for m in urgent(ch)] == [STATIC]


# --- fact lines survive the 1,000-character cut -----------------------------------------------

def test_mode_changed_and_done_come_before_a_long_verdicts_words():
    """A long verdict's urgent is cut at 1,000 characters: "Done:" and "Mode changed: monitoring -> defense." stay,
    in that order, before the verdict's words."""
    from swirlagent import verdicts
    book = incidents.Book()
    [inc] = book.add([severe(NOW - 5)], NOW)
    answer = {**URGENT, "summary": "A long assessment. " + "x" * 700, "reasons": ["r" * 250, "q" * 250]}
    ch = Chan({})
    verdicts.with_verdict(ch, inc, answer, "defense", ["Mode changed: monitoring -> defense.",
                                                       f"Done: isolate_device {MAC} for 30 min (action 7)."])
    [msg] = [n for n in ch.told("notify") if n["severity"] == "urgent"]
    lines = msg["text"].split("\n")
    assert len(msg["text"]) <= verdicts.NOTIFY_TEXT_MAX
    assert lines[0].startswith("Done: isolate_device") and lines[1] == "Mode changed: monitoring -> defense."
    assert lines[2].startswith("The model's words: \"A long assessment.")


# --- the checkup's mode time is local --------------------------------------------------------

def test_the_checkup_gives_the_mode_time_in_local_time(monkeypatch):
    from swirlagent import checkup
    monkeypatch.setenv("TZ", "Africa/Nairobi")
    time.tzset()
    try:
        [f] = checkup._mode({"mode": "monitoring", "since": "2026-11-29T23:13:29Z", "by": "admin"})
        assert "since 2026-11-30 02:13" in f.detail and "Z" not in f.detail.split("by")[0]
        [g] = checkup._mode({"mode": "monitoring", "since": "yesterday"})
        assert "since <untrusted>yesterday</untrusted>" in g.model_detail and 'since "yesterday"' in g.detail
    finally:
        monkeypatch.delenv("TZ")
        time.tzset()


# --- a person's mode change holds what defense owed older incidents ---------

NEW = "192.168.10.150"
NEW_MAC = "02:00:5e:00:53:96"


class ByHost(Scripted):
    """Isolate SRC's MAC when the packet is about SRC; about anything else: real, urgent, no action of its own."""

    def chat(self, messages, tools, *, max_tokens, json_schema=None, timeout=None):
        self.answer = {**URGENT, "actions": []} if NEW in messages[1]["text"] else URGENT
        return super().chat(messages, tools, max_tokens=max_tokens, json_schema=json_schema, timeout=timeout)


def _owed(book, at):
    """SRC's incident: a real/urgent verdict wanted SRC isolated in monitoring; the mode held it back."""
    [inc] = book.add([Signal("ids.spread", SRC, 5, {"inside_targets": 12}, at=at)], at)
    inc.triaged_score = inc.score
    inc.verdict = {"verdict": "real", "severity": "urgent", "mode": "defense", "actions": ISOLATE[:1]}
    inc.not_done = [{"kind": "isolate_device", "target": MAC, "minutes": 30,
                     "why": "the mode is monitoring, not defense"}]
    return inc


def _new_attacker(ch, book, at):
    ch.results["leases"] = {"leases": LEASES["leases"] + [{"mac": NEW_MAC, "ip": NEW, "hostname": "y"}],
                            "untrusted": ["leases[].hostname"]}
    book.add([Signal("ids.severe", NEW, 5, {"sids": [1], "count": 3, "targets": [DST]}, at=at)], NOW)


@pytest.mark.parametrize("person", [True, False])
def test_defense_for_a_new_attacker_and_an_older_incidents_owed_isolate(person):
    """A new attacker raised defense; the second look must not isolate an older incident's device when an admin set
    the mode after that incident's evidence: not carried out, the owner told once. Without a person's change: carried
    out."""
    book = incidents.Book()
    old = _owed(book, NOW - 900)
    ch = Firewall("monitoring", by="admin" if person else "brain:test", since=NOW - 300)
    _new_attacker(ch, book, NOW - 5)
    p = Pipeline(owner_ms(ByHost()), book=book, save=False)
    p.on_poll(ch, quiet(NOW - 10, "monitoring"), quiet(NOW, "monitoring"))
    isolated = [x["mac"] for x in ch.told("isolate_device")]
    assert NEW_MAC in isolated and ch.mode == "defense"
    if person:
        assert MAC not in isolated
        warns = [n for n in ch.told("notify") if n["title"].startswith(f"Incident {old.id}: not carried out")]
        assert len(warns) == 1 and warns[0]["severity"] == "warn" and "a person set by hand" in warns[0]["text"]
        p.on_poll(ch, quiet(NOW + 20, "defense"), quiet(NOW + 30, "defense"))
        assert len([n for n in ch.told("notify") if "not carried out" in n["title"]]) == 1
    else:
        assert MAC in isolated


def test_new_evidence_from_the_older_host_after_the_change_is_acted_on():
    book = incidents.Book()
    _owed(book, NOW - 900)
    book.add([Signal("ids.spread", SRC, 5, {"inside_targets": 14}, at=NOW - 20)], NOW - 15)   # after the change
    ch = Firewall("monitoring", by="admin", since=NOW - 300)
    _new_attacker(ch, book, NOW - 5)
    p = Pipeline(owner_ms(ByHost()), book=book, save=False)
    p.on_poll(ch, quiet(NOW - 10, "monitoring"), quiet(NOW, "monitoring"))
    assert {MAC, NEW_MAC} <= {x["mac"] for x in ch.told("isolate_device")}
    assert not [n for n in ch.told("notify") if "not carried out" in n["title"]]


def test_the_persons_change_time_is_kept_in_the_book(tmp_path):
    book = incidents.Book()
    book.person_mode_at = NOW - 300
    path = tmp_path / "incidents.json"
    _owed(book, NOW - 900).held_told = True
    book.save(path)
    again = incidents.Book.load(path)
    assert again.person_mode_at == NOW - 300 and all(i.held_told for i in again.incidents.values())


# --- a declared tester never changes the mode ---------------------------------------------------

TESTER = "192.168.10.77"
TESTER_MAC = "02:00:5e:00:53:4d"


def make_tester_ms(model=None, by_mac=False):
    ms = MS(model, True, "act")
    ms.owner = Owner.from_config({"protected": [DST], "testers": [TESTER_MAC if by_mac else TESTER]})
    return ms


def _tester_chan(mode="management"):
    ch = Firewall(mode, by="admin", since=NOW - 3000)
    ch.results["leases"] = {"leases": LEASES["leases"] + [{"mac": TESTER_MAC, "ip": TESTER, "hostname": "nb"},
                                                          {"mac": NEW_MAC, "ip": NEW, "hostname": "y"}],
                            "untrusted": ["leases[].hostname"]}
    return ch


def _tester_scan(book, targets=("192.168.10.20",), marked=False):
    sig = _scan_of(TESTER, list(targets))
    if marked:                                  # the firewall's mark (a tester listed by MAC, `scans` origins[].tester)
        sig = Signal(sig.code, sig.host, sig.weight, {**sig.facts, "tester": True}, at=sig.at)
    return book.add([sig], NOW)


def _scan_of(host, targets, at=NOW - 5):
    return Signal("zeek.scan", host, 5, {"responders": 40, "ports": 1000, "max_responder_ports": 1000, "conns": 4000,
                                         "failed": 3900, "failed_pct": 97, "window_s": 600, "targets": targets}, at=at)


@pytest.mark.parametrize("by_mac", [False, True])
def test_tester_without_a_model_raises_nothing_and_sends_nothing(by_mac):
    """The closer look without a verdict raises nothing (management -> monitoring) for a tester's score-5 scan."""
    book = incidents.Book()
    [inc] = _tester_scan(book, marked=by_mac)
    ch = _tester_chan()
    Pipeline(make_tester_ms(by_mac=by_mac), book=book, save=False).on_poll(ch, quiet(NOW - 10, "management"),
                                                                        quiet(NOW, "management"))
    assert inc.tester is True and ch.told("mode_set") == [] and ch.told("isolate_device") == []
    assert ch.told("notify") == []          # no pushed message for a tester


def test_tester_a_verdict_asking_for_defense_changes_nothing_and_says_so():
    book = incidents.Book()
    _tester_scan(book)
    ch = _tester_chan("monitoring")
    answer = {**URGENT, "actions": [{"kind": "isolate_device", "target": TESTER_MAC, "minutes": 30, "reason": "x"}]}
    Pipeline(make_tester_ms(Scripted(answer)), book=book, save=False).on_poll(ch, quiet(NOW - 10, "monitoring"),
                                                                        quiet(NOW, "monitoring"))
    assert ch.told("mode_set") == [] and ch.told("isolate_device") == [] and ch.mode == "monitoring"
    body = " ".join(r["body"] for r in ch.told("report"))
    assert f"Mode: wanted defense, not changed: {TESTER} is a declared tester" in body


def test_tester_scanning_a_protected_host_raises_nothing_and_an_attacker_at_the_same_time_is_acted_on():
    book = incidents.Book()
    _tester_scan(book, (DST, "192.168.10.20"))
    book.add([_scan_of(NEW, [DST])], NOW)
    ch = _tester_chan()
    Pipeline(make_tester_ms(), book=book, save=False).on_poll(ch, quiet(NOW - 10, "management"), quiet(NOW, "management"))
    assert [x["mac"] for x in ch.told("isolate_device")] == [NEW_MAC]
    assert ch.mode == "defense" and all(n.get("device") != TESTER for n in ch.told("notify"))


def test_tester_incidents_neither_hold_defense_nor_the_quiet_clock():
    from swirlagent import defense as dfn
    book = incidents.Book()
    [inc] = _tester_scan(book)
    inc.tester = True
    assert book.quiet_since(NOW + 10) is None                          # the monitoring quiet clock: not held
    d = dfn.Defense()
    d.entered_at = d.renewed_at = NOW - dfn.const("QUIET_S") - 10
    ch = _tester_chan("defense")
    assert d.hold(ch, book, "defense", NOW + 10) == "monitoring"     # not renewed, left on quiet
    assert [a["mode"] for a in ch.told("mode_set")] == ["monitoring"]
    inc.tester = False                                               # an ordinary incident holds it
    ch2, d2 = _tester_chan("defense"), dfn.Defense()
    d2.entered_at = d2.renewed_at = NOW - dfn.const("QUIET_S") - 10
    assert d2.hold(ch2, book, "defense", NOW + 10) == "defense"


def test_tester_the_firewalls_mark_reaches_the_signal():
    from swirlagent import signals
    res = {"available": True, "window_s": 600, "origins": [
        {"origin": TESTER, "responders": 40, "ports": 1000, "max_responder_ports": 1000, "conns": 4000, "failed": 3900,
         "top_responders": [DST], "last_at": int(NOW - 5), "tester": True},
        {"origin": NEW, "responders": 40, "ports": 1000, "max_responder_ports": 1000, "conns": 4000, "failed": 3900,
         "top_responders": [DST], "last_at": int(NOW - 5)}]}
    out = signals.evaluate(None, Poll(NOW, "management", {"scans": res}, frozenset()), signals.SignalState())
    marks = {s.host: s.facts.get("tester") for s in out if s.code == "zeek.scan"}
    assert marks == {TESTER: True, NEW: None}


def test_a_windowed_scan_and_a_poll_time_are_not_new_evidence_for_the_rule():
    """A scan still in Zeek's window (not fresh) has no time of its own, and evidence with no firewall time (the
    agent's poll time, another clock) is never compared with the firewall's release time."""
    book = incidents.Book()
    inc = isolated_by_the_rule(book, NOW - 400)
    ch = Firewall("defense", by="admin", since=NOW - 500)
    ch.release(103, NOW - 200)
    stale = Signal("zeek.scan", SRC, 5, {"targets": [DST]}, fresh=False, at=None)
    book.add([stale, Signal("ids.many", SRC, 2, {"sids": [1, 2, 3]}, at=None)], NOW)    # poll time only
    p = Pipeline(owner_ms(), book=book, save=False)
    p.on_poll(ch, quiet(NOW - 10, "defense"), quiet(NOW, "defense"))
    assert not inc.acted[0].get("rearmed") and inc.protected_rule and ch.told("isolate_device") == []
    assert "zeek.scan" not in inc.code_at and "ids.many" not in inc.code_at


# --- a declared tester's incident sends no pushed message ----------------------------------------

@pytest.mark.parametrize("model,targets", [(None, ("192.168.10.20",)), ("urgent", ("192.168.10.20",)),
                                           (None, (DST,)), ("urgent", (DST,))])
def test_tester_incidents_send_no_notification_but_keep_their_report(model, targets):
    book = incidents.Book()
    _tester_scan(book, targets)
    ch = _tester_chan("monitoring")
    m = Scripted({**URGENT, "actions": []}) if model else None
    Pipeline(make_tester_ms(m), book=book, save=False).on_poll(ch, quiet(NOW - 10, "monitoring"),
                                                              quiet(NOW, "monitoring"))
    assert ch.told("notify") == [] and ch.told("mode_set") == []
    assert ch.told("report")                                        # the Brain page keeps it


def test_a_non_tester_at_the_same_time_and_one_aimed_at_the_tester_are_told_as_before():
    book = incidents.Book()
    _tester_scan(book, (DST,))
    book.add([_scan_of(NEW, [DST, TESTER])], NOW)                    # an attacker; the tester is among its targets
    ch = _tester_chan("monitoring")
    Pipeline(make_tester_ms(), book=book, save=False).on_poll(ch, quiet(NOW - 10, "monitoring"), quiet(NOW, "monitoring"))
    told = ch.told("notify")
    assert told and all(TESTER not in n["title"] for n in told)
    assert any(NEW in n["title"] or NEW_MAC in n["title"] for n in told)


def test_the_digest_names_the_testers_in_one_line(tmp_path):
    from swirlagent import digest
    book = incidents.Book()
    [a] = _tester_scan(book)
    a.tester = True
    book.add([_scan_of(NEW, [DST])], NOW)
    assert digest.tester_lines(NOW + 60, book) == [{"host": TESTER, "incidents": 1}]


# --- a release and a new attack while a model call hangs ----------------------------------------

import threading  # noqa: E402

from swirlagent import pipeline as pl  # noqa: E402


class Hangs(Scripted):
    def __init__(self, answer):
        super().__init__(answer)
        self.started, self.go = threading.Event(), threading.Event()

    def chat(self, messages, tools, **kw):
        self.started.set()
        self.go.wait(10)
        return super().chat(messages, tools, **kw)


@pytest.mark.parametrize("busy_with", ["another", "itself"])
def test_the_rule_acts_again_while_the_model_hangs(monkeypatch, busy_with):
    """A person releases the action and the device attacks again while a model call hangs: the watch syncs the
    release and re-arms the incident (not only the round after the call), and the rule for a re-armed incident does
    not wait for the model."""
    monkeypatch.setattr(pl, "WATCH_EVERY", 0.02)
    book = incidents.Book()
    inc = isolated_by_the_rule(book, NOW - 400)
    other = None
    if busy_with == "another":
        [other] = book.add([Signal("ids.spread", NEW, 5, {"inside_targets": 12}, at=NOW - 30)], NOW - 30)
    ch = Firewall("defense", by="admin", since=NOW - 500)
    model = Hangs({**URGENT, "actions": []})
    p = Pipeline(owner_ms(model), book=book, save=False)
    news = []
    p.watch = lambda c: (None, Poll(NOW + 15, "defense", {}, frozenset()))
    monkeypatch.setattr(pl.signals, "evaluate", lambda prev, cur, st: list(news))
    target = other if other is not None else inc
    t = threading.Thread(target=lambda: p._one(ch, target, "defense", NOW), daemon=True)
    t.start()
    assert model.started.wait(5)
    ch.release(103, NOW - 200)                                       # a person releases it during the hung call
    news.append(severe(NOW - 20))                                    # and the device attacks again, after that
    for _ in range(300):
        if ch.told("isolate_device"):
            break
        time.sleep(0.01)
    isolated_during_hang = [x["mac"] for x in ch.told("isolate_device")]
    model.go.set()
    t.join(10)
    assert isolated_during_hang == [MAC]                             # before the model answered
    assert len([x for x in ch.told("isolate_device")]) == 1          # once: the verdict adds none
    assert len([n for n in urgent(ch) if "after a person released" in n["text"]]) >= 1
    assert inc.acted[0].get("rearmed") is True


def test_a_rearmed_incident_does_not_wait_for_the_model_in_defense():
    """With no call in flight: the round re-arms it and the rule acts before the model is asked (in defense the model
    would otherwise get its 45 s first)."""
    book = incidents.Book()
    isolated_by_the_rule(book, NOW - 400)
    ch = Firewall("defense", by="admin", since=NOW - 500)
    ch.release(103, NOW - 200)
    book.add([severe(NOW - 20)], NOW)
    model = Scripted({**URGENT, "actions": []})
    p = Pipeline(owner_ms(model), book=book, save=False)
    order = []
    real = ch.call
    ch.call = lambda tool, args=None: (order.append(tool), real(tool, args))[1]
    model_chat = model.chat
    model.chat = lambda *a, **k: (order.append("MODEL"), model_chat(*a, **k))[1]
    p.on_poll(ch, quiet(NOW - 10, "defense"), quiet(NOW, "defense"))
    assert "isolate_device" in order and order.index("isolate_device") < order.index("MODEL")


# --- a firewall whose alerts carry no times ------------------------------------

from pipeline_fakes import alerts as alerts_answer  # noqa: E402


def old_fw_poll(at, mode, count, minutes=1, sid=2019232):
    """An older firewall's `alerts` answer: by_sid rows only, no `sources`, no times."""
    res = alerts_answer([(sid, 1, SRC, DST)], minutes=minutes)
    res["suricata"]["by_sid"][0]["count"] = count
    return Poll(at, mode, {"alerts": res}, frozenset())


def test_a_reread_or_a_wider_window_after_a_release_is_not_new_evidence(capsys):
    """With a firewall whose alerts carry no times, the same alerts read again after a release (also in a wider
    window, as after the mode went to management, which counts them as grown) are not new: the released device is
    not isolated again."""
    book = incidents.Book()
    ch = Firewall("defense", by="admin", since=NOW - 3000)
    p = Pipeline(owner_ms(), book=book, save=False)
    p.on_poll(ch, None, old_fw_poll(NOW - 60, "defense", 3))
    p.on_poll(ch, old_fw_poll(NOW - 60, "defense", 3), old_fw_poll(NOW - 30, "defense", 6))   # the attack grows
    assert len(ch.told("isolate_device")) == 1
    first = ch.next_id
    ch.release(first, NOW - 20)
    prev = old_fw_poll(NOW - 30, "defense", 6)
    for i, (count, minutes) in enumerate([(6, 1), (6, 1), (9, 5), (9, 5)]):   # re-reads; then a 5-minute window
        cur = old_fw_poll(NOW + 30 * i, "defense", count, minutes)
        p.on_poll(ch, prev, cur)
        prev = cur
    assert len(ch.told("isolate_device")) == 1                       # never again on the old evidence
    assert capsys.readouterr().err.count("release_kept_evidence_time_unknown") == 1


def test_counts_that_grow_in_the_same_window_after_a_release_are_new():
    book = incidents.Book()
    ch = Firewall("defense", by="admin", since=NOW - 3000)
    p = Pipeline(owner_ms(), book=book, save=False)
    p.on_poll(ch, None, old_fw_poll(NOW - 60, "defense", 3))
    p.on_poll(ch, old_fw_poll(NOW - 60, "defense", 3), old_fw_poll(NOW - 30, "defense", 6))
    ch.release(ch.next_id, NOW - 20)
    p.on_poll(ch, old_fw_poll(NOW - 30, "defense", 6), old_fw_poll(NOW, "defense", 6))    # learnt; a re-read
    p.on_poll(ch, old_fw_poll(NOW, "defense", 6), old_fw_poll(NOW + 30, "defense", 9))    # grew after NOW >= release
    assert len(ch.told("isolate_device")) == 2


@pytest.mark.parametrize("reads,newer", [
    ([(3, 1), (3, 1)], None),                 # read again, nothing grew: undecidable -> the hold stands
    ([(3, 1), (5, 5)], None),                 # a wider window shows more: not proof
    ([(3, 1), (3, 1), (5, 1)], True),         # grew in the same window after a read made after the change
])
def test_the_old_evidence_hold_with_an_older_firewall(reads, newer):
    """With a firewall whose alerts carry no times, the same alerts read again are not new (the poll's time is not
    theirs). Only a count that grew in the same window after a read made after the change is new; the hold
    (`Pipeline._old_evidence`, the held-by-person check) asks the same question."""
    from swirlagent import signals
    st, book = signals.SignalState(), incidents.Book()
    prev = old_fw_poll(NOW - 60, "monitoring", 2)
    book.add(signals.evaluate(None, prev, st), prev.at)              # the attack, before the person's change
    [inc] = book.incidents.values()
    change = NOW - 5
    for i, (count, minutes) in enumerate(reads):
        cur = old_fw_poll(NOW + 30 * i, "monitoring", count, minutes)
        book.add(signals.evaluate(prev, cur, st), cur.at)
        prev = cur
    assert incidents.newer_than(inc, change) is newer


def test_the_pipeline_holds_and_says_so_once(capsys):
    book = incidents.Book()
    p = Pipeline(owner_ms(Scripted(URGENT)), book=book, save=False)
    ch = Firewall("monitoring", by="admin", since=NOW - 5)
    prev = old_fw_poll(NOW - 60, "monitoring", 2)
    p.on_poll(ch, None, prev)                                         # opened and looked at: before the change? held
    p.on_poll(ch, prev, old_fw_poll(NOW, "monitoring", 4, minutes=5))   # a wider window: not proof
    assert ch.mode == "monitoring" and ch.told("isolate_device") == []
    assert capsys.readouterr().err.count("evidence_time_unknown") == 1


def test_a_rules_retry_runs_during_a_hung_call(monkeypatch):
    """The retry of a rule's refused action (the hourly limit, say) runs during the call, not after it."""
    monkeypatch.setattr(pl, "WATCH_EVERY", 0.02)
    book = incidents.Book()
    [other] = book.add([Signal("ids.spread", NEW, 5, {"inside_targets": 12}, at=NOW - 30)], NOW - 30)
    [inc] = [i for i in book.add([severe(NOW - 20)], NOW - 20) if i.host == SRC]
    inc.protected_rule, inc.triaged_score = True, inc.score                # the rule took it; its action was refused
    ch = Firewall("defense", by="admin", since=NOW - 500)
    model = Hangs({**URGENT, "actions": []})
    p = Pipeline(owner_ms(model), book=book, save=False)
    p.defense.retries[inc.id] = {"kind": "isolate_device", "target": MAC, "minutes": 30, "reason": "rule: x",
                                 "by": "calibration", "at": NOW, "tries": 1}
    p.watch = lambda c: (None, Poll(NOW + 15, "defense", {}, frozenset()))
    monkeypatch.setattr(pl.signals, "evaluate", lambda prev, cur, st: [])
    t = threading.Thread(target=lambda: p._one(ch, other, "defense", NOW), daemon=True)
    t.start()
    assert model.started.wait(5)
    for _ in range(300):
        if ch.told("isolate_device"):
            break
        time.sleep(0.01)
    during = [x["mac"] for x in ch.told("isolate_device")]
    model.go.set()
    t.join(10)
    assert during == [MAC]



@pytest.mark.parametrize("shape", ["mode_words", "verdict_only"])
def test_the_held_by_person_warn_goes_whatever_the_reason_was(shape):
    """Whatever the reason of the first look's NOT-isolated ("the mode is monitoring, where the brain may not act",
    the gate's "…, not defense", or none), the owner hears that the owed isolate was not carried out."""
    book = incidents.Book()
    old = _owed(book, NOW - 900)
    if shape == "mode_words":
        old.not_done = [{"kind": "isolate_device", "target": MAC, "minutes": 30,
                         "why": "the mode is monitoring, where the brain may not act"}]
    else:
        old.not_done = []
    ch = Firewall("monitoring", by="admin", since=NOW - 300)
    _new_attacker(ch, book, NOW - 5)
    p = Pipeline(owner_ms(ByHost()), book=book, save=False)
    p.on_poll(ch, quiet(NOW - 10, "monitoring"), quiet(NOW, "monitoring"))
    assert MAC not in [x["mac"] for x in ch.told("isolate_device")]
    warns = [n for n in ch.told("notify") if n["title"].startswith(f"Incident {old.id}: not carried out")]
    assert len(warns) == 1 and MAC in warns[0]["title"]


class Seq(Scripted):
    """Answers the triages in order (the last one repeats)."""

    def __init__(self, *answers):
        super().__init__(answers[0])
        self.seq = list(answers)

    def chat(self, messages, tools, **kw):
        self.answer = self.seq.pop(0) if len(self.seq) > 1 else self.seq[0]
        return super().chat(messages, tools, **kw)


@pytest.mark.parametrize("second_isolates", [True, False])
def test_never_not_isolated_and_done_for_the_same_device_in_one_round(second_isolates):
    """The first look (real, urgent, defense, no action) must not send "NOT isolated … proposed no action" when the
    second look of entering defense isolates the device in the same round: no two contradictory urgents. The
    NOT-isolated one waits for the round's end; it goes only when the device is still not isolated then."""
    book = incidents.Book()
    book.add([Signal("ids.spread", SRC, 5, {"inside_targets": 12}, at=NOW - 5)], NOW)
    ch = Firewall("management", by="admin", since=NOW - 3000)
    no_action = {**URGENT, "actions": []}
    model = Seq(no_action, URGENT if second_isolates else no_action)
    p = Pipeline(owner_ms(model), book=book, save=False)
    p.on_poll(ch, quiet(NOW - 10, "management"), quiet(NOW, "management"))
    nots = [n for n in urgent(ch) if "NOT isolated" in n["title"]]
    dones = [n for n in urgent(ch) if "Done: isolate_device" in n["text"]]
    if second_isolates:
        assert [x["mac"] for x in ch.told("isolate_device")] == [MAC] and nots == [] and len(dones) == 1
    else:
        assert ch.told("isolate_device") == [] and len(nots) == 1


# --- a tester (or a protected host) known only by MAC, on every rule path ------------------------

TESTER_REFUSAL = ("that target is a declared tester ([actions] testers): the firewall never lets the brain block or "
                  "isolate it")
PROTECTED_REFUSAL = "that target is protected: the firewall never lets the brain block or isolate it"


class Refuses(Firewall):
    def __init__(self, *a, refusal=TESTER_REFUSAL, **k):
        super().__init__(*a, **k)
        self.refusal = refusal

    def call(self, tool, args=None):
        if tool == "isolate_device" and tool in GRANTS[self.mode]:
            self.calls.append((tool, args))
            raise ToolRefused(self.refusal)
        return super().call(tool, args)


def _severe_spread(host, marks=()):
    facts = {k: True for k in marks}
    return [Signal("ids.severe", host, 5, {"sids": [1], "count": 3, "targets": [DST], **facts}, at=NOW - 5),
            Signal("ids.spread", host, 5, {"inside_targets": 12, "targets": [DST], **facts}, at=NOW - 5)]


def _chan(cls=Firewall, mode="management", **k):
    ch = cls(mode, by="admin", since=NOW - 3000, **k)
    ch.results["leases"] = {"leases": [{"mac": TESTER_MAC, "ip": TESTER, "hostname": "nb"}],
                            "untrusted": ["leases[].hostname"]}
    return ch


@pytest.mark.parametrize("signals_of", ["scan", "severe_spread"])        # protected-host rule / fallback rule
def test_a_mac_tester_marked_by_the_firewall_raises_nothing_on_the_at_once_path(signals_of):
    """Management (no leases), the tester's severe alerts reach the protected host: with the firewall's mark the
    at-once rule raises nothing (it does not raise defense first and then get refused as a tester)."""
    book = incidents.Book()
    if signals_of == "scan":
        _tester_scan(book, (DST,), marked=True)
    else:
        book.add(_severe_spread(TESTER, ("tester",)), NOW)
    ch = _chan()
    Pipeline(make_tester_ms(by_mac=True), book=book, save=False).on_poll(ch, quiet(NOW - 10, "management"),
                                                                       quiet(NOW, "management"))
    assert ch.told("mode_set") == [] and ch.told("isolate_device") == [] and ch.told("notify") == []
    assert ch.mode == "management"


@pytest.mark.parametrize("signals_of", ["scan", "severe_spread"])
def test_a_tester_refusal_without_the_mark_puts_the_mode_back(signals_of):
    """An older firewall (no `tester` mark): the agent cannot tell; the firewall refuses the isolate as a tester's,
    and the rule's raise goes back at once, with no message."""
    book = incidents.Book()
    if signals_of == "scan":
        _tester_scan(book, (DST,))
    else:
        book.add(_severe_spread(TESTER), NOW)
    ch = _chan(Refuses)
    Pipeline(make_tester_ms(by_mac=True), book=book, save=False).on_poll(ch, quiet(NOW - 10, "management"),
                                                                       quiet(NOW, "management"))
    assert [a["mode"] for a in ch.told("mode_set")] == ["defense", "management"] and ch.mode == "management"
    assert ch.told("notify") == []


def test_a_protected_host_by_mac_as_the_source_is_not_acted_on():
    owner = MS(None, True, "act")
    owner.owner = Owner.from_config({"protected": [DST, TESTER_MAC]})
    book = incidents.Book()
    book.add([_scan_of(TESTER, [DST])], NOW)
    book.add([Signal("zeek.scan", TESTER, 5, {**_scan_of(TESTER, [DST]).facts, "protected_source": True},
                     at=NOW - 4)], NOW)
    ch = _chan()
    Pipeline(owner, book=book, save=False).on_poll(ch, quiet(NOW - 10, "management"), quiet(NOW, "management"))
    # no rule acts for it (no defense, no isolate); the closer look (management -> monitoring) is unchanged for a
    # protected host — only a declared tester's incident never changes the mode
    assert "defense" not in [a["mode"] for a in ch.told("mode_set")] and ch.told("isolate_device") == []
    [inc] = book.incidents.values()
    assert inc.protected_src is True and inc.tester is False


def test_after_a_verdict_and_in_the_watch_a_marked_tester_gets_no_rule(monkeypatch):
    monkeypatch.setattr(pl, "WATCH_EVERY", 0.02)
    book = incidents.Book()
    [other] = book.add([Signal("ids.spread", NEW, 5, {"inside_targets": 12}, at=NOW - 30)], NOW - 30)
    ch = _chan(mode="defense")
    model = Hangs({**URGENT, "actions": []})
    p = Pipeline(make_tester_ms(model, by_mac=True), book=book, save=False)
    news = []
    p.watch = lambda c: (None, Poll(NOW + 15, "defense", {}, frozenset()))
    monkeypatch.setattr(pl.signals, "evaluate", lambda prev, cur, st: list(news))
    t = threading.Thread(target=lambda: p._one(ch, other, "defense", NOW), daemon=True)
    t.start()
    assert model.started.wait(5)
    news.extend(_severe_spread(TESTER, ("tester",)))                  # the tester attacks during the hung call
    time.sleep(0.3)
    model.go.set()
    t.join(10)
    p.on_poll(ch, quiet(NOW + 20, "defense"), quiet(NOW + 30, "defense"))   # its own verdict (real, urgent) next
    assert TESTER_MAC not in [x["mac"] for x in ch.told("isolate_device")]
    assert not [n for n in ch.told("notify") if TESTER in n.get("title", "") or TESTER in n.get("text", "")]


def test_a_rearmed_tester_incident_gets_no_rule():
    book = incidents.Book()
    [inc] = book.add(_severe_spread(TESTER, ("tester",)), NOW - 400)
    inc.triaged_score, inc.protected_rule = inc.score, True
    inc.acted = [{"id": 103, "kind": "isolate_device", "target": TESTER_MAC, "minutes": 30, "at": NOW - 400,
                  "by": "calibration", "released": False}]
    ch = _chan(mode="defense")
    ch.recent.append({"id": 103, "kind": "isolate_device", "target": TESTER_MAC, "released_at": int(NOW - 200),
                      "released_by": "admin"})
    book.add(_severe_spread(TESTER, ("tester",)), NOW)
    Pipeline(make_tester_ms(by_mac=True), book=book, save=False).on_poll(ch, quiet(NOW - 10, "defense"),
                                                                       quiet(NOW, "defense"))
    assert ch.told("isolate_device") == [] and ch.told("notify") == []



def _scan_view(at, failed, conns=None):
    return Signal("zeek.scan", SRC, 5, {"responders": 40, "ports": 200, "max_responder_ports": 200,
                                        "conns": conns or failed + 10, "failed": failed, "failed_pct": 95,
                                        "window_s": 600, "targets": [DST]}, at=at)


def _scan_isolated_then_released(book, ch, p):
    [inc] = book.add([_scan_view(NOW - 400, 300)], NOW - 390)
    inc.triaged_score, inc.protected_rule, inc.urgent_told, inc.defense = inc.score, True, True, True
    inc.acted = [{"id": 103, "kind": "isolate_device", "target": MAC, "minutes": 30, "at": NOW - 390,
                  "by": "calibration", "released": False}]
    ch.release(103, NOW - 200)
    p.on_poll(ch, quiet(NOW - 110, "defense"), quiet(NOW - 100, "defense"))        # the release is learnt
    return inc


def test_ordinary_traffic_and_a_stray_failed_connection_after_a_release_rearm_nothing():
    """After a release, three lookups at the box and an HTTP GET do not re-arm: the firewall does not move the scan's
    time for ordinary traffic; a stray failed connection (one more failed, a newer time) is no scan going on
    either."""
    book = incidents.Book()
    ch = Firewall("defense", by="admin", since=NOW - 3000)
    p = Pipeline(owner_ms(), book=book, save=False)
    inc = _scan_isolated_then_released(book, ch, p)
    book.add([_scan_view(NOW - 400, 300, conns=330)], NOW - 50)                    # ordinary traffic: conns only
    p.on_poll(ch, quiet(NOW - 60, "defense"), quiet(NOW - 50, "defense"))
    book.add([_scan_view(NOW - 40, 301)], NOW - 30)                                # one stray failed connection
    p.on_poll(ch, quiet(NOW - 40, "defense"), quiet(NOW - 30, "defense"))
    assert ch.told("isolate_device") == [] and not inc.acted[0].get("rearmed")


def test_the_scan_going_on_after_a_release_is_acted_on():
    book = incidents.Book()
    ch = Firewall("defense", by="admin", since=NOW - 3000)
    p = Pipeline(owner_ms(), book=book, save=False)
    inc = _scan_isolated_then_released(book, ch, p)
    book.add([_scan_view(NOW - 40, 305)], NOW - 30)
    p.on_poll(ch, quiet(NOW - 40, "defense"), quiet(NOW - 30, "defense"))
    book.add([_scan_view(NOW - 5, 320)], NOW)                                      # 20 more unanswered: a scan
    p.on_poll(ch, quiet(NOW - 10, "defense"), quiet(NOW, "defense"))
    assert [x["mac"] for x in ch.told("isolate_device")] == [MAC] and inc.acted[0]["rearmed"] is True


def test_a_person_change_after_the_release_is_the_later_decision_no_contradiction():
    """Evidence newer than the release but older than a person's later mode change does not re-arm: one message
    must not say both "old evidence does not raise the mode" and "New evidence … after a person released"."""
    book = incidents.Book()
    inc = isolated_by_the_rule(book, NOW - 400)
    ch = Firewall("monitoring", by="admin", since=NOW - 60)
    ch.release(103, NOW - 200)
    book.add([severe(NOW - 100)], NOW - 90)                                        # between the two decisions
    p = Pipeline(owner_ms(), book=book, save=False)
    p.on_poll(ch, quiet(NOW - 10, "monitoring"), quiet(NOW, "monitoring"))
    p.on_poll(ch, quiet(NOW + 20, "monitoring"), quiet(NOW + 30, "monitoring"))
    assert not inc.acted[0].get("rearmed") and ch.told("isolate_device") == []
    assert not [n for n in ch.told("notify") if "after a person released" in n.get("text", "")]


def _held_case(book, verdict_first=True):
    """A attacked the protected host; a person set management by hand after it; B then raises defense."""
    [a] = book.add([Signal("ids.severe", SRC, 5, {"sids": [2019232], "count": 3, "targets": [DST]}, at=NOW - 900)],
                   NOW - 890)
    book.person_mode_at, book.person_mode_seen = NOW - 300, NOW - 290
    return a


def test_a_late_first_verdict_does_not_act_on_held_evidence():
    """After the warn "not carried out … that person's decision stands", the incident's first triage (delayed by the
    hourly limit) does not isolate on that held evidence: nothing new came from the host."""
    book = incidents.Book()
    a = _held_case(book)
    ch = Firewall("defense", by="brain:test", since=NOW - 200)
    p = Pipeline(owner_ms(Scripted(URGENT)), book=book, save=False)
    p.on_poll(ch, quiet(NOW - 10, "defense"), quiet(NOW, "defense"))
    assert ch.told("isolate_device") == [] and a.verdict and a.verdict.get("verdict") == "real"
    warns = [n for n in ch.told("notify") if n["title"].startswith(f"Incident {a.id}: not carried out")]
    assert len(warns) == 1
    assert not [n for n in urgent(ch) if "NOT isolated" in n["title"]]


@pytest.mark.parametrize("model", [None, "answers"])
def test_new_evidence_from_a_held_host_lifts_the_hold_at_once(model):
    """A held host that attacks the protected host again (two new alerts) is acted on at once, as the warn says (new
    evidence is acted on as usual): the rule is already spent, so the re-triage must not wait."""
    book = incidents.Book()
    a = _held_case(book)
    a.triaged_score, a.protected_rule = a.score, True
    a.held_since, a.held_seen = NOW - 300, NOW - 290                               # as the agent marked it then
    ch = Firewall("defense", by="brain:test", since=NOW - 200)
    p = Pipeline(owner_ms(Scripted({**URGENT, "actions": []}) if model else None), book=book, save=False)
    p.on_poll(ch, quiet(NOW - 70, "defense"), quiet(NOW - 60, "defense"))          # held: nothing
    assert ch.told("isolate_device") == [] and a.held_since == NOW - 300
    book.add([severe(NOW - 20)], NOW - 15)                                         # after the person's change
    p.on_poll(ch, quiet(NOW - 10, "defense"), quiet(NOW, "defense"))
    assert [x["mac"] for x in ch.told("isolate_device")] == [MAC] and a.held_since is None


def test_the_marked_mac_tester_never_asks_for_a_raise():
    """With the firewall's mark no `mode_set` is ever asked, so the firewall's own "The brain is in defense mode"
    urgent never goes out (it goes out only on the safety-net path, before the put-back)."""
    book = incidents.Book()
    _tester_scan(book, (DST,), marked=True)
    ch = _chan()
    Pipeline(make_tester_ms(by_mac=True), book=book, save=False).on_poll(ch, quiet(NOW - 10, "management"),
                                                                       quiet(NOW, "management"))
    assert "mode_set" not in ch.names()


def test_a_tester_removed_while_its_incident_is_open_stays_one_for_its_old_evidence():
    """Testers removed while the incident is open: the former tester's old test traffic stays a test, it is not isolated for it."""
    book = incidents.Book()
    _tester_scan(book, (DST,))
    ch = _chan()
    ms = make_tester_ms()
    p = Pipeline(ms, book=book, save=False)
    p.on_poll(ch, quiet(NOW - 10, "management"), quiet(NOW, "management"))
    [inc] = book.incidents.values()
    assert inc.tester
    ms.owner = Owner.from_config({"protected": [DST]})                             # the tester is removed
    inc.triaged_score = None                                                       # looked at again (a retry, say)
    p.on_poll(ch, quiet(NOW + 20, "management"), quiet(NOW + 30, "management"))
    assert inc.tester and inc.tester_until == NOW + 30 and ch.told("isolate_device") == [] and ch.mode == "management"
    again = _scan_of(TESTER, [DST], at=NOW + 40)
    again = Signal(again.code, again.host, again.weight, {**again.facts, "failed": 3950, "conns": 4050}, at=again.at)
    book.add([again], NOW + 45)                                                    # it scans again, not a tester now
    p.on_poll(ch, quiet(NOW + 50, "management"), quiet(NOW + 60, "management"))
    assert not inc.tester and ch.mode == "defense" and [x["mac"] for x in ch.told("isolate_device")] == [TESTER_MAC]


class CapFull(Firewall):
    def call(self, tool, args=None):
        if tool == "notify" and isinstance(args, dict) and "action" in (args.get("about") or {}):
            self.calls.append((tool, args))
            raise ToolRefused("about.action: at most 10 notifications an hour about actions this brain took")
        return super().call(tool, args)


def test_the_rules_done_message_survives_a_full_action_budget():
    book = incidents.Book()
    book.add([severe(NOW - 5)], NOW)
    ch = CapFull("monitoring", by="admin", since=NOW - 3000)
    Pipeline(owner_ms(), book=book, save=False).on_poll(ch, quiet(NOW - 10, "monitoring"), quiet(NOW, "monitoring"))
    sent = [a for t, a in ch.calls if t == "notify" and "about" not in a and a["severity"] == "urgent"]
    assert sent and "isolated" in sent[0]["title"]


def test_the_agent_marks_what_a_persons_change_holds_when_it_learns_of_it():
    book = incidents.Book()
    [a] = book.add([Signal("ids.severe", SRC, 5, {"sids": [2019232], "count": 3, "targets": [DST]}, at=NOW - 600)],
                   NOW - 590)
    a.triaged_score, a.protected_rule = a.score, True
    ch = Firewall("monitoring", by="admin", since=NOW - 300)
    _new_attacker(ch, book, NOW - 5)
    p = Pipeline(owner_ms(), book=book, save=False)
    p.on_poll(ch, quiet(NOW - 10, "monitoring"), quiet(NOW, "monitoring"))
    assert a.held_since == NOW - 300 and book.person_mode_at == NOW - 300
    book.add([severe(NOW + 10)], NOW + 15)
    p.on_poll(ch, quiet(NOW + 20, "defense"), quiet(NOW + 30, "defense"))
    assert MAC in [x["mac"] for x in ch.told("isolate_device")]



def test_a_former_testers_new_attack_inside_its_open_incident_is_acted_on_at_once():
    """A former tester repeats its sweep and attack at the protected host after its removal (same two codes, no
    triage due): the rule acts at once, not later when defense comes for another device."""
    book = incidents.Book()
    _tester_scan(book, (DST,))
    ch = _chan()
    ms = make_tester_ms()
    p = Pipeline(ms, book=book, save=False)
    p.on_poll(ch, quiet(NOW - 10, "management"), quiet(NOW, "management"))
    [inc] = book.incidents.values()
    ms.owner = Owner.from_config({"protected": [DST]})                             # removed
    p.on_poll(ch, quiet(NOW + 20, "management"), quiet(NOW + 30, "management"))
    assert ch.told("isolate_device") == []                                         # the old test stays a test
    again = _scan_of(TESTER, [DST], at=NOW + 40)
    again = Signal(again.code, again.host, again.weight, {**again.facts, "failed": 3950, "conns": 4050}, at=again.at)
    book.add([again], NOW + 45)                                                    # it scans again (no retry needed)
    p.on_poll(ch, quiet(NOW + 50, "management"), quiet(NOW + 60, "management"))
    assert not inc.tester and ch.mode == "defense" and [x["mac"] for x in ch.told("isolate_device")] == [TESTER_MAC]


def _fw_scan(at, failed=200):
    return Signal("zeek.scan", SRC, 5, {"responders": 1, "ports": 200, "max_responder_ports": 200, "conns": failed,
                                        "failed": failed, "failed_pct": 100, "window_s": 600,
                                        "targets": ["192.168.10.1"]}, at=at)


def test_a_box_only_scan_after_a_persons_change_is_not_called_older():
    """A device that scanned only the box after a person's change: the firewall dates a box scan, so the scan is
    new (not "older than the mode a person set") and the model's isolate is carried out."""
    book = incidents.Book()
    book.person_mode_at, book.person_mode_seen = NOW - 300, NOW - 290
    book.add([_fw_scan(NOW - 30)], NOW - 20)
    ch = Firewall("defense", by="brain:test", since=NOW - 100)
    p = Pipeline(owner_ms(Scripted(URGENT)), book=book, save=False)
    p.on_poll(ch, quiet(NOW - 10, "defense"), quiet(NOW, "defense"))
    assert [x["mac"] for x in ch.told("isolate_device")] == [MAC]
    assert not [n for n in ch.told("notify") if "older than the mode" in n.get("text", "")]


def test_a_scan_with_no_time_after_a_persons_change_is_held_and_not_called_older():
    book = incidents.Book()
    book.person_mode_at, book.person_mode_seen = NOW - 300, NOW - 290
    book.add([_fw_scan(None)], NOW - 20)                                           # an older firewall: no time
    ch = Firewall("defense", by="brain:test", since=NOW - 100)
    p = Pipeline(owner_ms(Scripted(URGENT)), book=book, save=False)
    p.on_poll(ch, quiet(NOW - 10, "defense"), quiet(NOW, "defense"))
    assert ch.told("isolate_device") == []
    [w] = [n for n in ch.told("notify") if "not carried out" in n["title"]]
    assert "older than" not in w["text"] and "no time the brain can compare" in w["text"]
    assert "in defense" not in w["title"]                                         # a verdict's own path


def test_a_box_only_rescan_after_a_release_is_isolated_again():
    book = incidents.Book()
    ch = Firewall("defense", by="admin", since=NOW - 3000)
    p = Pipeline(owner_ms(), book=book, save=False)
    [inc] = book.add([_fw_scan(NOW - 400, 200)], NOW - 390)
    owner = MS(None, True, "act")
    owner.owner = Owner.from_config({"protected": ["192.168.10.1"]})
    p.model_state = owner
    inc.triaged_score, inc.protected_rule, inc.defense = inc.score, True, True
    inc.acted = [{"id": 103, "kind": "isolate_device", "target": MAC, "minutes": 30, "at": NOW - 390,
                  "by": "calibration", "released": False}]
    ch.release(103, NOW - 200)
    p.on_poll(ch, quiet(NOW - 110, "defense"), quiet(NOW - 100, "defense"))
    book.add([_fw_scan(NOW - 40, 210)], NOW - 30)
    p.on_poll(ch, quiet(NOW - 40, "defense"), quiet(NOW - 30, "defense"))
    book.add([_fw_scan(NOW - 5, 240)], NOW)
    p.on_poll(ch, quiet(NOW - 10, "defense"), quiet(NOW, "defense"))
    assert [x["mac"] for x in ch.told("isolate_device")] == [MAC]


def test_the_second_look_warn_keeps_its_defense_words_only_on_its_own_path():
    book = incidents.Book()
    a = _owed(book, NOW - 900)
    ch = Firewall("monitoring", by="admin", since=NOW - 300)
    _new_attacker(ch, book, NOW - 5)
    Pipeline(owner_ms(ByHost()), book=book, save=False).on_poll(ch, quiet(NOW - 10, "monitoring"),
                                                               quiet(NOW, "monitoring"))
    [w] = [n for n in ch.told("notify") if n["title"].startswith(f"Incident {a.id}: not carried out")]
    assert "in defense" in w["title"] and w["text"].startswith("Defense is on now")
