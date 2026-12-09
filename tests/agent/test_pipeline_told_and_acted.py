"""What the real Pipeline and functions tell and do: put-backs, repeated urgents, rule retries, wording.
Addresses and MACs are invented (those of test_decision_table.py)."""
from __future__ import annotations

import pytest
from pipeline_fakes import Scripted
from test_decision_table import D, DST, ISOLATE, MAC, NOW, OTHER, OTHER_MAC, SRC, Fw
from test_put_back_record import NOACT, PROTECTED, TESTER, handling, notes, quiet  # noqa: F401  (the fixture)
from test_decision_and_clock_cases import owner_ms

from swirlagent import incidents
from swirlagent.channel import ChannelDown
from swirlagent.pipeline import Pipeline
from swirlagent.signals import Poll


def run_logins(owner, model, ch=None, rounds=3):
    ms = owner_ms(Scripted(model), protected=())
    ms.owner = owner
    ch = ch or Fw("management", "brain:test", NOW - 5000)
    p = Pipeline(ms, book=incidents.Book(), save=False)
    prev = Poll(D - 30, ch.mode, {"events": {"events": []}}, frozenset())
    p.on_poll(ch, Poll(D - 60, ch.mode, {}, frozenset()), prev)
    rows = [{"id": i, "action": "login.fail", "actor": "sshd", "detail": SRC, "time": int(D - 60 + i)}
            for i in range(1, 13)]
    for k in range(rounds):
        ch.clock = D + 30 * k
        cur = Poll(D + 30 * k, ch.mode, {"events": {"events": rows if k == 0 else []}}, frozenset())
        p.on_poll(ch, prev, cur)
        prev = cur
    return ch, p



def test_a_put_back_message_never_also_says_wanted_defense_not_raised(quiet):
    ch, p = run_logins(PROTECTED, ISOLATE)
    texts = [n["text"] for n in notes(ch)]
    assert texts and any("put back to" in t for t in texts)
    assert not [t for t in texts if "put back" in t and "wanted defense, not raised" in t]



NOLEASE = "192.168.10.141"                  # no lease, no neighbour row: its MAC cannot be known (cause no_mac)
WARN = {"verdict": "real", "severity": "warn", "summary": "It attacks.", "reasons": ["severe alerts"], "mode": "stay",
        "actions": []}


def test_a_cause_that_stays_gets_no_second_urgent_from_later_looks(quiet):
    from test_decision_and_clock_cases import rnd, severe
    ms = owner_ms(Scripted(WARN), protected=(DST,))
    ch = Fw("defense", "brain:test", NOW - 5000)
    p = Pipeline(ms, book=incidents.Book(), save=False)
    for k in range(8):
        t = D + 60 * k
        p.book.add([severe(NOLEASE, t - 5, targets=(DST,), count=8 + 20 * k)], t - 3)
        inc = next(iter(p.book.incidents.values()))
        inc.triaged_score = None if k else inc.triaged_score         # each round a new look of the incident
        rnd(p, ch, t)
    assert ms.model.calls >= 3
    urgent = [n for n in notes(ch) if n["severity"] == "urgent" and NOLEASE in n["title"] + n["text"]]
    assert len(urgent) == 1, [n["title"] for n in urgent]



LOWER = {"verdict": "real", "severity": "warn", "summary": "Quiet now.", "reasons": ["one alert"], "mode": "monitoring",
         "actions": []}


@pytest.mark.parametrize("ceiling", ["management", "defense"])
def test_a_verdict_never_lowers_a_persons_defense_and_a_lowering_is_no_raise(quiet, ceiling):
    """A person set defense; may_enter is management (or defense); a verdict asks for monitoring: the person's mode
    stays, journaled as a lowering held (never as a raise the ceiling blocked)."""
    from test_decision_and_clock_cases import rnd, severe
    ms = owner_ms(Scripted(LOWER), protected=())
    ch = Fw("defense", "admin", NOW - 600)
    ch.ceiling = ceiling
    p = Pipeline(ms, book=incidents.Book(), save=False)
    p.book.add([severe(OTHER, D - 5, targets=("192.168.10.20",), count=8)], D - 3)
    for k in range(3):
        rnd(p, ch, D + 30 * k)
    assert ms.model.calls >= 1
    assert ch.mode == "defense" and [a for t, a in ch.calls if t == "mode_set"] == []
    names = [e for e, k in quiet]
    assert "mode_raise_held" not in names and "mode_lower_held" in names



def test_a_device_that_took_a_marked_testers_address_never_becomes_the_mark(quiet):
    """The incident is a tester's by the firewall's mark on its evidence; the address now ties to another device: the
    lasting mark must not name that device's MAC (the list does not spare it)."""
    from swirlagent.signals import Signal
    ch, p, inc, told = handling(TESTER)
    inc.signals = [Signal("login.failures", SRC, 3, {"count": 12, "addresses": 1, "tester": True})]
    ch.results["leases"] = {"leases": [{"mac": OTHER_MAC, "ip": SRC, "hostname": "b"}]}
    told.call("mode_set", {"mode": "defense", "reason": "x"})
    assert inc.fw_spared is None or inc.fw_spared.get("target") != OTHER_MAC


def test_a_landed_put_back_stays_landed_when_the_closer_look_drops(quiet):
    class DropsOnMonitoring(Fw):
        def call(self, tool, args=None):
            if tool == "mode_set" and args.get("mode") == "monitoring":
                raise ChannelDown("dropped")
            return super().call(tool, args)
    ch, p, inc, told = handling(PROTECTED, DropsOnMonitoring("management", "brain:test", NOW - 5000))
    told.call("mode_set", {"mode": "defense", "reason": "x"})
    assert ch.mode == "management"
    assert told.put_back.outcome == "landed" and told.put_back.mode == "management"



BENIGN = {"verdict": "false_alarm", "severity": "info", "summary": "A backup job.", "reasons": ["known"],
          "mode": "stay", "actions": []}


def _pending_rule(rule, owner):
    """An incident of NOLEASE whose rule could not act (no MAC: no lease), its evidence newer than that attempt; then
    the lease appears (the cause is gone). The model calls each re-look a false alarm."""
    from swirlagent.signals import Signal
    ms = owner_ms(Scripted(BENIGN), protected=(DST,))
    ms.owner = owner
    ch = Fw("defense", "brain:test", NOW - 5000)
    p = Pipeline(ms, book=incidents.Book(), save=False)
    target = DST if rule == "protected" else "192.168.10.20"     # the fallback: no protected host attacked
    sigs = [Signal("ids.severe", NOLEASE, 5, {"sids": [1], "count": 9, "targets": [target]}, at=D - 50),
            Signal("ids.spread", NOLEASE, 5, {"inside_targets": 12}, at=D - 50)]
    p.book.add(sigs, D - 49)
    inc = next(iter(p.book.incidents.values()))
    inc.triaged_score = inc.score
    inc.rule_pending = {"rule": rule, "cause": "no_mac", "at": D - 100, "seen": D - 100, "agent": D - 100,
                        "told": ["no_mac"], "noted": None}
    ch.results["leases"] = {"leases": [{"mac": "02:00:5e:00:53:a1", "ip": NOLEASE, "hostname": "c"}]}
    return ch, p, ms, inc


def _rounds(p, ch, start, n):
    from test_decision_and_clock_cases import rnd
    for k in range(n):
        rnd(p, ch, start + 30 * k)


@pytest.mark.parametrize("rule, owner", [("fallback", None), ("protected", "unlisted")],
                         ids=["fallback_benign", "protected_target_unlisted"])
def test_a_lifted_cause_gives_one_re_look_then_quiet_until_new_evidence(quiet, rule, owner):
    from swirlagent.calibration import Owner
    from swirlagent.signals import Signal
    who = Owner.from_config({"protected": [DST], "testers": []}) if owner is None else \
        Owner.from_config({"protected": [], "testers": []})          # the protected host was taken off the list
    ch, p, ms, inc = _pending_rule(rule, who)
    _rounds(p, ch, D, 20)
    assert ms.model.calls == 1, ms.model.calls
    assert inc.rule_pending is not None                     # still pending: newer evidence may re-arm it
    tgt = DST if rule == "protected" else "192.168.10.20"
    p.book.add([Signal("ids.severe", NOLEASE, 5, {"sids": [1], "count": 30, "targets": [tgt]}, at=D + 700)], D + 701)
    _rounds(p, ch, D + 705, 5)
    assert ms.model.calls == 2, ms.model.calls



class Exhausted(Fw):
    """The hourly limit is spent the whole time: every isolate refused, "the next is possible in WAIT"."""
    wait = "59 min"

    def call(self, tool, args=None):
        if tool == "isolate_device":
            from swirlagent.channel import ToolRefused
            self.calls.append((tool, args))
            raise ToolRefused("the brain may start 1 actions an hour ([brain] actions_per_hour) and has started 1: "
                              f"the next is possible in {self.wait}")
        return super().call(tool, args)


def attempts_per_hour(wait, every5=False, hours=3):
    """A steady attacker for `hours`; the model answers real / urgent / isolate; LOOKS every 5 min when `every5`."""
    from test_decision_and_clock_cases import rnd, severe
    model = Scripted(ISOLATE)
    ch = Exhausted("defense", "brain:test", NOW - 5000)
    ch.wait = wait
    p = Pipeline(owner_ms(model, protected=()), book=incidents.Book(), save=False)
    p.book.add([severe(SRC, D - 5, targets=(DST,), count=8)], D - 3)
    rnd(p, ch, D)
    at = []
    for k in range(hours * 120):
        t = D + 30 * (k + 1)
        p.book.add([severe(SRC, t - 2, targets=(DST,), count=12 + k)], t - 1)
        if every5 and k % 10 == 9:
            for inc in p.book.incidents.values():
                inc.triaged_score = None
        n = len([1 for c, a in ch.calls if c == "isolate_device"])
        rnd(p, ch, t)
        at += [t] * (len([1 for c, a in ch.calls if c == "isolate_device"]) - n)
    return [len([x for x in at if D + 3600 * h < x <= D + 3600 * (h + 1)]) for h in range(hours)]


@pytest.mark.parametrize("wait", ["59 min", "45 min", "20 min", "2 min"])
def test_rule_retries_are_capped_per_hour_while_the_attack_goes_on(quiet, wait):
    """The limit stays spent for 6 hours, the attack goes on. The brain tries at most 1 + RULE_RETRIES times an hour
    (the refusal and its retries), and never gives up for good while new evidence comes."""
    from swirlagent import defense
    per_hour = attempts_per_hour(wait, hours=6)
    assert all(1 <= n <= 1 + defense.RULE_RETRIES for n in per_hour), per_hour


class Frees(Fw):
    """The hourly limit is held by other actions until `free_at`; the firewall names the wait (at most an hour)."""
    free_at = 0.0

    def call(self, tool, args=None):
        if tool == "isolate_device" and self.clock < self.free_at:
            from swirlagent.channel import ToolRefused
            self.calls.append((tool, args))
            left = min(60, max(1, -(-int(self.free_at - self.clock) // 60)))
            raise ToolRefused("the brain may start 1 actions an hour ([brain] actions_per_hour) and has started 1: "
                              f"the next is possible in {left} min")
        out = super().call(tool, args)
        if tool == "isolate_device":
            self.landed = getattr(self, "landed", None) or self.clock
        return out


@pytest.mark.parametrize("path", ["model", "rule"])
@pytest.mark.parametrize("free", [30, 59, 61, 125, 190, 250])
def test_a_steady_attacker_is_isolated_within_a_round_of_the_limit_freeing(quiet, path, free):
    from swirlagent import defense
    from test_decision_and_clock_cases import rnd, severe
    ch = Frees("defense", "brain:test", NOW - 5000)
    ch.free_at = D + free * 60
    model = Scripted(ISOLATE) if path == "model" else None
    p = Pipeline(owner_ms(model, protected=(DST,) if path == "rule" else ()), book=incidents.Book(), save=False)
    p.book.add([severe(SRC, D - 5, targets=(DST,), count=8)], D - 3)
    rnd(p, ch, D)
    at = []
    for k in range(1, (free // 60 + 2) * 120):
        t = D + 30 * k
        ch.clock = t
        p.book.add([severe(SRC, t - 2, targets=(DST,), count=12 + k)], t - 1)
        n = len([1 for c, a in ch.calls if c == "isolate_device"])
        rnd(p, ch, t)
        at += [t] * (len([1 for c, a in ch.calls if c == "isolate_device"]) - n)
        if getattr(ch, "landed", None):
            break
    assert getattr(ch, "landed", None) is not None and ch.landed - ch.free_at <= 30, (free, at)
    for h in range(free // 60 + 1):
        assert len([x for x in at if D + 3600 * h < x <= D + 3600 * (h + 1)]) <= 1 + defense.RULE_RETRIES


# --- who set the mode ------------------------------------------------------------------------------------

@pytest.mark.parametrize("by, lowered", [("brain:test", True), ("swirlgate", True), ("admin", False), ("root", False),
                                         ("brain", False), ("brain-ops", False), ("brainiac", False), ("", False),
                                         (None, False)])
def test_only_the_brain_or_the_firewall_itself_may_have_its_mode_lowered_by_a_verdict(quiet, by, lowered):
    """The mode was set by `by` (a console user's name, the brain's `brain:<name>`, the firewall's `swirlgate`); a
    verdict asks for monitoring. Only the brain's own mode or the firewall's own may be lowered by it; any user name,
    `brain…` without the colon included, and a missing `by` are a person's: held (fail safe)."""
    from test_decision_and_clock_cases import rnd, severe
    ms = owner_ms(Scripted(LOWER), protected=())
    ch = Fw("defense", by, NOW - 600)
    ch.ceiling = "defense"
    p = Pipeline(ms, book=incidents.Book(), save=False)
    p.book.add([severe(OTHER, D - 5, targets=("192.168.10.20",), count=8)], D - 3)
    for k in range(3):
        rnd(p, ch, D + 30 * k)
    assert ms.model.calls >= 1
    assert ch.mode == ("monitoring" if lowered else "defense"), [a for t, a in ch.calls if t == "mode_set"]


# --- a NOT-isolated message is "told" only when the firewall took it ------------------------------------

class NoNotify(Fw):
    """The firewall takes no message (its budget full, or a dedupe)."""

    def call(self, tool, args=None):
        if tool == "notify":
            from swirlagent.channel import ToolRefused
            self.calls.append((tool, args))
            raise ToolRefused("notifications an hour about hosts to isolate: 10 of 10 used")
        return super().call(tool, args)


def test_a_refused_not_isolated_message_is_not_marked_told(quiet):
    """The protected-host rule cannot act (no MAC: no lease) and its NOT-isolated urgent is refused: the incident must
    not count it as told, or the next message about the device stays quiet as a repeat."""
    from test_decision_and_clock_cases import rnd, severe
    ms = owner_ms(None, protected=(DST,))
    ch = NoNotify("defense", "brain:test", NOW - 5000)
    p = Pipeline(ms, book=incidents.Book(), save=False)
    p.book.add([severe(NOLEASE, D - 5, targets=(DST,), count=8)], D - 3)
    rnd(p, ch, D)
    inc = next(iter(p.book.incidents.values()))
    assert [t for t, a in ch.calls if t == "notify"]                     # it tried
    assert not inc.isolate_told


# --- "Done" and "acted" only for a rule action of this look that runs ------------------------------------

RWARN = {"verdict": "real", "severity": "warn", "summary": "It attacks.", "reasons": ["severe alerts"], "mode": "stay",
         "actions": []}


@pytest.mark.parametrize("freed", ["release", "expiry"])
def test_a_freed_device_refused_again_is_never_said_done(quiet, freed):
    """The fallback isolated the device; a person released it (or it expired); new alerts; the rule's new isolate is
    refused (the hourly limit). Neither the phone nor the Brain page may say it is done or that the rule acted."""
    from swirlagent.signals import Signal
    from test_decision_and_clock_cases import rnd, severe
    ch = Fw("defense", "brain:test", NOW - 5000)
    p = Pipeline(owner_ms(Scripted(RWARN), protected=()), book=incidents.Book(), save=False)

    def attack(t, n):
        p.book.add([severe(SRC, t - 5, targets=("192.168.10.20",), count=n),
                    Signal("ids.spread", SRC, 5, {"inside_targets": 10 + n}, at=t - 5)], t - 3)
    attack(D, 8)
    rnd(p, ch, D)
    inc = next(iter(p.book.incidents.values()))
    act = inc.acted[-1]
    assert act["by"] == "rule"
    start = D + 100 if freed == "release" else act["at"] + act["minutes"] * 60 + 30
    if freed == "release":
        ch.recent = [{"id": act["id"], "kind": "isolate_device", "target": MAC, "released_at": D + 100,
                      "released_by": "admin"}]
    for k in range(0, int((start - D) // 600)):                # the attack goes on meanwhile (an expiry: 30 min)
        attack(D + 600 * (k + 1) - 300, 9 + k)
        rnd(p, ch, D + 600 * (k + 1) - 300)
    mark = len(ch.calls)
    ch.refuse_once = True                                      # the next isolate: the hourly limit
    attack(start + 5, 29)
    rnd(p, ch, start + 10)
    attack(start + 60, 30)
    rnd(p, ch, start + 60)
    attack(start + 100, 40)
    rnd(p, ch, start + 100)
    assert any(t == "isolate_device" for t, a in ch.calls[mark:])        # the new attempt, refused
    said = [a.get("text", "") + a.get("body", "") for t, a in ch.calls[mark:] if t in ("notify", "report")]
    assert said
    assert not [s for s in said if f"Done: isolate_device {MAC}" in s or "The rule acted" in s
                or "ids.spread acted" in s], said


# --- a damaged `rearmed` in a stored book ------------------------------------------------------------------

@pytest.mark.parametrize("bad", [["a", "b", "c"], [float("nan")] * 3, [float("inf"), 1, 2], [[1], 2, 3], [1, 2],
                                 "x", {"at": 1}, [True, 1, 2]])
def test_a_damaged_rearmed_never_stops_the_round(quiet, tmp_path, bad):
    import json
    ch, p, ms, inc = _pending_rule("fallback", None)
    path = tmp_path / "book.json"
    p.book.save(path)
    data = json.loads(path.read_text())
    for row in (data["incidents"].values() if isinstance(data["incidents"], dict) else data["incidents"]):
        row["rule_pending"]["rearmed"] = bad
    path.write_text(json.dumps(data))
    book = incidents.Book.load(path)
    loaded = next(iter(book.incidents.values()))
    assert "rearmed" not in loaded.rule_pending
    q = Pipeline(ms, book=book, save=False)
    _rounds(q, ch, D, 3)                                     # no exception


# --- a put-back held because a PERSON set the mode -----------------------------------------------------------

class PersonClicks(Fw):
    """A person sets defense by hand right after the brain's raise (the firewall then says `by` admin)."""

    def call(self, tool, args=None):
        out = super().call(tool, args)
        if tool == "mode_set" and args.get("mode") == "defense" and self.by.startswith("brain:"):
            self.set_by("defense", "admin", self.clock)
        return out


@pytest.mark.parametrize("owner", [TESTER, PROTECTED], ids=["tester", "protected"])
def test_a_put_back_held_by_a_persons_mode_says_so(quiet, owner):
    ch, p = run_logins(owner, {**ISOLATE, "actions": []}, ch=PersonClicks("management", "brain:test", NOW - 5000))
    assert ch.mode == "defense"
    inc = next(iter(p.book.incidents.values()))
    said = [n["text"] for n in notes(ch)] + [x["what"] for x in inc.log]
    assert not [s for s in said if "another incident needs it" in s], said
    if owner is PROTECTED:
        assert any("a person set" in s for s in said), said


# --- wording: every sentence to the owner true ---------------------

ISO_SRC = {**ISOLATE, "actions": [{"kind": "isolate_device", "target": MAC, "minutes": 30, "reason": "x"}]}


def _pipe(model, ch, protected=(DST,), testers=()):
    ms = owner_ms(Scripted(model) if model is not None else None, protected=protected, testers=testers)
    return Pipeline(ms, book=incidents.Book(), save=False)


def _mode_lines(text):
    return [ln for ln in text.split("\n") if ln.startswith("Mode")]


def test_a_protected_source_whose_closer_look_is_held_has_one_true_mode_line(quiet):
    from test_decision_and_clock_cases import rnd, severe
    ch = Fw("management", "brain:test", NOW - 5000)
    ch.ceiling = "management"
    p = _pipe(ISO_SRC, ch, protected=(DST, SRC))
    p.book.add([severe(SRC, D - 5, targets=("192.168.10.20",), count=8)], D - 3)
    for k in range(3):
        rnd(p, ch, D + 30 * k)
    assert ch.mode == "management"
    for n in notes(ch):
        modes = _mode_lines(n["text"])
        assert len(modes) <= 1 and not [m for m in modes if "raised to monitoring" in m], modes


class FwRefuses(Fw):
    """The firewall knows the source as protected (the agent's list lacks it): it refuses the isolate."""

    def call(self, tool, args=None):
        if tool == "isolate_device" and self.mode == "defense":
            from swirlagent.channel import ToolRefused
            self.calls.append((tool, args))
            raise ToolRefused("isolate_device refused: that target is protected ([actions] protected)")
        return super().call(tool, args)


def test_the_firewalls_protected_refusal_put_back_has_one_true_mode_line(quiet):
    from test_decision_and_clock_cases import rnd, severe
    ch = FwRefuses("management", "brain:test", NOW - 5000)
    p = _pipe(ISOLATE, ch)
    p.book.add([severe(SRC, D - 5, targets=("192.168.10.20",), count=8)], D - 3)
    for k in range(3):
        rnd(p, ch, D + 30 * k)
    assert ch.mode == "monitoring"
    (n,) = notes(ch)
    modes = _mode_lines(n["text"])
    assert modes == [m for m in modes if m.startswith("Mode: raised to defense, then put back to monitoring")], modes
    assert len(modes) == 1 and "taken off the list" not in n["text"] and n["severity"] == "warn"


def test_a_held_action_on_a_declared_testers_own_device_sends_nothing(quiet):
    """The tester by MAC: the firewall marks its alerts as a tester's, so the incident is the tester's own and its
    held action is no "a person should do it" (without such knowledge an incident is an attacker's)."""
    from test_decision_and_clock_cases import rnd, severe
    ch = Fw("management", "admin", D - 2)
    ch.frm = "defense"
    p = _pipe(ISOLATE, ch, testers=(MAC,))
    sig = severe(SRC, D - 60, targets=("192.168.10.20",), count=8)
    sig.facts["tester"] = True                                  # the firewall's mark on a tester's source
    p.book.add([sig], D - 58)
    for k in range(3):
        rnd(p, ch, D + 30 * k)
    assert notes(ch) == []


def test_a_protected_source_while_defense_runs_for_another_is_told_as_a_warn(quiet):
    from test_decision_and_clock_cases import rnd, severe
    ch = Fw("defense", "brain:test", NOW - 600)
    p = _pipe(ISO_SRC, ch, protected=(DST, SRC))
    p.book.add([severe(SRC, D - 5, targets=("192.168.10.20",), count=8)], D - 3)
    for k in range(3):
        rnd(p, ch, D + 30 * k)
    assert notes(ch) and all(n["severity"] == "warn" for n in notes(ch))


def test_the_rules_texts_use_words_and_say_acted_only_when_it_did(quiet):
    from test_decision_and_clock_cases import rnd, severe
    host = "192.168.10.141"
    ch = Fw("defense", "brain:test", NOW - 5000)
    ch.results["leases"] = {"leases": []}
    p = _pipe(WARN, ch)
    p.book.add([severe(host, D - 5, targets=(DST,), count=8)], D - 3)
    rnd(p, ch, D)
    ch.results["leases"] = {"leases": [{"mac": "02:00:5e:00:53:8d", "ip": host, "hostname": "x"}]}
    for k in range(1, 4):
        p.book.add([severe(host, D + 60 * k - 5, targets=(DST,), count=8 + 10 * k)], D + 60 * k - 3)
        rnd(p, ch, D + 60 * k)
    texts = [n["title"] + " " + n["text"] for n in notes(ch)]
    assert texts and not [t for t in texts if "(no_mac)" in t]
    assert not [t for t in texts if "NOT isolated" in t and "protected hosts acted" in t], texts


def test_the_end_report_of_an_incident_that_asked_a_person_to_isolate_is_a_warn():
    from swirlagent import incident_report
    from swirlagent.incidents import Incident
    from pipeline_fakes import Chan
    inc = Incident("20251203-009", SRC, D - 100, D - 10)
    inc.isolate_told = [f"{SRC}|isolate"]
    ch = Chan({})
    incident_report.run(ch, None, inc, D)
    (r,) = [a for t, a in ch.calls if t == "report"]
    assert r["severity"] == "warn"


# --- the put-back is known from its record, never by its text ---------------------------------

class PersonSets(Fw):
    """A person sets `mode` by hand right after the brain's raise of defense (the firewall says `by` admin)."""
    person = "monitoring"

    def call(self, tool, args=None):
        out = super().call(tool, args)
        if tool == "mode_set" and args.get("mode") == "defense" and self.by.startswith("brain:"):
            self.set_by(self.person, "admin", self.clock)
        return out


@pytest.mark.parametrize("person", ["monitoring", "management"])
@pytest.mark.parametrize("owner", [TESTER, PROTECTED], ids=["tester", "protected"])
def test_a_put_back_held_by_a_persons_lower_mode_one_mode_line_the_mode_untouched(quiet, owner, person):
    ch = PersonSets("management", "brain:test", NOW - 5000)
    ch.person = person
    ch, p = run_logins(owner, {**ISOLATE, "actions": []}, ch=ch)
    assert (ch.mode, ch.by) == (person, "admin")                    # the person's mode, untouched
    for n in notes(ch):
        assert len([ln for ln in n["text"].split("\n") if ln.startswith("Mode")]) <= 1, n["text"]


class PersonLowersAfterRefusal(FwRefuses):
    """Monitoring, may_enter defense; the brain raises to defense; the firewall refuses the isolate
    as a protected host's; a PERSON lowers to management before the brain's put-back."""

    def call(self, tool, args=None):
        if tool == "isolate_device":
            self.set_by("management", "admin", self.clock)
        return super().call(tool, args)


def test_the_put_back_never_moves_a_persons_later_mode(quiet):
    from test_decision_and_clock_cases import rnd, severe
    ch = PersonLowersAfterRefusal("monitoring", "brain:test", NOW - 5000)
    ch.ceiling = "defense"
    p = _pipe(ISO_SRC, ch)
    p.book.add([severe(SRC, D - 5, targets=(DST,), count=8)], D - 3)
    for k in range(3):
        rnd(p, ch, D + 30 * k)
    assert (ch.mode, ch.by) == ("management", "admin")     
