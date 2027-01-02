"""A rule's latch
is an effect in force. An attempt a PASSING cause stopped (the ceiling, a hold, a release, the tool not granted, no
MAC, another refusal) is recorded in `rule_pending` (a verdict's in `verdict_pending`) and acted on again when the
incident has evidence newer than that attempt AND the cause is gone (checked locally). Addresses and MACs are
invented."""
from __future__ import annotations

import pytest
from test_decision_table import D, DST, ISOLATE, MAC, NOW, SRC, ByHost, Fw
from test_decision_and_clock_cases import owner_ms, rnd, severe

from swirlagent import incidents, reports
from swirlagent.channel import ToolRefused
from swirlagent.pipeline import Pipeline


@pytest.fixture(autouse=True)
def quiet(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))
    from swirlagent import log
    events: list = []
    monkeypatch.setattr(log, "event", lambda name, **k: events.append((name, k)))
    reports.reset()
    yield events
    reports.reset()


class Ceiling(Fw):
    """[brain] may_enter: the firewall says it in `mode_get` and refuses a raise above it. `old`: a firewall that
    does not say it (the refusal is how the agent learns it)."""
    ceiling = "management"
    silent = False

    def call(self, tool, args=None):
        order = ("management", "monitoring", "defense")
        if tool == "mode_set" and args and order.index(args["mode"]) > order.index(self.ceiling):
            self.calls.append((tool, args))
            raise ToolRefused(f"the brain may not enter {args['mode']}: on its own it may go up to {self.ceiling}")
        out = super().call(tool, args)
        if tool == "mode_get":
            said = {} if self.silent else {"may_enter": self.ceiling}
            out = {**{k: v for k, v in out.items() if k != "may_enter"}, **said}
        return out


def _refused_then(variant):
    ms = owner_ms(None)
    ch = Ceiling("management", "brain:test", NOW - 5000)
    p = Pipeline(ms, book=incidents.Book(), save=False)
    p.book.add([severe(SRC, D - 5, targets=(DST,), count=8)], D - 3)
    rnd(p, ch, D)                                       # the rule's raise is refused: one "NOT isolated" urgent
    assert ch.told("isolate_device") == [] and [n for n in ch.told("notify") if "NOT isolated" in n["title"]]
    if variant == "raise":
        ch.set_by("monitoring", "admin", D + 40)        # (a) a person raises to monitoring ...
    ch.ceiling = "defense"                              # ... and / or (b) may_enter back to defense
    return p, ch


@pytest.mark.parametrize("variant", ["raise", "ceiling"])
def test_new_alerts_after_the_ceiling_is_raised_are_acted_on(variant):
    p, ch = _refused_then(variant)
    for k in range(6):
        t = D + 60 + 20 * k
        p.book.add([severe(SRC, t - 2, targets=(DST,), count=12 + 4 * k)], t - 1)
        rnd(p, ch, t)
    assert [a["mac"] for a in ch.told("isolate_device")] == [MAC]


def test_a_single_late_alert_after_the_ceiling_is_raised_is_acted_on():
    p, ch = _refused_then("ceiling")
    p.book.add([severe(SRC, D + 118, targets=(DST,), count=9)], D + 119)
    rnd(p, ch, D + 120)
    rnd(p, ch, D + 150)
    assert [a["mac"] for a in ch.told("isolate_device")] == [MAC]


def test_while_the_ceiling_stays_no_action_and_no_urgent_per_round():
    """Today's behaviour, kept: under a refusal that never lifts a steady attacker gets one urgent, not one per round,
    and the book does not grow."""
    p, ch = _refused_then("none")
    ch.ceiling = "management"
    for k in range(10):
        t = D + 60 + 20 * k
        p.book.add([severe(SRC, t - 2, targets=(DST,), count=12 + 4 * k)], t - 1)
        rnd(p, ch, t)
    assert ch.told("isolate_device") == []
    assert len([n for n in ch.told("notify") if "NOT isolated" in n["title"]]) == 1
    assert len(p.book.incidents) == 1


# --- the ceiling that stays, a person's change, a restart, a clock band ----------------------------------------------------------------------

def urgents(ch, since=0):
    return [a for t, a in ch.calls[since:] if t == "notify" and a.get("severity") == "urgent"]


def sets(ch, since=0):
    return [a for t, a in ch.calls[since:] if t == "mode_set"]


def attack(p, ch, t, k=0):
    p.book.add([severe(SRC, t - 2, targets=(DST,), count=12 + 4 * k)], t - 1)
    rnd(p, ch, t)


def test_a_ceiling_that_stays_no_raise_one_urgent_one_incident(quiet):
    """New alerts every 20 s for 10 rounds under a ceiling that stays: the local hold makes no `mode_set` call at
    all (the firewall says `may_enter`), one "NOT isolated" urgent, one incident, `rule_still_pending` once."""
    p, ch = _refused_then("none")
    ch.ceiling = "management"
    assert sets(ch) == []                               # the first attempt too: held locally, no refusal row
    for k in range(10):
        attack(p, ch, D + 60 + 20 * k, k)
    assert ch.told("isolate_device") == [] and sets(ch) == []
    assert len([n for n in urgents(ch) if "NOT isolated" in n["title"]]) == 1 and len(urgents(ch)) == 1
    assert len(p.book.incidents) == 1
    assert [e for e, k in quiet if e == "rule_still_pending"] == ["rule_still_pending"]
    inc = next(iter(p.book.incidents.values()))
    assert not inc.protected_rule and inc.rule_pending["cause"] == "ceiling" and inc.rule_pending["told"] == ["ceiling"]


def test_still_pending_is_journalled_at_most_once_an_hour(quiet):
    p, ch = _refused_then("none")
    ch.ceiling = "management"
    for k in range(7):
        attack(p, ch, D + 60 + 600 * k, k)               # every ten minutes for an hour (the incident stays open)
    assert [e for e, k in quiet if e == "rule_still_pending"] == ["rule_still_pending"] * 2
    assert len(p.book.incidents) == 1


def test_the_ceiling_raised_with_old_evidence_only_does_nothing():
    p, ch = _refused_then("ceiling")
    mark = len(ch.calls)
    for t in (D + 60, D + 90, D + 120):
        rnd(p, ch, t)                                   # the same alerts, read again: nothing newer
    assert ch.told("isolate_device") == [] and sets(ch, mark) == [] and urgents(ch, mark) == []


@pytest.mark.parametrize("newer, acted", [(False, []), (True, [MAC])])
def test_a_person_lowers_after_the_refusal(newer, acted):
    """Monitoring with may_enter monitoring: the rule's raise is held by the ceiling; a person lowers to management
    by hand at D+40 and the owner raises may_enter. Evidence older than the lowering: nothing; newer: acted on."""
    ms = owner_ms(None)
    ch = Ceiling("monitoring", "brain:test", NOW - 5000)
    ch.ceiling = "monitoring"
    p = Pipeline(ms, book=incidents.Book(), save=False)
    p.book.add([severe(SRC, D - 5, targets=(DST,), count=8)], D - 3)
    rnd(p, ch, D)
    assert next(iter(p.book.incidents.values())).rule_pending["cause"] == "ceiling"
    ch.set_by("management", "admin", D + 40)
    ch.ceiling = "defense"
    t = D + 60 if newer else D + 30                     # its stamp: after the lowering, or before it (read later)
    p.book.add([severe(SRC, t, targets=(DST,), count=20)], D + 62)
    rnd(p, ch, D + 70)
    rnd(p, ch, D + 100)
    assert [a["mac"] for a in ch.told("isolate_device")] == acted


@pytest.mark.parametrize("who", ["tester", "protected"])
def test_a_tester_or_a_protected_source_with_the_ceiling_raised_nothing(who):
    ms = owner_ms(None, protected=(DST, SRC) if who == "protected" else (DST,),
                  testers=(SRC,) if who == "tester" else ())
    ch = Ceiling("management", "brain:test", NOW - 5000)
    p = Pipeline(ms, book=incidents.Book(), save=False)
    p.book.add([severe(SRC, D - 5, targets=(DST,), count=8)], D - 3)
    rnd(p, ch, D)
    ch.ceiling = "defense"
    for k in range(4):
        attack(p, ch, D + 60 + 20 * k, k)
    assert ch.told("isolate_device") == [] and ch.told("block_ip") == []
    assert [a for a in sets(ch) if a["mode"] == "defense"] == []
    assert all(i.rule_pending is None for i in p.book.incidents.values())
    if who == "tester":
        assert ch.told("notify") == []
    else:                       # it attacks a protected host: one urgent, to look
        assert len(urgents(ch)) == 1 and "a person should look at that device" in urgents(ch)[0]["text"]


def test_an_unknown_mac_is_recorded_and_acted_on_once_known():
    """A release is tested in test_release_then_new_attack.py; here: in management
    with no leases a rule that cannot find the MAC records `no_mac` and acts once a MAC is known and newer evidence
    comes (management: may_enter defense, the raise is allowed)."""
    ms = owner_ms(None)
    ch = NoLease("management", "brain:test", NOW - 5000)
    ch.ceiling = "defense"
    p = Pipeline(ms, book=incidents.Book(), save=False)
    p.book.add([severe(SRC, D - 5, targets=(DST,), count=8)], D - 3)
    rnd(p, ch, D)
    inc = next(iter(p.book.incidents.values()))
    assert ch.told("isolate_device") == [] and inc.rule_pending["cause"] == "no_mac"
    mark = len(ch.calls)
    attack(p, ch, D + 60)                               # newer evidence, the MAC still unknown: nothing
    assert ch.told("isolate_device") == [] and urgents(ch, mark) == []
    ch.lease = True
    attack(p, ch, D + 90, 1)
    rnd(p, ch, D + 120)
    assert [a["mac"] for a in ch.told("isolate_device")] == [MAC]


class NoLease(Ceiling):
    """No lease for SRC until `lease` (the MAC is not known)."""
    lease = False

    def call(self, tool, args=None):
        if tool == "leases" and not self.lease:
            self.calls.append((tool, args))
            return {"leases": [], "untrusted": []}
        if tool == "neighbours" and not self.lease:
            self.calls.append((tool, args))
            return {"neighbours": []}
        return super().call(tool, args)


def test_a_new_alert_inside_a_clock_band_is_no_rerun_until_its_stamps_pass_it():
    p, ch = _refused_then("ceiling")
    p.book.steps.append([D + 30, ch.stamp(D + 30), ch.stamp(D + 100), 0.0])     # a clock step's band (the book's)
    attack(p, ch, D + 60)                               # stamped inside the band: undatable, not new
    rnd(p, ch, D + 80)
    assert ch.told("isolate_device") == []
    attack(p, ch, D + 130, 1)                           # stamped after the band
    rnd(p, ch, D + 160)
    assert [a["mac"] for a in ch.told("isolate_device")] == [MAC]


class Odd(Fw):
    """A firewall that refuses the raise for a reason the agent does not know (`refused`), every time."""

    def call(self, tool, args=None):
        if tool == "mode_set" and args and args["mode"] == "defense":
            self.calls.append((tool, args))
            raise ToolRefused("mode_set: the box is busy")
        return super().call(tool, args)


def test_an_unknown_refusal_is_tried_again_at_most_once_an_hour_with_newer_evidence():
    ms = owner_ms(None)
    ch = Odd("management", "brain:test", NOW - 5000)
    p = Pipeline(ms, book=incidents.Book(), save=False)
    p.book.add([severe(SRC, D - 5, targets=(DST,), count=8)], D - 3)
    rnd(p, ch, D)
    raises = lambda: [a for a in sets(ch) if a["mode"] == "defense"]     # noqa: E731
    assert len(raises()) == 1 and len(urgents(ch)) == 1
    assert next(iter(p.book.incidents.values())).rule_pending["cause"] == "refused"
    for k in range(6):
        attack(p, ch, D + 60 + 600 * k, k)              # every ten minutes for an hour: nothing
    assert len(raises()) == 1
    rnd(p, ch, D + 3700)                                # an hour on, with evidence newer than the attempt: one more
    assert len(raises()) == 2
    for k in range(6):
        attack(p, ch, D + 3720 + 600 * k, 7 + k)        # within the hour after it: nothing
    assert len(raises()) == 2
    rnd(p, ch, D + 7400)                                # an hour after it, newer evidence (the rounds above): one more
    assert len(raises()) == 3
    rnd(p, ch, D + 7420)                                # nothing newer since: nothing
    assert len(raises()) == 3 and len(urgents(ch)) == 1     # the same cause again and again: no second urgent


class Ungranted(Fw):
    """Defense without `isolate_device` in its groups until `granted`."""
    granted = False

    def tools(self):
        return [t for t in super().tools() if self.granted or t["name"] != "isolate_device"]

    def call(self, tool, args=None):
        if tool == "isolate_device" and not self.granted:
            self.calls.append((tool, args))
            raise ToolRefused("tool 'isolate_device' is not granted", "not_granted")
        return super().call(tool, args)


def test_not_granted_then_granted_then_newer_evidence_isolates():
    ms = owner_ms(None)
    ch = Ungranted("defense", "brain:test", NOW - 5000)
    p = Pipeline(ms, book=incidents.Book(), save=False)
    p.book.add([severe(SRC, D - 5, targets=(DST,), count=8)], D - 3)
    rnd(p, ch, D)
    inc = next(iter(p.book.incidents.values()))
    assert ch.told("isolate_device") == [] and inc.rule_pending["cause"] == "not_granted"
    ch.granted = True
    rnd(p, ch, D + 30)                                  # granted, nothing newer: nothing
    assert ch.told("isolate_device") == []
    attack(p, ch, D + 60)
    rnd(p, ch, D + 90)
    assert [a["mac"] for a in ch.told("isolate_device")] == [MAC]


@pytest.mark.parametrize("raised", [True, False])
def test_a_model_only_verdict_held_by_the_ceiling(raised):
    """A scan of a host that is not protected (no rule): the verdict wants SRC isolated, the ceiling holds its
    raise. Ceiling raised and new evidence: one new look, isolated. Ceiling unchanged: no new look."""
    model = ByHost(ISOLATE)
    ms = owner_ms(model)
    ch = Ceiling("management", "brain:test", NOW - 5000)
    p = Pipeline(ms, book=incidents.Book(), save=False)
    other = "192.168.10.20"
    p.book.add([severe(SRC, D - 5, targets=(other,), count=8)], D - 3)
    rnd(p, ch, D)
    inc = next(iter(p.book.incidents.values()))
    assert ch.told("isolate_device") == [] and inc.verdict_pending["cause"] == "ceiling"
    looks = model.calls
    if raised:
        ch.ceiling = "defense"
    p.book.add([severe(SRC, D + 58, targets=(other,), count=20)], D + 59)
    rnd(p, ch, D + 60)
    rnd(p, ch, D + 90)
    if raised:
        assert [a["mac"] for a in ch.told("isolate_device")] == [MAC]
        assert inc.verdict_pending is None
    else:
        assert ch.told("isolate_device") == [] and model.calls == looks


def test_rule_pending_survives_a_restart(tmp_path):
    p, ch = _refused_then("ceiling")
    path = tmp_path / "incidents.json"
    p.book.save(path)
    book = incidents.Book.load(path)
    inc = next(iter(book.incidents.values()))
    assert inc.rule_pending["cause"] == "ceiling" and inc.rule_pending["rule"] == "protected"
    p2 = Pipeline(p.model_state, book=book, save=False)
    p2.book.add([severe(SRC, D + 58, targets=(DST,), count=20)], D + 59)
    rnd(p2, ch, D + 60)
    rnd(p2, ch, D + 90)
    assert [a["mac"] for a in ch.told("isolate_device")] == [MAC]


def test_ceiling_not_said_the_refusal_is_the_ceiling():
    """A firewall that does not say `may_enter` in `mode_get` (or could not be asked): the local hold cannot see
    the ceiling, so the raise goes to the firewall and its refusal ("the brain may not enter …") is the cause `ceiling`: one
    urgent; newer evidence under the same ceiling makes no second call and no second urgent."""
    ms = owner_ms(None)
    ch = Ceiling("management", "brain:test", NOW - 5000)
    ch.silent = True
    p = Pipeline(ms, book=incidents.Book(), save=False)
    p.book.add([severe(SRC, D - 5, targets=(DST,), count=8)], D - 3)
    rnd(p, ch, D)
    inc = next(iter(p.book.incidents.values()))
    raises = lambda: [a for a in sets(ch) if a["mode"] == "defense"]     # noqa: E731
    assert len(raises()) == 1 and inc.rule_pending["cause"] == "ceiling" and len(urgents(ch)) == 1
    n = len(sets(ch))                                   # (and the no-verdict raise to monitoring, refused)
    for k in range(5):
        attack(p, ch, D + 60 + 20 * k, k)
    assert len(sets(ch)) == n and len(urgents(ch)) == 1 and ch.told("isolate_device") == []
    ch.set_by("defense", "admin", D + 200)              # a person enters defense by hand: lifted
    attack(p, ch, D + 220, 6)
    rnd(p, ch, D + 250)
    assert [a["mac"] for a in ch.told("isolate_device")] == [MAC]


def _blind(raised):
    """A firewall that does not say `may_enter`: its refusal of the first raise is what the agent learns."""
    ms = owner_ms(None)
    ch = Ceiling("management", "brain:test", NOW - 5000)
    ch.silent = True
    p = Pipeline(ms, book=incidents.Book(), save=False)
    p.book.add([severe(SRC, D - 5, targets=(DST,), count=8)], D - 3)
    rnd(p, ch, D)
    if raised:
        ch.ceiling = "defense"
    return p, ch


def test_ceiling_not_said_the_ceiling_raised_and_newer_evidence():
    """Without `may_enter` a raised ceiling is noticed on newer evidence ten minutes after the refused attempt."""
    p, ch = _blind(True)
    for k, t in enumerate((D + 60, D + 300, D + 590)):
        attack(p, ch, t, k)
        assert ch.told("isolate_device") == [], t       # inside the ten minutes: no second call
    attack(p, ch, D + 620, 3)
    assert [a["mac"] for a in ch.told("isolate_device")] == [MAC]


def test_ceiling_not_said_a_ceiling_that_stays_is_asked_once_in_ten_minutes():
    """A steady attacker for an hour under a ceiling the firewall does not state: one raise per ten minutes at most,
    one urgent, no isolate."""
    p, ch = _blind(False)
    n = len([a for a in sets(ch) if a["mode"] == "defense"])
    for k in range(180):
        attack(p, ch, D + 20 * (k + 1), k)
    raises = len([a for a in sets(ch) if a["mode"] == "defense"]) - n
    assert 1 <= raises <= 6 and ch.told("isolate_device") == []
    assert len([n for n in urgents(ch) if "NOT isolated" in n["title"]]) == 1 and len(urgents(ch)) == 1


def test_ceiling_not_said_the_ten_minutes_survive_a_restart(tmp_path):
    """The attempt's time is in the book, so a restart neither asks at once nor forgets the wait."""
    p, ch = _blind(True)
    path = tmp_path / "incidents.json"
    p.book.save(path)
    p2 = Pipeline(p.model_state, book=incidents.Book.load(path), save=False)
    attack(p2, ch, D + 100, 0)
    assert ch.told("isolate_device") == []
    attack(p2, ch, D + 640, 1)
    assert [a["mac"] for a in ch.told("isolate_device")] == [MAC]


def test_a_firewall_that_says_its_ceiling_is_never_asked_blind():
    """With `may_enter` in the answer a ceiling that stays makes no call, however long it lasts."""
    p, ch = _refused_then("none")
    ch.ceiling = "management"
    for k in range(40):
        attack(p, ch, D + 60 + 120 * k, k)
    assert sets(ch) == [] and ch.told("isolate_device") == []


def test_not_granted_in_defense_is_no_storm(quiet):
    """`isolate_device` not granted while the firewall is IN defense. The cause is lifted only by
    the tool list, not by the mode: a steady attacker for 20 rounds makes at most one retry, one
    `rule_still_pending` and one urgent."""
    ms = owner_ms(None)
    ch = Ungranted("defense", "brain:test", NOW - 5000)
    p = Pipeline(ms, book=incidents.Book(), save=False)
    p.book.add([severe(SRC, D - 5, targets=(DST,), count=8)], D - 3)
    rnd(p, ch, D)
    for k in range(20):
        attack(p, ch, D + 30 + 30 * k, k)
    names = [e for e, _ in quiet]
    assert names.count("rule_retry") <= 1 and names.count("rule_still_pending") <= 1
    assert len(urgents(ch)) <= 1 and ch.told("isolate_device") == []


# --- a rule's retry is never dropped silently ---------------------------------------

class Limit(Fw):
    """The firewall refuses the first isolate for the hourly limit with its own text and `wait`."""
    wait = "2 min"
    left = 1

    def call(self, tool, args=None):
        if tool == "isolate_device" and self.left:
            self.left -= 1
            self.calls.append((tool, args))
            raise ToolRefused("the brain may start 1 actions an hour ([brain] actions_per_hour) and has started 1: "
                              f"the next is possible in {self.wait}")
        return super().call(tool, args)


def _burst_then_wait(wait, rounds=10):
    ch = Limit("defense", "brain:test", NOW - 5000)
    ch.wait = wait
    p = Pipeline(owner_ms(None), book=incidents.Book(), save=False)
    p.book.add([severe(SRC, D - 5, targets=(DST,), count=8)], D - 3)       # one burst, then nothing
    rnd(p, ch, D)
    got = None
    for k in range(1, rounds + 1):
        rnd(p, ch, D + 30 * k)
        if got is None and len(ch.told("isolate_device")) > 1:
            got = 30 * k
    return got


def test_quiet_counts_from_the_refusal(quiet, monkeypatch):
    """With QUIET_S 90, the firewall's "2 min" and a steady attacker: isolated at +120 s, no drop (quiet is measured
    from the refusal)."""
    monkeypatch.setenv("SWIRLAGENT_TEST", "1")
    monkeypatch.setenv("SWIRLAGENT_TEST_QUIET_S", "90")
    ch = Limit("defense", "brain:test", NOW - 5000)
    p = Pipeline(owner_ms(None), book=incidents.Book(), save=False)
    p.book.add([severe(SRC, D - 5, targets=(DST,), count=8)], D - 3)
    rnd(p, ch, D)
    inc = next(iter(p.book.incidents.values()))
    p.book.add([severe(SRC, D + 10, targets=(DST,), count=9)], D + 11)     # the last evidence, 11 s after the refusal
    p.defense.retries[inc.id]["refused_at"] = D + 20
    for k in range(1, 6):
        rnd(p, ch, D + 30 * k)
    assert len(ch.told("isolate_device")) == 2 and [e for e, k in quiet if e == "rule_retry_dropped"] == []


def test_a_burst_with_quiet_90_is_one_drop_line_not_silence(quiet, monkeypatch):
    """A burst with QUIET_S 90 and "2 min": defense is left on quiet at +90 s, so the retry due at +120 s
    finds isolate not in the mode's groups: dropped, with one journal line."""
    monkeypatch.setenv("SWIRLAGENT_TEST", "1")
    monkeypatch.setenv("SWIRLAGENT_TEST_QUIET_S", "90")
    assert _burst_then_wait("2 min") is None
    assert [k["why"] for e, k in quiet if e == "rule_retry_dropped"] == ["not_listed"]


def test_a_58_minute_wait_after_a_burst_is_one_drop_line(quiet):
    """The default QUIET_S (20 min), the firewall's "58 min", one burst: defense ends on quiet long before the retry
    is due; the retry is dropped with one journal line, not silently."""
    assert _burst_then_wait("58 min", rounds=125) is None
    assert [k["why"] for e, k in quiet if e == "rule_retry_dropped"] == ["not_listed"]


@pytest.mark.parametrize("why", ["quiet", "running"])
def test_each_drop_path_writes_one_line(why, quiet):
    ch = Limit("defense", "brain:test", NOW - 5000)
    p = Pipeline(owner_ms(None), book=incidents.Book(), save=False)
    p.book.add([severe(SRC, D - 5, targets=(DST,), count=8)], D - 3)
    rnd(p, ch, D)
    [iid] = list(p.defense.retries)
    if why == "quiet":
        p.defense.retries[iid]["refused_at"] = D + 2000           # (no evidence for QUIET_S before the refusal)
    elif why == "running":
        p.book.incidents[iid].acted.append({"id": 9, "kind": "isolate_device", "target": MAC, "minutes": 30,
                                            "at": D + 60, "by": "model", "released": False})
    p.book.add([severe(SRC, D + 100, targets=(DST,), count=9)], D + 101)
    rnd(p, ch, D + 121)
    assert [k["why"] for e, k in quiet if e == "rule_retry_dropped"] == [why]


def test_a_due_retry_while_stopped_waits_for_stop_until_and_runs_then(quiet):
    """Another refusal moved stop_until past the retry's due
    time: the retry waits for it (the firewall said when) and runs then, with no drop line."""
    ch = Limit("defense", "brain:test", NOW - 5000)
    p = Pipeline(owner_ms(None), book=incidents.Book(), save=False)
    p.book.add([severe(SRC, D - 5, targets=(DST,), count=8)], D - 3)
    rnd(p, ch, D)
    p.defense.stop_until = D + 200                     # another refusal stopped the brain's actions until +200 s
    for k in range(1, 9):
        attack(p, ch, D + 30 * k, k)
        if k == 6:                                     # +180 s: due (+120) but stopped: still waiting
            assert len(ch.told("isolate_device")) == 1 and p.defense.retries
    assert len(ch.told("isolate_device")) == 2
    assert [e for e, k in quiet if e == "rule_retry_dropped"] == []


def test_clock_steps_between_the_refusal_and_the_due_time_keep_the_retry(quiet):
    """The limit's refusal with a 100 s wait; 40 s later the firewall's clock steps +3 s, then -3 s
    (from offset 0 a step is followed only from 2.5 s, so +-2 s would make no band at all), with new
    evidence stamped inside the band. The retry is neither dropped nor held:
    it isolates at its due time (+100 s), the same as without the steps."""
    ch = Limit("defense", "brain:test", NOW - 5000)
    ch.wait = "100 s"
    p = Pipeline(owner_ms(None), book=incidents.Book(), save=False, fw_offset=ch.beat)
    p.book.add([severe(SRC, D - 2, targets=(DST,), count=8)], D - 1, D - 1)
    got = None
    for t in range(0, 200, 10):
        if t == 40:
            ch.skew = 3.0
        if t == 70:
            ch.skew = 0.0
        if t == 60:
            p.book.add([severe(SRC, ch.stamp(D + 55), targets=(DST,), count=12)], D + 58, ch.stamp(D + 58))
        rnd(p, ch, D + t)
        if got is None and len(ch.told("isolate_device")) == 2:
            got = t
    names = [e for e, k in quiet]
    assert names.count("firewall_clock_step") == 2 and p.book.steps
    assert got == 100 and "rule_retry_dropped" not in names and "defense_action_held" not in names


def test_a_rules_retry_survives_an_agent_restart(tmp_path):
    ch = Limit("defense", "brain:test", NOW - 5000)
    p = Pipeline(owner_ms(None), book=incidents.Book(), save=False)
    p.book.add([severe(SRC, D - 5, targets=(DST,), count=8)], D - 3)
    rnd(p, ch, D)                                       # refused for the limit, "next is possible in 2 min"
    path = tmp_path / "book.json"
    p.book.save(path)
    p = Pipeline(owner_ms(None), book=incidents.Book.load(path), save=False)      # the agent restarts
    for k in range(1, 8):                                # the attack goes on
        attack(p, ch, D + 30 * k, k)
    assert len(ch.told("isolate_device")) == 2


def _refused_and_restarted(tmp_path, wait="2 min", down=0, refuse=1):
    """The rule's isolate refused for the limit (`wait`), the book saved, the agent restarted `down` seconds later."""
    ch = Limit("defense", "brain:test", NOW - 5000)
    ch.wait, ch.left = wait, refuse
    p = Pipeline(owner_ms(None), book=incidents.Book(), save=False)
    p.book.add([severe(SRC, D - 5, targets=(DST,), count=8)], D - 3)
    rnd(p, ch, D)
    path = tmp_path / "book.json"
    p.book.save(path)
    p = Pipeline(owner_ms(None), book=incidents.Book.load(path), save=False)
    return p, ch


def test_a_retry_due_while_the_agent_was_down_runs_at_the_first_round(tmp_path):
    p, ch = _refused_and_restarted(tmp_path)
    assert list(p.defense.retries.values())[0]["tries"] == 1
    attack(p, ch, D + 150)                              # back up after the due time (+120 s), the attack goes on
    assert len(ch.told("isolate_device")) == 2 and p.defense.retries == {}


def test_a_retry_not_due_yet_waits_after_a_restart(tmp_path):
    p, ch = _refused_and_restarted(tmp_path, wait="5 min")
    attack(p, ch, D + 60)
    attack(p, ch, D + 120)
    assert len(ch.told("isolate_device")) == 1 and p.defense.retries
    attack(p, ch, D + 310)
    assert len(ch.told("isolate_device")) == 2


def test_the_retry_cap_holds_across_a_restart(tmp_path):
    from swirlagent import defense as dfn
    p, ch = _refused_and_restarted(tmp_path, refuse=10)
    [iid] = list(p.defense.retries)
    p.defense.retries[iid]["tries"] = dfn.RULE_RETRIES   # the last allowed try was used before the restart
    path = tmp_path / "book2.json"
    p.book.save(path)
    p = Pipeline(owner_ms(None), book=incidents.Book.load(path), save=False)
    for k in range(1, 8):
        attack(p, ch, D + 130 * k, k)
    # one more try, refused: no more in this hour (the next comes when the hour is over)
    assert len(ch.told("isolate_device")) == 2
    assert all(r["at"] >= r["since"] + dfn.LIMIT_STOP_S for r in p.defense.retries.values())


def test_a_retry_for_an_incident_that_closed_while_down_is_dropped_with_a_line(tmp_path, quiet):
    p, ch = _refused_and_restarted(tmp_path)
    rnd(p, ch, D + 1200)                                # back after 20 minutes, the incident closed (15 min)
    assert len(ch.told("isolate_device")) == 1 and p.defense.retries == {}
    assert [k["why"] for e, k in quiet if e == "rule_retry_dropped"] == ["closed"]


def test_a_book_without_retries_loads(tmp_path):
    import json
    p, ch = _refused_and_restarted(tmp_path)
    data = json.loads((tmp_path / "book.json").read_text())
    data.pop("retries")
    (tmp_path / "old.json").write_text(json.dumps(data))
    book = incidents.Book.load(tmp_path / "old.json")
    assert book.retries == {} and len(book.incidents) == 1


def test_a_wait_the_firewall_names_beyond_its_own_window_is_clamped_to_the_window():
    from swirlagent import defense
    text = "the brain may start 20 actions an hour and has started 53: the next is possible in 524802 min"
    assert defense.passing_wait("limit", text) == defense.LIMIT_STOP_S
