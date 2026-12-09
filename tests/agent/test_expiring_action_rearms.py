"""An action that ends by expiry while the attack goes on re-arms the incident
(once per action), the rule acts first, the next action is twice as long up to the ceiling, a stale model retry gets
one new look, and the brain sends no message of its own when the re-armed action started (the firewall's own
per-action message is the signal). Addresses and MACs are invented."""
from __future__ import annotations

import pytest
from pipeline_fakes import Scripted
from test_decision_table import D, DST, ISOLATE, MAC, NOW, SRC, Fw
from test_decision_and_clock_cases import owner_ms, rnd, severe

from swirlagent import incidents, reports
from swirlagent.calibration import Owner
from swirlagent.channel import ToolRefused
from swirlagent.pipeline import Pipeline

FIVE = {**ISOLATE, "actions": [{"kind": "isolate_device", "target": MAC, "minutes": 5, "reason": "x"}]}
BLOCK5 = {**ISOLATE, "actions": [{"kind": "block_ip", "target": SRC, "minutes": 5, "reason": "x"}]}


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
    """Records every action it started (start, end, minutes); refuses past `limit` an hour with the firewall's text."""
    limit = 10

    def __init__(self, *a):
        super().__init__(*a)
        self.started = []

    def call(self, tool, args=None):
        if tool in ("isolate_device", "block_ip"):
            recent = [s for s, e, m in self.started if s > self.clock - 3600]
            if len(recent) >= self.limit:
                self.calls.append((tool, args))
                wait = int(min(recent) + 3600 - self.clock) + 1
                raise ToolRefused(f"the brain may start {self.limit} actions an hour ([brain] actions_per_hour) and "
                                  f"has started {len(recent)}: the next is possible in "
                                  + (f"{-(-wait // 60)} min" if wait > 60 else f"{wait} s"))
            out = super().call(tool, args)
            m = int(args.get("minutes", 30))
            self.started.append((self.clock, self.clock + m * 60, m))
            return out
        return super().call(tool, args)

    def held_at(self, t):
        return any(s <= t < e for s, e, m in self.started)


def run(model=None, protected=(DST,), minutes=20, every=20, ch=None, until=None, start=D, hook=None, p=None):
    """A device attacks the protected host every `every` seconds until `until` (agent clock); rounds every 30 s for
    `minutes`. Returns (box, pipeline, free seconds after each expiry)."""
    ch = ch or Box("defense", "brain:test", NOW - 5000)
    if p is None:
        p = Pipeline(owner_ms(model, protected=protected), book=incidents.Book(), save=False)
        p.book.add([severe(SRC, start - 5, targets=(DST,), count=8)], start - 3)
        rnd(p, ch, start)
    last, t, free, gap = start, start, [], None
    end = start + minutes * 60
    while t < end:
        t += 30
        while last + every <= t and (until is None or last + every <= until):
            last += every
            p.book.add([severe(SRC, last, targets=(DST,), count=9)], last + 1)
        if hook is not None:
            hook(p, ch, t)
        rnd(p, ch, t)
        on = ch.held_at(t)
        if not on and gap is None and ch.started:
            gap = t
        elif on and gap is not None:
            free.append(t - gap)
            gap = None
    return ch, p, free


def urgents(ch):
    return [a for t, a in ch.calls if t == "notify" and a.get("severity") == "urgent"]


# --- the expiry cases ----------------------------------------------------------------------------------------

def test_a_5_minute_verdict_and_a_10_minute_attack(quiet):
    """A model verdict isolates for 5 minutes; the attack goes on 10 minutes: re-isolated at the first round after
    the expiry (free at most a round), the second isolate 10 minutes, no brain urgent for the re-arm."""
    ch, p, free = run(Scripted(FIVE), protected=(), minutes=12, until=D + 600)
    assert [m for s, e, m in ch.started][:2] == [5, 10]
    assert free and max(free) <= 30
    assert len(urgents(ch)) == 1                        # the first look's only
    assert [e for e, k in quiet if e == "rearmed_after_expiry"]


def test_a_protected_host_attack_after_a_5_minute_verdict_the_rule_acts_first_with_its_30_minutes(quiet):
    """When the attack is at a protected host, after the expiry the rule acts first, before the model, with its own
    30 minutes (more than twice 5): [5, 30]; still no brain urgent for the re-arm."""
    ch, p, free = run(Scripted(FIVE), minutes=12, until=D + 600)
    assert [m for s, e, m in ch.started][:2] == [5, 30] and max(free) <= 30 and len(urgents(ch)) == 1
    assert [e for e, k in quiet if e == "protected_rule_at_once"]


def test_rule_only_30_minutes_then_60(quiet):
    ch, p, free = run(None, minutes=70)
    assert [m for s, e, m in ch.started][:2] == [30, 60] and max(free) <= 30
    assert len(urgents(ch)) == 1


def test_an_expiry_with_no_evidence_since_the_start_does_nothing_then_a_new_alert_acts(quiet):
    ch, p, free = run(None, minutes=35, until=D - 1)      # nothing after the first alert
    assert len(ch.started) == 1 and not [e for e, k in quiet if e == "rearmed_after_expiry"]
    t = D + 35 * 60 + 30
    p.book.add([severe(SRC, t - 2, targets=(DST,), count=9)], t - 1)
    rnd(p, ch, t)
    assert len(ch.started) == 2


def test_a_persons_release_is_the_release_path_old_evidence_nothing(quiet):
    def release(p, ch, t):
        if t == D + 120:
            a = next(a for i in p.book.incidents.values() for a in i.acted if a.get("id"))
            ch.recent.append({"id": a["id"], "kind": "isolate_device", "target": MAC, "released_at": int(D + 110),
                              "released_by": "admin"})
    ch, p, free = run(None, minutes=40, until=D + 100, hook=release)
    assert len(ch.started) == 1 and not [e for e, k in quiet if e == "rearmed_after_expiry"]


def test_a_release_after_an_expiry_re_arm_is_still_the_last_word(quiet):
    """The device re-isolated after an expiry; then a person releases it: evidence older than the release changes
    nothing (no third isolate)."""
    def release(p, ch, t):
        if t == D + 32 * 60:
            ids = [a["id"] for i in p.book.incidents.values() for a in i.acted if a.get("id")]
            ch.recent.append({"id": ids[-1], "kind": "isolate_device", "target": MAC, "released_at": int(t - 5),
                              "released_by": "admin"})
    ch, p, free = run(None, minutes=60, until=D + 31 * 60, hook=release)
    assert len(ch.started) == 2


def test_a_tester_declared_before_the_expiry_nothing(quiet):
    def declare(p, ch, t):
        if t == D + 600:
            p.model_state.owner = Owner.from_config({"protected": [DST], "testers": [SRC]})
    ch, p, free = run(None, minutes=40, hook=declare)
    assert len(ch.started) == 1


def test_a_lowering_before_the_expiry_old_evidence_nothing_new_evidence_acts(quiet):
    def lower(p, ch, t):
        if t == D + 600:
            ch.set_by("management", "admin", D + 600)
    ch, p, free = run(None, minutes=35, until=D + 590, hook=lower)
    assert len(ch.started) == 1
    t = D + 36 * 60
    p.book.add([severe(SRC, t - 2, targets=(DST,), count=9)], t - 1)
    rnd(p, ch, t)
    rnd(p, ch, t + 30)
    assert len(ch.started) == 2


@pytest.mark.parametrize("model", [None, "model"])
def test_the_device_is_never_free_longer_than_the_limits_wait(model, quiet):
    """`actions_per_hour` 1: the re-armed isolate is refused; the rule's retry runs at the limit's time; a model's
    retry that goes stale gets one new look (`verdict_relook_after_stale`); the device is never free longer than the
    limit's own wait plus a round."""
    ch = Box("defense", "brain:test", NOW - 5000)
    ch.limit = 1
    ch2, p, free = run(Scripted(FIVE) if model else None, minutes=4 * 60, ch=ch)
    starts = [s for s, e, m in ch.started]
    assert len(starts) >= (4 if model else 3)          # re-armed after every expiry within the 4 hours
    for s0, s1 in zip(starts, starts[1:]):
        assert s1 - s0 <= 3600 + 60, (s0, s1)          # never longer than the limit's own wait (plus a round)
    if model:
        assert [e for e, k in quiet if e == "verdict_relook_after_stale"]


def test_an_agent_restart_across_the_expiry_re_arms_at_the_first_round(tmp_path, quiet):
    ch, p, free = run(None, minutes=25)
    path = tmp_path / "book.json"
    p.book.save(path)
    p2 = Pipeline(p.model_state, book=incidents.Book.load(path), save=False)
    ch3, p3, free3 = run(minutes=10, ch=ch, start=D + 25 * 60, p=p2)
    assert len(ch.started) == 2 and [m for s, e, m in ch.started] == [30, 60]


def test_a_block_that_expires_is_re_armed_the_same_way(quiet):
    ch, p, free = run(Scripted(BLOCK5), protected=(), minutes=12, until=D + 600)
    blocks = [a for t, a in ch.calls if t == "block_ip"]
    assert len(blocks) >= 2 and [m for s, e, m in ch.started][:2] == [5, 10]


def test_doubling_caps_at_the_ceiling_24_h_about_ten_actions(quiet):
    ch, p, free = run(Scripted(FIVE), protected=(), minutes=24 * 60)
    mins = [m for s, e, m in ch.started]
    assert mins[:7] == [5, 10, 20, 40, 80, 160, 240] and max(mins) == 240
    assert 9 <= len(mins) <= 12 and max(free) <= 30
    assert len(urgents(ch)) == 1


def test_doubling_never_passes_240_when_the_ceiling_is_higher(quiet):
    """With max_action_minutes above 240 (here 24 h) the doubled minutes stop at 240 as without a ceiling."""
    def ceiling(p, ch, t):
        p.model_state.ceiling = 24 * 60
    ch, p, free = run(Scripted(FIVE), protected=(), minutes=24 * 60, hook=ceiling)
    mins = [m for s, e, m in ch.started]
    assert mins[:7] == [5, 10, 20, 40, 80, 160, 240] and max(mins) == 240


OUT = "203.0.113.9"                                    # an outside address the incident's evidence names
ISO_BLOCK = {**ISOLATE, "actions": [{"kind": "isolate_device", "target": MAC, "minutes": 30, "reason": "x"},
                                    {"kind": "block_ip", "target": OUT, "minutes": 5, "reason": "x"}]}


@pytest.mark.parametrize("newer", [False, True])
def test_a_released_isolate_then_another_action_of_the_device_expires(newer, quiet):
    """A person releases the incident's ISOLATE; then a different action of the same incident, a
    block of an OUTSIDE address, ends by expiry. With only evidence older than the release, the device is not isolated
    again (the permit's `_released_for` holds it); with evidence newer than the release, the release path acts."""
    model = Scripted(ISO_BLOCK)
    ch = Box("defense", "brain:test", NOW - 5000)
    p = Pipeline(owner_ms(model, protected=()), book=incidents.Book(), save=False)
    p.book.add([severe(SRC, D - 5, targets=(OUT,), count=8)], D - 3)
    rnd(p, ch, D)
    inc = next(iter(p.book.incidents.values()))
    iso = next(a for a in inc.acted if a["kind"] == "isolate_device")
    assert any(a["kind"] == "block_ip" for a in inc.acted)
    p.book.add([severe(SRC, D + 20, targets=(OUT,), count=9)], D + 21)
    rnd(p, ch, D + 30)
    ch.recent.append({"id": iso["id"], "kind": "isolate_device", "target": MAC, "released_at": int(D + 60),
                      "released_by": "admin"})
    for k in range(3, 21):                              # the block (5 min) ends at about D + 300
        t = D + 30 * k
        if newer and k >= 12:
            p.book.add([severe(SRC, t - 2, targets=(OUT,), count=9 + k)], t - 1)
        rnd(p, ch, t)
    isolates = [a for t, a in ch.calls if t == "isolate_device"]
    assert len(isolates) == (2 if newer else 1)
    # a person's release is the incident's latest human decision: the outside block is started
    # again only on evidence newer than the release too
    assert [a["minutes"] for t, a in ch.calls if t == "block_ip"] == ([5, 10] if newer else [5])


def _two_actions():
    model = Scripted(ISO_BLOCK)
    ch = Box("defense", "brain:test", NOW - 5000)
    p = Pipeline(owner_ms(model, protected=()), book=incidents.Book(), save=False)
    p.book.add([severe(SRC, D - 5, targets=(OUT,), count=8)], D - 3)
    rnd(p, ch, D)
    p.book.add([severe(SRC, D + 20, targets=(OUT,), count=9)], D + 21)
    rnd(p, ch, D + 30)
    return ch, p, next(iter(p.book.incidents.values()))


def test_a_release_of_the_block_itself_before_it_ends_re_arms_nothing(quiet):
    """The person releases the BLOCK (not the isolate) before its expiry time: nothing re-arms (a
    released action is not one that ended by itself), with evidence older than the release."""
    ch, p, inc = _two_actions()
    blk = next(a for a in inc.acted if a["kind"] == "block_ip")
    ch.recent.append({"id": blk["id"], "kind": "block_ip", "target": OUT, "released_at": int(D + 60),
                      "released_by": "admin"})
    for k in range(3, 21):
        rnd(p, ch, D + 30 * k)
    assert [a["minutes"] for t, a in ch.calls if t == "block_ip"] == [5]
    assert not [e for e, k in quiet if e == "rearmed_after_expiry"]


def test_a_release_in_another_incident_does_not_raise_this_ones_bar(quiet):
    """The bar is the newest person's release IN THIS incident: a release in a different incident
    (another host's) does not hold this incident's expired block back."""
    ch, p, inc = _two_actions()
    other = incidents.Incident("20251118-099", "192.168.10.199", D, D)
    other.acted.append({"id": 900, "kind": "isolate_device", "target": "02:00:5e:00:53:99", "minutes": 30, "at": D,
                        "by": "model", "released": True, "person": True, "released_at": D + 60})
    p.book.incidents[other.id] = other
    for k in range(3, 21):
        rnd(p, ch, D + 30 * k)
    assert [a["minutes"] for t, a in ch.calls if t == "block_ip"] == [5, 10]
