"""The band rule for a step of the firewall's clock, the three-agreeing-samples rule
and the protected-unknown note, through the real Pipeline with the decision table's firewall fake, whose clock is
really stepped (`Fw.skew`: every time it gives, its `mode_get` clock and the heartbeat's measure). Stored times are
never rewritten: a stamp inside a step's band is undatable and the decision stands. Addresses and MACs are
invented."""
from __future__ import annotations

from pathlib import Path

import pytest
from test_decision_table import D, DST, MAC, NOW, OTHER, OTHER_MAC, SRC, WARN, ByHost, Fw, MS
from test_decision_and_clock_cases import owner_ms

from swirlagent import defense, fwclock, incidents, log, reports, signals
from swirlagent.calibration import Owner
from swirlagent.pipeline import Pipeline
from swirlagent.signals import Poll, Signal

STEPS = [0, 60, -60, 120, -120, 200, -200, 600, -600, 1800, -1800, 3600, -3600, -10800]
AHEAD = 600.0           # the firewall's clock before the step: 10 minutes ahead of the agent's
EVERY = 30              # seconds between rounds
BAND_MAX_S = 900        # past it, two rounds at most


@pytest.fixture(autouse=True)
def quiet(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))
    events: list = []
    monkeypatch.setattr(log, "event", lambda name, **k: events.append((name, k)))
    reports.reset()
    yield events
    reports.reset()
    incidents.BANDS.clear()
    incidents.ARRIVED.clear()


def pipe(ms, ch, book=None):
    p = Pipeline(ms, book=book if book is not None else incidents.Book(), save=False, fw_offset=ch.beat)
    p.guard.allow = lambda now: False          # no model look: the rules and the holds decide
    return p


def rnd(p, ch, at, results=None):
    ch.clock = at
    p.on_poll(ch, Poll(at - 10, ch.mode, {}, frozenset()), Poll(at, ch.mode, results or {}, frozenset()))


def alert(ch, host, real_t, n=3):
    """A severe alert at a protected host, stamped by the firewall's clock of that moment (never changes)."""
    return Signal("ids.severe", host, 5, {"sids": [2019232], "count": n, "targets": [DST]}, at=ch.stamp(real_t))


def read(p, sig, at):
    p.book.add([sig], at, p._fw(at))


def acted(ch, mark):
    return [(c, a.get("mac") or a.get("mode")) for c, a in ch.calls[mark:]
            if c == "isolate_device" or (c == "mode_set" and a.get("mode") == "defense")]


def held_by_a_person(step):
    """A person lowered the mode by hand at D after SRC's alert (D-100, stamped once): held. The firewall's clock
    steps at D+20 (it was AHEAD)."""
    ms = owner_ms(ByHost(WARN))
    ch = Fw("management", "brain:test", NOW - 5000, AHEAD)
    p = pipe(ms, ch)
    p.fwclock.set_offset(AHEAD)
    old = alert(ch, SRC, D - 100)
    read(p, old, D - 95)
    ch.set_by("management", "admin", D, stamp=ch.stamp(D))     # stamped once, by the clock of that moment
    ch.frm = "defense"
    read(p, old, D + 2)
    rnd(p, ch, D + 5)
    assert acted(ch, 0) == []
    ch.skew = AHEAD + step
    return ms, ch, p, old


# --- evidence before the decision, read again after the step ---------------------------------------------------

@pytest.mark.parametrize("step", STEPS)
def test_evidence_before_a_decision_read_again_after_a_step_stays_held(step, quiet):
    ms, ch, p, old = held_by_a_person(step)
    at_d = p.book.person_mode_at
    stamp = next(iter(p.book.incidents.values())).code_at["ids.severe"]
    mark = len(ch.calls)
    for k in range(20):                         # ten minutes: the alert stays in its window, read every round
        read(p, old, D + 30 + EVERY * k)
        rnd(p, ch, D + 35 + EVERY * k)
    assert acted(ch, mark) == []
    inc = next(iter(p.book.incidents.values()))
    # never rewritten: the decision and the evidence keep the firewall's stamps
    assert p.book.person_mode_at == at_d and inc.code_at["ids.severe"] == stamp
    assert bool([n for n, _ in quiet if n == "firewall_clock_step"]) == (step != 0)


# --- a new attack after the step: acted on once its stamps are past the band ----------------------------------------

def first_acted(p, ch, host, start, rounds):
    """The attack goes on: a new alert every round (stamped by the clock of its moment). The seconds from its first
    alert to the round that acted on it, or None."""
    mark = len(ch.calls)
    for k in range(rounds):
        t = start + EVERY * k
        read(p, alert(ch, host, t, 3 + k), t + 2)
        rnd(p, ch, t + 5)
        if acted(ch, mark):
            return t + 5 - start
    return None


@pytest.mark.parametrize("step", STEPS)
def test_a_new_attack_after_a_step_is_acted_on_within_about_the_step(step):
    ms, ch, p, old = held_by_a_person(step)
    for k in range(3):                          # the step is followed (three agreeing measures)
        read(p, old, D + 30 + EVERY * k)
        rnd(p, ch, D + 35 + EVERY * k)
    start = D + 130
    delay = first_acted(p, ch, SRC, start, rounds=abs(step) // EVERY + 12)
    assert delay is not None
    # forward: at once; backward: when its stamps pass the old clock's reading at the step (the step's size)
    bound = 2 * EVERY + 5 if step >= 0 or abs(step) > BAND_MAX_S else abs(step) + 3 * EVERY
    assert delay <= bound, (step, delay)


@pytest.mark.parametrize("step", STEPS)
def test_an_incident_first_seen_after_the_step_is_new_at_once(step):
    """By order of arrival: an attacker the agent first saw after the decision reached it is acted on in the
    round that sees it, even when its stamps are inside the band (or, after a backward step, older)."""
    ms, ch, p, old = held_by_a_person(step)
    for k in range(3):                          # the step is followed (the rounds' own times on the new clock)
        rnd(p, ch, D + 35 + EVERY * k)
    delay = first_acted(p, ch, OTHER, D + 130, rounds=3)
    assert delay is not None and delay <= EVERY + 5, (step, delay)


# --- a release learnt between the step and following it ------------------------------------------------------

@pytest.mark.parametrize("step", STEPS)
def test_a_release_learnt_before_the_step_is_followed_stands_and_new_evidence_lifts_it(step, quiet):
    ms = MS(ByHost(WARN), True, "act")
    ms.owner = Owner.from_config({"protected": [DST], "testers": []})
    ch = Fw("monitoring", "brain:test", NOW - 5000, AHEAD)
    p = pipe(ms, ch)
    p.fwclock.set_offset(AHEAD)
    read(p, alert(ch, SRC, D - 300), D - 295)
    rnd(p, ch, D - 290)
    iso = ch.told("isolate_device")
    assert [a["mac"] for a in iso] == [MAC]                     # the protected-host rule
    aid = next(iter(p.book.incidents.values())).acted[-1]["id"]
    ch.skew = AHEAD + step
    ch.recent.append({"id": aid, "kind": "isolate_device", "target": MAC, "released_at": int(D - 60),
                      "released_by": "admin"})
    for k in range(5):                                          # the device stays quiet
        rnd(p, ch, D - 50 + EVERY * k)
    assert len(ch.told("isolate_device")) == 1
    assert not [n for n, _ in quiet if n == "rearmed_after_release"]
    # it attacks again: acted on once its stamps are past the band
    delay = first_acted(p, ch, SRC, D + 110, rounds=abs(step) // EVERY + 12)
    assert delay is not None and delay <= (2 * EVERY + 5 if step >= 0 or abs(step) > BAND_MAX_S else abs(step) + 3 * EVERY), (step, delay)


# --- an ongoing scan across a step -----------------------------------------------------------------------------

BOX = "192.168.10.1"


@pytest.mark.parametrize("step", STEPS)
def test_an_ongoing_scan_stays_fresh_across_a_step(step):
    """The real firewall code (addon_summary: Zeek lines stamped with the firewall's clock) into the real Pipeline:
    a scan that never stops (30 new unanswered hosts a minute) across a step at minute 10. Every poll after the step
    is fresh evidence (the remembered scan times are forgotten), its incident stays open, the evidence time moves."""
    from swirlgate import addon_summary as A
    ms = MS(ByHost(WARN), True, "act")
    ch = Fw("defense", "brain:test", NOW - 5000, AHEAD)
    p = pipe(ms, ch)
    p.fwclock.set_offset(AHEAD)
    scan, n = {}, 0
    t0 = NOW - NOW % 60
    lasts = []
    for k in range(40):
        real = t0 + 60 * k
        if k == 10:
            ch.skew = AHEAD + step
        for i in range(30):
            n += 1
            A._scan_add(scan, {"local_orig": True, "local_resp": True, "id.orig_h": SRC,
                               "id.resp_h": f"192.168.{11 + n // 250}.{1 + n % 250}", "id.resp_p": 445,
                               "ts": ch.stamp(real + i), "conn_state": "S0", "resp_bytes": 0},
                        ch.stamp(real + 40), frozenset({BOX}))
        at = real + 50
        scan = A._scan_trim(scan, ch.stamp(at))
        out = A.scans({"scan": scan}, ch.stamp(at), frozenset({BOX}))
        res = {"scans": {"available": True, **out,
                         "origins": [{**o, "protected_responders": []} for o in out["origins"]]}}
        rnd(p, ch, at, res)
        incs = [i for i in p.book.incidents.values() if i.host == SRC]
        assert incs and incs[-1].is_open(at), (step, k)
        lasts.append(max(i.last_at for i in incs))
    # every poll's evidence was new (the last signal time is the poll's own) once the step is followed
    # (the remembered scan times are forgotten on a followed step only; until then, two rounds, it stays open)
    assert lasts[12:] == [t0 + 60 * k + 50 for k in range(12, 40)], step
    assert len([i for i in p.book.incidents.values() if i.host == SRC]) == 1


# --- an agent restart is no step ------------------------------------------------------------------------------

@pytest.mark.parametrize("skew", [-120, 120, -30, 0])
@pytest.mark.parametrize("kept", [True, False])
def test_a_restart_with_a_constant_clock_difference_is_no_step(skew, kept, quiet, tmp_path):
    """`kept`: the book holds the offset in use; else a book of an older agent: the first offset
    measured after a start is no step either."""
    ms = owner_ms(ByHost(WARN))
    ch = Fw("monitoring", "brain:test", NOW - 5000, float(skew))
    p = pipe(ms, ch)
    p.fwclock.set_offset(skew)
    stamp = ch.stamp(D - 60)
    sig = Signal("ids.severe", SRC, 5, {"sids": [2019232], "count": 3, "targets": [DST]}, at=stamp)
    read(p, sig, D - 55)
    ch.set_by("management", "admin", D, stamp=ch.stamp(D))
    ch.frm = "monitoring"
    read(p, sig, D + 2)
    rnd(p, ch, D + 5)
    path = Path(tmp_path) / "book.json"
    p.book.save(path)
    book = incidents.Book.load(path)
    assert book.fw_offset == (skew if abs(skew) >= fwclock.SKEW_IGNORED else 0)
    if not kept:
        book.fw_offset = None
    p = pipe(ms, ch, book)
    mark, quiet[:] = len(ch.calls), []
    for k in range(8):
        read(p, sig, D + 30 + EVERY * k)
        rnd(p, ch, D + 35 + EVERY * k)
    assert [n for n, _ in quiet if n == "firewall_clock_step"] == []
    assert book.steps == []
    assert acted(ch, mark) == []


def test_steps_and_the_offset_are_kept_across_a_restart(tmp_path):
    ms, ch, p, old = held_by_a_person(-200)
    for k in range(3):
        read(p, old, D + 30 + EVERY * k)
        rnd(p, ch, D + 35 + EVERY * k)
    assert len(p.book.steps) == 1 and p.book.fw_offset == AHEAD - 200
    path = Path(tmp_path) / "book.json"
    p.book.save(path)
    book = incidents.Book.load(path)
    assert book.steps == p.book.steps and book.fw_offset == AHEAD - 200
    p = pipe(ms, ch, book)
    mark = len(ch.calls)
    for k in range(6):
        read(p, old, D + 130 + EVERY * k)
        rnd(p, ch, D + 135 + EVERY * k)
    assert acted(ch, mark) == [] and len(book.steps) == 1


# --- two steps, oscillation ---------------------------------------------------------------------------------------

def test_two_steps_within_ten_minutes_are_one_band_and_the_hold_stands(quiet):
    ms, ch, p, old = held_by_a_person(-120)
    mark = len(ch.calls)
    for k in range(18):
        if k == 8:
            ch.skew = AHEAD - 120 + 60              # four minutes later, NTP again
        read(p, old, D + 30 + EVERY * k)
        rnd(p, ch, D + 35 + EVERY * k)
    assert acted(ch, mark) == []
    assert len([n for n, _ in quiet if n == "firewall_clock_step"]) == 2 and len(p.book.steps) == 1
    delay = first_acted(p, ch, SRC, D + 600, rounds=12)
    assert delay is not None and delay <= 2 * EVERY + 5


def test_an_offset_oscillating_for_an_hour_rewrites_nothing_and_does_not_drift(quiet):
    ms, ch, p, old = held_by_a_person(0)
    at_d = p.book.person_mode_at
    inc = next(iter(p.book.incidents.values()))
    stamp = inc.code_at["ids.severe"]
    mark = len(ch.calls)
    for k in range(120):                           # an hour: three slow measures +3 s, three back, ...
        ch.skew = AHEAD + (3 if (k // 3) % 2 else 0)
        read(p, old, D + 30 + EVERY * k)
        rnd(p, ch, D + 35 + EVERY * k)
    assert acted(ch, mark) == []
    assert p.book.person_mode_at == at_d and inc.code_at["ids.severe"] == stamp
    assert len([n for n, _ in quiet if n == "firewall_clock_step"]) > 10
    # no band wider than BAND_MAX_S, at most STEP_KEEP of them (not one per change)
    from swirlagent import pipeline
    assert 1 <= len(p.book.steps) <= pipeline.STEP_KEEP
    assert all(hi - lo <= pipeline.BAND_MAX_S for _, lo, hi, _ in p.book.steps)
    # after the hour the clock stays put: a new attack is acted on once past the band
    ch.skew = AHEAD
    delay = first_acted(p, ch, SRC, D + 30 + EVERY * 120, rounds=12)
    assert delay is not None and delay <= 2 * EVERY + 5



def test_three_agreeing_measures_are_a_step_followed_at_once():
    """The median of seven would still say 0 after three measures of a new value; three in a row that agree are a
    step, followed at the third (jitter never makes three agree)."""
    c = fwclock.FwClock()
    for _ in range(4):
        c.add(0.2)
        assert c.begin_round() == 0
    c.add(-120.3)
    assert c.begin_round() == 0 and not c.settled()
    c.add(-120.1)
    assert c.begin_round() == 0
    c.add(-120.4)
    assert c.begin_round() == -120 and c.settled()
    for v in (0.4, -0.6, 0.9, -0.2, 0.7, 0.1):    # jitter
        c2 = fwclock.FwClock()
        c2.add(v)
        assert c2.begin_round() == 0


def test_the_protected_unknown_note_is_in_the_message_word_for_word():
    from test_decision_table import ByHost as _B
    from test_decision_and_clock_cases import rnd as rnd17
    p = Pipeline(owner_ms(_B(WARN)), book=incidents.Book(), save=False)
    ch = Fw("monitoring", "brain:test", NOW - 5000)
    p.book.add([Signal("zeek.scan", SRC, 5, {"responders": 40000, "failed": 40000, "conns": 40000, "targets": [],
                                             "protected_unknown": True}, at=NOW - 5)], NOW - 3)
    rnd17(p, ch, NOW)
    texts = [n["text"] for n in ch.told("notify")] + [r["body"] for r in ch.told("report")]
    assert any("protected hosts may be among them" in t for t in texts)
    assert defense.PROTECTED_UNKNOWN_NOTE.startswith("The scan was too large to list every host it reached")


def test_the_firewall_cut_flag_becomes_the_fact():
    row = {"origin": SRC, "responders": 4000, "ports": 1, "max_responder_ports": 1, "conns": 4000, "failed": 4000,
           "top_responders": [], "protected_responders": [], "protected_responders_incomplete": True}
    sig = signals._zeek_scan(Poll(NOW, "defense", {"scans": {"available": True, "window_s": 600, "origins": [row]}},
                                  frozenset()), signals.SignalState())
    assert sig and sig[0].facts.get("protected_unknown") is True


# --- an earlier self-check result after a start ---------------------------------------------------

def _doctor(tmp_path, at, level="fail"):
    import json
    f = tmp_path / "doctor.json"
    f.write_text(json.dumps({"at": at, "checks": [{"name": "egress", "level": level, "detail": "a second way out",
                                                    "fix": "close the second way out"}]}))
    return f


def test_an_earlier_self_check_result_says_its_time_and_is_never_the_first_step(tmp_path, monkeypatch):
    """Right after a start the brain's own checks may be hours old (and fixed since). Such a result is listed with
    "as of HH:MM" and is not in what the model is handed (so never under "Do this first"); with nothing else at
    warn the model is not asked at all."""
    import time as _t
    from swirlagent import checkup, words
    at = 1_795_000_000 - 1_795_000_000 % 60
    monkeypatch.setattr(checkup.paths, "pairing_file", lambda: tmp_path / "none")
    [f] = checkup.brain_findings(_doctor(tmp_path, at), now=at + 4.5 * 3600)
    assert f.as_of == at and f"(as of {_t.strftime('%H:%M', _t.gmtime(at))} UTC)" in f.title
    c = checkup.Checkup([f])
    assert c.as_packet()["findings"] == [] and c.as_packet()["worst"] == "none"
    assert "as of" in checkup.report_args(c, checkup.Delta([f], [], False))["body"]

    class State:
        model, model_ok = object(), True

        def ensure(self, ch):
            pass
    asked = []
    monkeypatch.setattr(words.loop, "run", lambda *a, **k: asked.append(a) or None)
    assert words.provider(State())(None, c) is None and asked == []
    # this run's own finding at warn: the model is asked, with only that one
    now_f = checkup.Finding("warn", "backup.stale", "The newest backup is 4 days old")
    c2 = checkup.Checkup([f, now_f])
    assert [x["code"] for x in c2.as_packet()["findings"]] == ["backup.stale"]


def test_a_fresh_self_check_result_is_this_runs(tmp_path, monkeypatch):
    from swirlagent import checkup
    at = 1_795_000_000
    monkeypatch.setattr(checkup.paths, "pairing_file", lambda: tmp_path / "none")
    [f] = checkup.brain_findings(_doctor(tmp_path, at), now=at + 60)
    assert f.as_of is None and "as of" not in f.title
    assert [x["code"] for x in checkup.Checkup([f]).as_packet()["findings"]] == ["brain.egress"]
