"""Single cases of what may be done for an incident after a person's mode change or release (the table in
test_decision_table.py holds the same cases among its dimensions). Addresses and MACs are invented."""
from __future__ import annotations

import json
import time as _time

import pytest
import test_decision_table as mx
from pipeline_fakes import MS, Scripted
from test_decision_table import D, DST, ISOLATE, MAC, NOW, OTHER, SRC, WARN, ByHost, Fw

from swirlagent import defense, fwclock, incidents, reports
from swirlagent import pipeline as pl
from swirlagent.calibration import Owner
from swirlagent.pipeline import Permit, Pipeline
from swirlagent.signals import Poll, Signal

YEAR = 365 * 86400


@pytest.fixture(autouse=True)
def quiet(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))
    from swirlagent import log
    events: list = []
    monkeypatch.setattr(log, "event", lambda name, **k: events.append((name, k)))
    reports.reset()
    yield events
    reports.reset()


def owner_ms(model, protected=(DST,), testers=()):
    ms = MS(model, True, "act")
    ms.owner = Owner.from_config({"protected": list(protected), "testers": list(testers)})
    return ms


def rnd(p, ch, at):
    ch.clock = at
    p.on_poll(ch, Poll(at - 10, ch.mode, {}, frozenset()), Poll(at, ch.mode, {}, frozenset()))


def severe(host, at, targets=("192.168.10.20",), count=3):
    return Signal("ids.severe", host, 5, {"sids": [2019232], "count": count, "targets": list(targets)}, at=at)


def notes(ch, severity=None):
    return [n for n in ch.told("notify") if severity is None or n.get("severity") == severity]



def test_a_held_verdict_raises_no_defense_when_the_brain_changed_the_mode_after_the_person():
    """A person lowered to monitoring at D (SRC's evidence is older, its triage over
    the hourly limit); later the brain itself set monitoring (`by` brain); SRC's retry verdict is real, urgent,
    defense, isolate. The person's decision is the book's record, not the latest mode_get (the brain's): nothing is
    raised, nothing done, one warn."""
    p = Pipeline(owner_ms(ByHost(ISOLATE)), book=incidents.Book(), save=False)
    ch = Fw("monitoring", "admin", D)
    p.book.add([severe(SRC, D - 100)], D - 90)
    allow = p.guard.allow
    p.guard.allow = lambda now: False
    rnd(p, ch, D + 5)                                   # the person's change is noted; SRC over the limit
    assert p.book.person_mode_at == D
    p.guard.allow = allow
    ch.by, ch.since = "brain:test", D + 300              # the brain set monitoring itself later
    for inc in p.book.incidents.values():
        inc.failed_at = inc.first_failed_at = D - 400   # its retry is due
    rnd(p, ch, D + 700)
    assert ch.told("mode_set") == [] and ch.told("isolate_device") == []
    held = [n for n in notes(ch) if "not carried out" in n["title"]]
    assert len(held) == 1 and held[0]["severity"] == "warn" and notes(ch, "urgent") == []
    body = " ".join(r["body"] for r in ch.told("report"))
    assert "Mode: wanted defense, not raised: a person set the mode to monitoring" in body



def test_a_decision_stamped_by_a_clock_a_year_ahead_holds_nothing_later(quiet):
    """The firewall's clock was a year ahead when an admin set monitoring; corrected since, a
    person set monitoring again; an hour later a new attacker hits a protected host. The bad stamp is dated at the
    round that saw it, so it does not hold incidents until real time passes it; a later decision replaces it even
    with an earlier time, and the rule acts."""
    p = Pipeline(owner_ms(ByHost(ISOLATE)), book=incidents.Book(), save=False)
    ch = Fw("monitoring", "admin", NOW + YEAR)
    p.book.add([severe(OTHER, NOW - 5, targets=("192.168.10.20",))], NOW)
    rnd(p, ch, NOW)
    assert p.book.person_mode_at == NOW and ("decision_time_ahead", {"by": "person", "ahead_s": YEAR}) in quiet
    ch.since = NOW + 600                                # corrected; a person set monitoring again
    t1 = NOW + 3600
    p.book.add([severe(SRC, t1 - 5, targets=(DST,), count=9)], t1)
    rnd(p, ch, t1)
    assert p.book.person_mode_at == NOW + 600           # replaced, although earlier than the bad stamp
    assert [a["mac"] for a in ch.told("isolate_device")] == [MAC]
    assert not [n for n in notes(ch) if "not carried out" in n["title"]]


def test_a_kept_decision_time_far_ahead_is_brought_back_at_the_first_round():
    """A stored book whose decision time is a year ahead is not believed after a restart."""
    book = incidents.Book()
    book.person_mode_at, book.person_mode_seen = NOW + YEAR, NOW - 50
    p = Pipeline(owner_ms(None), book=book, save=False)
    rnd(p, Fw("monitoring", "brain:test", NOW - 5000), NOW)
    assert book.person_mode_at == NOW - 50


def test_the_held_message_gives_the_decisions_date():
    """The warn of what a person's decision held names the date with the time."""
    p = Pipeline(owner_ms(ByHost(ISOLATE)), book=incidents.Book(), save=False)
    ch = Fw("monitoring", "admin", D)
    p.book.add([severe(SRC, D - 100)], D - 90)
    rnd(p, ch, D + 5)
    [held] = [n for n in notes(ch) if "not carried out" in n["title"]]
    when = _time.strftime("%Y-%m-%d %H:%M:%S", _time.localtime(D))
    assert f"by hand at {when}" in held["text"]


# --- the growth of a scan after a decision ----------------------------------------------------

def scan_sig(rows, at, failed=380):
    return Signal("zeek.scan", SRC, 5, {"responders": 40, "ports": 200, "max_responder_ports": 200, "conns": 400,
                                        "failed": failed, "failed_pct": 95, "window_s": 600, "targets": [],
                                        "failed_minutes": rows}, at=at)


R = 1_795_000_020.0           # a decision 20 s into a minute (agent clock = firewall clock here)
M = R - 20                    # that minute's start


def growth_inc(*reads):
    book = incidents.Book()
    for i, (rows, at) in enumerate(reads):
        book.add([scan_sig(rows, at)], R - 150 + 60 * i)
    return next(iter(book.incidents.values()))


@pytest.mark.parametrize("after,new", [(9, False), (10, True)])
def test_ten_unanswered_connections_after_the_decision_at_both_edges(after, new):
    """9 unanswered scan connections after a decision are not the scan going on, 10 are."""
    inc = growth_inc(([[int(M) - 120, 40, int(M) - 110, 40]], R - 100),
                     ([[int(M) - 120, 40, int(M) - 110, 40], [int(M) + 60, after, int(M) + 61, 0]], R + 61))
    assert incidents.newer_than(inc, R, R + 5) is new and incidents.judge_new(inc, R, R + 5) is new


def test_one_refused_connection_and_lookups_at_the_box_are_no_scan():
    """The firewall's scan minutes hold scan evidence only (dropped lookups at the box are not counted), so one
    stray connection after a release counts 1."""
    inc = growth_inc(([[int(M) - 120, 40, int(M) - 110, 40]], R - 100),
                     ([[int(M) - 120, 40, int(M) - 110, 40], [int(M) + 60, 1, int(M) + 70, 1]], R + 70))
    assert incidents.fw_scan_after(inc, R) == 1 and incidents.newer_than(inc, R, R + 5) is False


def test_growth_is_summed_over_every_read_since_the_decision():
    """A slow scan (6 now, 6 eleven minutes later: 12 after the decision, 6 in any one 10-minute window) counts in
    full: the incident keeps every read's minutes."""
    first = [[int(M) + 60, 6, int(M) + 65, 0]]
    later = [[int(M) + 720, 6, int(M) + 725, 0]]                    # the first minute has left the window
    inc = growth_inc(([[int(M) - 120, 40, int(M) - 110, 40]], R - 100), (first, R + 70), (later, R + 730))
    assert incidents.fw_scan_after(inc, R) == 12 and incidents.newer_than(inc, R, R + 5) is True


@pytest.mark.parametrize("reached,new", [(9, False), (10, True)])
def test_a_sweep_of_hosts_that_answer_is_growth_too(reached, new):
    """Hosts that answer add no unanswered connection; ten inside hosts first reached after the
    decision are the scan going on, nine are not. The minute that holds the decision counts none of its first-reached
    hosts (they may be from before it)."""
    inc = growth_inc(([[int(M) - 120, 40, int(M) - 110, 40]], R - 100),
                     ([[int(M), 0, None, 30], [int(M) + 60, 0, None, reached]], R + 70))
    assert incidents.fw_scan_after(inc, R) == reached and incidents.newer_than(inc, R, R + 5) is new


def test_the_minutes_outlive_a_restart():
    inc = growth_inc(([[int(M) + 60, 6, int(M) + 65, 2]], R + 70))
    book = incidents.Book()
    book.incidents[inc.id] = inc
    again = incidents._from_row(book.as_dict()["incidents"][0])
    assert again.scan_minutes == inc.scan_minutes == {str(int(M) + 60): [6, int(M) + 65, 2]}



class Slow(Scripted):
    """A slow triage: answers in order from `answers` (the last one repeats)."""

    def __init__(self, *answers):
        super().__init__(answers[0])
        self.queue = list(answers)

    def chat(self, messages, tools, **kw):
        if "Task: triage" in messages[1]["text"]:
            _time.sleep(0.2)
            self.answer = self.queue.pop(0) if len(self.queue) > 1 else self.queue[0]
        return super().chat(messages, tools, **kw)


def test_new_evidence_during_the_call_is_looked_at_again(monkeypatch):
    """A person lowered the mode (D); SRC's old incident is under triage; during the slow call the watch reads new
    evidence from SRC (after D), which lifts the hold. The verdict, written from the copy before it, says it did not
    see the evidence (not "acted on as usual" while nothing was done), and the next round looks again: this time
    the model isolates."""
    monkeypatch.setattr(pl, "WATCH_EVERY", 0.05)
    model = Slow(WARN, ISOLATE)
    p = Pipeline(owner_ms(model), book=incidents.Book(), save=False)
    ch = Fw("monitoring", "admin", D)
    p.book.add([severe(SRC, D - 100)], D - 90)
    news = [severe(SRC, D + 50, count=9)]
    fed = {"n": 0}

    def ev(prev, cur, st):
        if cur.at == D + 55 and not fed["n"]:
            fed["n"] = 1
            return list(news)
        return []
    monkeypatch.setattr(pl.signals, "evaluate", ev)
    p.watch = lambda c: (None, Poll(D + 55, ch.mode, {}, frozenset()))
    rnd(p, ch, D + 1)
    assert fed["n"] == 1
    first = [n for n in notes(ch) if "It attacks" in n["text"]]
    assert len(first) == 1 and "did not see it" in first[0]["text"] and "acted on as usual" not in first[0]["text"]
    p.watch = None
    rnd(p, ch, D + 90)
    assert model.tasks.count("triage") == 2
    assert [a["mac"] for a in ch.told("isolate_device")] == [MAC]


def test_signals_during_the_call_count_towards_the_next_triage(monkeypatch):
    """A verdict is the triage of the score the model saw; a code that came during the call (score 5 -> 10) makes
    the incident due again."""
    monkeypatch.setattr(pl, "WATCH_EVERY", 0.05)
    p = Pipeline(owner_ms(Slow(WARN)), book=incidents.Book(), save=False)
    ch = Fw("monitoring", "brain:test", NOW - 5000)
    p.book.add([severe(SRC, NOW - 30)], NOW - 20)
    spread = Signal("ids.spread", SRC, 5, {"inside_targets": 12}, at=NOW - 4)
    fed = {"n": 0}

    def ev(prev, cur, st):
        if cur.at == NOW - 3 and not fed["n"]:          # the watch's poll, during the call
            fed["n"] = 1
            return [spread]
        return []
    monkeypatch.setattr(pl.signals, "evaluate", ev)
    p.watch = lambda c: (None, Poll(NOW - 3, ch.mode, {}, frozenset()))
    rnd(p, ch, NOW)
    [inc] = [i for i in p.book.incidents.values() if i.host == SRC]
    assert inc.score == 10 and inc.triaged_score == 5 and inc.needs_triage(NOW + 30)



def test_a_rules_retry_asks_the_permit():
    """Every action, a retry's too, asks the incident's permit at the moment it is carried out: one a person's
    decision holds is not carried out (not only a person's release)."""
    book, ch = incidents.Book(), Fw("defense", "brain:test", NOW - 5000)
    [inc] = book.add([severe(SRC, NOW - 30, targets=(DST,))], NOW - 20)
    d = defense.Defense()
    d.retries[inc.id] = {"kind": "isolate_device", "target": MAC, "minutes": 30, "reason": "rule", "by": "calibration",
                         "at": NOW - 1, "tries": 1}
    d.permit = lambda i: Permit("person", "a person set the mode by hand", False, False, False, False, "warn")
    assert d.retry_rules(ch, book, NOW) is True and ch.told("isolate_device") == []
    assert inc.not_done == [] and "held by the brain" in inc.log[-1]["what"]
    d.retries[inc.id] = {**d.retries.get(inc.id, {}), "kind": "isolate_device", "target": MAC, "minutes": 30,
                         "reason": "rule", "by": "calibration", "at": NOW - 1, "tries": 1}
    d.permit = lambda i: Permit("ok", None, True, True, True, True, "all")
    d.retry_rules(ch, book, NOW)
    assert [a["mac"] for a in ch.told("isolate_device")] == [MAC]



def test_a_noisy_protected_source_neither_renews_defense_nor_keeps_it(quiet):
    """A protected host that keeps sending neither renews defense nor keeps it up (defense can do nothing against
    it): the permit says which incidents count."""
    book = incidents.Book()
    ms = owner_ms(None, protected=(DST, SRC))
    p = Pipeline(ms, book=book, save=False)
    ch = Fw("defense", "brain:test", NOW - 2000)
    [inc] = book.add([severe(SRC, NOW - 10, targets=(DST,))], NOW - 5)
    inc.protected_src = True
    p.defense.last_mode, p.defense.entered_at, p.defense.renewed_at = "defense", NOW - 1300, NOW - 1300
    assert p.defense.hold(ch, book, "defense", NOW) == "monitoring"
    assert [a["reason"] for a in ch.told("mode_set")] == ["quiet for 20 minutes"]
    assert book.quiet_since(NOW, lambda i: p.permit(i, NOW).hold_defense) is None



def test_the_offset_is_measured_from_the_middle_of_the_call_and_smoothed():
    """The offset (firewall minus agent) from the middle of the agent's call, a
    whole-second time taken as its middle; the offset in use changes once per round and only by a real move."""
    c = fwclock.FwClock()
    c.observe(1_000_061.0, 1_000_000.0, 1_000_000.6)            # 61 s ahead, a 0.6 s call, whole seconds
    assert c.begin_round() == 61 and c.fw(1_000_000) == 1_000_061 and c.to_agent(1_000_100) == 1_000_039


def test_a_removed_testers_new_attack_with_the_agent_a_minute_ahead(tmp_path):
    """The agent 60 s ahead of the firewall. A tester removed at D (agent clock); its attack 50 s later (firewall
    clock 10 s before D). The two clocks are not compared as one: the attack is a removed tester's new one."""
    cell = ("alert_dated", "after", "tester_removed", "decision", "agent_ahead", "tester_addr", "rule", "management")
    with pytest.MonkeyPatch.context() as m:
        ch, book = mx.run_cell(*cell, m, tmp=tmp_path)
    assert mx.check(cell, ch, book) == [] and [a["mac"] for a in ch.told("isolate_device")] == [MAC]


def test_the_heartbeat_measures_the_offset(tmp_path):
    from swirlagent import daemon

    class Ch:
        def call(self, tool, args=None):
            return {"mode": "management", "time": "2026-11-26T10:01:01Z"}
    wall = _time.mktime(_time.strptime("2026-11-26T10:00:00", "%Y-%m-%dT%H:%M:%S")) - _time.timezone
    d = daemon.Daemon(Ch(), state_path=tmp_path / "s.json", wall=lambda: wall, signals=False)
    assert d.beat() is True and d.state["fw_offset"] == 61.5     # a whole second is taken as its middle
    assert json.loads((tmp_path / "s.json").read_text())["fw_offset"] == 61.5



def test_the_permit_is_judged_again_after_the_model_call(monkeypatch):
    """A person lowered the mode while the model answered (SRC's evidence is older). The
    verdict acts on the firewall's mode now and on SRC's permit now: no "NOT isolated … a person should isolate"
    urgent, one warn of what is held, no raise."""
    monkeypatch.setattr(pl, "WATCH_EVERY", 0.05)
    p = Pipeline(owner_ms(Slow(ISOLATE)), book=incidents.Book(), save=False)
    ch = Fw("defense", "brain:test", NOW - 100)
    p.book.add([severe(SRC, NOW - 30)], NOW - 20)

    def watch(c):
        if ch.by != "admin":
            ch.set_by("monitoring", "admin", NOW - 2)    # the person's click (a lowering) while the model answers
        return None, Poll(NOW - 1, ch.mode, {}, frozenset())
    monkeypatch.setattr(pl.signals, "evaluate", lambda prev, cur, st: [])
    p.watch = watch
    rnd(p, ch, NOW)
    assert ch.told("mode_set") == [] and ch.told("isolate_device") == [] and notes(ch, "urgent") == []
    assert [n["severity"] for n in notes(ch) if "not carried out" in n["title"]] == ["warn"]


def test_a_host_declared_again_by_mac_is_not_lifted_first():
    """Taken off the testers by address and listed again by its MAC (the firewall marks its
    newer evidence): not lifted, its flags kept."""
    book = incidents.Book()
    ms = owner_ms(None, testers=(MAC,))
    p = Pipeline(ms, book=book, save=False)
    [inc] = book.add([Signal("zeek.scan", SRC, 5, {"tester": True, "failed": 1}, at=D + 50)], D + 55)
    inc.tester, inc.tester_until, inc.was_spared, inc.fallback = True, D, True, True
    assert p._lift_removed(Fw("management", "brain:test", NOW - 5000), NOW) == []
    assert inc.tester and inc.fallback and not inc.until_lifted


def test_a_removal_by_mac_is_not_taken_from_another_hosts_mark():
    book = incidents.Book()
    p = Pipeline(owner_ms(None), book=book, save=False)
    [inc] = book.add([Signal("ids.severe", SRC, 5, {"targets": [DST]}, at=D)], D + 5)
    inc.signals.append(Signal("ids.many", OTHER, 3, {"tester": True}, at=D))
    book.removed = [["tester", "mac", "02:00:5e:00:53:ff", D - 10]]
    assert p._removed_at(inc, "tester", None, "tester") is None


# --- the growth of a scan through the whole pipeline ---------------------------------------------------------------

@pytest.mark.parametrize("unanswered,reached,acted", [
    (9, 0, False), (10, 0, True),            # the edge of "the scan goes on"
    (1, 1, False),                           # one refused connection (the box's lookups are not in the counts)
    (0, 9, False), (0, 10, True),            # a sweep of hosts that answer
])
def test_a_scan_after_a_persons_lowering_through_the_pipeline(unanswered, reached, acted):
    """A person lowered to monitoring at D while a scan of a protected host was in the
    window; the firewall's minutes after D say how much it went on. The protected-host rule acts (isolates) only when
    the scan grew by 10 after D, unanswered connections or hosts first reached."""
    p = Pipeline(owner_ms(None), book=incidents.Book(), save=False)
    ch = Fw("monitoring", "admin", D)
    m0 = int(D) - int(D) % 60
    before = [[m0 - 120, 40, m0 - 110, 40]]
    p.book.add([_scan(before, m0 - 110)], D - 90)
    rnd(p, ch, D + 5)
    assert ch.told("isolate_device") == []
    rows = before + [[m0 + 120, unanswered, (m0 + 125) if unanswered else None, reached]]
    p.book.add([_scan(rows, (m0 + 125) if unanswered else m0 - 110)], D + 180)
    rnd(p, ch, D + 185)
    assert bool(ch.told("isolate_device")) is acted


def _scan(rows, at):
    return Signal("zeek.scan", SRC, 5, {"responders": 40, "ports": 1, "max_responder_ports": 1, "conns": 400,
                                        "failed": 380, "failed_pct": 95, "window_s": 600, "targets": [DST],
                                        "failed_minutes": rows}, at=at)


def test_a_tester_declared_while_the_model_answers_is_judged_after_the_call(monkeypatch):
    """Who the host is is judged again after the model call: a host declared a tester
    while the model answered is not isolated and gets no message."""
    monkeypatch.setattr(pl, "WATCH_EVERY", 5)              # no watch tick after the apply: only the re-judge sees it

    class Applies(Scripted):
        def chat(self, messages, tools, **kw):
            if "Task: triage" in messages[1]["text"]:
                ms.owner = Owner.from_config({"protected": [DST], "testers": [SRC]})   # an apply during the call
            return super().chat(messages, tools, **kw)
    ms = owner_ms(Applies(ISOLATE))
    p = Pipeline(ms, book=incidents.Book(), save=False)
    ch = Fw("defense", "brain:test", NOW - 100)
    p.book.add([severe(SRC, NOW - 30)], NOW - 20)
    monkeypatch.setattr(pl.signals, "evaluate", lambda prev, cur, st: [])
    p.watch = lambda c: (None, Poll(NOW - 1, ch.mode, {}, frozenset()))
    rnd(p, ch, NOW)
    assert ch.told("isolate_device") == [] and [n for n in notes(ch) if SRC in n["text"] + n["title"]] == []


# --- the clocks, with a real, jittery measure -----------------------------------------------------

@pytest.mark.parametrize("frac,rtt", [(0.10, 0.6), (0.50, 0.6), (0.95, 0.6), (0.70, 0.9), (0.20, 1.4)])
def test_equal_clocks_measure_no_offset_whatever_the_fraction_and_the_reply(frac, rtt):
    """The firewall's time is cut to the second and the reply takes 0.6-1.4 s: with equal clocks the middle of the
    call and the second's middle measure 0, every time, and it stays 0."""
    from swirlgate.brain import _iso
    from swirlagent.daemon import _parse_time
    c = fwclock.FwClock()
    for k in range(10):
        server = 1_795_000_000.0 + 15 * k + frac
        c.observe(_parse_time(_iso(server)), server - rtt / 2, server + rtt / 2)
        assert c.begin_round() == 0


def test_a_firewall_minute_is_one_key_and_an_alert_before_a_decision_stays_before(monkeypatch):
    """Times are kept as the firewall gave them, so jitter in the measure
    neither stores one minute under two keys nor moves an alert across a person's decision."""
    R = 1_795_000_020.0
    book = incidents.Book()
    book.add([Signal("zeek.scan", SRC, 5, {"failed": 40, "conns": 40}, at=R - 160)], R - 150)
    inc = next(iter(book.incidents.values()))
    row = [[int(R - R % 60 + 60), 6, int(R + 45), 0]]
    for off in (0, -2, 1):                    # three rounds, three offsets: the agent's poll times differ, not the keys
        facts = {"failed": 46, "conns": 46, "failed_minutes": [list(r) for r in row]}
        book.add([Signal("zeek.scan", SRC, 5, facts, at=R + 45)], R + 100, R + 100 + off)
    assert list(inc.scan_minutes) == [str(row[0][0])] and incidents.fw_scan_after(inc, R) == 6
    assert incidents.judge_new(inc, R, R + 30) is False
    book2 = incidents.Book()
    book2.add([severe(OTHER, R + 299)], R + 310, R + 308)                 # an alert 1 s before a decision at R+300
    inc2 = next(iter(book2.incidents.values()))
    assert incidents.newer_than(inc2, R + 300) is False
