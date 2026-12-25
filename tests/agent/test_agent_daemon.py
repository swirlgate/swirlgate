"""The daemon loop with a fake clock, a fake channel, a failing job and SIGTERM. Online
and offline from the heartbeat's answer."""
import dataclasses
import json
import os
import signal
import stat
import threading
import time

import pytest
from agent_fakes import heartbeat_answer
from swirlagent import channel, daemon, modelcfg

SECRET = "swirlgate_brain_FAKE-TOKEN-FOR-TESTS"


class FakeChannel:
    """call() answers from a script: a callable per beat time, or a dict, or an exception to raise."""

    def __init__(self, clock, behaviour=None):
        self.clock = clock
        self.behaviour = behaviour or (lambda t: {"mode": "management", "time": "2026-11-26T10:00:00Z"})
        self.beats = []
        self.args = []

    def call(self, tool, args=None):
        assert tool == "heartbeat"
        t = self.clock.now
        self.beats.append(t)
        self.args.append(args)
        out = self.behaviour(t)
        if isinstance(out, Exception):
            raise out
        return out


class Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now


def run(tmp_path, behaviour=None, seconds=100, jobs=None):
    clock = Clock()
    ch = FakeChannel(clock, behaviour)
    d = None

    def wait(s):
        clock.now += s
        if clock.now > seconds:
            d.stop()

    d = daemon.Daemon(ch, jobs=jobs, state_path=tmp_path / "state.json", clock=clock, wall=lambda: 1_000_000 + clock.now,
                      wait=wait, signals=False)
    assert d.run() == 0
    return d, ch


def test_a_heartbeat_every_15_seconds(tmp_path):
    d, ch = run(tmp_path, seconds=100)
    assert ch.beats == [0, 15, 30, 45, 60, 75, 90]
    assert ch.args[0] == {"agent_version": daemon.__version__}


def test_backoff_15_30_60_and_it_keeps_trying(tmp_path):
    d, ch = run(tmp_path, behaviour=lambda t: channel.ChannelDown("no route"), seconds=400)
    assert ch.beats[:6] == [0, 15, 45, 105, 165, 225]          # 15, 30, 60, 60, 60 apart
    assert len(ch.beats) > 6


def test_the_backoff_ends_with_the_first_answer(tmp_path):
    def behaviour(t):
        return channel.ChannelDown("no route") if t < 100 else {"mode": "monitoring"}
    d, ch = run(tmp_path, behaviour=behaviour, seconds=240)
    assert ch.beats[:5] == [0, 15, 45, 105, 120]               # 105 is the first success; 15 s after, not 60
    assert d.failures == 0


def test_the_state_file_after_each_beat(tmp_path):
    d, ch = run(tmp_path, seconds=20)
    st = json.loads((tmp_path / "state.json").read_text())
    assert st["mode"] == "management" and st["last_error"] is None
    assert st["last_ok"] == 1_000_015 and st["agent_version"] == daemon.__version__
    assert stat.S_IMODE((tmp_path / "state.json").stat().st_mode) == 0o640
    assert not list(tmp_path.glob("*.tmp"))


def test_the_state_keeps_the_last_ok_and_the_error_while_down(tmp_path):
    d, ch = run(tmp_path, behaviour=lambda t: {"mode": "defense"} if t == 0 else channel.ChannelDown("cable out"),
                seconds=20)
    st = json.loads((tmp_path / "state.json").read_text())
    assert st["last_ok"] == 1_000_000 and st["mode"] == "defense"
    assert "cable out" in st["last_error"] and st["last_error_at"] == 1_000_015


def test_a_refused_heartbeat_and_a_pin_mismatch_are_failures_that_do_not_end_the_loop(tmp_path, capsys):
    errors = [channel.ToolRefused("no brain is paired"), channel.PinMismatch("pair again please"),
              channel.Unauthorized("token refused")]
    d, ch = run(tmp_path, behaviour=lambda t: errors[min(int(t // 30), 2)], seconds=300)
    assert len(ch.beats) > 3
    err = capsys.readouterr().err
    assert "pair again please" in err and "no brain is paired" in err


def test_a_failing_job_is_logged_and_neither_the_loop_nor_the_heartbeat_stops(tmp_path, capsys):
    calls = []

    def bad(ch):
        calls.append("bad")
        raise RuntimeError("boom " + "x" * 10)

    def good(ch):
        calls.append("good")

    jobs = [daemon.Job("bad", 20, bad), daemon.Job("good", 30, good)]
    d, ch = run(tmp_path, seconds=100, jobs=jobs)
    assert calls.count("bad") == 6 and calls.count("good") == 4        # at 0,20,...,100 and 0,30,60,90
    assert ch.beats == [0, 15, 30, 45, 60, 75, 90]
    err = capsys.readouterr().err
    assert 'job_failed job=bad error="RuntimeError: boom' in err


def test_the_log_is_one_line_per_event_and_has_no_secret(tmp_path, capsys):
    d, ch = run(tmp_path, behaviour=lambda t: channel.ChannelDown("no route to the firewall"), seconds=40)
    err = capsys.readouterr().err
    assert SECRET not in err
    lines = err.strip().splitlines()
    assert lines[0].startswith("started ") and lines[-1] == "stopped"
    assert all("\n" not in line for line in lines)
    assert sum(1 for line in lines if line.startswith("heartbeat_failed")) == len(ch.beats)


def test_sigterm_ends_the_loop_within_two_seconds_while_waiting(tmp_path):
    ch = FakeChannel(Clock())
    d = daemon.Daemon(ch, state_path=tmp_path / "state.json")
    old = signal.getsignal(signal.SIGTERM)
    threading.Timer(0.3, lambda: os.kill(os.getpid(), signal.SIGTERM)).start()
    t0 = time.monotonic()
    assert d.run() == 0
    assert time.monotonic() - t0 < 2
    assert len(ch.beats) == 1
    assert signal.getsignal(signal.SIGTERM) == old                 # the handler is put back


def test_sigterm_ends_the_loop_even_in_the_middle_of_a_call(tmp_path):
    release = threading.Event()

    class Stuck:
        def call(self, tool, args=None):
            release.wait(20)                                       # a firewall that never answers

    d = daemon.Daemon(Stuck(), state_path=tmp_path / "state.json")
    threading.Timer(0.3, lambda: os.kill(os.getpid(), signal.SIGTERM)).start()
    t0 = time.monotonic()
    try:
        assert d.run() == 0
    finally:
        release.set()
    assert time.monotonic() - t0 < 2


def test_an_unreadable_token_file_is_one_logged_line_and_the_back_off_continues(tmp_path, capsys):
    d, ch = run(tmp_path, behaviour=lambda t: channel.TokenUnreadable("/etc/swirlagent/token must be mode 0400"), seconds=120)
    assert ch.beats[:4] == [0, 15, 45, 105]
    err = capsys.readouterr().err
    assert "kind=token" in err and SECRET not in err
    assert "token must be mode 0400" in json.loads((tmp_path / "state.json").read_text())["last_error"]


# --- online and offline ------------------------------------------------------------------------------

OFF = heartbeat_answer("offline", offline_at="2026-11-26T22:00:00Z")


def on(since="2026-11-27T07:00:00Z"):
    return heartbeat_answer("online", online_since=since, offline_at="2026-11-26T22:00:00Z")


def run_threads(tmp_path, behaviour, seconds, jobs, *, clock=None, hold=None):
    """Like run(), for background jobs: each wait lets their threads move (a real 10 ms) before the fake clock does."""
    clock = clock or Clock()
    ch = FakeChannel(clock, behaviour)
    d = None

    def wait(s):
        time.sleep(0.01)
        if hold is not None:
            hold(clock.now)
        clock.now += max(s, 0.5)
        if clock.now > seconds:
            d.stop()

    d = daemon.Daemon(ch, jobs=jobs, state_path=tmp_path / "state.json", clock=clock, wall=lambda: 1_000_000 + clock.now,
                      wait=wait, signals=False)
    d.run()
    return d, ch


def recorder(calls, clock, name, fail=False):
    def run(ch):
        calls.append((name, clock.now))
        if fail:
            raise RuntimeError("step failed")
    return run


def test_offline_runs_no_job_and_beats_every_60_seconds(tmp_path):
    calls = []
    clock = Clock()
    jobs = [daemon.Job("step", 60, recorder(calls, clock, "step"), after_beat=True, start=True),
            daemon.Job("plain", 10, recorder(calls, clock, "plain")),
            daemon.Job("bg", 10, recorder(calls, clock, "bg"), background=True)]
    d, ch = run_threads(tmp_path, lambda t: OFF, 300, jobs, clock=clock)
    assert ch.beats == [0, 60, 120, 180, 240, 300]
    assert calls == []
    st = json.loads((tmp_path / "state.json").read_text())
    assert st["online"] is False and st["online_since"] is None and st["offline_at"] == "2026-11-26T22:00:00Z"


def test_switched_offline_a_running_background_job_ends_and_nothing_starts_after_it(tmp_path):
    release, ended, runs, fast = threading.Event(), threading.Event(), [], []
    clock = Clock()

    def slow(ch):
        runs.append(clock.now)
        release.wait(5)
        ended.set()

    def hold(now):
        if now >= 20:                                   # the firewall said offline at 15: the job may end now
            release.set()
            assert ended.wait(5)

    jobs = [daemon.Job("slow", 30, slow, background=True), daemon.Job("fast", 10, lambda ch: fast.append(clock.now))]
    d, ch = run_threads(tmp_path, lambda t: on() if t < 15 else OFF, 400, jobs, clock=clock, hold=hold)
    assert ended.is_set() and runs == [0]               # it ran to its end, and was not started again
    assert fast == [0, 10]                              # nothing after the offline beat at 15
    assert ch.beats[:4] == [0, 15, 75, 135] and not d._bg


def test_switched_online_the_model_poll_then_the_checkup_then_the_digest_once_and_the_monitor_after_the_poll(tmp_path):
    calls = []
    clock = Clock()
    jobs = [dataclasses.replace(j, run=recorder(calls, clock, j.name)) for j in daemon.default_jobs(modelcfg.ModelState())]
    assert [j.name for j in jobs if j.start] == ["model", "checkup", "digest"]
    assert [j.name for j in jobs if j.gate] == ["model"]
    d, ch = run_threads(tmp_path, lambda t: OFF if t < 100 else on(), 150, jobs, clock=clock)
    steps = [(n, t) for n, t in calls if n not in ("monitor", "silence")]     # neither is a step of the start
    assert [n for n, _ in steps] == ["model", "checkup", "digest"]          # in order, each once
    times = [t for _, t in steps]
    assert times[0] == 120 and times == sorted(times) and len(set(times)) == 3   # each after the previous one ended
    # the monitor waits for the model poll only, not for the checkup and the catch-up after it
    monitor = [t for n, t in calls if n == "monitor"]
    assert monitor and monitor[0] > times[0] and monitor[0] <= times[2]


def hung_step(name, calls, clock, release):
    def run(ch):
        calls.append((name, clock.now))
        release.wait(5)
    return run


@pytest.mark.parametrize("hung", ["checkup", "digest"])
def test_a_hung_checkup_or_catch_up_at_the_start_does_not_stop_the_monitor(tmp_path, hung):
    """The start's checkup (240 s) and catch-up digest (300 s) are model calls; the monitor waited for
    both before it polled at all. With either hung, the monitor still runs its rounds every 30 s."""
    calls, release = [], threading.Event()
    clock = Clock()
    jobs = []
    for j in daemon.default_jobs(modelcfg.ModelState()):
        run_ = hung_step(j.name, calls, clock, release) if j.name == hung else recorder(calls, clock, j.name)
        jobs.append(dataclasses.replace(j, run=run_, background=True if j.name == hung else j.background,
                                        interval=30 if j.name == "monitor" else j.interval))

    def hold(now):
        if now >= 200:
            release.set()

    try:
        run_threads(tmp_path, lambda t: on(), 200, jobs, clock=clock, hold=hold)
    finally:
        release.set()
    hung_at = next(t for n, t in calls if n == hung)
    rounds = [t for n, t in calls if n == "monitor" and t > hung_at]
    assert len(rounds) >= 4                                  # a round every 30 s while the model call hangs


def test_a_step_that_fails_does_not_hold_the_next_one_back(tmp_path):
    calls = []
    clock = Clock()
    jobs = [daemon.Job("model", 60, recorder(calls, clock, "model", fail=True), start=True),
            daemon.Job("checkup", 3600, recorder(calls, clock, "checkup"), after_beat=True, start=True),
            daemon.Job("later", 3600, recorder(calls, clock, "later"), after_beat=True)]
    run(tmp_path, behaviour=lambda t: on(), seconds=10, jobs=jobs)
    assert [n for n, _ in calls] == ["model", "checkup", "later"]


def test_a_firewall_that_does_not_say_its_state_is_online(tmp_path):
    calls = []
    clock = Clock()
    jobs = [daemon.Job("checkup", 3600, recorder(calls, clock, "checkup"), after_beat=True, start=True)]

    def behaviour(t):                                   # an older file: no `state`; and a value it does not know
        return {"mode": "management", "state": "sleepy"} if t else {"mode": "management"}
    d, ch = run_threads(tmp_path, behaviour, 100, jobs, clock=clock)
    assert calls == [("checkup", 0)]
    assert ch.beats == [0, 15, 30, 45, 60, 75, 90]
    st = json.loads((tmp_path / "state.json").read_text())
    assert st["online"] is True and st["online_since"] is None


def test_the_same_period_runs_the_steps_once_a_new_one_and_a_restart_run_them_again(tmp_path):
    calls = []
    clock = Clock()
    jobs = [daemon.Job("checkup", 3600, recorder(calls, clock, "checkup"), after_beat=True, start=True)]

    def behaviour(t):
        if t < 100:
            return on("2026-11-27T07:00:00Z")
        return OFF if t < 200 else on("2026-11-27T09:00:00Z")
    run_threads(tmp_path, behaviour, 300, jobs, clock=clock)
    assert [t for _, t in calls] == [0, 225]            # the first period, then the new one (offline beats 105, 165)
    calls.clear()
    clock.now = 0.0
    run_threads(tmp_path, lambda t: on("2026-11-27T09:00:00Z"), 50, jobs, clock=clock)
    assert [t for _, t in calls] == [0]                 # a restart of the agent while online: the checkup again


def moving_mode(start, change_at, to):
    """A heartbeat behaviour whose mode becomes `to` from the beat at `change_at` on, and the interval that follows it
    the way the monitor's does (300 s in management, 30 s in monitoring)."""
    mode = [start]

    def behaviour(t):
        if t >= change_at:
            mode[0] = to
        return on() | {"mode": mode[0]}
    return behaviour, (lambda: 300 if mode[0] == "management" else 30)


def test_a_callable_interval_that_shrinks_moves_the_next_run_forward(tmp_path):
    # the monitor ran in management (300 s), then the mode went to monitoring; the next
    # round must come 30 s after the last one, not at 300 (a scan in between would be four minutes old by then)
    calls = []
    behaviour, period = moving_mode("management", 50, "monitoring")
    d, ch = run(tmp_path, behaviour=behaviour, seconds=200,
                jobs=[daemon.Job("monitor", period, lambda c: calls.append(c.clock.now))])
    assert calls == [0, 60, 90, 120, 150, 180]          # the beat at 60 tells the mode; 30 s after 0 is already past


def test_a_callable_interval_that_grows_does_not_push_the_next_run_back(tmp_path):
    calls = []
    behaviour, period = moving_mode("monitoring", 40, "management")
    d, ch = run(tmp_path, behaviour=behaviour, seconds=400,
                jobs=[daemon.Job("monitor", period, lambda c: calls.append(c.clock.now))])
    assert calls == [0, 30, 60, 360]                    # 60 was due before the beat at 45 said management


def test_a_background_job_follows_a_shrinking_interval_too(tmp_path):
    calls = []
    clock = Clock()
    behaviour, period = moving_mode("management", 50, "monitoring")
    jobs = [daemon.Job("monitor", period, recorder(calls, clock, "monitor"), after_beat=True, background=True)]
    run_threads(tmp_path, behaviour, 150, jobs, clock=clock)
    times = [t for _, t in calls]
    assert len(times) >= 3 and times[0] < 5 and 60 <= times[1] <= 70     # not 300 s after the first round


# --- a refused key or token pauses every job, one log line per change -----------------

def test_a_pin_mismatch_pauses_every_job_logs_once_and_heals_when_the_key_is_back(tmp_path, capsys):
    calls = []
    pin = channel.PinMismatch(channel.PIN_MISMATCH.format(seen="15b9d72162615d3e"))

    def behaviour(t):
        return pin if 20 <= t < 300 else {"mode": "defense"}
    jobs = [daemon.Job("monitor", 10, lambda ch: calls.append(round(ch_clock[0].now)))]
    ch_clock = []

    class Recording(Clock):
        pass
    clock = Recording()
    ch_clock.append(clock)
    ch = FakeChannel(clock, behaviour)
    d = None

    def wait(s):
        clock.now += s
        if clock.now > 400:
            d.stop()
    d = daemon.Daemon(ch, jobs=jobs, state_path=tmp_path / "state.json", clock=clock,
                      wall=lambda: 1_000_000 + clock.now, wait=wait, signals=False)
    d.run()
    assert not [c for c in calls if 31 <= c < 300]                  # no job between the first refusal and the heal
    assert [c for c in calls if c >= 300]                            # and they run again once the key is back
    gaps = [b - a for a, b in zip(ch.beats, ch.beats[1:]) if 30 <= a < 300]
    assert gaps and max(gaps) == 60                                 # the heartbeat backs off to once a minute
    err = capsys.readouterr().err.splitlines()
    assert len([ln for ln in err if ln.startswith("refused kind=pin")]) == 1
    assert not [ln for ln in err if ln.startswith(("heartbeat_failed", "job_failed"))]
    assert len([ln for ln in err if ln.startswith("heartbeat_back")]) == 1
    assert "sudo swirlagent unpair, then pair" in next(ln for ln in err if ln.startswith("refused"))


def test_a_job_that_meets_a_refused_token_first_pauses_the_others_too(tmp_path, capsys):
    calls = []

    def poll(ch):
        calls.append("poll")
        raise channel.Unauthorized(channel.TOKEN_REFUSED)
    jobs = [daemon.Job("monitor", 5, poll), daemon.Job("other", 5, lambda ch: calls.append("other"))]
    refused = channel.Unauthorized(channel.TOKEN_REFUSED)            # [brain] left the firewall's config at once
    d, ch = run(tmp_path, behaviour=lambda t: {"mode": "defense"} if t == 0 else refused, seconds=100, jobs=jobs)
    assert calls == ["poll"]                                        # paused after its own refusal, the other too
    err = capsys.readouterr().err
    assert err.count("refused kind=token") == 1 and "job_failed" not in err


def test_a_cable_problem_still_logs_each_try(tmp_path, capsys):
    run(tmp_path, behaviour=lambda t: channel.ChannelDown("no route"), seconds=100)
    assert capsys.readouterr().err.count("heartbeat_failed kind=down") >= 3


def test_the_refused_periods_are_kept_for_the_signals(tmp_path):
    refused = channel.Unauthorized(channel.TOKEN_REFUSED)
    d, ch = run(tmp_path, behaviour=lambda t: refused if 20 <= t < 200 else {"mode": "monitoring"}, seconds=300)
    assert len(d.refused_periods) == 1
    start, end = d.refused_periods[0]
    assert 1_000_020 <= start < 1_000_060 and 1_000_200 <= end < 1_000_270


def test_a_refused_period_survives_a_restart_and_goes_on(tmp_path):
    refused = channel.Unauthorized(channel.TOKEN_REFUSED)
    d, ch = run(tmp_path, behaviour=lambda t: refused, seconds=50)
    start = d.refused_periods[0][0]
    assert json.loads((tmp_path / "state.json").read_text())["refused_periods"] == [[start, None]]
    d2, ch2 = run(tmp_path, behaviour=lambda t: refused if t < 40 else {"mode": "monitoring"}, seconds=100)
    assert len(d2.refused_periods) == 1 and d2.refused_periods[0][0] == start and d2.refused_periods[0][1] is not None


# --- the start waits for the model a little ----------------------------------------

def test_the_start_waits_for_a_model_probe_that_answers_and_the_monitor_does_not_wait(tmp_path):
    calls = []
    clock = Clock()
    ok = {"v": False}

    def model(ch):
        calls.append(("model", clock.now))
        ok["v"] = clock.now >= 45                      # the model server has loaded by then
    jobs = [daemon.Job("model", 60, model, background=True, start=True, settle=lambda: ok["v"]),
            daemon.Job("checkup", 3600, recorder(calls, clock, "checkup"), after_beat=True, start=True),
            daemon.Job("monitor", 30, recorder(calls, clock, "monitor"), after_beat=True)]
    run_threads(tmp_path, lambda t: on(), 120, jobs, clock=clock)
    names = [n for n, _ in calls]
    first_checkup = names.index("checkup")
    assert names[:first_checkup].count("model") >= 3                     # asked again every 15 s while it loads
    assert dict((n, t) for n, t in reversed(calls))["checkup"] >= 45     # the checkup after the model answered
    assert "monitor" in names[:first_checkup]                            # the monitor did not wait for it


def test_the_wait_is_bounded_then_the_start_goes_on_without_the_model(tmp_path):
    calls = []
    clock = Clock()
    jobs = [daemon.Job("model", 60, recorder(calls, clock, "model"), background=True, start=True, settle=lambda: False),
            daemon.Job("checkup", 3600, recorder(calls, clock, "checkup"), after_beat=True, start=True)]
    run_threads(tmp_path, lambda t: on(), daemon.SETTLE_S + 60, jobs, clock=clock)
    checkups = [t for n, t in calls if n == "checkup"]
    assert len(checkups) == 1 and daemon.SETTLE_S <= checkups[0] <= daemon.SETTLE_S + 20


def test_the_default_model_step_settles_on_no_model_or_a_probe_that_is_not_false():
    st = modelcfg.ModelState()
    [model] = [j for j in daemon.default_jobs(st) if j.name == "model"]
    assert model.settle() is True                                         # no model: nothing to wait for
    st.model = object()
    st.model_ok = False
    assert model.settle() is False
    st.model_ok = None                                                     # no probe (Anthropic): nothing to wait for
    assert model.settle() is True


def test_a_state_file_without_refused_periods_has_none(tmp_path):
    """A state.json without `refused_periods` (an older agent's): none, and the daemon starts."""
    from swirlagent import daemon
    (tmp_path / "state.json").write_text(json.dumps({
        "agent_version": "0.0.1", "last_ok": 1_000_000, "last_error": None, "last_error_at": None,
        "mode": "defense", "updated": 1_000_000, "online": True, "online_since": "2026-11-28T22:00:00Z",
        "offline_at": None}))
    assert daemon._kept_periods(tmp_path / "state.json") == []
    d, ch = run(tmp_path, behaviour=lambda t: {"mode": "defense"}, seconds=30)
    assert d.refused_periods == [] and json.loads((tmp_path / "state.json").read_text())["refused_periods"] == []


# --- a lowered poll_management takes effect after an apply, not after the pending round ---------

def stamped(change_at, before="aaaa", after="bbbb"):
    return lambda t: on() | {"config": before if t < change_at else after}


def test_an_apply_makes_the_model_state_fetch_again_and_the_pending_round_follows(tmp_path):
    """After `poll_management` 300 -> 30 is applied, the next round comes 30 s after the last one, not 300 (the
    brain_config would otherwise be fetched again only at its 10-minute refresh). The heartbeat's `config` stamp
    changes with the apply; the model state fetches at once, and the monitor's next round follows the new
    interval."""
    clock = Clock()
    cfg = {"poll_management": 300}
    fetched, rounds = [], []
    model = modelcfg.ModelState(clock=clock)

    def fetch(ch):
        fetched.append(clock.now)
        model.poll_cfg = dict(cfg)
        model._fetched = clock.now
    model.fetch = fetch

    def model_poll(ch):
        if model._fetched is None or clock.now - model._fetched >= modelcfg.REFRESH:
            model.fetch(ch)

    def apply_at(t):
        if t >= 100:
            cfg["poll_management"] = 30
    behaviour = stamped(100)

    def beh(t):
        apply_at(t)
        return behaviour(t)
    from swirlagent import monitor
    jobs = [daemon.Job("model", 60, model_poll),
            daemon.Job("monitor", lambda: monitor.interval("management", model.poll_cfg),
                       lambda ch: rounds.append(clock.now))]
    ch = FakeChannel(clock, beh)
    d = None

    def wait(s):
        clock.now += s
        if clock.now > 400:
            d.stop()
    d = daemon.Daemon(ch, jobs=jobs, state_path=tmp_path / "state.json", clock=clock,
                      wall=lambda: 1_000_000 + clock.now, wait=wait, signals=False, on_config=model.stale)
    d.run()
    assert fetched[0] == 0 and 105 in fetched                         # the beat at 105 saw the new stamp
    assert rounds[0] == 0 and rounds[1] == 105                        # not 300: the new 30 s were already past
    assert all(b - a <= 30 for a, b in zip(rounds[1:], rounds[2:]))


def test_the_first_stamp_and_an_unchanged_one_fetch_nothing_extra(tmp_path):
    called = []
    d, ch = run(tmp_path, behaviour=lambda t: on() | {"config": "aaaa"}, seconds=100)
    d.on_config = called.append
    assert called == []
    d2 = daemon.Daemon(ch, jobs=[], state_path=tmp_path / "s2.json", signals=False, on_config=lambda: called.append(1))
    d2._config_stamp("aaaa")
    d2._config_stamp("aaaa")
    d2._config_stamp(None)                                            # a firewall without the stamp
    assert called == []
    d2._config_stamp("bbbb")
    assert called == [1] and d2.state["config"] == "bbbb"


def test_the_model_state_goes_stale():
    m = modelcfg.ModelState(clock=lambda: 50.0)
    m._fetched = 40.0
    m.stale()
    assert m._fetched is None


def test_a_new_online_period_forgets_the_last_probe_of_the_model(tmp_path):
    """The model's machine may have been switched off meanwhile: an old "it answers" must not count as this period's."""
    model = modelcfg.ModelState()
    model.model_ok = True
    seen = []

    def behaviour(t):
        seen.append(model.model_ok)
        return heartbeat_answer(state="offline") if t < 100 else heartbeat_answer(state="online", online_since="2026-11-26T10:00:00Z")
    clock = Clock()
    ch = FakeChannel(clock, behaviour)
    d = daemon.Daemon(ch, state_path=tmp_path / "state.json", clock=clock, wall=lambda: 1_000_000 + clock.now, signals=False,
                      beat_args=model.heartbeat_args, on_period=model.new_period,
                      wait=lambda s: (setattr(clock, "now", clock.now + s), d.stop() if clock.now > 150 else None))
    d.run()
    assert seen == [True, True, True, None, None]
    assert [a.get("model_ok") for a in ch.args] == seen
