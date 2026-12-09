"""The firewall's hourly-limit refusal texts through the agent's parser over the whole range, and what a -200 s
firewall clock step gives (one step, one band). Times are invented."""
from __future__ import annotations

import pytest

from swirlagent import defense, reports


@pytest.fixture(autouse=True)
def quiet(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path / "agent"))
    (tmp_path / "agent").mkdir()
    from swirlagent import log
    events: list = []
    monkeypatch.setattr(log, "event", lambda name, **k: events.append((name, k)))
    reports.reset()
    yield events
    reports.reset()


REMAINING = list(range(1, 181)) + list(range(181, 3601, 7)) + [3599, 3600]


def test_every_limit_refusal_text_the_firewall_writes_parses_to_within_a_minute(tmp_path):
    """The firewall's own `brain_act._limit` (a real action table) for every remaining time
    from 1 s to an hour; each text through `refusal_kind` + `passing_wait`: the limit, and a wait never shorter than
    the truth and less than a minute longer (the firewall rounds minutes up: "61 s" is "2 min")."""
    from swirlgate import brain_act, db
    conn = db.connect(tmp_path)
    now = 1_800_000_000
    seen = set()
    for remain in REMAINING:
        conn.execute("DELETE FROM actions")
        conn.execute("INSERT INTO actions (kind, target, created_at, expires_at, actor) VALUES "
                     "('isolate_device', '02:00:5e:00:53:99', ?, ?, 'brain:t')", (now - 3600 + remain, now + 1800))
        with pytest.raises(brain_act.Refused) as e:
            brain_act._limit(conn, "brain:t", "isolate_device", 1, now, tell=lambda: False)
        text = str(e.value)
        seen.add(text.rsplit("in ", 1)[-1].split()[-1])
        assert defense.refusal_kind(text) == "limit", text
        wait = defense.passing_wait("limit", text)
        assert wait is not None and remain <= wait < remain + 60, (remain, text, wait)
    assert seen == {"s", "min"}                         # the only two forms it writes


def test_a_minus_200_s_firewall_step_is_one_step_and_one_band(tmp_path, quiet):
    """The firewall's clock steps back 200 s, its measures agree at once: one
    firewall_clock_step of -200 (not two of -100), one band, offset -200."""
    import firewall_chain as fc
    events = quiet
    fw = fc.Firewall(tmp_path)
    a = fc.Agent(fw, mode="monitoring")
    t = fc.T0
    for _ in range(5):
        a.round(t)
        t += 30
    a.skew = -200.0
    for _ in range(10):
        a.round(t)
        t += 30
    steps = [k for e, k in events if e == "firewall_clock_step"]
    assert [s["delta_s"] for s in steps] == [-200] and len(a.book.steps) == 1 and a.book.fw_offset == -200


def test_a_step_measured_in_two_halves_is_two_step_lines_and_one_merged_band(tmp_path, quiet):
    """A clock that the brain measures at -100 for three samples before -200 gives two `delta_s=-100` lines: two
    steps, each logged once, whose bands (each about the step plus the rounds that notice it) merge into one."""
    import firewall_chain as fc
    events = quiet
    fw = fc.Firewall(tmp_path)
    a = fc.Agent(fw, mode="monitoring")
    t = fc.T0
    for _ in range(5):
        a.round(t)
        t += 30
    for skew in (-100.0, -200.0):
        a.skew = skew
        for _ in range(4):
            a.round(t)
            t += 30
    steps = [k for e, k in events if e == "firewall_clock_step"]
    assert [s["delta_s"] for s in steps] == [-100, -100] and len(a.book.steps) == 1 and a.book.fw_offset == -200
