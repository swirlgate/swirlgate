"""A brain switched offline and online again and again does not spend the hour's reports (30) on the same checkup and
the same "nothing new" catch-up digest."""
from test_checkup_rules import results
from test_digest import (ANSWER, Chan, Scripted, alerts_answer, at, away, box, packets, sid_row, state)  # noqa: F401
from agent_fakes import FakeTools

from swirlagent import checkup, digest


def run_checkup(tmp_path, now, changes=None, coalesce=True, send=True):
    ch = FakeTools(results(**(changes or {})))
    out = checkup.cycle(ch, state_path=tmp_path / "checkup.json", coalesce=coalesce, send=send)
    return ch, out


def reboot(d):
    d["reboot_required"] = True


def test_a_second_run_with_nothing_new_within_ten_minutes_reports_nothing(tmp_path):
    first, _ = run_checkup(tmp_path, 0)
    assert len(first.told("report")) == 1
    second, (_, delta) = run_checkup(tmp_path, 0)
    assert second.told("report") == [] and second.told("notify") == [] and not delta.new


def test_something_new_or_resolved_is_reported_at_once(tmp_path):
    run_checkup(tmp_path, 0)
    new, _ = run_checkup(tmp_path, 0, {"updates": reboot})
    assert len(new.told("report")) == 1
    gone, _ = run_checkup(tmp_path, 0)
    assert len(gone.told("report")) == 1                       # the reboot is resolved: said


def test_after_ten_minutes_it_reports_again(tmp_path):
    run_checkup(tmp_path, 0)
    import json
    import time
    body = json.loads((tmp_path / "checkup.json").read_text())
    body["at"] = int(time.time()) - checkup.COALESCE_S - 5
    (tmp_path / "checkup.json").write_text(json.dumps(body))
    again, _ = run_checkup(tmp_path, 0)
    assert len(again.told("report")) == 1


def test_a_run_by_hand_and_the_first_run_are_never_coalesced(tmp_path):
    first, _ = run_checkup(tmp_path, 0)
    assert len(first.told("report")) == 1
    hand, _ = run_checkup(tmp_path, 0, coalesce=False)
    assert len(hand.told("report")) == 1


def test_a_catch_up_with_nothing_new_soon_after_the_last_one_is_not_made_again(box, packets):  # noqa: F811
    ch, m = Chan({"alerts": alerts_answer(sid_row(2034635, 3, "192.168.10.66")),
                  "scans": {"available": True, "origins": []}}), Scripted({**ANSWER, "severity": "info"})
    st = state(m, hour=7)
    aw, _ = away(at(4) - 180, at(4))
    digest.run(ch, st, now=lambda: at(4), away=aw)
    assert len(packets) == 1 and len(ch.told("report")) == 1
    aw2, _ = away(at(4) + 100, at(4) + 160)                     # switched off and on again a minute later
    digest.run(ch, st, now=lambda: at(4) + 200, away=aw2)
    assert len(packets) == 1 and len(ch.told("report")) == 1    # no model call, no second report
    assert aw2.done == aw2.period()["online_since"]             # and not made up later in this period


def test_a_catch_up_with_something_new_is_made_whenever_it_comes(box, packets):  # noqa: F811
    quiet = {"alerts": alerts_answer(sid_row(2034635, 3, "192.168.10.66")), "scans": {"available": True, "origins": []}}
    ch, m = Chan(quiet), Scripted({**ANSWER, "severity": "info"})
    st = state(m, hour=7)
    aw, _ = away(at(4) - 180, at(4))
    digest.run(ch, st, now=lambda: at(4), away=aw)
    ch.results["alerts"] = alerts_answer(sid_row(2019232, 1, "192.168.10.77"))
    aw2, _ = away(at(4) + 100, at(4) + 160)
    digest.run(ch, st, now=lambda: at(4) + 200, away=aw2)
    assert len(packets) == 2 and "quiet" not in packets[1]


def test_a_catch_up_ten_minutes_later_is_made(box, packets):  # noqa: F811
    quiet = {"alerts": alerts_answer(sid_row(2034635, 3, "192.168.10.66")), "scans": {"available": True, "origins": []}}
    ch, m = Chan(quiet), Scripted({**ANSWER, "severity": "info"})
    st = state(m, hour=7)
    digest.run(ch, st, now=lambda: at(4), away=away(at(4) - 180, at(4))[0])
    digest.run(ch, st, now=lambda: at(4) + digest.COALESCE_S + 100, away=away(at(4) + 100, at(4) + 160)[0])
    assert len(packets) == 2


def test_a_catch_up_whose_digest_failed_does_not_hold_the_next_one_back(box, packets):  # noqa: F811
    """The model gave no answer: no digest was made, so a quiet catch-up a minute later is not "the same one again"."""
    quiet = {"alerts": alerts_answer(sid_row(2034635, 3, "192.168.10.66")), "scans": {"available": True, "origins": []}}
    ch = Chan(quiet)
    st = state(Scripted(RuntimeError("model down")), hour=7)
    digest.run(ch, st, now=lambda: at(4), away=away(at(4) - 180, at(4))[0])
    assert len(packets) == 1 and ch.told("report") == []
    st = state(Scripted({**ANSWER, "severity": "info"}), hour=7)
    digest.run(ch, st, now=lambda: at(4) + 200, away=away(at(4) + 100, at(4) + 160)[0])
    assert len(packets) == 2 and len(ch.told("report")) == 1
