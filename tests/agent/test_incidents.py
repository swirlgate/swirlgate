"""Signals -> incidents (grouping, score, re-triage, the noise merge, the 7-day store)."""
import json
import os
import re
import stat

from swirlagent import incidents, paths
from swirlagent.incidents import Book
from swirlagent.signals import Signal

T0 = 1_800_000_000.0        # a fixed "now"; the logic never reads the clock
H1, H2 = "192.0.2.10", "192.0.2.20"
MIN = 60


def sig(code="ids.spread", host=H1, weight=2, **facts):
    return Signal(code, host, weight, facts)


def test_same_host_within_fifteen_minutes_is_one_incident():
    b = Book()
    b.add([sig("a")], T0)
    b.add([sig("b")], T0 + 14 * MIN)
    assert len(b.incidents) == 1
    inc = next(iter(b.incidents.values()))
    assert set(inc.codes) == {"a", "b"}


def test_the_window_runs_from_the_last_signal():
    b = Book()
    b.add([sig("a")], T0)
    b.add([sig("b")], T0 + 14 * MIN)
    b.add([sig("c")], T0 + 28 * MIN)           # 14 min after the last one, 28 after the first
    assert len(b.incidents) == 1


def test_after_fifteen_minutes_of_silence_it_is_a_new_incident():
    b = Book()
    b.add([sig("a")], T0)
    b.add([sig("a")], T0 + 16 * MIN)
    assert len(b.incidents) == 2


def test_different_hosts_are_different_incidents():
    b = Book()
    b.add([sig(host=H1), sig(host=H2)], T0)
    assert len(b.incidents) == 2


def test_a_code_is_counted_once():
    b = Book()
    for i in range(5):
        b.add([sig("a", weight=2)], T0 + i)
    inc = next(iter(b.incidents.values()))
    assert inc.score == 2 and len(inc.signals) == 1


def test_score_is_the_sum_and_three_needs_triage():
    b = Book()
    assert b.add([sig("a", weight=2)], T0) == []
    assert b.add([sig("b", weight=1)], T0 + 1)[0].score == 3


def test_below_three_is_not_stored_and_is_forgotten_when_closed():
    b = Book()
    b.add([sig("a", weight=2)], T0)
    assert b.as_dict()["incidents"] == []
    b.expire(T0 + 16 * MIN)
    assert b.incidents == {}


def test_retriage_only_when_the_score_grew_by_three():
    b = Book()
    inc = b.add([sig("a", weight=3)], T0)[0]
    b.mark_triaged(inc.id, {"verdict": "real"}, T0)
    assert b.add([sig("b", weight=2)], T0 + 1) == []            # +2
    again = b.add([sig("c", weight=1)], T0 + 2)                 # +3 in all
    assert [i.id for i in again] == [inc.id]
    b.mark_triaged(inc.id, None, T0 + 2)
    assert inc.triaged_score == 6 and inc.verdict == {"no_model": True}
    assert b.add([sig("d", weight=2)], T0 + 3) == []


def test_untriaged_incident_is_offered_again_until_marked():
    b = Book()
    inc = b.add([sig("a", weight=4)], T0)[0]
    assert [i.id for i in b.add([], T0 + 5)] == [inc.id]


def test_closed_incident_is_not_offered():
    b = Book()
    b.add([sig("a", weight=4)], T0)
    assert b.add([], T0 + 20 * MIN) == []


# --- an incident with no verdict is tried again ------------------------------------------------------

def test_a_triage_with_no_verdict_is_due_again_after_five_minutes_at_most_three_times_then_quiet():
    b = Book()
    inc = b.add([sig("a", weight=4)], T0)[0]
    t = T0
    for retry in range(incidents.RETRY_MAX):
        b.mark_triaged(inc.id, None, t)
        assert b.add([sig("a", weight=4)], t + incidents.RETRY_FAILED_S - 1) == []     # the same attack: no growth
        t += incidents.RETRY_FAILED_S
        assert [i.id for i in b.add([sig("a", weight=4)], t)] == [inc.id], retry
    b.mark_triaged(inc.id, None, t)
    assert inc.failures == incidents.RETRY_MAX + 1
    assert b.add([sig("a", weight=4)], t + incidents.RETRY_FAILED_S) == []            # three retries: quiet
    assert [i.id for i in b.add([sig("b", weight=3)], t + incidents.RETRY_FAILED_S + 1)] == [inc.id]   # growth still does


def test_a_failure_with_no_model_configured_is_not_tried_again():
    b = Book()
    inc = b.add([sig("a", weight=4)], T0)[0]
    b.mark_triaged(inc.id, None, T0, retry=False)
    assert inc.verdict == {"no_model": True} and inc.failures == 0
    assert b.add([sig("a", weight=4)], T0 + incidents.RETRY_FAILED_S) == []


def test_a_verdict_stops_the_retries():
    b = Book()
    inc = b.add([sig("a", weight=4)], T0)[0]
    b.mark_triaged(inc.id, None, T0)
    assert [i.id for i in b.add([], T0 + incidents.RETRY_FAILED_S)] == [inc.id]
    b.mark_triaged(inc.id, {"verdict": "unclear"}, T0 + incidents.RETRY_FAILED_S)
    assert b.add([sig("a", weight=4)], T0 + 3 * incidents.RETRY_FAILED_S) == []


def test_a_closed_incident_with_no_verdict_is_not_tried_again():
    b = Book()
    inc = b.add([sig("a", weight=4)], T0)[0]
    b.mark_triaged(inc.id, None, T0 + 14 * MIN)
    assert b.add([], T0 + 14 * MIN + incidents.RETRY_FAILED_S) == []                 # no signal in 15 minutes


def test_the_retry_count_survives_a_restart(tmp_path):
    p = tmp_path / "incidents.json"
    b = Book()
    inc = b.add([sig("a", weight=4)], T0)[0]
    for n in range(incidents.RETRY_MAX + 1):
        b.mark_triaged(inc.id, None, T0 + n)
    b.save(p)
    got = Book.load(p)
    assert (got.incidents[inc.id].failures, got.incidents[inc.id].failed_at) == (incidents.RETRY_MAX + 1, T0 + 3)
    assert got.add([sig("a", weight=4)], T0 + incidents.RETRY_FAILED_S + 3) == []


def test_twenty_one_open_incidents_merge_the_lowest_into_noise():
    b = Book()
    for n in range(21):
        b.add([sig("a", host=f"192.0.2.{n + 1}", weight=1 + (n % 2))], T0 + n)   # scores 1 and 2
    opened = [i for i in b.incidents.values() if i.is_open(T0 + 30)]
    assert len(opened) == incidents.MAX_OPEN
    noise = [i for i in opened if i.host == incidents.NOISE_HOST]
    assert len(noise) == 1
    assert all(i.score >= 1 for i in opened)
    # the merged two were the lowest score (1) and the oldest
    assert "192.0.2.1" not in {i.host for i in opened} and "192.0.2.3" not in {i.host for i in opened}


def test_a_flood_is_one_triage():
    b = Book()
    needing = []
    for n in range(200):
        needing = b.add([sig("a", host=f"192.0.2.{n % 250 + 1}", weight=2),
                         sig("b", host=f"192.0.2.{n % 250 + 1}", weight=1)], T0 + n)
    assert len([i for i in b.incidents.values() if i.is_open(T0 + 200)]) <= incidents.MAX_OPEN
    noise = [i for i in b.incidents.values() if i.host == incidents.NOISE_HOST]
    assert len(noise) == 1


def test_noise_joins_the_existing_noise_incident():
    b = Book()
    for n in range(40):
        b.add([sig("a", host=f"192.0.2.{n + 1}", weight=1)], T0 + n)
    assert len([i for i in b.incidents.values() if i.host == incidents.NOISE_HOST]) == 1
    assert len([i for i in b.incidents.values() if i.is_open(T0 + 50)]) == incidents.MAX_OPEN


def test_quiet_since_is_the_last_incident_at_three_or_more():
    b = Book()
    assert b.quiet_since(T0) is None
    b.add([sig("a", weight=2)], T0)
    assert b.quiet_since(T0) is None
    b.add([sig("b", host=H2, weight=3)], T0 + 5 * MIN)
    assert b.quiet_since(T0 + 90 * MIN) == T0 + 5 * MIN


def test_expire_closes_but_keeps_then_drops_after_seven_days():
    b = Book()
    inc = b.add([sig("a", weight=4)], T0)[0]
    b.expire(T0 + 20 * MIN)
    assert inc.id in b.incidents and not inc.is_open(T0 + 20 * MIN)
    b.expire(T0 + 7 * 86400 + 1)
    assert b.incidents == {}


def test_ids_have_the_allowed_characters_and_are_unique_across_a_day():
    b = Book()
    for n in range(300):                       # 300 hosts, 20 minutes apart: all in one day or the next
        b.add([sig("a", host=f"h{n}", weight=1)], T0 + (n % 60) * 20 * MIN)
    ids = [i for i in b.incidents]
    assert len(ids) == len(set(ids)) and all(re.fullmatch(r"[A-Za-z0-9-]+", i) for i in ids)
    c = Book()
    seen = {c.add([sig("a", host=f"h{n}", weight=4)], T0 + n)[-1].id for n in range(50)}
    assert len(seen) == 50


def test_ids_stay_unique_across_a_restart_even_after_a_merge(tmp_path):
    p = tmp_path / "incidents.json"
    b = Book()
    first = b.add([sig("a", weight=4)], T0)[0]
    b.save(p)
    b2 = Book.load(p)
    second = next(i for i in b2.add([sig("a", host=H2, weight=4)], T0 + 1) if i.host == H2)
    assert second.id != first.id
    # the highest counter is remembered although its incident was dropped
    b2.expire(T0 + 8 * 86400)
    b2.incidents.clear()
    b2.save(p)
    b3 = Book.load(p)
    assert b3.add([sig("a", weight=4)], T0 + 2)[-1].id not in (first.id, second.id)


def test_a_new_day_starts_the_counter_again():
    b = Book()
    a = b.add([sig("a", weight=4)], T0)[0]
    c = b.add([sig("a", weight=4)], T0 + 86400)[0]
    assert a.id.split("-")[0] != c.id.split("-")[0] and c.id.endswith("-001")


def test_save_load_roundtrip(tmp_path):
    p = tmp_path / "incidents.json"
    b = Book()
    inc = b.add([sig("a", weight=2), sig("b", weight=2)], T0)[0]
    b.mark_triaged(inc.id, {"verdict": "real", "severity": "warn", "mode": "monitoring",
                            "summary": "SECRET SUMMARY", "reasons": ["SECRET REASON"],
                            "actions": [{"kind": "block_ip", "target": "198.51.100.7", "minutes": 30,
                                         "reason": "SECRET ACTION REASON"}]}, T0)
    b.save(p)
    got = Book.load(p).incidents[inc.id]
    assert (got.host, got.codes, got.score, got.triaged_score) == (H1, {"a": 2, "b": 2}, 4, 4)
    assert got.verdict == {"verdict": "real", "severity": "warn", "mode": "monitoring",
                           "actions": [{"kind": "block_ip", "target": "198.51.100.7", "minutes": 30}]}
    assert got.signals == []


def test_no_payload_text_in_the_file(tmp_path):
    p = tmp_path / "incidents.json"
    b = Book()
    inc = b.add([sig("a", weight=4, note="PAYLOAD TEXT", raw="<untrusted>x</untrusted>")], T0)[0]
    b.mark_triaged(inc.id, {"verdict": "real", "summary": "SECRET SUMMARY", "reasons": ["SECRET REASON"]}, T0)
    b.save(p)
    text = p.read_text()
    assert "PAYLOAD" not in text and "SECRET" not in text and "untrusted" not in text


def test_the_file_is_mode_0640_and_has_no_temp_left(tmp_path):
    p = tmp_path / "incidents.json"
    b = Book()
    b.add([sig("a", weight=4)], T0)
    b.save(p)
    assert stat.S_IMODE(os.stat(p).st_mode) == 0o640
    assert [f.name for f in tmp_path.iterdir()] == ["incidents.json"]


def test_missing_and_corrupt_files_are_an_empty_book(tmp_path):
    assert Book.load(tmp_path / "nope.json").incidents == {}
    for bad in ("", "{not json", "[]", '{"incidents": 5}', '{"incidents": [1, "x", {"id": "a b"}]}'):
        p = tmp_path / "bad.json"
        p.write_text(bad)
        assert Book.load(p).incidents == {}


def test_bad_entries_are_skipped_the_rest_kept(tmp_path):
    p = tmp_path / "i.json"
    good = {"id": "20251127-001", "host": H1, "opened_at": T0, "last_at": T0, "codes": {"a": 3},
            "score": 3, "triaged_score": None, "verdict": None}
    p.write_text(json.dumps({"incidents": [good, {"id": "bad id!", "host": H1}]}))
    assert list(Book.load(p).incidents) == ["20251127-001"]


def test_default_path_is_in_the_state_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("SWIRLAGENT_STATE", str(tmp_path))
    assert paths.incidents_file() == tmp_path / "incidents.json"
    b = Book()
    b.add([sig("a", weight=4)], T0)
    b.save()
    assert len(Book.load().incidents) == 1


def test_verdict_is_cleaned():
    v = incidents.clean_verdict({"verdict": "bogus", "severity": "warn", "mode": "defense",
                                 "actions": [{"kind": "rm", "target": "x", "minutes": 1},
                                             {"kind": "block_ip", "target": "bad target", "minutes": 5},
                                             {"kind": "block_ip", "target": "198.51.100.1", "minutes": 0}]})
    assert v == {"severity": "warn", "mode": "defense"}
    assert incidents.clean_verdict(None) == {"no_model": True}


def test_a_new_book_continues_from_the_firewalls_counter():
    """A cleared state directory must not hand out an id again that it already gave."""
    day = incidents._day(T0)
    book = Book()
    book.seed({day: 7, "bad": 3, "20260101": True, "20260102": -1})
    [i] = book.add([sig(weight=5)], T0)
    assert i.id == f"{day}-008"
    book.seed({day: 2})                                         # never lowers
    book.add([sig(host=H2, weight=5)], T0)
    assert sorted(book.incidents) == [f"{day}-008", f"{day}-009"]
    book.seed(None)


def test_the_pipeline_seeds_its_book_from_the_heartbeat():
    from swirlagent.pipeline import Pipeline
    from pipeline_fakes import Chan, poll, alerts, spread
    day = incidents._day(T0)
    p = Pipeline(None, book=Book(), save=False, seq=lambda: {day: 41})
    p.on_poll(Chan({}), None, poll(T0, alerts_result=alerts(spread("192.168.10.9"))))
    assert [i.id for i in p.book.incidents.values()] == [f"{day}-042"]
