"""swirlgate/addons/crowdsec_status.py — cscli's JSON to fixed fields, and the unban.

cscli's JSON shape differs between versions, so the tests below are the contract: only the listed
fields come out, a missing key is None (never an exception), a shape cscli has used before is accepted,
and one failing cscli call costs one error line while the rest of the status still comes back. Addresses are documentation ranges only: 192.0.2.0/24,
198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32.
"""
import json
import subprocess
import threading

import pytest

from swirlgate.addons import crowdsec_status as cs


def out(argv, stdout="", stderr="", code=0):
    return subprocess.CompletedProcess(argv, code, stdout, stderr)


class Run:
    """Answers each cscli call from a dict of JSON documents; a key starting with "!" fails it."""

    def __init__(self, answers: dict[str, str], fail=(), missing=(), bad_json=(), state="active"):
        self.calls = []
        self.state = state
        self.answers = answers
        self.fail = fail
        self.missing = missing
        self.bad_json = bad_json

    def __call__(self, argv):
        self.calls.append(argv)
        key = " ".join(argv)
        if key == "systemctl is-active crowdsec.service":
            # status() asks the unit before any cscli call; by default it is running
            if "systemctl" in self.missing:
                raise FileNotFoundError("systemctl")
            return out(argv, self.state + "\n", code=0 if self.state == "active" else 3)
        if any(key.startswith(f) for f in self.missing):
            raise FileNotFoundError(argv[0])
        if any(key.startswith(f) for f in self.fail):
            return out(argv, "", "unable to connect to the Local API: connection refused\n", 1)
        if any(key.startswith(f) for f in self.bad_json):
            return out(argv, "not json at all\n")
        return out(argv, json.dumps(self.answers.get(key, [])) if key in self.answers else "")

    def ran(self, *argv) -> bool:
        return " ".join(argv) in (" ".join(c) for c in self.calls)


DECISIONS = {"cscli decisions list -o json": [
    {"id": 1, "uuid": "x", "origin": "crowdsec", "scenario": "crowdsecurity/ssh-bf", "type": "ban",
     "scope": "Ip", "value": "192.0.2.9", "duration": "4h", "until": "2026-11-23T10:00:00Z",
     "simulated": False},
    {"id": 2, "origin": "CAPI", "scenario": "community blocklist", "type": "ban", "scope": "Ip",
     "value": "203.0.113.7", "duration": "3h", "until": "2026-11-23T09:00:00Z"},
    {"id": 3, "origin": "cscli", "scenario": "", "scope": "Ip", "value": "198.51.100.5"},
    {"id": 4, "origin": "crowdsec", "scope": "Ip", "value": ""},           # no address: dropped
]}
ALERTS = {"cscli alerts list -o json": [
    {"id": 10, "scenario": "crowdsecurity/ssh-bf", "events_count": 6, "source": {"ip": "192.0.2.9"}},
    {"id": 11, "scenario": "crowdsecurity/ssh-bf", "events_count": 4},
    {"id": 12, "scenario": "crowdsecurity/http-bad-user-agent"},            # no events_count = 1
    {"id": 13, "events_count": 3},                                         # no scenario: not counted
]}
METRICS = {"cscli metrics -o json": {"datasources": {
    "file:/run/swirlgate/crowdsec/acquis.d/sshd.yaml": {"lines_read": 1200, "lines_parsed": 1190},
    "file:/run/swirlgate/crowdsec/acquis.d/console.yaml": {"lines read": "44", "lines parsed": "3"},
    "journal:[]": {},
},
    # the per-list counts, exactly as crowdsec 1.8.2 answers them —
    # {"<reason>": {"<origin>": {"<action>": <count>}}}.
    "decisions": {
        "firehol_greensnow": {"lists": {"ban": 1805}},
        "ssh:bruteforce": {"CAPI": {"ban": 12608}},
        "tcp:scan": {"CAPI": {"ban": 1265}},
        "crowdsecurity/ssh-bf": {"crowdsec": {"ban": 3}},
    }}}
BOUNCERS = {"cscli bouncers list -o json": [{"name": "nftables", "version": "0.0.38", "last_pull": "2026-11-22T20:40:11Z"},
                         {"name": "unused-bouncer"}]}
CAPI_OK = {"cscli capi status -o json": {"scenario": "ok", "message": "ok"}}
ANSWERS = {**DECISIONS, **ALERTS, **METRICS, **BOUNCERS, **CAPI_OK}

# the metrics `decisions` section as crowdsec 1.8.2 answers it, with the Console's
# lists pulled. One reason per list under origin `lists`; the community blocklist arrives under many
# reasons with origin `CAPI`; this box's own scenarios are their own origins.
METRIC_LISTS = {"decisions": {
    "firehol_greensnow": {"lists": {"ban": 1805}},
    "tor_exit_example": {"lists": {"ban": 41}},
    "ssh:bruteforce": {"CAPI": {"ban": 12608}},
    "tcp:scan": {"CAPI": {"ban": 1265}},
    "http:exploit": {"CAPI": {"caddy": 7}},                     # a second action adds too
    "crowdsecurity/ssh-bf": {"crowdsec": {"ban": 3}},           # this box's own: not a list
    "cscli": {"cscli": {"ban": 1}},
}}


def test_status_reads_only_the_fixed_fields():
    r = Run(ANSWERS)
    st = cs.status(r)
    assert st["errors"] == []
    assert st["bans"] == [{"value": "192.0.2.9", "scope": "Ip", "origin": "crowdsec",
                           "scenario": "crowdsecurity/ssh-bf", "type": "ban", "duration": "4h",
                           "until": "2026-11-23T10:00:00Z", "created_at": None},
                          # a missing type/duration is None, not a crash and not a guess
                          {"value": "198.51.100.5", "scope": "Ip", "origin": "cscli", "scenario": None,
                           "type": None, "duration": None, "until": None, "created_at": None}]
    # community_count is the sum of the list rows; the metrics `crowdsec` origin is not one
    assert st["local_count"] == 2 and st["community_count"] == 13873 + 1805
    assert st["console_count"] == 0                      # no Console decision in this answer
    assert st["lists"] == [{"name": "community", "count": 13873, "last": None},
                           {"name": "firehol_greensnow", "count": 1805, "last": None}]
    assert "203.0.113.7" not in str(st["bans"])
    assert st["alerts"] == [{"scenario": "crowdsecurity/ssh-bf", "count": 10},
                            {"scenario": "crowdsecurity/http-bad-user-agent", "count": 1}]
    assert st["sources"] == [{"source": "file:/run/swirlgate/crowdsec/acquis.d/console.yaml", "read": 44,
                              "parsed": 3},
                             {"source": "file:/run/swirlgate/crowdsec/acquis.d/sshd.yaml", "read": 1200,
                              "parsed": 1190},
                             {"source": "journal:[]", "read": None, "parsed": None}]
    assert st["bouncers"] == [{"name": "nftables", "version": "0.0.38", "last_pull": "2026-11-22T20:40:11Z"},
                              {"name": "unused-bouncer", "version": None, "last_pull": None}]
    assert st["capi"] == {"state": "ok", "detail": "ok", "enrolled": None}


def test_the_calls_are_the_documented_ones():
    r = Run(ANSWERS)
    cs.status(r)
    # no -a: asking for every community decision is a multi-megabyte, slow call
    assert ["cscli", "decisions", "list", "-o", "json"] in r.calls
    assert ["cscli", "console", "status", "-o", "json"] in r.calls
    assert not any("-a" in c for c in r.calls)
    assert ["cscli", "alerts", "list", "-o", "json"] in r.calls
    assert ["cscli", "metrics", "-o", "json"] in r.calls
    assert ["cscli", "bouncers", "list", "-o", "json"] in r.calls
    assert ["cscli", "capi", "status", "-o", "json"] in r.calls
    assert all(c[0] == "cscli" for c in r.calls if c[0] != "systemctl")   # cscli only, never a shell


def test_an_empty_answer_is_blank_not_wrong():
    st = cs.status(Run({"cscli capi status -o json": {"message": "ok"}}))
    assert st["bans"] == [] and st["alerts"] == [] and st["sources"] == [] and st["bouncers"] == []
    assert st["errors"] == [] and st["local_count"] == 0 and st["community_count"] == 0


def test_a_part_that_fails_is_one_error_line_and_the_rest_still_comes_back():
    r = Run(ANSWERS, fail=["cscli metrics"])
    st = cs.status(r)
    assert st["errors"] == ["metrics: unable to connect to the Local API: connection refused"]
    assert st["sources"] == [] and len(st["bans"]) == 2 and len(st["alerts"]) == 2
    assert st["bouncers"] and st["capi"]["state"] == "ok"


def test_a_part_that_is_not_json_is_said_so():
    st = cs.status(Run(ANSWERS, bad_json=["cscli decisions"]))
    assert st["errors"] == ["decisions: cscli's answer is not JSON"]
    assert st["bans"] == [] and st["alerts"]


def test_no_cscli_at_all_is_one_error_and_nothing_else():
    st = cs.status(Run(ANSWERS, missing=["cscli"]))
    assert st["errors"] == ["cscli is not here: CrowdSec is not installed, or its CLI is not on PATH"]
    assert st["bans"] == [] and st["capi"] == {}


def test_the_capi_being_down_is_state_not_a_crash():
    st = cs.status(Run(ANSWERS, fail=["cscli capi status"]))
    assert st["capi"] == {"state": "error",
                          "detail": "unable to connect to the Local API: connection refused",
                          "enrolled": None}
    assert len(st["bans"]) == 2


# `cscli console status -o json` as crowdsec 1.8.2 answers it, after an enroll
# the owner has not accepted yet.
CONSOLE_PENDING = {"console": {"authenticated": True, "decision_management": False, "enrolled": False,
                               "plan": "", "registered": True},
                   "sharing_options": {"context": True, "custom": True, "manual": True, "tainted": True}}


def test_enrolled_reads_cscli_console_status():
    argv = ["cscli", "console", "status", "-o", "json"]
    assert cs.enrolled(out(argv, json.dumps(CONSOLE_PENDING))) is False
    accepted = {**CONSOLE_PENDING, "console": {**CONSOLE_PENDING["console"], "enrolled": True}}
    assert cs.enrolled(out(argv, json.dumps(accepted))) is True


def test_enrolled_is_unknown_when_cscli_does_not_say():
    argv = ["cscli", "console", "status", "-o", "json"]
    assert cs.enrolled(out(argv, "")) is None
    assert cs.enrolled(out(argv, json.dumps({"console": {}}))) is None
    assert cs.enrolled(out(argv, json.dumps({"console": {"enrolled": "yes"}}))) is None
    assert cs.enrolled(out(argv, json.dumps(CONSOLE_PENDING), code=1)) is None


def test_enrolled_is_unknown_when_the_central_api_refused_the_login():
    """crowdsec 1.8.2 with CAPI answering 403: registered, not authenticated, and
    enrolled false although the Console lists the box as enrolled."""
    argv = ["cscli", "console", "status", "-o", "json"]
    refused = {**CONSOLE_PENDING, "console": {**CONSOLE_PENDING["console"], "authenticated": False}}
    assert cs.enrolled(out(argv, json.dumps(refused))) is None


def test_status_takes_enrolled_from_the_console_call():
    answers = {**ANSWERS, "cscli console status -o json": CONSOLE_PENDING}
    st = cs.status(Run(answers))
    assert st["capi"]["enrolled"] is False


def test_a_hanging_call_is_an_error_line_not_a_hang():
    class Slow(Run):
        def __call__(self, argv):
            self.calls.append(argv)
            if argv[0] == "systemctl":
                return out(argv, "active\n")
            raise subprocess.TimeoutExpired(argv, 120)
    st = cs.status(Slow(ANSWERS))
    assert len(st["errors"]) == 4 and all("in time" in e for e in st["errors"])
    assert st["capi"] == {"state": "error", "detail": "cscli gave no answer in time", "enrolled": None}


def test_decisions_nested_under_an_alert_are_flattened():
    data = [{"scenario": "crowdsecurity/ssh-bf", "source": {"ip": "192.0.2.9"},
             "created_at": "2026-11-22T18:05:00Z",
             "decisions": [{"origin": "crowdsec", "scope": "Ip", "value": "192.0.2.9",
                            "until": "2026-11-23T10:00:00Z"}]}]
    assert cs.decisions(data) == [{"value": "192.0.2.9", "scope": "Ip", "origin": "crowdsec",
                                   "scenario": None, "type": None, "duration": None,
                                   "until": "2026-11-23T10:00:00Z",
                                   # the alert's arrival time, carried into the row
                                   "created_at": "2026-11-22T18:05:00Z"}]
    # a bare decision row has no alert wrapper, so no created_at
    assert cs.decisions([{"origin": "crowdsec", "scope": "Ip", "value": "192.0.2.9"}]) \
        == [{"value": "192.0.2.9", "scope": "Ip", "origin": "crowdsec", "scenario": None,
             "type": None, "duration": None, "until": None, "created_at": None}]


def test_a_list_hidden_under_a_key_is_still_read():
    rows = DECISIONS["cscli decisions list -o json"]
    for doc in ({"items": rows}, {"decisions": rows}, rows):
        assert len(cs.decisions(doc)) == 3


def test_junk_answers_never_raise():
    for doc in (None, "", "not json", 5, {"nope": 1}, [None, "x", 3], {"items": "no"}):
        assert cs.decisions(doc) == [] and cs.alert_counts(doc) == [] and cs.bouncers(doc) == []
        assert cs.sources(doc) == []


def test_a_community_decision_in_the_list_is_never_shown_or_counted_locally():
    """Without -a cscli answers the box's own decisions only; if a community one shows up anyway, it is
    still kept out of the Bans table and out of local_count (the community number comes from metrics)."""
    rows = [{"value": f"203.0.113.{i}", "origin": "CAPI"} for i in range(1, 6)]
    rows += [{"value": "192.0.2.1", "origin": "crowdsec"},
             {"value": "192.0.2.2", "origin": "cscli"}]
    st = cs.status(Run({**ANSWERS, "cscli decisions list -o json": rows}))
    assert st["community_count"] == 15678 and st["local_count"] == 2
    assert [b["value"] for b in st["bans"]] == ["192.0.2.1", "192.0.2.2"]


def test_local_bans_are_capped_and_the_real_number_is_reported():
    rows = [{"value": f"192.0.2.{i}", "origin": "crowdsec"} for i in range(1, 251)]
    st = cs.status(Run({**ANSWERS, "cscli decisions list -o json": rows}))
    assert len(st["bans"]) == cs.LOCAL_LIMIT and st["local_count"] == 250


def test_the_list_rows_come_from_metrics_with_their_counts():
    """One row per `lists` reason (the reason is the list's name), every CAPI reason
    summed into the one `community` row, this box's own origins not lists at all."""
    r = Run({**ANSWERS, "cscli metrics -o json": METRIC_LISTS})
    st = cs.status(r)
    assert st["errors"] == []
    assert st["lists"] == [{"name": "community", "count": 12608 + 1265 + 7, "last": None},
                           {"name": "firehol_greensnow", "count": 1805, "last": None},
                           {"name": "tor_exit_example", "count": 41, "last": None}]
    # the community total is the sum of those rows; the crowdsec/cscli origins are not in it
    assert st["community_count"] == 12608 + 1265 + 7 + 1805 + 41
    assert st["local_count"] == 2                      # the box's own bans, from the list without -a
    assert [b["value"] for b in st["bans"]] == ["192.0.2.9", "198.51.100.5"]


def test_metrics_without_a_decisions_section_is_no_lists():
    """An empty/odd answer costs nothing: no rows, no community count, no error line."""
    for metrics in ({}, {"decisions": {}}, {"decisions": None}, {"decisions": []},
                    {"decisions": {"x": "not a dict"}},
                    {"decisions": {"y": {"lists": {"ban": "many"}}}},   # not a number: skipped
                    {"decisions": {"z": {"lists": {"ban": 0}}}}):
        st = cs.status(Run({**ANSWERS, "cscli metrics -o json": metrics}))
        assert st["lists"] == [] and st["community_count"] == 0, metrics
        assert st["errors"] == [] and len(st["bans"]) == 2


def test_a_metrics_row_without_the_action_level_is_still_counted():
    """Some cscli versions answer {"<origin>": <count>} with no action in between."""
    st = cs.status(Run({**ANSWERS,
                        "cscli metrics -o json": {"decisions": {"a": {"lists": 12}, "b": {"CAPI": 5}}}}))
    assert st["lists"] == [{"name": "community", "count": 5, "last": None},
                           {"name": "a", "count": 12, "last": None}]


def test_a_list_that_metrics_does_not_know_about_keeps_no_last_update():
    """Metrics has no time, so `last` is None — the page then hides the column."""
    st = cs.status(Run({**ANSWERS, "cscli metrics -o json": {"decisions": METRIC_LISTS["decisions"]}}))
    assert all(row["last"] is None for row in st["lists"])


def test_lists_with_a_name_in_their_origin_are_community_too():
    for row in ({"origin": "CAPI"}, {"origin": "blocklist"}, {"origin": "lists"},
                {"origin": "lists:tor_exit_example"}, {"origin": "LISTS:firehol_example"}):
        assert cs.is_community(row), row
    for row in ({"origin": "crowdsec"}, {"origin": "cscli"}, {"origin": None}, {}):
        assert not cs.is_community(row), row


# --- every call at once, and the two server calls kept for 5 minutes ---------------

@pytest.fixture(autouse=True)
def cache_in_tmp(tmp_path, monkeypatch):
    """The kept capi/console answer is a file under /run on a real box; during tests it lives in the
    test's tmp dir (the production code always reaches it through the caller's Paths)."""
    monkeypatch.setattr(cs, "CAPI_CACHE", str(tmp_path / "crowdsec-capi.json"))


def test_the_six_calls_are_in_flight_at_the_same_time():
    """None of the six cscli calls waits for another: each one only answers once all six have been
    handed to `run`. If any call went one after another, the barrier would break and the page would
    say so instead of passing."""
    class BarrierRun:
        def __init__(self):
            self.calls, self.lock = [], threading.Lock()
            self.all_in = threading.Barrier(6, timeout=10)

        def __call__(self, argv):
            if argv[0] == "systemctl":
                return out(argv, "active\n")
            with self.lock:
                self.calls.append(argv)
            try:
                self.all_in.wait()
            except threading.BrokenBarrierError:
                return out(argv, "", "this call waited for the others\n", 1)
            key = " ".join(argv)
            return out(argv, json.dumps(ANSWERS.get(key, [])) if key in ANSWERS else "")

    r = BarrierRun()
    st = cs.status(r)
    assert st["errors"] == []
    assert len(r.calls) == 6 and all(c[0] == "cscli" for c in r.calls)


def test_the_capi_and_console_answers_are_kept_and_asked_again_after_5_minutes(tmp_path):
    """The two calls that ask CrowdSec's servers run once and their answer is kept in
    the cache file with a timestamp; within CAPI_TTL the next status() reads the file instead."""
    answers = {**ANSWERS, "cscli console status -o json": CONSOLE_PENDING}
    cache = tmp_path / "crowdsec-capi.json"
    clock = {"t": 1000.0}
    now = lambda: clock["t"]

    r = Run(answers)
    st1 = cs.status(r, cache=cache, now=now)
    asked = [c for c in r.calls if c[1:3] in (["capi", "status"], ["console", "status"])]
    assert len(asked) == 2 and st1["capi"] == {"state": "ok", "detail": "ok", "enrolled": False}
    assert cache.is_file()
    entry = json.loads(cache.read_text())
    assert entry["at"] == 1000.0 and entry["capi"]["state"] == "ok" and entry["enrolled"] is False
    assert cache.stat().st_mode & 0o077 == 0                # root 0600: only the helper reads it

    r2 = Run(answers)
    st2 = cs.status(r2, cache=cache, now=now)               # still the same 5 minutes
    assert st2["capi"] == st1["capi"]
    assert not any(c[1:3] in (["capi", "status"], ["console", "status"]) for c in r2.calls)
    assert len(cscli_calls(r2)) == 4                               # the local calls still run every time

    clock["t"] += 300                                       # 5 minutes on: ask again
    r3 = Run(answers)
    st3 = cs.status(r3, cache=cache, now=now)
    assert st3["capi"] == st1["capi"]
    assert len([c for c in r3.calls if c[1:3] in (["capi", "status"], ["console", "status"])]) == 2
    assert json.loads(cache.read_text())["at"] == 1300.0


def test_a_cache_that_is_not_a_fresh_answer_is_ignored(tmp_path):
    """Half-written, unknown, or holding something that is not the answer: status() asks again."""
    cache = tmp_path / "crowdsec-capi.json"
    for junk in ("", "not json at all", "[]", '{"at": 1}', '{"at": 1, "capi": "up"}'):
        cache.write_text(junk)
        r = Run(ANSWERS)
        st = cs.status(r, cache=cache, now=lambda: 1000.0)
        assert st["capi"]["state"] == "ok" and r.ran("cscli", "capi", "status", "-o", "json"), junk
    cache.write_text('{"at": 700, "capi": {"state": "ok", "detail": "ok"}, "enrolled": true}')
    st = cs.status(Run({}), cache=cache, now=lambda: 999.0)   # 299 s old: the kept answer, no calls
    assert st["capi"] == {"state": "ok", "detail": "ok", "enrolled": True}


def test_an_error_answer_is_held_for_10_minutes(tmp_path):
    """Cscli ran and the Central API said no (403). Asking again on
    every page view is one more login each time, so the error is kept for 10 minutes, with its time."""
    cache = tmp_path / "crowdsec-capi.json"
    answers = {**ANSWERS, "cscli console status -o json": CONSOLE_PENDING}

    r = Run(answers, fail=["cscli capi status"])
    st = cs.status(r, cache=cache, now=lambda: 1000.0)
    assert st["capi"]["state"] == "error" and "connection refused" in st["capi"]["detail"]
    assert st["capi_checked"] == 1000.0
    assert json.loads(cache.read_text())["capi"]["state"] == "error"

    for t in (1001.0, 1299.0, 1599.0):                  # within 10 minutes: no Central API call
        r2 = Run(answers)
        st2 = cs.status(r2, cache=cache, now=lambda: t)
        assert not r2.ran("cscli", "capi", "status", "-o", "json"), t
        assert st2["capi"]["state"] == "error" and st2["capi_checked"] == 1000.0

    r3 = Run(answers)                                   # 10 minutes on: asked again, the OK is kept
    st3 = cs.status(r3, cache=cache, now=lambda: 1600.0)
    assert r3.ran("cscli", "capi", "status", "-o", "json")
    assert st3["capi"] == {"state": "ok", "detail": "ok", "enrolled": False}
    assert st3["capi_checked"] == 1600.0


def test_an_ok_answer_is_still_kept_for_5_minutes_with_its_time(tmp_path):
    cache = tmp_path / "crowdsec-capi.json"
    st = cs.status(Run(ANSWERS), cache=cache, now=lambda: 1000.0)
    assert st["capi"]["state"] == "ok" and st["capi_checked"] == 1000.0
    r = Run(ANSWERS)
    assert cs.status(r, cache=cache, now=lambda: 1299.0)["capi_checked"] == 1000.0
    assert not r.ran("cscli", "capi", "status", "-o", "json")
    r = Run(ANSWERS)
    assert cs.status(r, cache=cache, now=lambda: 1300.0)["capi_checked"] == 1300.0
    assert r.ran("cscli", "capi", "status", "-o", "json")


def test_check_now_skips_the_kept_answer_at_most_once_a_minute(tmp_path):
    """The admin's button (`fresh`) asks the Central API again, but not twice within 60 s."""
    cache = tmp_path / "crowdsec-capi.json"
    cs.status(Run(ANSWERS, fail=["cscli capi status"]), cache=cache, now=lambda: 1000.0)

    r = Run(ANSWERS)                                    # 30 s later: throttled, the error read just now
    st = cs.status(r, cache=cache, now=lambda: 1030.0, fresh=True)
    assert not r.ran("cscli", "capi", "status", "-o", "json")
    assert st["capi"]["state"] == "error" and st["capi_checked"] == 1000.0

    r = Run(ANSWERS)                                    # a minute on: asked again
    st = cs.status(r, cache=cache, now=lambda: 1060.0, fresh=True)
    assert r.ran("cscli", "capi", "status", "-o", "json")
    assert st["capi"]["state"] == "ok" and st["capi_checked"] == 1060.0

    r = Run(ANSWERS)                                    # pressed again at once: no second login
    cs.status(r, cache=cache, now=lambda: 1061.0, fresh=True)
    assert not r.ran("cscli", "capi", "status", "-o", "json")


def test_check_now_with_nothing_kept_asks(tmp_path):
    r = Run(ANSWERS)
    st = cs.status(r, cache=tmp_path / "none.json", now=lambda: 1000.0, fresh=True)
    assert r.ran("cscli", "capi", "status", "-o", "json") and st["capi_checked"] == 1000.0


def test_a_stale_answer_past_its_ttl_still_throttles_nothing(tmp_path):
    """An answer older than its TTL is asked again with or without the button."""
    cache = tmp_path / "crowdsec-capi.json"
    cs.write_cache(cache, {"state": "error", "detail": "403", "enrolled": None}, None, 1000.0)
    r = Run(ANSWERS)
    cs.status(r, cache=cache, now=lambda: 1700.0)
    assert r.ran("cscli", "capi", "status", "-o", "json")


def test_a_capi_that_could_not_run_is_not_kept(tmp_path):
    """One cscli that timed out must not be believed for the next 5 minutes."""
    cache = tmp_path / "crowdsec-capi.json"

    class Slow(Run):
        def __call__(self, argv):
            self.calls.append(argv)
            if argv[1:3] == ["capi", "status"]:
                raise subprocess.TimeoutExpired(argv, 120)
            return super().__call__(argv)

    st = cs.status(Slow(ANSWERS), cache=cache)
    assert st["capi"]["state"] == "error" and "in time" in st["capi"]["detail"]
    assert not cache.exists()


def test_clear_cache_removes_the_file_and_tolerates_its_being_gone(tmp_path):
    cache = tmp_path / "crowdsec-capi.json"
    cache.write_text("{}")
    cs.clear_cache(cache)
    assert not cache.exists()
    cs.clear_cache(cache)                       # already gone: not an error
    cs.clear_cache(tmp_path / "nope" / "gone.json")


def test_unban_validates_the_address_before_cscli():
    for bad in ("", "example.com", "192.0.2.999", "192.0.2.0/24", "192.0.2.9 --ip 203.0.113.1",
                "-a", "2001:db8::/32", "'; rm -rf /", "192.0.2.9; reboot"):
        with pytest.raises(cs.BadAddress):
            cs.unban(bad, Run(ANSWERS))


def test_unban_runs_only_that_command_with_that_address():
    r = Run(ANSWERS)
    got = cs.unban(" 203.0.113.7 ", r)
    assert r.calls == [["cscli", "--error", "decisions", "delete", "--ip", "203.0.113.7"]]
    assert got["ok"] and got["ip"] == "203.0.113.7" and got["family"] == 4


def test_unban_an_ipv6_address_keeps_its_family():
    r = Run(ANSWERS)
    got = cs.unban("2001:db8::6", r)
    assert r.calls[-1][-1] == "2001:db8::6" and got["ok"] and got["family"] == 6


def test_unban_failures_come_back_as_data():
    r = Run(ANSWERS, fail=["cscli --error decisions delete --ip 192.0.2.9"])
    got = cs.unban("192.0.2.9", r)
    assert not got["ok"] and "connection refused" in got["error"]
    assert cs.unban("192.0.2.9", Run(ANSWERS, missing=["cscli"]))["error"].startswith("cscli is not here")


# --- the Console's own decisions, counted apart ---------------------------------------------------

def test_a_console_decision_is_counted_as_console_not_as_community():
    """CrowdSec labels a decision the Console pushed through the Polling API origin "console". It is not
    a community decision (is_community stays what it is) and not this box's own scenario either, so it
    gets its own count while still being a row the page can show."""
    rows = [{"value": "192.0.2.9", "origin": "crowdsec"},
            {"value": "198.51.100.5", "origin": "cscli"},
            {"value": "203.0.113.7", "origin": "CAPI"},
            {"value": "203.0.113.9", "origin": "console"},
            {"value": "2001:db8::7", "origin": "Console"},          # cscli's casing is not fixed
            {"value": "2001:db8::8", "origin": " console "}]
    st = cs.status(Run({**ANSWERS, "cscli decisions list -o json": rows}))
    assert st["console_count"] == 3
    # local_count is everything that is not a community decision, the Console's included: console_count
    # says how much of it the Console itself wrote, it does not take those rows out of local_count.
    assert st["local_count"] == 5
    assert st["community_count"] == 13873 + 1805         # the community number is still only metrics'
    assert [b["value"] for b in st["bans"]] == ["192.0.2.9", "198.51.100.5", "203.0.113.9",
                                                "2001:db8::7", "2001:db8::8"]


def test_is_console_and_is_community_are_kept_apart():
    for row in ({"origin": "console"}, {"origin": "CONSOLE"}):
        assert cs.is_console(row) and not cs.is_community(row), row
    for row in ({"origin": "CAPI"}, {"origin": "lists:tor_exit_example"}, {"origin": "crowdsec"},
                {"origin": "cscli"}, {"origin": None}, {}):
        assert not cs.is_console(row), row
    assert cs.CONSOLE_ORIGINS == frozenset({"console"})


def test_console_count_is_there_when_nothing_came_from_the_console(tmp_path):
    """The key is always in the answer: the page asks for it even on a box where the Console writes
    nothing (console_management off), and an empty cscli answer is not a crash."""
    st = cs.status(Run(ANSWERS, missing=["cscli decisions list"]))
    assert st["console_count"] == 0


def cscli_calls(r):
    return [c for c in r.calls if c[0] == "cscli"]


def test_a_stopped_service_answers_at_once_without_cscli(tmp_path):
    """With crowdsec.service stopped, every cscli call would retry the Local API for minutes. So:
    no cscli call, no cache read or write."""
    cache = tmp_path / "run" / "capi.json"
    r = Run(ANSWERS, state="inactive")
    st = cs.status(r, cache=cache)
    assert cscli_calls(r) == [] and r.calls == [["systemctl", "is-active", "crowdsec.service"]]
    assert st["running"] is False
    assert st["errors"] == ["CrowdSec is not running (crowdsec.service is inactive)"]
    assert st["bans"] == [] and st["lists"] == [] and st["capi"] == {}
    assert not cache.exists() and not cache.parent.exists()


def test_a_stopped_service_ignores_a_fresh_cache(tmp_path):
    cache = tmp_path / "capi.json"
    cs.write_cache(cache, {"state": "ok", "detail": "ok", "enrolled": None}, True, 1000.0)
    before = cache.read_text()
    st = cs.status(Run(ANSWERS, state="failed"), cache=cache, now=lambda: 1001.0)
    assert st["running"] is False and st["capi"] == {}
    assert "crowdsec.service is failed" in st["errors"][0]
    assert cache.read_text() == before


def test_no_systemctl_is_a_stopped_service_of_unknown_state(tmp_path):
    r = Run(ANSWERS, missing=("systemctl",))
    st = cs.status(r, cache=tmp_path / "capi.json")
    assert st["running"] is False and cscli_calls(r) == []
    assert st["errors"] == ["CrowdSec is not running (crowdsec.service is unknown)"]


def test_an_active_service_runs_every_cscli_call(tmp_path):
    r = Run(ANSWERS)
    st = cs.status(r, cache=tmp_path / "capi.json")
    assert st["running"] is True and st["errors"] == []
    assert ["cscli", "decisions", "list", "-o", "json"] in r.calls
    assert st["local_count"] == 2 and st["capi"]["state"] == "ok"


# --- a 403 is named as a refusal -------------------------------------------------------------

def test_a_403_or_forbidden_error_is_a_refusal():
    for detail in ("Error: 403 Forbidden", "unable to authenticate: forbidden",
                   'API error: http code 403, response: {"message":"Forbidden"}'):
        assert cs.refused({"state": "error", "detail": detail}), detail


def test_other_answers_are_not_a_refusal():
    assert not cs.refused({"state": "error", "detail": "dial tcp: lookup api.crowdsec.net: no such host"})
    assert not cs.refused({"state": "ok", "detail": "403 machines"})      # an OK is never one
    assert not cs.refused({}) and not cs.refused(None)


def test_a_capi_that_answers_403_is_a_refusal_in_the_status(tmp_path):
    class Forbidden(Run):
        def __call__(self, argv):
            if argv[1:3] == ["capi", "status"]:
                self.calls.append(argv)
                return out(argv, "", "Error: unable to authenticate to Central API (CAPI): 403 Forbidden\n", 1)
            return super().__call__(argv)

    st = cs.status(Forbidden(ANSWERS), cache=tmp_path / "c.json", now=lambda: 1000.0)
    assert st["capi"]["state"] == "error" and cs.refused(st["capi"])
