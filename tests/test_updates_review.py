"""Edge cases of the upgrade record, its reader and the Updates page: the exit code is derived from
`result`, no record content can make the page fail, the script's JSON stays valid at the cut, an empty dpkg
snapshot is never diffed, apt runs in the C locale, the status skips the simulation while a run goes."""
import json
import math
import time
from pathlib import Path

import pytest

from swirlgate import updates
from tests.test_updates import Runner, UnitRunner, put, run_script
from tests.test_updates_record import OLD_NEW, OLD_RECORD, UPDATED, record
from tests.web_util import env  # noqa: F401

NEW = {**OLD_RECORD, "outcome": "ok", "result": "nothing", "upgraded": [], "held": [], "kept_back": [],
       "refresh_ok": True, "refresh_error": "", "error": "", "versions_known": True}


# ------------------------------------------------------------------------------------------ the exit code

@pytest.mark.parametrize("fields,expect", [
    (dict(result="upgraded"), True),
    (dict(result="upgraded", outcome="held back", held=["swirlgate"]), True),               # something held, rest done
    (dict(result="upgraded", outcome="lists not refreshed", refresh_ok=False), True),       # a source failed, warned
    (dict(result="nothing"), True),
    (dict(result="held", outcome="held back"), True),
    (dict(result="refresh_failed", outcome="lists not refreshed", refresh_ok=False), False),
    (dict(result="failed", outcome="failed: apt-get upgrade"), False),
    (dict(result="from-the-future", outcome="ok"), True),                  # unknown result: the outcome word decides
    (dict(result="from-the-future", outcome="held back"), False),
])
def test_success_comes_from_result_not_from_the_outcome_word(fields, expect):
    assert updates.run_succeeded(updates.read_record({**NEW, **fields})) is expect


def test_an_older_record_succeeds_when_it_said_ok():
    assert updates.run_succeeded(updates.read_record(OLD_RECORD))
    assert not updates.run_succeeded(updates.read_record({**OLD_RECORD, "outcome": "failed: x"}))


@pytest.mark.parametrize("fields,code", [
    (dict(result="upgraded", outcome="held back", held=["swirlgate"],
          upgraded=[{"name": "x", "from": "1", "to": "2"}]), 0),
    (dict(result="upgraded", outcome="lists not refreshed", refresh_ok=False, refresh_error="W: no route",
          upgraded=[{"name": "x", "from": "1", "to": "2"}]), 0),
    (dict(result="refresh_failed", outcome="lists not refreshed", refresh_ok=False), 1),
])
def test_swirlgate_upgrade_exits_by_result(tmp_path, monkeypatch, capsys, fields, code):
    from swirlgate import apply, cli
    began = int(time.time()) + 5                                  # this run's record: it started after the command did
    put(tmp_path, "var/lib/swirlgate/upgrade/last.json", json.dumps({**NEW, **fields, "started": began, "finished": began + 9}))
    monkeypatch.setattr(apply, "system_run", UnitRunner(active_polls=0))
    monkeypatch.setattr(updates, "STATE_DIR", str(tmp_path / "var/lib/swirlgate/upgrade"))
    monkeypatch.setattr("os.geteuid", lambda: 0)
    assert cli.main(["upgrade"]) == code
    if fields.get("refresh_ok") is False:
        assert "could not be refreshed" in capsys.readouterr().out          # the warning is printed either way


# ------------------------------------------------------------------- the page never fails on a record

GARBAGE = [None, True, False, "abc", "", -1, 0, 10 ** 30, 1e30, float("nan"), float("inf"), [], [1, "a", None],
           {}, {"a": 1}, "x" * 5000, "☃ \x00 <b>", 1.5]
LAST_FIELDS = ["started", "finished", "outcome", "packages", "reboot_required", "apt_exit", "result", "upgraded",
               "held", "kept_back", "refresh_ok", "refresh_error", "error", "versions_known"]


def test_the_page_renders_whatever_is_in_either_record(env, tmp_path):
    client, csrf, stage, priv, running = env
    base = {**NEW, "result": "upgraded", "upgraded": [{"name": "x", "from": "1", "to": "2"}]}
    cases = [("last.json", f, g) for f in LAST_FIELDS for g in GARBAGE]
    cases += [("last.json", "upgraded", [{"name": g, "from": g, "to": g}]) for g in GARBAGE]
    cases += [("current.json", f, g) for f in ("started", "state") for g in GARBAGE]
    for n, (name, field, value) in enumerate(cases):
        root = tmp_path / f"r{n}"
        doc = {**base, field: value} if name == "last.json" else {"started": 1763810000, "state": "running",
                                                                 field: value}
        (root / "var/lib/swirlgate/upgrade").mkdir(parents=True)
        (root / "var/lib/swirlgate/upgrade" / name).write_text(json.dumps(doc))      # NaN and Infinity as Python writes them
        for active in ("inactive\ninactive\ninactive", "inactive\ninactive\nactive"):    # interrupted / running
            st = updates.status(Runner(active=active), root)
            priv.up.update(last_manual=st["last_manual"], upgrade=st["upgrade"], pending_skipped=st["pending_skipped"])
            r = client.get("/updates")
            assert r.status_code == 200, (name, field, value, active)
            assert "<h1>Updates</h1>" in r.text


def test_times_out_of_a_record_are_real_numbers_in_range_or_none():
    for bad in (None, True, "1763810000", 10 ** 30, 1e30, math.nan, math.inf, -5, 5):
        assert updates._epoch(bad) is None
    assert updates._epoch(1763810000) == 1763810000 and updates._epoch(1763810000.5) == 1763810000.5
    rec = updates.read_record({**OLD_RECORD, "started": "soon", "finished": 10 ** 30})
    assert rec["started"] is None and rec["finished"] is None
    assert "unknown time" in updates.describe_run(rec)[0]


def test_fmt_ts_does_not_raise_on_a_value_from_a_file():
    from swirlgate.web.app import fmt_ts
    for bad in ("abc", 10 ** 30, 1e30, math.nan, math.inf, [1], {}, True):
        assert fmt_ts(bad) == "—"


def test_a_current_record_without_a_usable_time_is_still_interrupted(tmp_path):
    put(tmp_path, "var/lib/swirlgate/upgrade/current.json", json.dumps({"started": "soon"}))
    up = updates.status(Runner(), tmp_path)["upgrade"]
    assert up["started"] is None and up["interrupted"] is True


# -------------------------------------------------------------------------- JSON stays valid at the cut

@pytest.mark.parametrize("length", [298, 299, 300, 301, 302])
@pytest.mark.parametrize("char", ["\\", '"'])
def test_a_cut_at_the_limit_never_leaves_a_lone_backslash(tmp_path, length, char):
    text = "E: " + "a" * (length - 4) + char + "tail"           # the awkward character lands near column 300
    for pad in range(0, 3):
        t = text[:length - pad] if pad else text[:length]
        sub = tmp_path / f"{pad}"
        sub.mkdir()
        apt = f'''case "$*" in *update*) printf '%s\\n' '{t.replace("'", "")}'; exit 100;; esac'''
        r, state = run_script(sub, apt_body=apt, before=OLD_NEW)
        doc = record(state)                                       # json.loads: invalid JSON raises here
        assert t.startswith(doc["refresh_error"]) and len(doc["refresh_error"]) <= 300


def test_every_string_written_into_the_record_goes_through_the_helper():
    text = (Path(__file__).resolve().parents[1] / "packaging/lib/upgrade").read_text()
    assert "$(printf '%s' \"$outcome\" | jtext)" in text and "$(printf '%s' \"$refresh_err\" | jtext)" in text
    assert "tail -n 1 | jtext) || error=" in text                  # $error is made by the helper
    # the other fields are numbers, literals, or names from dpkg through jlist / a fixed character set
    assert text.count("jlist") >= 3


# ------------------------------------------------------------------------ an empty snapshot is not diffed

SET_UP = 'echo "Setting up libnew-dep:amd64 (2.0)"\necho "Setting up swirlgate (0.1.0~rc2)"'


@pytest.mark.parametrize("kw", [dict(before="", after=UPDATED), dict(before=OLD_NEW, after=""),
                                dict(before=OLD_NEW, after=UPDATED, dpkg_fail=True), dict(before="", after="")])
def test_without_a_usable_snapshot_the_packages_apt_set_up_are_named_without_versions(tmp_path, kw):
    r, state = run_script(tmp_path, apt_body=SET_UP, **kw)
    doc = record(state)
    assert doc["result"] == "upgraded" and doc["versions_known"] is False
    assert doc["upgraded"] == [{"name": "libnew-dep:amd64", "from": None, "to": None},
                               {"name": "swirlgate", "from": None, "to": None}]


def test_an_empty_before_list_does_not_report_every_package_as_new(tmp_path):
    r, state = run_script(tmp_path, apt_body="true", before="", after=UPDATED)
    doc = record(state)
    assert doc["upgraded"] == [] and doc["result"] == "nothing" and doc["versions_known"] is True


def test_a_good_snapshot_pair_knows_its_versions_and_asks_for_the_architecture(tmp_path):
    r, state = run_script(tmp_path, apt_body=SET_UP, before=OLD_NEW, after=UPDATED)
    assert record(state)["versions_known"] is True
    calls = (tmp_path / "calls.log").read_text()
    assert "dpkg-query" in calls and "${binary:Package}" in calls


# -------------------------------------------------------------------------------------- the C locale

GERMAN = ('if [ "$LC_ALL" != C ] && [ "$LC_ALL" != C.UTF-8 ]; then\n'
          '  case "$*" in *update*) echo "Fehl:1 http://repo.example.org ./ InRelease"; '
          'echo "W: Fehler beim Holen von http://repo.example.org/InRelease"; exit 0;; esac\n'
          '  echo "Die folgenden Pakete wurden zurückgehalten:"; echo "  swirlgate"; exit 0\nfi\n'
          'case "$*" in *update*) echo "Err:1 http://repo.example.org ./ InRelease"; '
          'echo "W: Failed to fetch http://repo.example.org/InRelease  Connection failed"; exit 0;; esac\n'
          'echo "The following packages have been kept back:"; echo "  swirlgate"\n')


def test_every_apt_call_runs_in_the_c_locale_whatever_the_unit_inherited(tmp_path):
    r, state = run_script(tmp_path, apt_body=GERMAN, before=OLD_NEW, held="swirlgate\n",
                          env_extra={"LC_ALL": "de_DE.UTF-8", "LANG": "de_DE.UTF-8"})
    doc = record(state)
    assert doc["held"] == ["swirlgate"] and doc["refresh_ok"] is False and "Failed to fetch" in doc["refresh_error"]
    calls = [c for c in (tmp_path / "calls.log").read_text().splitlines() if c]
    assert len(calls) >= 4 and all("LC_ALL=C.UTF-8 " in line for line in calls), calls


# ------------------------------------------------------------------------- the poll does not simulate

def test_status_skips_the_simulation_while_our_run_goes(tmp_path):
    run = Runner(active="inactive\ninactive\nactive")
    st = updates.status(run, tmp_path)
    assert st["upgrade"]["running"] and st["pending_skipped"] is True and st["pending"] == []
    assert not [c for c in run.calls if c[0] == "apt-get"]                 # not one apt-get call
    idle = Runner()
    st2 = updates.status(idle, tmp_path)
    assert st2["pending_skipped"] is False and [c for c in idle.calls if c[:2] == ["apt-get", "-s"]]
    assert len(st2["pending"]) == 3


def test_the_page_says_the_list_is_not_shown_while_it_runs(env):
    client, csrf, stage, priv, running = env
    priv.up.update(pending_skipped=True, pending=[], upgrade={"running": True, "started": 1763810000,
                                                                 "interrupted": None})
    t = client.get("/updates").text
    assert "Pending updates are not listed while an upgrade runs." in t
    assert "Nothing is pending." not in t and "updates pending" not in t


# --------------------------------------------------------------------------------------- the page's words

def test_a_page_that_is_not_following_says_so(env):
    client, csrf, stage, priv, running = env
    priv.up.update(upgrade={"running": True, "started": 1763810000, "interrupted": None})
    t = client.get("/updates?refresh=0").text
    assert "This page is not following it: reload it to see the result." in t
    assert "follows it" not in t and "stop following" not in t and "data-down" not in t
    t = client.get("/updates").text
    assert "This page follows it and shows the result when it ends.</span>" in t     # the full stop is in the string


def test_a_known_failure_goes_through_the_wrapper_and_an_unknown_one_stays_raw(env):
    from swirlgate import updates as u
    client, csrf, stage, priv, running = env
    priv.up.update(last_manual=u.read_record({**NEW, "result": "failed", "outcome": "failed: 90-boot-check"}))
    assert "— failed: 90-boot-check" in client.get("/updates").text
    priv.up.update(last_manual=u.read_record({**NEW, "result": "failed", "outcome": "it broke"}))
    assert "— it broke" in client.get("/updates").text


# ------------------------------------------------------- the pending list is not a zero while a run goes

def test_swirlgate_updates_says_the_list_is_not_shown_while_a_run_goes(tmp_path, monkeypatch, capsys):
    from swirlgate import apply, cli
    monkeypatch.setattr(apply, "system_run", Runner(active="inactive\ninactive\nactive"))
    monkeypatch.setattr("os.geteuid", lambda: 0)
    assert cli.main(["updates"]) == 0
    out = capsys.readouterr().out
    assert "not shown while an upgrade runs" in out and "0 updates pending" not in out


def test_the_mcp_tool_returns_null_counts_while_a_run_goes():
    from tests.test_mcp_tools import Priv, call, ctx
    import tempfile
    tmp = Path(tempfile.mkdtemp())
    answer = {"pending": [], "pending_skipped": True, "kept_back": [], "errors": []}
    out = call("updates", ctx(tmp, Priv(updates_status=(0, answer))))
    assert out["pending"] is None and out["security"] is None and out["pending_skipped"] is True


def test_the_brain_agent_reads_null_counts_as_nothing_to_report():
    """swirlagent's checkup takes `_num(None) or 0`: no crash and no "pending" finding."""
    from swirlagent import checkup
    assert checkup._updates({"pending": None, "security": None, "pending_skipped": True, "kept_back": 0}) == []


def test_an_interrupted_run_with_no_time_has_its_own_sentence(env):
    client, csrf, stage, priv, running = env
    priv.up.update(upgrade={"running": False, "started": None, "interrupted": True})
    t = client.get("/updates").text
    assert "start time is not known" in t and "started at —" not in t


def test_the_skipped_line_starts_its_second_sentence_in_capitals(env):
    client, csrf, stage, priv, running = env
    priv.up.update(pending_skipped=True, pending=[], upgrade={"running": True, "started": 1763810000,
                                                                 "interrupted": None})
    for age, tail in ((None, "The package lists are of unknown age."), (60, "The package lists are fresh."),
                      (3 * 86400, "The package lists are 3.0 days old.")):
        priv.up.update(lists_age=age)
        assert f"while an upgrade runs.</b> {tail}" in client.get("/updates").text
    priv.up.update(pending_skipped=False, upgrade={"running": False, "started": None, "interrupted": None},
                   lists_age=60)
    assert "package lists fresh." in client.get("/updates").text       # the other places keep their wording


def test_an_empty_or_unreadable_current_record_is_an_interrupted_run(tmp_path):
    """A power cut can leave the file with no bytes in it; the page still says the run was interrupted."""
    for n, body in enumerate(("", "\n", "{", "[]", "null")):
        root = tmp_path / f"r{n}"
        put(root, "var/lib/swirlgate/upgrade/current.json", body)
        up = updates.status(Runner(), root)["upgrade"]
        assert up == {"running": False, "started": None, "interrupted": True}, body


def test_no_current_record_is_no_interruption(tmp_path):
    assert updates.status(Runner(), tmp_path)["upgrade"]["interrupted"] is None


def test_an_empty_current_record_is_not_an_interruption_while_the_unit_runs(tmp_path):
    put(tmp_path, "var/lib/swirlgate/upgrade/current.json", "")
    up = updates.status(Runner(active="inactive\ninactive\nactive"), tmp_path)["upgrade"]
    assert up["running"] is True and up["interrupted"] is None
