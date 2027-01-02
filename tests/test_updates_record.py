"""What a manual upgrade run says about itself: what was upgraded (from, to), what was held back and why, whether
the package lists were refreshed, and a reader that copes with the record of an older script (and the other way
round). The script is packaging/lib/upgrade run against a fake apt, dpkg-query and apt-mark (run_script in
tests/test_updates.py); the reader is swirlgate/updates.py."""
import json
from pathlib import Path

from swirlgate import updates
from tests.test_updates import Runner, put, run_script

OLD_NEW = "swirlgate 0.1.0~rc1\nopenssh-client 9.6p1-1\n"
UPDATED = "swirlgate 0.1.0~rc2\nopenssh-client 9.6p1-1\nlibnew-dep 2.0\n"
LEGACY_KEYS = {"started": int, "finished": int, "outcome": str, "packages": list, "reboot_required": bool,
               "apt_exit": int}
OLD_RECORD = {"started": 1795000000, "finished": 1795000042, "outcome": "ok", "packages": ["openssh-client"],
              "reboot_required": False, "apt_exit": 0}


def record(state):
    doc = json.loads((state / "last.json").read_text())
    for key, kind in LEGACY_KEYS.items():          # what a reader that knows only the first six fields reads
        assert isinstance(doc[key], kind), key
    return doc


# ------------------------------------------------------------------------------------- the script's record

def test_script_records_what_was_upgraded_from_and_to(tmp_path):
    apt = 'echo "Setting up libnew-dep (2.0)"\necho "Setting up swirlgate (0.1.0~rc2)"'
    r, state = run_script(tmp_path, apt_body=apt, before=OLD_NEW, after=UPDATED)
    assert r.returncode == 0, r.stderr
    doc = record(state)
    assert doc["outcome"] == "ok" and doc["result"] == "upgraded" and doc["refresh_ok"] is True
    assert doc["upgraded"] == [{"name": "libnew-dep", "from": None, "to": "2.0"},
                               {"name": "swirlgate", "from": "0.1.0~rc1", "to": "0.1.0~rc2"}]
    assert doc["packages"] == ["libnew-dep", "swirlgate"]      # the older field, unchanged in meaning
    assert doc["held"] == [] and doc["kept_back"] == [] and doc["refresh_error"] == "" and doc["error"] == ""
    assert not list(state.glob("*.lst")) and not (state / "last.json.new").exists()


def test_script_nothing_to_do_is_nothing_with_a_fresh_refresh(tmp_path):
    r, state = run_script(tmp_path, apt_body='echo "0 upgraded, 0 newly installed"', before=OLD_NEW)
    doc = record(state)
    assert (doc["outcome"], doc["result"], doc["refresh_ok"], doc["upgraded"]) == ("ok", "nothing", True, [])


KEPT = ('echo "The following packages have been kept back:"\n'
        'echo "  libnew-dep swirlgate"\necho "  openssh-client"\n'
        'echo "0 upgraded, 0 newly installed, 0 to remove and 3 not upgraded."')


def test_script_a_held_package_is_held_not_ok(tmp_path):
    """A held package is reported as held, not ok; it is told apart from the ones apt keeps back on its own."""
    r, state = run_script(tmp_path, apt_body=KEPT, before=OLD_NEW, held="swirlgate\n")
    assert r.returncode == 0, r.stderr                                    # a hold is a stated state, not a failure
    doc = record(state)
    assert doc["outcome"] == "held back" and doc["result"] == "held" and doc["upgraded"] == []
    assert doc["held"] == ["swirlgate"] and doc["kept_back"] == ["libnew-dep", "openssh-client"]


def test_script_a_hold_without_an_update_is_nothing_to_do(tmp_path):
    r, state = run_script(tmp_path, apt_body="true", before=OLD_NEW, held="swirlgate\n")
    doc = record(state)
    assert doc["result"] == "nothing" and doc["held"] == [] and doc["outcome"] == "ok"


def test_script_something_upgraded_and_something_held_says_both(tmp_path):
    apt = 'echo "Setting up libnew-dep (2.0)"\n' + KEPT
    r, state = run_script(tmp_path, apt_body=apt, before=OLD_NEW, after=UPDATED, held="swirlgate\n")
    doc = record(state)
    assert doc["result"] == "upgraded" and doc["outcome"] == "held back" and doc["held"] == ["swirlgate"]


UPDATE_FAILS = ('case "$*" in *update*) echo "Err:1 http://repo.example.org ./ InRelease"; '
                'echo "W: Failed to fetch http://repo.example.org/./InRelease  Connection failed [IP: 192.0.2.1 80]"; '
                'echo "E: Some index files failed to download"; exit 100;; esac\n')


def test_script_a_failed_refresh_with_nothing_upgraded_is_not_ok(tmp_path):
    """When the lists failed to refresh and nothing was upgraded, the outcome must not be ok."""
    r, state = run_script(tmp_path, apt_body=UPDATE_FAILS + "true", before=OLD_NEW)
    assert r.returncode == 0, r.stderr
    doc = record(state)
    assert doc["outcome"] == "lists not refreshed" and doc["result"] == "refresh_failed"
    assert doc["refresh_ok"] is False and doc["upgraded"] == []
    assert "repo.example.org" in doc["refresh_error"] and "Connection failed" in doc["refresh_error"]
    assert "E: Some index files failed to download" in doc["refresh_error"]


LISTS_LOCKED = ('if [ "$2" = update ]; then echo "E: Could not get lock /var/lib/apt/lists/lock. It is held by process 7 (apt-get)"; '
                'echo "E: Unable to lock directory /var/lib/apt/lists/"; exit 100; fi\n')


def test_script_waits_for_another_apt_that_holds_the_lists(tmp_path):
    """A refresh still running when the upgrade starts is waited for: the lists are then fresh, not "not refreshed"."""
    body = (f'if [ "$2" = update ] && [ ! -e {tmp_path}/second ]; then : > {tmp_path}/second; '
            'echo "E: Could not get lock /var/lib/apt/lists/lock. It is held by process 7 (apt-get)"; exit 100; fi\ntrue')
    r, state = run_script(tmp_path, apt_body=body, before=OLD_NEW, env_extra={"SWIRLGATE_UPGRADE_LOCK_PAUSE": "0"})
    assert r.returncode == 0, r.stderr
    doc = record(state)
    assert doc["refresh_ok"] is True and doc["refresh_error"] == "" and doc["result"] == "nothing"
    assert (tmp_path / "calls.log").read_text().count(" update") == 2


def test_script_gives_up_on_lists_that_stay_locked_and_says_so(tmp_path):
    r, state = run_script(tmp_path, apt_body=LISTS_LOCKED + "true", before=OLD_NEW,
                          env_extra={"SWIRLGATE_UPGRADE_LOCK_PAUSE": "0"})
    assert r.returncode == 0, r.stderr
    doc = record(state)
    assert doc["refresh_ok"] is False and doc["result"] == "refresh_failed"
    assert "Could not get lock" in doc["refresh_error"]
    assert (tmp_path / "calls.log").read_text().count(" update") == 41


def test_script_a_failed_refresh_that_still_upgraded_says_both(tmp_path):
    apt = UPDATE_FAILS + 'echo "Setting up libnew-dep (2.0)"'
    r, state = run_script(tmp_path, apt_body=apt, before=OLD_NEW, after=UPDATED)
    doc = record(state)
    assert doc["result"] == "upgraded" and doc["outcome"] == "lists not refreshed" and doc["refresh_ok"] is False


def test_script_apt_that_exits_0_with_only_warnings_is_still_a_failed_refresh(tmp_path):
    """apt 3.0.x: every source unreachable, exit 0, `W:` lines only."""
    apt = ('case "$*" in *update*) echo "Err:1 http://repo.example.org ./ InRelease"; '
           'echo "W: Failed to fetch http://repo.example.org/InRelease  Could not resolve"; exit 0;; esac')
    r, state = run_script(tmp_path, apt_body=apt, before=OLD_NEW)
    doc = record(state)
    assert doc["refresh_ok"] is False and "Could not resolve" in doc["refresh_error"]


def test_script_record_is_valid_json_whatever_apt_says(tmp_path):
    apt = (r"""case "$*" in *update*) printf 'E: quote " backslash \\ tab \t and \033[1m escape\n'; exit 100;; esac""")
    r, state = run_script(tmp_path, apt_body=apt, before=OLD_NEW)
    doc = record(state)
    assert 'quote " backslash' in doc["refresh_error"]
    assert all(" " <= c <= "~" for c in doc["refresh_error"])


def test_script_failure_keeps_the_failed_outcome_and_adds_apt_s_error(tmp_path):
    r, state = run_script(tmp_path, apt_body="echo 'E: Unable to fetch some archives'; exit 100", before=OLD_NEW)
    assert r.returncode == 1
    doc = record(state)
    assert doc["outcome"] == "failed: apt-get upgrade" and doc["result"] == "failed" and doc["apt_exit"] == 100
    assert doc["error"] == "E: Unable to fetch some archives"


def test_script_record_keeps_every_field_an_older_reader_uses(tmp_path):
    """An older reader that knows only the first six fields finds them all, and its `outcome == "ok"` test
    is false for a run that left something undone."""
    r, state = run_script(tmp_path, apt_body=UPDATE_FAILS + "true", before=OLD_NEW)
    doc = record(state)
    assert doc["outcome"] != "ok" and isinstance(doc["packages"], list)
    (tmp_path / "ok").mkdir()
    r, state = run_script(tmp_path / "ok", apt_body="true", before=OLD_NEW)
    assert record(state)["outcome"] == "ok"


# ------------------------------------------------------------------------------ reading it (read_record)

def test_a_record_without_a_result_is_read_by_its_outcome():
    rec = updates.read_record(OLD_RECORD)
    assert rec["result"] == "other" and rec["upgraded"] == [] and rec["refresh_ok"] is None
    assert rec["held"] == [] and rec["kept_back"] == [] and rec["packages"] == ["openssh-client"]
    assert updates.describe_run(rec)[0].startswith("ok at ") and updates.run_succeeded(rec)
    failed = updates.read_record(dict(OLD_RECORD, outcome="failed: 00-snapshot"))
    assert updates.describe_run(failed)[0].startswith("failed: 00-snapshot at ") and not updates.run_succeeded(failed)


def test_a_new_record_is_read_back_the_same():
    new = {**OLD_RECORD, "outcome": "held back", "result": "held", "upgraded": [], "held": ["swirlgate"],
           "kept_back": ["x"], "refresh_ok": True, "refresh_error": "", "error": ""}
    rec = updates.read_record(new)
    assert rec["result"] == "held" and rec["held"] == ["swirlgate"]
    assert {k: rec[k] for k in new} == new


def test_a_record_with_wrong_types_or_from_a_newer_script_does_not_break_the_reader():
    odd = {**OLD_RECORD, "result": 7, "upgraded": "no", "held": [1, "ok"], "kept_back": None,
           "refresh_ok": "yes", "refresh_error": 3, "error": ["x"], "something_new": {"a": 1}}
    rec = updates.read_record(odd)
    assert rec["result"] == "other" and rec["upgraded"] == [] and rec["held"] == ["ok"] and rec["kept_back"] == []
    assert rec["refresh_ok"] is None and rec["refresh_error"] == "" and rec["error"] == ""
    assert updates.describe_run(rec)                                              # still prints something
    future = updates.read_record({**OLD_RECORD, "result": "partly-upgraded"})
    assert future["result"] == "partly-upgraded" and updates.describe_run(future)
    assert updates.read_record(None) is None
    assert updates.read_record({"outcome": None})["outcome"] == ""


def test_describe_run_in_words_and_no_raw_epoch():
    when = updates.fmt_time(1795000042)
    assert when != "1795000042" and when[:4].isdigit() and when.count(":") == 2
    rec = updates.read_record({**OLD_RECORD, "outcome": "ok", "result": "upgraded",
                               "upgraded": [{"name": "swirlgate", "from": "1", "to": "2"},
                                            {"name": "new", "from": None, "to": "3"}],
                               "held": [], "kept_back": [], "refresh_ok": False, "refresh_error": "W: no route"})
    lines = updates.describe_run(rec)
    assert lines[0] == f"upgraded 2 packages at {when}"
    assert "  swirlgate: 1 -> 2" in lines and "  new: - -> 3" in lines
    assert "  the package lists could not be refreshed: W: no route" in lines
    assert "1795000042" not in "\n".join(lines)
    assert updates.fmt_time(None) == "unknown time" and updates.fmt_time(True) == "unknown time"


def test_run_succeeded_follows_the_result():
    assert updates.run_succeeded(updates.read_record({**OLD_RECORD, "result": "nothing"}))
    assert updates.run_succeeded(updates.read_record({**OLD_RECORD, "outcome": "held back", "result": "held"}))
    assert not updates.run_succeeded(updates.read_record({**OLD_RECORD, "outcome": "lists not refreshed",
                                                          "result": "refresh_failed"}))
    assert not updates.run_succeeded(updates.read_record(dict(OLD_RECORD, outcome="failed: x")))
    assert updates.run_succeeded(updates.read_record(OLD_RECORD))


def test_status_hands_over_the_read_record(tmp_path):
    put(tmp_path, "var/lib/swirlgate/upgrade/last.json", json.dumps({**OLD_RECORD, "result": "nothing"}))
    st = updates.status(Runner(), tmp_path)
    assert st["last_manual"]["result"] == "nothing" and st["last_manual"]["held"] == []


def test_cli_updates_prints_the_last_run_as_words(tmp_path, monkeypatch, capsys):
    from swirlgate import apply, cli
    put(tmp_path, "var/lib/swirlgate/upgrade/last.json",
        json.dumps({**OLD_RECORD, "outcome": "held back", "result": "held", "upgraded": [], "held": ["swirlgate"],
                    "kept_back": [], "refresh_ok": True, "refresh_error": "", "error": ""}))
    put(tmp_path, "var/lib/swirlgate/upgrade/current.json", json.dumps({"started": 1795000100, "state": "running"}))
    real = updates.status
    monkeypatch.setattr(apply, "system_run", Runner())
    monkeypatch.setattr(updates, "status", lambda run, root=Path("/"): real(run, tmp_path))
    monkeypatch.setattr("os.geteuid", lambda: 0)
    assert cli.main(["updates"]) == 0
    out = capsys.readouterr().out
    assert "last manual run (held back): held back at " in out and "held by apt-mark hold: swirlgate" in out
    assert "1795000042" not in out and "1795000100" not in out
    assert "ended without writing a record" in out and "it was interrupted" in out


def test_the_command_and_the_page_say_an_interrupted_run_in_the_same_words():
    """One sentence for both: the page's template is the English the command prints, up to the markup and the
    side of the pending list the reader finds it on."""
    import re
    template = (Path(__file__).resolve().parent.parent / "swirlgate/web/templates/updates.html").read_text()

    def page_text(msgid_start: str) -> str:
        m = re.search(r"\{% trans[^%]*%\}(" + re.escape(msgid_start) + r".*?)\{% endtrans %\}", template, re.S)
        assert m, msgid_start
        return re.sub(r"<[^>]+>", "`", m.group(1)).replace("below", "above")

    cli_unknown = updates.describe_interrupted(True)
    cli_known = updates.describe_interrupted(1795000100).replace(updates.fmt_time(1795000100), "{{ when }}")
    assert cli_unknown == page_text("An upgrade ended without writing a record, and")
    assert cli_known == page_text("An upgrade started at")


# ----------------------------------------------------------------------- what the config check rewrote during the run

def _note(at, notes=("a tab inside the text became a space", "9.0 is written as the whole number 9"),
          history="20251101-100000.toml"):
    return json.dumps({"at": at, "notes": list(notes), "history": history})


def test_script_carries_the_note_the_config_check_left_during_the_run(tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    (state / "config-rewritten.json").write_text(_note(4_000_000_000))        # a note from after the run started
    r, state = run_script(tmp_path, apt_body='echo "Setting up swirlgate (0.1.0~rc2)"', before=OLD_NEW, after=UPDATED)
    assert r.returncode == 0, r.stderr
    doc = record(state)
    assert doc["config_rewritten"] == {"notes": ["a tab inside the text became a space",
                                                 "9.0 is written as the whole number 9"],
                                       "history": "20251101-100000.toml"}
    assert not (state / "config-rewritten.json").exists()


def test_script_ignores_a_note_from_before_the_run(tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    (state / "config-rewritten.json").write_text(_note(1_000_000_000))
    r, state = run_script(tmp_path, apt_body='echo "0 upgraded"', before=OLD_NEW)
    assert record(state)["config_rewritten"] is None


def test_script_ignores_a_damaged_note(tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    (state / "config-rewritten.json").write_text("{not json")
    r, state = run_script(tmp_path, apt_body='echo "0 upgraded"', before=OLD_NEW)
    assert r.returncode == 0 and record(state)["config_rewritten"] is None


def test_the_reader_and_the_words_for_a_rewritten_config():
    rec = updates.read_record({**OLD_RECORD, "result": "upgraded", "upgraded": [],
                               "config_rewritten": {"notes": ["x became y", 5], "history": "h.toml"}})
    assert rec["config_rewritten"] == {"notes": ["x became y"], "history": "h.toml"}
    line = [ln for ln in updates.describe_run(rec) if "rewritten" in ln][0]
    assert line.strip() == ("the configuration was rewritten in its plain form: x became y; "
                            "the file as it was is in the history as h.toml")
    assert updates.read_record({**OLD_RECORD, "result": "nothing", "config_rewritten": "x"})["config_rewritten"] is None
    assert updates.read_record(OLD_RECORD)["config_rewritten"] is None


def test_a_package_dpkg_lists_twice_is_named_once_in_order():
    rec = updates.read_record({**OLD_RECORD, "result": "failed", "outcome": "failed: apt-get upgrade",
                               "failed_packages": ["crowdsec", "zeek", "crowdsec"], "not_fetched": ["a", "a"]})
    assert rec["failed_packages"] == ["crowdsec", "zeek"] and rec["not_fetched"] == ["a"]
    assert "dpkg could not finish: crowdsec, zeek;" in "\n".join(updates.describe_run(rec))


def test_the_unfinished_list_names_a_package_once_when_dpkg_lists_it_twice():
    text = "iF  crowdsec 1.8.2\niF  crowdsec 1.8.2\niU  zeek 8.0\nii  ok 1\n"
    stuck = updates.parse_unfinished(text)
    assert [p["name"] for p in stuck] == ["crowdsec", "zeek"]
    assert updates.describe_unfinished(stuck) == "crowdsec 1.8.2 (half-configured), zeek 8.0 (unpacked)"


# ---------------------------------------- the config note read from its own file when the record lacks it

RECORD_OF_THE_PREVIOUS_SCRIPT = {**OLD_RECORD, "result": "upgraded", "upgraded": [], "held": [], "kept_back": [],
                                 "refresh_ok": True, "refresh_error": "", "error": "", "versions_known": True,
                                 "failed_packages": [], "not_fetched": [], "restarted": [], "left_unconfigured": [],
                                 "configure_tried": False}
NOTE = {"notes": ["quarantine[0].note: a tab inside the text became a space"], "history": "20261201-101500.toml"}


def _with_note(tmp_path, at, record=RECORD_OF_THE_PREVIOUS_SCRIPT, raw=None):
    put(tmp_path, "var/lib/swirlgate/upgrade/last.json", json.dumps(record))
    put(tmp_path, "var/lib/swirlgate/upgrade/config-rewritten.json",
        raw if raw is not None else json.dumps({"at": at, **NOTE}))
    return updates.status(Runner(), tmp_path)["last_manual"]


def test_a_record_without_the_key_takes_the_note_a_file_holds_from_inside_the_run(tmp_path):
    assert _with_note(tmp_path, OLD_RECORD["started"] + 20)["config_rewritten"] == NOTE


def test_the_note_of_another_run_is_not_shown(tmp_path):
    assert _with_note(tmp_path / "before", OLD_RECORD["started"] - 1)["config_rewritten"] is None
    assert _with_note(tmp_path / "after", OLD_RECORD["finished"] + 1)["config_rewritten"] is None


def test_a_note_that_cannot_be_read_is_no_note(tmp_path):
    for n, raw in enumerate(("", "{", "[1]", json.dumps({"at": "x", "notes": ["a"]}), json.dumps({"at": True, "notes": ["a"]}),
                             json.dumps({"at": OLD_RECORD["started"], "notes": "text"}))):
        assert _with_note(tmp_path / str(n), 0, raw=raw)["config_rewritten"] is None


def test_a_note_is_cut_to_the_limits_the_script_keeps(tmp_path):
    raw = json.dumps({"at": OLD_RECORD["started"], "notes": [f"{n}" + "x" * 500 for n in range(30)], "history": "h" * 200})
    got = _with_note(tmp_path, 0, raw=raw)["config_rewritten"]
    assert len(got["notes"]) == 20 and len(got["notes"][0]) == 300 and len(got["history"]) == 80


def test_a_file_far_larger_than_any_note_is_read_only_in_part(tmp_path):
    raw = json.dumps({"at": OLD_RECORD["started"], "notes": ["a"], "pad": "z" * 200000})
    assert _with_note(tmp_path, 0, raw=raw)["config_rewritten"] is None


def test_the_record_that_has_the_key_wins_over_the_file(tmp_path):
    rec = {**RECORD_OF_THE_PREVIOUS_SCRIPT, "config_rewritten": {"notes": ["own"], "history": "own.toml"}}
    assert _with_note(tmp_path, OLD_RECORD["started"] + 1, record=rec)["config_rewritten"] == \
        {"notes": ["own"], "history": "own.toml"}


# ------------------------------------- the note is matched to its run by the run's id, not by the clock

RUN = "1795000000-4242"


def _with_run_note(tmp_path, record_run, note_run, at):
    record = {**RECORD_OF_THE_PREVIOUS_SCRIPT, **({"run": record_run} if record_run else {})}
    note = {"at": at, **NOTE, **({"run": note_run} if note_run else {})}
    return _with_note(tmp_path, at, record=record, raw=json.dumps(note))["config_rewritten"]


def test_a_note_of_the_same_run_is_shown_although_the_clock_was_stepped_during_it(tmp_path):
    assert _with_run_note(tmp_path / "back", RUN, RUN, OLD_RECORD["started"] - 3600) == NOTE
    assert _with_run_note(tmp_path / "forward", RUN, RUN, OLD_RECORD["finished"] + 86400) == NOTE


def test_a_note_of_another_run_is_not_shown_even_inside_the_time_window(tmp_path):
    assert _with_run_note(tmp_path, RUN, "1795000000-4243", OLD_RECORD["started"] + 20) is None


def test_with_the_id_on_one_side_only_the_time_window_decides(tmp_path):
    assert _with_run_note(tmp_path / "a", RUN, None, OLD_RECORD["started"] + 20) == NOTE
    assert _with_run_note(tmp_path / "b", None, RUN, OLD_RECORD["started"] + 20) == NOTE
    assert _with_run_note(tmp_path / "c", RUN, None, OLD_RECORD["started"] - 3600) is None


def test_an_id_that_is_not_one_is_ignored(tmp_path):
    assert updates.read_record({**RECORD_OF_THE_PREVIOUS_SCRIPT, "run": "../x"})["run"] is None
    assert updates.read_record({**RECORD_OF_THE_PREVIOUS_SCRIPT, "run": 5})["run"] is None
    assert _with_run_note(tmp_path, RUN, "x y", OLD_RECORD["started"] + 20) == NOTE        # no id on the note: the window


def test_the_script_gives_its_run_an_id_that_apt_sees_and_the_record_keeps(tmp_path):
    seen = tmp_path / "seen"
    r, state = run_script(tmp_path, apt_body=f'echo "$SWIRLGATE_UPGRADE_RUN" > {seen}\necho "0 upgraded"', before=OLD_NEW)
    assert r.returncode == 0, r.stderr
    run = seen.read_text().strip()
    assert updates.RUN_ID.match(run) and record(state)["run"] == run


def test_the_script_carries_a_note_of_its_own_run_whatever_the_note_says_about_the_time(tmp_path):
    write = ('printf \'{"at": 1000000000, "run": "%s", "notes": ["a tab became a space"], "history": "h.toml"}\' '
             f'"$SWIRLGATE_UPGRADE_RUN" > {tmp_path}/state/config-rewritten.json')
    (tmp_path / "state").mkdir()
    r, state = run_script(tmp_path, apt_body=write + '\necho "Setting up swirlgate (0.1.0~rc2)"', before=OLD_NEW, after=UPDATED)
    assert r.returncode == 0, r.stderr
    assert record(state)["config_rewritten"] == {"notes": ["a tab became a space"], "history": "h.toml"}


def test_the_script_ignores_a_note_that_names_another_run_although_it_is_recent(tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    (state / "config-rewritten.json").write_text(json.dumps({"at": 4_000_000_000, "run": "1-1", "notes": ["x"], "history": "h"}))
    r, state = run_script(tmp_path, apt_body='echo "0 upgraded"', before=OLD_NEW)
    assert record(state)["config_rewritten"] is None


def test_the_package_check_copies_the_runs_id_into_its_note(tmp_path, monkeypatch):
    from swirlgate import apply, configcheck
    p = apply.Paths(tmp_path)
    p.state_dir.mkdir(parents=True)
    monkeypatch.setenv("SWIRLGATE_UPGRADE_RUN", RUN)
    configcheck._note_rewrite(p, ["x"], "h.toml")
    assert json.loads((p.state_dir / configcheck.REWRITTEN).read_text())["run"] == RUN
    monkeypatch.setenv("SWIRLGATE_UPGRADE_RUN", "not an id; rm -rf")
    configcheck._note_rewrite(p, ["x"], "h.toml")
    assert "run" not in json.loads((p.state_dir / configcheck.REWRITTEN).read_text())
    monkeypatch.delenv("SWIRLGATE_UPGRADE_RUN")
    configcheck._note_rewrite(p, ["x"], "h.toml")
    assert "run" not in json.loads((p.state_dir / configcheck.REWRITTEN).read_text())
