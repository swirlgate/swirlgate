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

def test_an_old_record_is_read_as_far_as_it_goes():
    rec = updates.read_record(OLD_RECORD)
    assert rec["legacy"] is True and rec["result"] == "upgraded"
    assert rec["upgraded"] == [{"name": "openssh-client", "from": None, "to": None}]
    assert rec["outcome"] == "ok" and rec["packages"] == ["openssh-client"]        # what was there stays
    assert rec["refresh_ok"] is None and rec["held"] == [] and rec["kept_back"] == []


def test_an_old_ok_with_no_package_is_not_called_nothing_to_do():
    """The older script said ok for a run whose lists failed to refresh: the record cannot tell."""
    rec = updates.read_record(dict(OLD_RECORD, packages=[]))
    assert rec["result"] == "finished" and rec["upgraded"] == []
    assert not any("nothing to do" in line for line in updates.describe_run(rec))
    assert any("does not say whether" in line for line in updates.describe_run(rec))


def test_an_old_failed_and_an_unknown_outcome():
    assert updates.read_record(dict(OLD_RECORD, outcome="failed: 00-snapshot"))["result"] == "failed"
    assert updates.read_record(dict(OLD_RECORD, outcome="something else"))["result"] == "other"


def test_a_new_record_is_read_back_the_same():
    new = {**OLD_RECORD, "outcome": "held back", "result": "held", "upgraded": [], "held": ["swirlgate"],
           "kept_back": ["x"], "refresh_ok": True, "refresh_error": "", "error": ""}
    rec = updates.read_record(new)
    assert rec["legacy"] is False and rec["result"] == "held" and rec["held"] == ["swirlgate"]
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
    put(tmp_path, "var/lib/swirlgate/upgrade/last.json", json.dumps(OLD_RECORD))
    st = updates.status(Runner(), tmp_path)
    assert st["last_manual"]["result"] == "upgraded" and st["last_manual"]["legacy"] is True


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
    assert "ended without a record" in out
