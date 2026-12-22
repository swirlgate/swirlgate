"""A staged change is made from the running config as it was; when the running config changes underneath it
(a change from the command line, or another admin), Apply would put the old text back. The console notices,
refuses to apply, shows what changed in between and offers to carry the change over or to drop it."""
import pytest

from swirlgate import config
from swirlgate.web.staging import MOVED_UNDER_STAGED, REBASE_REFUSED, merge3
from tests.web_util import FakePriv, env, viewer  # noqa: F401


def lines(text):
    return text.splitlines()


# --- the merge itself ------------------------------------------------------------------------------

BASE = lines("a\nb\nc\nd\ne\nf")


def test_changes_in_different_places_are_both_kept():
    assert merge3(BASE, lines("a\nB\nc\nd\ne\nf"), lines("a\nb\nc\nd\nE\nf")) == lines("a\nB\nc\nd\nE\nf")


def test_a_line_added_by_one_side_and_one_removed_by_the_other():
    assert merge3(BASE, lines("a\nb\nc\nd\ne\nf\ng"), lines("b\nc\nd\ne\nf")) == lines("b\nc\nd\ne\nf\ng")


def test_the_same_change_on_both_sides_is_made_once():
    assert merge3(BASE, lines("a\nB\nc\nd\ne\nf"), lines("a\nB\nc\nd\ne\nf")) == lines("a\nB\nc\nd\ne\nf")


def test_two_different_changes_to_one_line_conflict():
    assert merge3(BASE, lines("a\nX\nc\nd\ne\nf"), lines("a\nY\nc\nd\ne\nf")) is None


def test_two_insertions_at_one_place_conflict():
    assert merge3(BASE, lines("a\nb\nx\nc\nd\ne\nf"), lines("a\nb\ny\nc\nd\ne\nf")) is None


def test_changes_to_neighbouring_lines_conflict():
    """Not guessed: lines that touch may belong together."""
    assert merge3(BASE, lines("a\nB\nc\nd\ne\nf"), lines("a\nb\nC\nd\ne\nf")) is None


def test_an_unchanged_side_gives_the_other():
    other = lines("a\nb\nz\nd\ne\nf")
    assert merge3(BASE, BASE, other) == other and merge3(BASE, other, BASE) == other and merge3([], [], ["x"]) == ["x"]


# --- the staged copy remembers where it started ---------------------------------------------------------------

def set_running(running, **system):
    cfg, _ = config.loads(running.read_text())
    for k, v in system.items():
        setattr(cfg.system, k, v)
    running.write_text(config.dumps(cfg))


def stage_port(client, csrf):
    r = client.post("/ports/assign", data={"csrf": csrf, "port": "lan6", "network": "srv"}, follow_redirects=False)
    assert r.status_code == 303


def test_the_first_write_keeps_the_running_config_it_started_from(env):
    client, csrf, stage, priv, running = env
    started = running.read_text()
    stage_port(client, csrf)
    assert stage.base_path.read_text() == started
    set_running(running, hostname="other")
    cfg, _ = stage.load()
    cfg.system.timezone = "UTC"
    stage.save(cfg)
    assert stage.base_path.read_text() == started                # a second edit does not move the start


def test_nothing_underneath_is_not_a_move(env):
    client, csrf, stage, *_ = env
    assert not stage.moved()
    stage_port(client, csrf)
    assert not stage.moved()
    running = stage.running
    running.write_text("# a comment\n" + running.read_text())     # the same config, written differently
    assert not stage.moved()


def test_a_running_config_that_changed_is_a_move(env):
    client, csrf, stage, priv, running = env
    stage_port(client, csrf)
    set_running(running, hostname="changed-elsewhere")
    assert stage.moved()
    assert any(l.startswith("+") and "changed-elsewhere" in l for l in stage.moved_diff())


def test_a_staged_copy_with_no_record_is_not_known_to_have_moved(env):
    """A copy staged before the record was kept (the console of the previous release)."""
    client, csrf, stage, priv, running = env
    stage_port(client, csrf)
    stage.base_path.unlink()
    set_running(running, hostname="changed-elsewhere")
    assert not stage.moved() and stage.base_text() is None


def test_a_change_that_is_already_running_is_not_a_move(env):
    client, csrf, stage, priv, running = env
    stage_port(client, csrf)
    running.write_text(stage.staged_path.read_text())
    assert not stage.has_changes() and not stage.moved()


def test_discard_forgets_the_start(env):
    client, csrf, stage, *_ = env
    stage_port(client, csrf)
    client.post("/changes/discard", data={"csrf": csrf})
    assert not stage.staged_path.exists() and not stage.base_path.exists()


def test_confirm_forgets_the_start(env):
    client, csrf, stage, *_ = env
    stage_port(client, csrf)
    client.post("/changes/apply", data={"csrf": csrf})
    client.post("/changes/confirm", data={"csrf": csrf})
    assert not stage.base_path.exists()


# --- an edit made while a change is on trial ---------------------------------------------------------------------

def stage_hostname(client, stage, name):
    cfg, _ = stage.load()
    cfg.system.hostname = name
    stage.save(cfg)


def test_confirm_discards_a_copy_that_is_what_was_applied(env):
    client, csrf, stage, priv, running = env
    stage_port(client, csrf)
    applied = stage.staged_path.read_text()
    client.post("/changes/apply", data={"csrf": csrf})
    client.post("/changes/confirm", data={"csrf": csrf})
    assert not stage.staged_path.exists() and not stage.base_path.exists()
    assert running.read_text() == applied and not stage.has_changes()


def test_an_edit_made_during_the_trial_survives_the_confirm(env):
    client, csrf, stage, priv, running = env
    stage_port(client, csrf)
    applied = stage.staged_path.read_text()
    client.post("/changes/apply", data={"csrf": csrf})
    stage_hostname(client, stage, "later-edit")
    r = client.post("/changes/confirm", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303
    assert running.read_text() == applied                         # the applied change is what runs
    cfg, _ = config.loads(running.read_text())
    assert cfg.system.hostname != "later-edit"
    assert stage.staged_path.exists() and stage.has_changes() and not stage.moved()
    assert stage.base_text() == running.read_text()               # the later edit is now a change to what runs
    diff = "\n".join(stage.diff())
    assert "later-edit" in diff and "lan6" not in diff            # only the later edit is pending
    assert "later-edit" in client.get("/changes").text


def test_the_edit_that_survived_can_be_applied_next(env):
    client, csrf, stage, priv, running = env
    stage_port(client, csrf)
    client.post("/changes/apply", data={"csrf": csrf})
    stage_hostname(client, stage, "later-edit")
    client.post("/changes/confirm", data={"csrf": csrf})
    r = client.post("/changes/apply", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code != 409 and priv.calls.count("apply") == 2
    client.post("/changes/confirm", data={"csrf": csrf})
    assert "later-edit" in running.read_text() and not stage.staged_path.exists()


def test_an_edit_that_reverts_to_the_applied_text_leaves_nothing_staged(env):
    client, csrf, stage, priv, running = env
    stage_port(client, csrf)
    applied = stage.staged_path.read_text()
    client.post("/changes/apply", data={"csrf": csrf})
    stage_hostname(client, stage, "later-edit")
    stage.staged_path.write_text(applied)
    client.post("/changes/confirm", data={"csrf": csrf})
    assert not stage.staged_path.exists() and not stage.base_path.exists()


def test_a_rollback_keeps_the_staged_copy_with_the_later_edit(env):
    client, csrf, stage, priv, running = env
    stage_port(client, csrf)
    before = running.read_text()
    client.post("/changes/apply", data={"csrf": csrf})
    stage_hostname(client, stage, "later-edit")
    staged = stage.staged_path.read_text()
    client.post("/changes/rollback", data={"csrf": csrf})
    assert running.read_text() == before
    assert stage.staged_path.read_text() == staged                # nothing is lost
    assert stage.has_changes() and not stage.moved()
    diff = "\n".join(stage.diff())
    assert "later-edit" in diff and "lan6" in diff                # the rolled-back part is pending again, with it
    assert "later-edit" in client.get("/changes").text


def test_a_copy_equal_to_the_running_config_starts_over_at_its_next_edit(env):
    client, csrf, stage, priv, running = env
    stage_port(client, csrf)
    running.write_text(stage.staged_path.read_text())             # confirmed from a shell: the copy is spent
    stage_hostname(client, stage, "later-edit")
    assert stage.base_text() == running.read_text() and not stage.moved()


# --- Apply -----------------------------------------------------------------------------------------------

def test_apply_is_refused_when_the_running_config_moved(env):
    client, csrf, stage, priv, running = env
    stage_port(client, csrf)
    set_running(running, hostname="changed-elsewhere")
    r = client.post("/changes/apply", data={"csrf": csrf})
    assert r.status_code == 409
    assert "nothing was applied" in r.text and "changed-elsewhere" in r.text
    assert "apply" not in priv.calls and stage.staged_path.exists()


def test_the_page_says_what_changed_underneath_and_offers_both_ways_out(env):
    client, csrf, stage, priv, running = env
    stage_port(client, csrf)
    set_running(running, hostname="changed-elsewhere")
    page = client.get("/changes").text
    assert "changed under your change" in page and "changed-elsewhere" in page
    assert 'action="/changes/rebase"' in page and 'action="/changes/discard"' in page
    assert 'action="/changes/apply"' not in page


def test_a_page_without_a_move_has_no_notice(env):
    client, csrf, stage, priv, running = env
    stage_port(client, csrf)
    page = client.get("/changes").text
    assert "changed under your change" not in page and 'action="/changes/apply"' in page
    assert 'action="/changes/rebase"' not in page


def test_an_apply_with_nothing_underneath_goes_on_as_before(env):
    client, csrf, stage, priv, running = env
    stage_port(client, csrf)
    r = client.post("/changes/apply", data={"csrf": csrf}, follow_redirects=False)
    assert r.headers["location"] == "/changes/pending" and priv.calls.count("apply") == 1


def test_the_wizards_review_step_refuses_too(env):
    client, csrf, stage, priv, running = env
    stage_port(client, csrf)
    set_running(running, hostname="changed-elsewhere")
    r = client.post("/welcome/6/apply", data={"csrf": csrf})
    assert r.status_code == 409 and "nothing was applied" in r.text
    assert "apply" not in priv.calls


# --- carrying the change over --------------------------------------------------------------------------------

def test_carry_over_keeps_both_changes(env):
    client, csrf, stage, priv, running = env
    stage_port(client, csrf)
    set_running(running, hostname="changed-elsewhere")
    r = client.post("/changes/rebase", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/changes"
    cfg, errors = stage.load()
    assert cfg.system.hostname == "changed-elsewhere" and not errors
    assert [n for n in cfg.networks if n.name == "srv"][0].ports and "lan6" in [n for n in cfg.networks if n.name == "srv"][0].ports
    assert not stage.moved() and stage.has_changes()
    assert not any("changed-elsewhere" in l for l in stage.diff() if l[:1] in "+-" and l[:3] not in ("+++", "---"))
    again = client.post("/changes/apply", data={"csrf": csrf}, follow_redirects=False)
    assert again.headers["location"] == "/changes/pending"


def test_carry_over_is_refused_where_both_changed_the_same_lines(env):
    client, csrf, stage, priv, running = env
    cfg, _ = stage.load()
    cfg.system.hostname = "mine"
    stage.save(cfg)
    set_running(running, hostname="theirs")
    kept = stage.staged_path.read_text()
    r = client.post("/changes/rebase", data={"csrf": csrf})
    assert r.status_code == 400 and REBASE_REFUSED[:40] in r.text
    assert stage.staged_path.read_text() == kept and stage.moved()


def test_carry_over_with_nothing_underneath_does_nothing(env):
    client, csrf, stage, priv, running = env
    stage_port(client, csrf)
    kept = stage.staged_path.read_text()
    r = client.post("/changes/rebase", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303 and stage.staged_path.read_text() == kept


def test_carry_over_is_an_audit_row_and_an_admin_action(env):
    client, csrf, stage, priv, running = env
    stage_port(client, csrf)
    set_running(running, hostname="changed-elsewhere")
    client.post("/changes/rebase", data={"csrf": csrf})
    audit = client.get("/audit").text
    assert "changes.rebase" in audit


def test_a_viewer_cannot_carry_a_change_over(viewer):
    client, csrf, stage = viewer
    assert client.post("/changes/rebase", data={"csrf": csrf}).status_code == 403
    assert not stage.staged_path.exists()


def test_the_two_sentences_are_what_the_page_prints(env):
    client, csrf, stage, priv, running = env
    stage_port(client, csrf)
    set_running(running, hostname="changed-elsewhere")
    assert MOVED_UNDER_STAGED.split(".")[0] in client.post("/changes/apply", data={"csrf": csrf}).text


def test_a_turkish_user_reads_the_notice_and_the_refusal_in_turkish(env, tmp_path, monkeypatch):
    from tests.test_web_i18n import _compile, TR_PO_PATH, set_language
    from swirlgate.web import app as web_app
    lc = tmp_path / "tr-catalog" / "tr" / "LC_MESSAGES"
    lc.mkdir(parents=True)
    _compile(TR_PO_PATH, lc)
    monkeypatch.setattr(web_app, "LOCALE_DIR", tmp_path / "tr-catalog")
    monkeypatch.setattr(web_app, "_catalogs", {})
    client, csrf, stage, priv, running = env
    set_language(client, csrf, "tr")
    stage_port(client, csrf)
    set_running(running, hostname="changed-elsewhere")
    page = client.get("/changes").text
    assert "Çalışan yapılandırma, değişikliğiniz hazırlandıktan sonra değişti" in page
    assert "Değişikliğimi aktar" in page and "Carry over" not in page
    assert "hiçbir şey uygulanmadı" in client.post("/changes/apply", data={"csrf": csrf}).text


# --- no window between the check and the act ----------------------------------------------------------------

def test_the_carry_over_records_exactly_the_text_it_merged_against(env, monkeypatch):
    client, csrf, stage, priv, running = env
    stage_port(client, csrf)
    set_running(running, hostname="changed-elsewhere")
    merged_against = running.read_text()
    reads = iter([merged_against])
    real = stage.running_text

    def racing():
        # the first read is what the merge sees; any later read finds yet another change
        try:
            return next(reads)
        except StopIteration:
            return real() + "\n# written by someone else in between\n"

    monkeypatch.setattr(stage, "running_text", racing)
    assert stage.rebase()
    assert stage.base_text() == merged_against


def test_the_helper_is_told_which_running_config_the_copy_was_made_from(env):
    client, csrf, stage, priv, running = env
    stage_port(client, csrf)
    client.post("/changes/apply", data={"csrf": csrf})
    (verb, digest), = [i for i in priv.inputs if i[0] == "apply"]
    from swirlgate import baseline
    assert digest == baseline.digest(stage.base_text())


def test_a_helper_that_finds_the_running_config_changed_gives_the_same_page(env):
    client, csrf, stage, priv, running = env
    stage_port(client, csrf)
    priv.apply_answer = (2, {"error": "moved", "moved": True})       # changed between the console's check and the helper's
    r = client.post("/changes/apply", data={"csrf": csrf})
    assert r.status_code == 409 and MOVED_UNDER_STAGED.split(".")[0] in r.text


def test_the_apply_itself_refuses_under_its_lock_when_the_running_config_is_not_the_base(tmp_path):
    from swirlgate import apply, baseline
    from swirlgate.apply import Paths
    from tests.test_apply import GOOD, OTHER, Runner
    paths = Paths(tmp_path)
    paths.running.parent.mkdir(parents=True)
    paths.running.write_text(GOOD)
    base = baseline.digest(GOOD)
    paths.running.write_text(OTHER)                     # another admin's confirm landed
    with pytest.raises(apply.RunningMoved):
        apply.apply(GOOD, paths, Runner(), base=base)
    assert paths.running.read_text() == OTHER and apply.read_state(paths)["state"] == "idle"
    assert apply.apply(GOOD, paths, Runner(), base=baseline.digest(OTHER))["state"] == "pending"
    paths.pending.unlink()


def test_a_copy_with_no_recorded_start_is_applied_as_before(tmp_path):
    from swirlgate import apply
    from swirlgate.apply import Paths
    from tests.test_apply import GOOD, OTHER, Runner
    paths = Paths(tmp_path)
    paths.running.parent.mkdir(parents=True)
    paths.running.write_text(OTHER)
    assert apply.apply(GOOD, paths, Runner())["state"] == "pending"


def test_the_wizard_apply_is_the_changes_pages_job(env):
    client, csrf, stage, priv, running = env
    stage_port(client, csrf)
    r = client.post("/welcome/6/apply", data={"csrf": csrf}, follow_redirects=False)
    assert r.headers["location"] == "/changes/pending"
    assert [i for i in priv.inputs if i[0] == "apply"]
    assert "welcome.apply" in client.get("/audit").text
