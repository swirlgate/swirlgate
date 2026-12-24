"""The console's Pending page for a change on trial that cannot be confirmed or that nothing will roll back by itself."""
from tests.web_util import env  # noqa: F401  (the console fixture)


def pending_page(env, state):
    client, csrf, stage, fake, running = env
    fake.state = {"state": "pending", "deadline": 10**10, "started": 1, **state}
    return client.get("/changes/pending").text


def test_the_page_of_a_trial_a_restart_could_not_settle_has_no_countdown_and_no_confirm(env):
    page = pending_page(env, {"unsettled": {"why": "x", "at": 1}})
    assert "restart does not confirm" in page and "Roll back now" in page
    assert 'class="countdown"' not in page and "/changes/confirm" not in page and "when the countdown ends" not in page


def test_the_page_of_a_trial_with_no_rollback_timer_says_so_and_offers_only_the_rollback(env):
    page = pending_page(env, {"no_timer": "the automatic rollback failed 5 times in a row"})
    assert "Nothing will roll this change back by itself" in page and "Roll back now" in page
    assert 'class="countdown"' not in page and "/changes/confirm" not in page


def test_the_page_of_an_ordinary_trial_is_unchanged(env):
    page = pending_page(env, {})
    assert 'class="countdown"' in page and "/changes/confirm" in page and "Roll back now" in page


SENTENCE = "The change is still being applied. Wait until this page says it is applied, then confirm."


def progress_file(tmp_path, age=0, step=None):
    import json
    import os
    import time
    f = tmp_path / "var/lib/swirlgate/apply-progress.json"
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(json.dumps({"step": step} if step else {}))
    os.utime(f, (time.time() - age, time.time() - age))
    return f


def test_the_page_of_a_trial_whose_apply_still_runs_offers_no_confirm_and_says_so(env, tmp_path):
    progress_file(tmp_path)
    client, csrf, stage, fake, running = env
    fake.state = {"state": "pending", "deadline": 10**10, "started": 1}
    page = client.get("/changes/pending").text
    assert SENTENCE in page and 'action="/changes/confirm"' not in page
    assert "Confirm it" not in page and "is being applied" in page      # the banner does not invite a confirm either
    # the countdown shown then would be one the end of the apply starts again
    assert 'class="countdown"' not in page and "when the countdown ends" not in page


def test_the_page_offers_the_confirm_again_when_the_apply_has_finished(env, tmp_path):
    f = progress_file(tmp_path)
    client, csrf, stage, fake, running = env
    fake.state = {"state": "pending", "deadline": 10**10, "started": 1}
    f.unlink()
    page = client.get("/changes/pending").text
    assert SENTENCE not in page and 'action="/changes/confirm"' in page and "Confirm it" in page and 'class="countdown"' in page


def test_a_progress_file_a_killed_apply_left_does_not_hide_the_confirm_for_ever(env, tmp_path):
    progress_file(tmp_path, age=3600)
    client, csrf, stage, fake, running = env
    fake.state = {"state": "pending", "deadline": 10**10, "started": 1}
    assert 'action="/changes/confirm"' in client.get("/changes/pending").text


def test_a_confirm_refused_because_the_apply_runs_says_so_and_a_later_confirm_succeeds(env):
    from swirlgate import apply
    client, csrf, stage, fake, running = env
    fake.state = {"state": "pending", "deadline": 10**10, "started": 1}
    fake.confirm_refused = apply.CONFIRM_BUSY
    r = client.post("/changes/confirm", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/changes/pending?busy=1"
    page = client.get(r.headers["location"]).text
    assert SENTENCE in page and "Keep this change?" in page
    assert fake.state["state"] == "pending"                         # nothing was consumed or rolled back
    fake.confirm_refused = None
    client.post("/changes/confirm", data={"csrf": csrf})
    assert fake.state["state"] == "idle"


def test_the_other_refusals_of_a_confirm_keep_their_own_messages(env):
    client, csrf, stage, fake, running = env
    fake.state = {"state": "pending", "deadline": 10**10, "started": 1}
    fake.confirm_refused = "nothing is waiting for confirmation"
    r = client.post("/changes/confirm", data={"csrf": csrf})
    assert "nothing is waiting for confirmation" in r.text and SENTENCE not in r.text


def test_the_confirm_while_the_lock_is_held_is_the_refusal_the_console_recognises(tmp_path):
    import pytest
    from swirlgate import apply, fsio
    p = apply.Paths(tmp_path)
    with fsio.locked(p.lock):
        with pytest.raises(apply.ApplyError) as e:
            apply.confirm(p)
    assert str(e.value) == apply.CONFIRM_BUSY


ROLLING = "The change is being rolled back. This page says when the previous config is back."


def trial(env):
    client, csrf, stage, fake, running = env
    fake.state = {"state": "pending", "deadline": 10**10, "started": 1}
    return client, csrf, fake


def test_the_page_of_a_trial_being_rolled_back_says_so_and_offers_nothing(env, tmp_path):
    progress_file(tmp_path, step="rollback")
    client, csrf, fake = trial(env)
    page = client.get("/changes/pending").text
    assert ROLLING in page and 'http-equiv="refresh"' in page
    assert 'class="countdown"' not in page and "You can still see this page" not in page
    assert "/changes/confirm" not in page and "/changes/rollback" not in page
    assert "<strong>A change is being rolled back.</strong>" in page
    assert "Confirm it" not in page and "is being applied" not in page


def test_a_second_rollback_while_one_runs_starts_no_verb(env, tmp_path):
    progress_file(tmp_path, step="rollback")
    client, csrf, fake = trial(env)
    r = client.post("/changes/rollback", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/changes/pending"
    assert "rollback" not in fake.calls and fake.state["state"] == "pending"


def test_a_confirm_while_a_rollback_runs_is_refused_with_the_rollback_sentence(env, tmp_path):
    progress_file(tmp_path, step="rollback")
    client, csrf, fake = trial(env)
    r = client.post("/changes/confirm", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/changes/pending?busy=1"
    assert "confirm" not in fake.calls and fake.state["state"] == "pending"
    page = client.get(r.headers["location"]).text
    assert ROLLING in page and SENTENCE not in page


def test_a_rollback_record_a_killed_process_left_does_not_hide_the_buttons_for_ever(env, tmp_path):
    progress_file(tmp_path, age=3600, step="rollback")
    client, csrf, fake = trial(env)
    page = client.get("/changes/pending").text
    assert ROLLING not in page and 'action="/changes/confirm"' in page and 'action="/changes/rollback"' in page
    client.post("/changes/rollback", data={"csrf": csrf})
    assert "rollback" in fake.calls


def test_a_running_rollback_is_not_an_apply_for_the_helper_side_readers(tmp_path):
    from swirlgate import apply
    paths = apply.Paths(tmp_path)
    progress_file(tmp_path, step="rollback")
    assert apply.rollback_running(paths) and not apply.apply_running(paths)
    progress_file(tmp_path, step="install")
    assert apply.apply_running(paths) and not apply.rollback_running(paths)
