"""A stored secret stays while any configuration that can become or return to running names its record, or the
pending list does: a confirm, a re-render after an upgrade and the sweep all use that one rule."""
import json

import pytest

from swirlgate import apply, pending_secrets
from tests.test_web_secret_in_add_form import (  # noqa: F401  (the fixture and its helpers)
    CASES, EXTERNAL, MODEL_KEY, FakeModule, Runner, add, box)


def audit_rows(box):
    return lambda a, d: box.helper.rows.append((a, d))


def test_a_reactivate_keeps_the_secret_of_a_notification_channel_that_is_only_staged(box):
    c = CASES["notify"]
    assert add(box, "notify").status_code == 303
    assert box.stage.has_changes() and box.waiting() == [c["entry"]]
    apply.reactivate(box.paths, Runner(), [FakeModule()], audit=audit_rows(box))
    assert box.file(c["path"]).is_file() and box.waiting() == [c["entry"]]
    assert not [r for r in box.helper.rows if r[0] == "notify.secret"]


def test_a_confirm_of_another_change_keeps_it_and_the_later_apply_finds_it(box):
    c = CASES["notify"]
    add(box, "notify")
    other = box.paths.running.read_text() + '\n[[host]]\nname = "unrelated"\nmac = "02:00:00:00:00:01"\nip = "192.168.40.99"\n'
    # a change made elsewhere (a CLI apply) is confirmed while the channel waits staged
    run = Runner()
    apply.apply(other, box.paths, run, modules=[FakeModule()])
    apply.confirm(box.paths, run, audit=audit_rows(box))
    assert box.file(c["path"]).is_file()
    apply.apply(box.stage.staged_path.read_text(), box.paths, run, modules=[FakeModule()])
    apply.confirm(box.paths, run, audit=audit_rows(box))
    assert box.file(c["path"]).is_file() and box.waiting() == []        # the record arrived, the secret is its


def test_the_model_key_of_a_model_that_is_only_staged_survives_a_reactivate(box):
    box.post("/brain/model", **EXTERNAL, confirm="on", key=MODEL_KEY)
    assert box.file("etc/swirlgate/brain-model.secret").is_file()
    apply.reactivate(box.paths, Runner(), [FakeModule()], audit=audit_rows(box))
    assert box.file("etc/swirlgate/brain-model.secret").is_file()


def test_a_secret_nothing_names_any_more_still_goes_with_a_confirm(box):
    c = CASES["notify"]
    add(box, "notify")
    box.stage.discard()
    box.file("var/lib/swirlgate/pending-secrets.json").unlink()
    apply.reactivate(box.paths, Runner(), [FakeModule()], audit=audit_rows(box))
    assert not box.file(c["path"]).exists()


def test_a_staged_copy_that_cannot_be_read_removes_nothing(box):
    c = CASES["notify"]
    add(box, "notify")
    box.stage.staged_path.write_text("this is [not toml")
    apply.reactivate(box.paths, Runner(), [FakeModule()], audit=audit_rows(box))
    assert box.file(c["path"]).is_file() and pending_secrets.sweep(box.paths) == []
    assert box.file(c["path"]).is_file()


def test_one_damaged_entry_does_not_hide_the_others(box):
    add(box, "notify")
    p = box.file("var/lib/swirlgate/pending-secrets.json")
    p.write_text(json.dumps([["notify", "phone"], "junk", ["bogus", "x"], ["notify", 7], ["ipsec"]]))
    assert pending_secrets.pending(box.paths.root) == [("notify", "phone")]
    assert ("notify", "phone") in pending_secrets.protected(box.paths)


def test_a_confirm_that_empties_the_staged_copy_sweeps_afterwards(box):
    add(box, "notify")
    apply.apply(box.stage.staged_path.read_text(), box.paths, Runner(), modules=[FakeModule()])
    box.helper.calls.clear()
    box.post("/changes/confirm")
    verbs = [c[0] for c in box.helper.calls]
    assert verbs.index("secrets-sweep") > verbs.index("confirm")


def test_a_failed_sweep_after_a_discard_is_shown_and_audited(box):
    add(box, "notify")
    box.helper.fail_next = "the sweep could not run"
    r = box.post("/changes/discard")
    assert r.status_code == 500 and "could not be cleaned up" in r.text
    assert "secrets-sweep failed" in box.client.get("/audit").text


def test_the_pending_list_and_the_accepted_list_are_changed_under_a_lock(tmp_path, monkeypatch):
    from swirlgate import accepted, fsio
    seen = []
    real = fsio.locked

    def spy(lock_file, wait=True):
        seen.append(lock_file.name)
        return real(lock_file, wait)

    monkeypatch.setattr(fsio, "locked", spy)
    root = tmp_path / "root"
    pending_secrets.note(root, "notify", "phone", None)
    with pytest.raises(accepted.AcceptError):
        accepted.withdraw(root, "nothing")
    assert "pending-secrets.lock" in seen and "accepted-warnings.lock" in seen
